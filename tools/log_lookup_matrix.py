"""Synthetic paired CLI experiment. Measure evidence gathered, including failed lookups.

A known record contains an event plus a corroborating field. A policy missing
either must pay for a reference slice. This measures CLI output, not LLM quality.
"""
import argparse
import itertools
import json
import os
import re
import subprocess
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path

WIDTHS = (48, 96, 145, 190, 512, 1400)
DISTANCES = (0, 2, 3, 4, 8, 15)


@dataclass(frozen=True)
class Task:
    key: str
    event: int
    proof: int

    def present(self, text):
        event = f"row {self.event} event {self.key} "
        prefix = event if self.event == self.proof else f"row {self.proof} "
        proof = f"{prefix}proof {self.key} cobalt "
        return event.encode() in text and proof.encode() in text


class FieldTask(Task):
    """Require both values on the correct lines, even for a single-line pair."""

    def present(self, text):
        event = f"{self.event}: event {self.key} status=ok "
        prefix = event if self.event == self.proof else f"{self.proof}: "
        proof = f"{prefix}proof {self.key} value=cobalt "
        return event.encode() in text and proof.encode() in text

    def projected(self, text):
        event = f"{self.event}: [event {self.key}] status=ok"
        proof = "" if self.event == self.proof else f"{self.proof}: [proof {self.key}]"
        expected = ([proof + " value=cobalt", event] if proof
                    else [event + " value=cobalt"])
        return text == ("\n".join(expected) + "\n").encode()


def fixture():
    rows, tasks = [], []
    for width, distance in itertools.product(WIDTHS, DISTANCES):
        event = len(rows) + 19
        task = Task(f"{len(tasks) + 1:02d}", event, event - distance)
        tasks.append(task)
        for _ in range(24):
            n = len(rows) + 1
            row = f"row {n} "
            if n == task.event:
                row += f"event {task.key} "
            if n == task.proof:
                row += f"proof {task.key} cobalt "
            rows.append((row + "sample text " * 128)[:width - 1] + "\n")
    return "".join(rows).encode(), tasks


def field_fixture():
    """Same widths and distances, explicit fields, plus one near-key per task."""
    rows, tasks = [], []
    for width, distance in itertools.product(WIDTHS, DISTANCES):
        event = len(rows) + 19
        task = FieldTask(f"k{len(tasks) + 1:02d}", event, event - distance)
        tasks.append(task)
        for offset in range(24):
            n = len(rows) + 1
            row = f"event {task.key}0 status=wrong " if offset == 0 else ""
            if n == task.event:
                row += f"event {task.key} status=ok "
            if n == task.proof:
                row += f"proof {task.key} value=cobalt "
            rows.append((row + f"sample {n} " * 180)[:width - 1] + "\n")
    return "".join(rows).encode(), tasks


def verify_ordinary_results(run, path):
    """Progress-like prefixes alone do not justify discarding actual results."""
    templates = (
        "✓ warehouse {n} finished with available inventory {value}",
        "[{n}/7] requested record {n} has measured volume {value}",
        "PASS src/module_{n}.ts checked balance {value}",
        "case.py::result_{n} PASSED [view] count={value}",
        "INFO batch {n} remaining={value} units",
        "DEBUG amount={value} line={n}",
        "TRACE offset={n} total={value}",
    )
    values = (201, 202, 203, 8061, 205, 206, 207)
    for index, template in enumerate(templates):
        expected = [template.format(n=n, value=value).encode()
                    for n, value in enumerate(values, 1)]
        path.write_bytes(b"\n".join(expected) + b"\n")
        actual = run("run", "--", "cat", path.name)
        if actual.stderr or actual.stdout.splitlines() != expected:
            raise ValueError(f"changed ordinary result in case {index}")
    return len(templates)


def verify_opposite_outcomes(run, path):
    """A summary must distinguish routine polling from a single outlier."""
    metrics = ("lag_ms", "p99_ms", "quota", "free_mb", "queued", "balance",
               "dropped", "remaining", "retry_count", "cost")
    total = 0
    for i, metric in enumerate(metrics):
        level = ("INFO", "DEBUG", "TRACE")[i % 3]
        for outlier in (0, 9876):
            rows = [f"{level} poll={n:02d} {metric}={outlier if n == 13 else 0} window=60s\n"
                    for n in range(1, 31)]
            path.write_bytes("".join(rows).encode())
            result = run("run", "--", "cat", path.name)
            if (result.stderr or f"{metric}={outlier}".encode() not in result.stdout
                    or (not outlier and b"9876" in result.stdout)):
                raise ValueError(f"outcome missing from first response in pair {i}")
            total += len(result.stdout)

    diff = ("--- a/sample\n+++ b/sample\n@@ -1,4 +1,4 @@\n"
            " INFO poll=01 lag_ms=0 window=60s\n INFO poll=02 lag_ms=9876 window=60s\n"
            " INFO poll=03 lag_ms=0 window=60s\n-old setting\n+new setting\n").encode()
    path.write_bytes(diff)
    result = run("run", "--", "cat", path.name)
    if result.stderr or result.stdout != diff:
        raise ValueError("diff context changed")
    return {"pairs": len(metrics), "output_bytes": total, "diff_intact": True}


@dataclass
class Cost:
    calls: int = 0
    both_present: int = 0
    with_notice: int = 0
    first_pass: int = 0
    first_bytes: int = 0
    total_bytes: int = 0

    def record(self, task, answer, fallback, *, projected=False):
        size = len(answer.stdout) + len(answer.stderr)
        check = task.projected if projected else task.present
        present = check(answer.stdout)
        self.both_present += int(present)
        self.with_notice += int(bool(answer.stderr))
        # Conservative policy. Any notice requires a complete reference read.
        success = present and not answer.stderr
        self.calls += 1 if success else 2
        self.first_pass += int(success)
        self.first_bytes += size
        self.total_bytes += size
        if not success:
            recovery = fallback()
            if not task.present(recovery.stdout) or recovery.stderr:
                raise ValueError("incomplete recovery range")
            self.total_bytes += len(recovery.stdout)


def compare(run, initial, data, tasks, facts, *, structured=False):
    handle = re.search(rb"\{\{ref:log_[a-zA-Z0-9_]+\}\}", initial.stdout)
    if not handle:
        raise ValueError("no retained sample")
    ref = handle[0].decode("ascii")
    costs = {}
    for task in tasks:
        def read_reference(task=task):
            return run("log", "slice", ref, f"{task.event - 15}..{task.event + 3}")

        control = read_reference()
        if not task.present(control.stdout) or control.stderr:
            raise ValueError("incomplete control range")
        costs.setdefault("slice", Cost()).record(task, control, read_reference)
        for budget in (() if structured else (1024, 4096, 16384)):
            page = run("log", "grep", "-C", "3", "--max-bytes", str(budget),
                       ref, f"event {task.key}")
            costs.setdefault(f"context_{budget}", Cost()).record(task, page, read_reference)
        answer = run("log", "grep", "-C", "0", "--max-bytes", "4096",
                     ref, f"(event|proof) {task.key} ")
        costs.setdefault("fields", Cost()).record(task, answer, read_reference)
        if facts:
            opts = ("--field", "status", "--field", "value") if structured else ()
            result = run("log", "facts", *opts, ref, task.key)
            costs.setdefault("facts", Cost()).record(task, result, read_reference,
                                                    projected=structured)
    return dict(tasks=len(tasks), input_bytes=len(data),
                initial_bytes=len(initial.stdout) + len(initial.stderr),
                reads={name: asdict(cost) for name, cost in costs.items()})


def measure(cli, facts, session_cli):
    with tempfile.TemporaryDirectory(prefix="") as tmp:
        home = Path(tmp).resolve()
        work = home / "work"
        marker = work / ".git"
        marker.mkdir(parents=True, mode=0o700)
        # Keep the socket inside the disposable runtime, even for long TMPDIRs.
        runtime = home
        if len(os.fsencode(runtime / f"bx-{os.getuid()}-{'0'*24}")) >= 96:
            raise ValueError("use a shorter private TMPDIR")
        env = dict(PATH="/usr/bin:/bin", LC_ALL="C", HOME=tmp, TMPDIR=tmp,
                   XDG_RUNTIME_DIR=str(runtime), XDG_STATE_HOME=tmp,
                   BROXY_SESSION_MODE="auto", BROXY_FEEDBACK="0",
                   BROXY_EFFICIENCY="0", BROXY_AGENT="1")

        def run(*args, program=cli):
            return subprocess.run([program, *args], cwd=work, env=env, check=True,
                                  stdin=subprocess.DEVNULL, capture_output=True, timeout=15)

        def sample(data, tasks, *, structured=False):
            path.write_bytes(data)
            initial = run("run", "--", "cat", path.name, program=session_cli or cli)
            return compare(run, initial, data, tasks, facts, structured=structured)

        try:
            path = work / "sample"
            # Start the helper with the writer CLI before issuing any reads.
            plain = sample(*fixture())
            structured = sample(*field_fixture(), structured=True)
            ordinary = verify_ordinary_results(run, path)
            opposite = verify_opposite_outcomes(run, path)
            return {**plain, "structured": structured,
                    "ordinary_results": ordinary, "opposite": opposite}
        finally:
            marker.rmdir()
            deadline = time.monotonic() + 8
            while any(runtime.glob("bx-*/ipc")):
                if time.monotonic() >= deadline:
                    raise TimeoutError("isolated session did not retire")
                time.sleep(0.05)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("--facts", action="store_true", help="also exercise log facts")
    parser.add_argument("--session-cli", type=Path, help="create retained logs with an older CLI")
    args = parser.parse_args()
    writer = args.session_cli.resolve(strict=True) if args.session_cli else None
    result = measure(args.cli.resolve(strict=True), args.facts, writer)
    print(json.dumps(result, sort_keys=True))
    methods = ("fields", "facts") if args.facts else ("fields",)
    raise SystemExit(int(any(group["reads"][name]["first_pass"] != group["tasks"]
                             for group in (result, result["structured"]) for name in methods)))
