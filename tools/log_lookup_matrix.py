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


@dataclass
class Cost:
    calls: int = 0
    first_pass: int = 0
    first_bytes: int = 0
    total_bytes: int = 0

    def record(self, task, answer, fallback):
        size = len(answer.stdout) + len(answer.stderr)
        success = task.present(answer.stdout)
        self.calls += 1 if success else 2
        self.first_pass += int(success)
        self.first_bytes += size
        self.total_bytes += size
        if not success:
            recovery = fallback()
            if not task.present(recovery.stdout) or recovery.stderr:
                raise ValueError("incomplete recovery range")
            self.total_bytes += len(recovery.stdout)


def compare(run, data, tasks):
    initial = run("run", "--", "cat", "sample")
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
        for budget in (1024, 4096, 16384):
            page = run("log", "grep", "-C", "3", "--max-bytes", str(budget),
                       ref, f"event {task.key}")
            costs.setdefault(f"context_{budget}", Cost()).record(task, page, read_reference)
        answer = run("log", "grep", "-C", "0", "--max-bytes", "4096",
                     ref, f"(event|proof) {task.key} ")
        costs.setdefault("fields", Cost()).record(task, answer, read_reference)
    return dict(tasks=len(tasks), input_bytes=len(data),
                initial_bytes=len(initial.stdout) + len(initial.stderr),
                reads={name: asdict(cost) for name, cost in costs.items()})


def measure(cli):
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

        data, tasks = fixture()
        (work / "sample").write_bytes(data)

        def run(*args):
            return subprocess.run([cli, *args], cwd=work, env=env, check=True,
                                  stdin=subprocess.DEVNULL, capture_output=True, timeout=15)

        try:
            return compare(run, data, tasks)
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
    result = measure(parser.parse_args().cli.resolve(strict=True))
    print(json.dumps(result, sort_keys=True))
    raise SystemExit(int(result["reads"]["fields"]["first_pass"] != result["tasks"]))
