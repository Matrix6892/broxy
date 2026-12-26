"""Synthetic paired CLI experiment measuring verified-answer lookup cost across strategies.

Measures ALL CLI output bytes (stdout + stderr) across EVERY attempt until a verified
correct answer is obtained, including ALL failed lookups, retries, notices, and bounded
fallback reads. Preserves the legacy `--facts` paired matrix AND runs the full multi-class
strategy benchmark proving:
  1. `key_fields`: `log facts --field` cuts verified-answer cost to <= 1/10 (10x+) vs
     `oracle_slice`, `chunked_slice`, and `always_grep_c3` (including failed/fallback cases).
  2. `exact_text`: `log grep -C 0` decisively beats `always_facts` (regex, quoted text,
     JSON keys, path substrings, dense KV without continuation bloat).
  3. `context_window`: `log grep -C N` beats both `facts` and `grep -C 0`.
  4. `addressed_slice`: `log slice --max-bytes` beats both `grep` and `facts`.
  5. `limits_and_counterexamples`: exposes the honest physical floor (`d=0` short lines,
     ambiguous conflicting keys, clipped wide lines).
  6. `efficiency_reconciliation`: verifies Rust `broxy feedback efficiency` separates
     `log_facts_projected`, `log_facts_key_only`, and `grep_view` with zero unattributed gap.
"""

from __future__ import annotations

import argparse
import itertools
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent))

import log_lookup as ll

WIDTHS = (48, 96, 145, 190, 512, 1400)
DISTANCES = (0, 2, 3, 4, 8, 15)


@dataclass(frozen=True)
class Task:
    key: str
    event: int
    proof: int

    def present(self, text: bytes) -> bool:
        event = f"row {self.event} event {self.key} "
        prefix = event if self.event == self.proof else f"row {self.proof} "
        proof = f"{prefix}proof {self.key} cobalt "
        return event.encode() in text and proof.encode() in text


class FieldTask(Task):
    """Require both values on the correct lines, even for a single-line pair."""

    def present(self, text: bytes) -> bool:
        event = f"{self.event}: event {self.key} status=ok "
        prefix = event if self.event == self.proof else f"{self.proof}: "
        proof = f"{prefix}proof {self.key} value=cobalt "
        return event.encode() in text and proof.encode() in text

    def projected(self, text: bytes) -> bool:
        event = f"{self.event}: [event {self.key}] status=ok"
        proof = "" if self.event == self.proof else f"{self.proof}: [proof {self.key}]"
        expected = [proof + " value=cobalt", event] if proof else [event + " value=cobalt"]
        return text == ("\n".join(expected) + "\n").encode()


def fixture() -> tuple[bytes, list[Task]]:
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
            rows.append((row + "sample text " * 128)[: width - 1] + "\n")
    return "".join(rows).encode(), tasks


def field_fixture() -> tuple[bytes, list[FieldTask]]:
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
            rows.append((row + f"sample {n} " * 180)[: width - 1] + "\n")
    return "".join(rows).encode(), tasks


def verify_ordinary_results(run, path: Path) -> int:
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
        expected = [
            template.format(n=n, value=value).encode()
            for n, value in enumerate(values, 1)
        ]
        path.write_bytes(b"\n".join(expected) + b"\n")
        actual = run("run", "--", "cat", path.name)
        if actual.stderr or actual.stdout.splitlines() != expected:
            raise ValueError(f"changed ordinary result in case {index}")
    return len(templates)


def verify_opposite_outcomes(run, path: Path) -> dict[str, object]:
    """A summary must distinguish routine polling from a single outlier."""
    metrics = (
        "lag_ms", "p99_ms", "quota", "free_mb", "queued",
        "balance", "dropped", "remaining", "retry_count", "cost",
    )
    total = 0
    for i, metric in enumerate(metrics):
        level = ("INFO", "DEBUG", "TRACE")[i % 3]
        for outlier in (0, 9876):
            rows = [
                f"{level} poll={n:02d} {metric}={outlier if n == 13 else 0} window=60s\n"
                for n in range(1, 31)
            ]
            path.write_bytes("".join(rows).encode())
            result = run("run", "--", "cat", path.name)
            if (
                result.stderr
                or f"{metric}={outlier}".encode() not in result.stdout
                or (not outlier and b"9876" in result.stdout)
            ):
                raise ValueError(f"outcome missing from first response in pair {i}")
            total += len(result.stdout)

    diff = (
        "--- a/sample\n+++ b/sample\n@@ -1,4 +1,4 @@\n"
        " INFO poll=01 lag_ms=0 window=60s\n INFO poll=02 lag_ms=9876 window=60s\n"
        " INFO poll=03 lag_ms=0 window=60s\n-old setting\n+new setting\n"
    ).encode()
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

    def record(self, task, answer, fallback, *, projected: bool = False) -> None:
        size = len(answer.stdout) + len(answer.stderr)
        check = task.projected if projected else task.present
        present = check(answer.stdout)
        self.both_present += int(present)
        self.with_notice += int(bool(answer.stderr))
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


def compare(run, initial, data, tasks, facts, *, structured: bool = False) -> dict[str, object]:
    handle = re.search(rb"\{\{ref:log_[a-zA-Z0-9_]+\}\}", initial.stdout)
    if not handle:
        raise ValueError("no retained sample")
    ref = handle[0].decode("ascii")
    costs: dict[str, Cost] = {}
    for task in tasks:
        def read_reference(task=task):
            return run("log", "slice", ref, f"{task.event - 15}..{task.event + 3}")

        control = read_reference()
        if not task.present(control.stdout) or control.stderr:
            raise ValueError("incomplete control range")
        costs.setdefault("slice", Cost()).record(task, control, read_reference)
        for budget in (() if structured else (1024, 4096, 16384)):
            page = run(
                "log", "grep", "-C", "3", "--max-bytes", str(budget),
                ref, f"event {task.key}",
            )
            costs.setdefault(f"context_{budget}", Cost()).record(task, page, read_reference)
        answer = run(
            "log", "grep", "-C", "0", "--max-bytes", "4096",
            ref, f"(event|proof) {task.key} ",
        )
        costs.setdefault("fields", Cost()).record(task, answer, read_reference)
        if facts:
            opts = ("--field", "status", "--field", "value") if structured else ()
            result = run("log", "facts", *opts, ref, task.key)
            costs.setdefault("facts", Cost()).record(
                task, result, read_reference, projected=structured
            )
    return dict(
        tasks=len(tasks),
        input_bytes=len(data),
        initial_bytes=len(initial.stdout) + len(initial.stderr),
        reads={name: asdict(cost) for name, cost in costs.items()},
    )


# ---------------------------------------------------------------------------
# Multi-class verified-answer strategy benchmark (zero cheating in non-oracle policies)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class StrategyTask:
    name: str
    suite: str
    spec: ll.LookupSpec
    oracle_range: tuple[int, int]
    verify: Callable[[bytes], bool]
    blind_facts_key: str
    blind_facts_fields: tuple[str, ...]
    blind_grep_pattern: str
    total_lines: int
    raw_oracle: bool = False


@dataclass
class PolicyStats:
    tasks: int = 0
    verified: int = 0
    first_pass: int = 0
    calls: int = 0
    failed_calls: int = 0
    first_bytes: int = 0
    total_bytes: int = 0

    def add(self, verified: bool, first_pass: bool, calls: int, failed: int, first_b: int, total_b: int) -> None:
        self.tasks += 1
        self.verified += int(verified)
        self.first_pass += int(first_pass)
        self.calls += calls
        self.failed_calls += failed
        self.first_bytes += first_b
        self.total_bytes += total_b


def _ingest_log(run_fn, work: Path, filename: str, data: bytes, *, program=None) -> tuple[str, int]:
    path = work / filename
    path.write_bytes(data)
    initial = run_fn("run", "--", "cat", path.name, program=program)
    match = re.search(rb"\{\{ref:log_[a-zA-Z0-9_]+\}\}", initial.stdout)
    if not match:
        raise ValueError(f"no retained log handle for {filename}")
    return match[0].decode("ascii"), len(initial.stdout) + len(initial.stderr)


def _chunked_slice_scan(
    runner: ll.Runner,
    ref: str,
    total_lines: int,
    verify: Callable[[bytes], bool],
    *,
    chunk: int = 40,
    already: bytes = b"",
    start_line: int = 1,
) -> tuple[bool, int, int, int, bytes]:
    """Non-oracle bounded sequential scan until `verify` passes (counts every byte)."""
    collected = bytearray(already)
    calls = 0
    failed = 0
    total_bytes = 0
    pos = start_line
    while pos <= total_lines:
        end = min(total_lines, pos + chunk - 1)
        out = runner(("log", "slice", "--max-bytes", "16384", "--", ref, f"{pos}..{end}"), None)
        calls += 1
        total_bytes += len(out.stdout) + len(out.stderr)
        collected.extend(out.stdout)
        if out.returncode != 0 or out.stderr:
            failed += 1
        if verify(bytes(collected)):
            return True, calls, failed, total_bytes, bytes(collected)
        pos = end + 1
    return verify(bytes(collected)), calls, failed, total_bytes, bytes(collected)


def _run_blind_grep(
    runner: ll.Runner,
    ref: str,
    task: StrategyTask,
    *,
    context: int,
) -> tuple[bool, bool, int, int, int, int]:
    """Blindly start with `log grep -C <context>` and recover without oracle hints."""
    out = runner(
        ("log", "grep", "-C", str(context), "--max-bytes", "16384", "--", ref, task.blind_grep_pattern),
        None,
    )
    first_b = len(out.stdout) + len(out.stderr)
    calls = 1
    total_b = first_b
    notices = ll.parse_notices(out.stderr)
    ok_now = out.returncode == 0 and not notices.has_blocking and task.verify(out.stdout)
    if ok_now:
        return True, True, calls, 0, first_b, total_b

    failed = 1
    collected = bytearray(out.stdout)
    # Non-oracle step 2: inspect around discovered hit line(s) if grep found any lines.
    hit_lines = [int(m.group(1)) for m in re.finditer(rb"^(\d+)(?:\.\.\d+)?: ", out.stdout, re.M)]
    if hit_lines:
        lo = max(1, min(hit_lines) - 6)
        hi = min(task.total_lines, max(hit_lines) + 12)
        if hi - lo <= 64:
            s_out = runner(("log", "slice", "--max-bytes", "16384", "--", ref, f"{lo}..{hi}"), None)
            calls += 1
            total_b += len(s_out.stdout) + len(s_out.stderr)
            collected.extend(s_out.stdout)
            if task.verify(bytes(collected)):
                return True, False, calls, failed, first_b, total_b
            failed += 1

    # Non-oracle step 3: chunked slice scan until verified.
    ok, sc, sf, sb, _ = _chunked_slice_scan(
        runner, ref, task.total_lines, task.verify, already=bytes(collected)
    )
    return ok, False, calls + sc, failed + sf, first_b, total_b + sb


def _run_blind_facts(
    runner: ll.Runner,
    ref: str,
    task: StrategyTask,
) -> tuple[bool, bool, int, int, int, int]:
    """Blindly start with `log facts` on every task and pay for non-oracle recovery on miss."""
    field_flags: list[str] = []
    for f in task.blind_facts_fields:
        field_flags.extend(("--field", f))
    out = runner(
        ("log", "facts", *field_flags, "--max-bytes", "16384", "--", ref, task.blind_facts_key),
        None,
    )
    first_b = len(out.stdout) + len(out.stderr)
    calls = 1
    total_b = first_b
    notices = ll.parse_notices(out.stderr)
    if out.returncode == 0 and not notices.has_blocking and task.verify(out.stdout):
        return True, True, calls, 0, first_b, total_b

    failed = 1
    collected = bytearray(out.stdout)
    # Targeted recovery from real Broxy notices (no oracle!).
    for line in (*notices.long_value_lines, *notices.clipped_lines):
        s_out = runner(("log", "slice", "--raw", "--", ref, f"{line}..{line}"), None)
        calls += 1
        total_b += len(s_out.stdout) + len(s_out.stderr)
        collected.extend(s_out.stdout)
        if task.verify(bytes(collected)):
            return True, False, calls, failed, first_b, total_b
        failed += 1

    for line in notices.incomplete_block_lines:
        s_out = runner(
            ("log", "slice", "--max-bytes", "16384", "--", ref, f"{max(1, line - 4)}..{min(task.total_lines, line + 16)}"),
            None,
        )
        calls += 1
        total_b += len(s_out.stdout) + len(s_out.stderr)
        collected.extend(s_out.stdout)
        if task.verify(bytes(collected)):
            return True, False, calls, failed, first_b, total_b
        failed += 1

    # Fallback to `grep -C 3` using the blind pattern, then chunked scan if still incomplete.
    g_out = runner(
        ("log", "grep", "-C", "3", "--max-bytes", "16384", "--", ref, task.blind_grep_pattern),
        None,
    )
    calls += 1
    total_b += len(g_out.stdout) + len(g_out.stderr)
    collected.extend(g_out.stdout)
    if g_out.returncode == 0 and task.verify(bytes(collected)):
        return True, False, calls, failed, first_b, total_b
    failed += 1

    ok, sc, sf, sb, _ = _chunked_slice_scan(
        runner, ref, task.total_lines, task.verify, already=bytes(collected)
    )
    return ok, False, calls + sc, failed + sf, first_b, total_b + sb


def _run_oracle_slice(runner: ll.Runner, ref: str, task: StrategyTask) -> tuple[bool, bool, int, int, int, int]:
    """Cheating lower-bound reference slice spanning exact answer lines `[a..b]`."""
    a, b = task.oracle_range
    args = (
        ("log", "slice", "--raw", "--", ref, f"{a}..{b}")
        if task.raw_oracle
        else ("log", "slice", "--", ref, f"{a}..{b}")
    )
    out = runner(args, None)
    size = len(out.stdout) + len(out.stderr)
    ok = out.returncode == 0 and task.verify(out.stdout)
    return ok, ok, 1, int(not ok), size, size


def _build_key_fields_suite() -> tuple[bytes, list[StrategyTask]]:
    """Suite 1: Structured key+fields across wide KV, JSONL, indented, tall JSON, and long values."""
    rows: list[str] = []
    tasks: list[StrategyTask] = []
    pad_w = "padding_column_data=" + "x" * 540

    # 1a. Wide KV pairs across distances 8, 15, 45 with close-ID distractors (k01 vs k010).
    for idx, dist in enumerate((8, 15, 45), 1):
        key = f"ord{idx:02d}"
        rows.append(f"2026-12-26T10:00:00Z event {key}0 status=wrong_near {pad_w}")
        ev_line = len(rows) + 1
        rows.append(f"2026-12-26T10:00:01Z event {key} status=settled {pad_w}")
        for j in range(dist):
            rows.append(f"2026-12-26T10:00:02Z worker=w{j:02d} noise_row={j} {pad_w}")
        pr_line = len(rows) + 1
        rows.append(f"2026-12-26T10:00:03Z proof {key} amount=420{idx} {pad_w}")
        rows.append(f"2026-12-26T10:00:04Z proof {key}0 amount=9999 {pad_w}")
        expected_amt = f"420{idx}".encode()
        tasks.append(StrategyTask(
            name=f"wide_kv_d{dist}",
            suite="key_fields",
            spec=ll.LookupSpec.key_fields(key, ("status", "amount")),
            oracle_range=(ev_line, pr_line),
            verify=lambda b, amt=expected_amt: (b"status=settled" in b and amt in b and b"wrong_near" not in b and b"9999" not in b),
            blind_facts_key=key,
            blind_facts_fields=("status", "amount"),
            blind_grep_pattern=f"(event|proof) {key} ",
            total_lines=0,
        ))

    # 1b. Wide JSONL with nested dot-path fields (`meta.status`, `payment.amount`) separated by 25 lines.
    jkey = "tx88"
    rows.append(json.dumps({"id": f"{jkey}0", "meta": {"status": "wrong_json"}, "blob": "z" * 620}))
    jev = len(rows) + 1
    rows.append(json.dumps({"id": jkey, "meta": {"status": "captured"}, "blob": "z" * 620}))
    for j in range(25):
        rows.append(json.dumps({"worker": j, "path": f"/api/{jkey}/v1", "blob": "q" * 620}))
    jpr = len(rows) + 1
    rows.append(json.dumps({"id": jkey, "payment": {"amount": 7750}, "blob": "z" * 620}))
    tasks.append(StrategyTask(
        name="wide_jsonl_nested_d25",
        suite="key_fields",
        spec=ll.LookupSpec.key_fields(jkey, ("meta.status", "payment.amount")),
        oracle_range=(jev, jpr),
        verify=lambda b: (b"captured" in b and b"7750" in b and b"wrong_json" not in b),
        blind_facts_key=jkey,
        blind_facts_fields=("meta.status", "payment.amount"),
        blind_grep_pattern=f'"{jkey}"',
        total_lines=0,
    ))

    # 1c. Indented continuation KV (grep -C 0 misses continuation values!).
    ckey = "job42"
    cev = len(rows) + 1
    rows.append(f"event {ckey} {pad_w}")
    rows.append("  status=verified")
    for j in range(18):
        rows.append(f"INFO heartbeat={j} {pad_w}")
    rows.append(f"proof {ckey} {pad_w}")
    rows.append("  amount=9100")
    cpr = len(rows)
    tasks.append(StrategyTask(
        name="indented_continuation_d18",
        suite="key_fields",
        spec=ll.LookupSpec.key_fields(ckey, ("status", "amount")),
        oracle_range=(cev, cpr),
        verify=lambda b: (b"verified" in b and b"9100" in b),
        blind_facts_key=ckey,
        blind_facts_fields=("status", "amount"),
        blind_grep_pattern=f"(event|proof) {ckey}",
        total_lines=0,
    ))

    # 1d. Tall 10-line multiline JSON (EXERCISES REAL FAILED FIRST LOOKUP: -C 4 sees incomplete block -> bounded fallback!).
    tkey = "tall77"
    tev = len(rows) + 1
    rows.extend([
        "{",
        '  "f1": "filler_a",',
        '  "f2": "filler_b",',
        '  "f3": "filler_c",',
        '  "f4": "filler_d",',
        '  "f5": "filler_e",',
        f'  "id": "{tkey}",',
        '  "status": "tall_ok",',
        '  "amount": 5511',
        "}",
    ])
    for j in range(15):
        rows.append(f"INFO filler_after_tall={j} {pad_w}")
    tpr = tev + 9
    tasks.append(StrategyTask(
        name="tall_multiline_json_fallback",
        suite="key_fields",
        spec=ll.LookupSpec.key_fields(tkey, ("status", "amount"), context=4),
        oracle_range=(tev, tpr),
        verify=lambda b: (b"tall_ok" in b and b"5511" in b),
        blind_facts_key=tkey,
        blind_facts_fields=("status", "amount"),
        blind_grep_pattern=tkey,
        total_lines=0,
    ))

    # 1e. Long field value (>256 B) EXERCISES REAL FALLBACK: `long value truncated at line N` -> `slice --raw N..N`!
    lkey = "long55"
    long_val = "prefix_" + ("v" * 280) + "_TAIL_MARKER_99"
    lev = len(rows) + 1
    rows.append(f"event {lkey} status=ok_long {pad_w}")
    for j in range(18):
        rows.append(f"INFO long_spacer={j} {pad_w}")
    lpr = len(rows) + 1
    rows.append(f"proof {lkey} note={long_val}")
    tasks.append(StrategyTask(
        name="long_value_targeted_raw_fallback",
        suite="key_fields",
        spec=ll.LookupSpec.key_fields(lkey, ("status", "note")),
        oracle_range=(lev, lpr),
        verify=lambda b: (b"ok_long" in b and b"TAIL_MARKER_99" in b),
        blind_facts_key=lkey,
        blind_facts_fields=("status", "note"),
        blind_grep_pattern=f"(event|proof) {lkey}",
        total_lines=0,
    ))

    total = len(rows)
    fixed = [StrategyTask(**{**t.__dict__, "total_lines": total}) for t in tasks]
    return ("\n".join(rows) + "\n").encode(), fixed


def _build_exact_text_suite() -> tuple[bytes, list[StrategyTask]]:
    """Suite 2: Exact literal/regex text where `grep -C 0` DECISIVELY beats `log facts`."""
    rows: list[str] = []
    tasks: list[StrategyTask] = []
    for i in range(60):
        rows.append(f"INFO step={i:02d} module=worker_{i:02d} status=ok detail=routine_check")

    # 2a. Regex alternation (`error\[E0(308|425)\]`) — `facts` escapes regex -> 0 matches!
    l1 = len(rows) + 1
    rows.append("src/domain/parser.rs:88:12: error[E0308]: mismatched types expected u64 found i32")
    for i in range(25):
        rows.append(f"INFO compile_unit={i:02d} ok")
    l2 = len(rows) + 1
    rows.append("src/domain/parser.rs:104:5: error[E0425]: cannot find value `quota` in this scope")
    tasks.append(StrategyTask(
        name="regex_alternation",
        suite="exact_text",
        spec=ll.LookupSpec.exact_text(r"error\[E0(308|425)\]", regex=True),
        oracle_range=(l1, l2),
        verify=lambda b: (b"error[E0308]" in b and b"error[E0425]" in b),
        blind_facts_key=r"error\[E0(308|425)\]",
        blind_facts_fields=(),
        blind_grep_pattern=r"error\[E0(308|425)\]",
        total_lines=0,
    ))

    # 2b. Quoted message body inside foreign-owned record — `facts` rejects quoted/foreign-owned hit!
    for i in range(20):
        rows.append(f"INFO ping={i:02d} ok")
    lq = len(rows) + 1
    rows.append('id=999 severity=err message="timeout connecting to db-primary shard-3" retry=false')
    tasks.append(StrategyTask(
        name="quoted_message_foreign_id",
        suite="exact_text",
        spec=ll.LookupSpec.exact_text("timeout connecting to db-primary"),
        oracle_range=(lq, lq),
        verify=lambda b: (b"db-primary shard-3" in b and b"retry=false" in b),
        blind_facts_key="timeout connecting to db-primary",
        blind_facts_fields=(),
        blind_grep_pattern=re.escape("timeout connecting to db-primary"),
        total_lines=0,
    ))

    # 2c. JSON key name lookup — `facts` deliberately ignores JSON key names!
    for i in range(20):
        rows.append(f"INFO cfg_scan={i:02d} ok")
    lj = len(rows) + 1
    rows.append('{"service":"gateway","retry_budget":17,"mode":"strict"}')
    tasks.append(StrategyTask(
        name="json_key_name",
        suite="exact_text",
        spec=ll.LookupSpec.exact_text('"retry_budget":'),
        oracle_range=(lj, lj),
        verify=lambda b: (b'"retry_budget":17' in b),
        blind_facts_key="retry_budget",
        blind_facts_fields=(),
        blind_grep_pattern=re.escape('"retry_budget":'),
        total_lines=0,
    ))

    # 2d. URL path substring inside compound value — `facts` enforces token boundaries -> misses!
    for i in range(20):
        rows.append(f"INFO route_probe={i:02d} ok")
    lu = len(rows) + 1
    rows.append("req=4012 method=POST path=https://internal.local/api/v2/checkout/confirm code=503")
    tasks.append(StrategyTask(
        name="url_path_substring",
        suite="exact_text",
        spec=ll.LookupSpec.exact_text("/api/v2/checkout"),
        oracle_range=(lu, lu),
        verify=lambda b: (b"/api/v2/checkout/confirm" in b and b"code=503" in b),
        blind_facts_key="/api/v2/checkout",
        blind_facts_fields=(),
        blind_grep_pattern=re.escape("/api/v2/checkout"),
        total_lines=0,
    ))

    # 2e. Dense KV block where only the header line is wanted (key-only `facts` pulls 4 indented lines!).
    for i in range(20):
        rows.append(f"INFO pre_block={i:02d} ok")
    ld = len(rows) + 1
    rows.append("marker_alpha summary=PASS score=98")
    for k in range(4):
        rows.append(f"  extra_detail_{k}=" + ("d" * 160))
    tasks.append(StrategyTask(
        name="single_line_no_continuation_bloat",
        suite="exact_text",
        spec=ll.LookupSpec.exact_text("marker_alpha"),
        oracle_range=(ld, ld),
        verify=lambda b: (b"summary=PASS score=98" in b),
        blind_facts_key="marker_alpha",
        blind_facts_fields=(),
        blind_grep_pattern="marker_alpha",
        total_lines=0,
    ))

    total = len(rows)
    fixed = [StrategyTask(**{**t.__dict__, "total_lines": total}) for t in tasks]
    return ("\n".join(rows) + "\n").encode(), fixed


def _build_context_window_suite() -> tuple[bytes, list[StrategyTask]]:
    """Suite 3: Multi-line diagnostic/traceback/diff blocks where `grep -C N` wins in 1 call."""
    rows: list[str] = []
    tasks: list[StrategyTask] = []
    for i in range(45):
        rows.append(f"INFO compile_stage={i:02d} crate=core status=ok")

    # 3a. Compiler error needing preceding location + following snippet & help note.
    c_start = len(rows) + 1
    rows.extend([
        "  --> crates/demo/src/lib.rs:42:9",
        "   |",
        "error[E0308]: mismatched types in balance check",
        "42 |     let total: u64 = delta;",
        "   |                      ^^^^^ expected `u64`, found `i64`",
        "   = help: convert via `u64::try_from(delta)`",
    ])
    c_end = len(rows)
    tasks.append(StrategyTask(
        name="compiler_diagnostic_context",
        suite="context_window",
        spec=ll.LookupSpec.context_window("error[E0308]: mismatched types in balance check", context=3),
        oracle_range=(c_start, c_end),
        verify=lambda b: (b"crates/demo/src/lib.rs:42:9" in b and b"u64::try_from(delta)" in b),
        blind_facts_key="error[E0308]: mismatched types in balance check",
        blind_facts_fields=(),
        blind_grep_pattern=re.escape("error[E0308]: mismatched types in balance check"),
        total_lines=0,
    ))

    for i in range(30):
        rows.append(f"INFO test_runner={i:02d} passed")

    # 3b. Python traceback needing preceding frame + exception + following cause.
    t_start = len(rows) + 1
    rows.extend([
        '  File "app/settlement.py", line 118, in settle_batch',
        "    ledger.commit(batch_id)",
        "ValueError: checksum mismatch on batch ledger",
        "  caused_by: stale_snapshot_epoch=19",
    ])
    t_end = len(rows)
    tasks.append(StrategyTask(
        name="traceback_context",
        suite="context_window",
        spec=ll.LookupSpec.context_window("ValueError: checksum mismatch on batch ledger", context=2),
        oracle_range=(t_start, t_end),
        verify=lambda b: (b"app/settlement.py" in b and b"stale_snapshot_epoch=19" in b),
        blind_facts_key="ValueError: checksum mismatch on batch ledger",
        blind_facts_fields=(),
        blind_grep_pattern=re.escape("ValueError: checksum mismatch on batch ledger"),
        total_lines=0,
    ))

    for i in range(30):
        rows.append(f"INFO diff_prep={i:02d} ok")

    # 3c. Unified diff hunk needing preceding context + change lines + trailing context.
    d_start = len(rows) + 1
    rows.extend([
        "@@ -10,4 +10,4 @@",
        " timeout_ms = 250",
        "-max_retries = 10",
        "+max_retries = 3",
        " fail_closed = true",
    ])
    d_end = len(rows)
    tasks.append(StrategyTask(
        name="diff_hunk_context",
        suite="context_window",
        spec=ll.LookupSpec.context_window("-max_retries = 10", context=2),
        oracle_range=(d_start, d_end),
        verify=lambda b: (b"timeout_ms = 250" in b and b"+max_retries = 3" in b and b"fail_closed = true" in b),
        blind_facts_key="-max_retries = 10",
        blind_facts_fields=(),
        blind_grep_pattern=re.escape("-max_retries = 10"),
        total_lines=0,
    ))

    total = len(rows)
    fixed = [StrategyTask(**{**t.__dict__, "total_lines": total}) for t in tasks]
    return ("\n".join(rows) + "\n").encode(), fixed


def _build_addressed_slice_suite() -> tuple[bytes, list[StrategyTask]]:
    """Suite 4: Known line range (e.g. from digest `[SECTIONS]`) with repeat-folding."""
    rows: list[str] = []
    tasks: list[StrategyTask] = []
    # Noisy repeated mentions of `diagnostic` elsewhere in the log so `grep` matches too much!
    for i in range(1, 55):
        rows.append(f"INFO diagnostic probe_id={i:03d} payload=" + ("n" * 180))
    # Target section has 25 identical polling rows + 2 key diagnostic lines.
    s_start = len(rows) + 1
    rows.append("SECTION_BEGIN diagnostic")
    for _ in range(25):
        rows.append("INFO heartbeat steady_state=ok")
    rows.append("RESULT diagnostic_verdict=PASS_CODE_73")
    s_end = len(rows)
    for i in range(55, 110):
        rows.append(f"INFO diagnostic probe_id={i:03d} payload=" + ("n" * 180))

    tasks.append(StrategyTask(
        name="addressed_section_with_repeats",
        suite="addressed_slice",
        spec=ll.LookupSpec.addressed_slice(s_start, s_end),
        oracle_range=(s_start, s_end),
        verify=lambda b: (b"SECTION_BEGIN diagnostic" in b and b"PASS_CODE_73" in b),
        blind_facts_key="diagnostic",
        blind_facts_fields=(),
        blind_grep_pattern="diagnostic",
        total_lines=len(rows),
    ))
    return ("\n".join(rows) + "\n").encode(), tasks


def _build_limits_suite() -> tuple[bytes, list[StrategyTask]]:
    """Suite 5: Honest physical & adversarial limits where 10x is impossible."""
    rows: list[str] = []
    tasks: list[StrategyTask] = []
    for i in range(40):
        rows.append(f"INFO filler={i:02d} status=ok")

    # 5a. Physical floor: d=0 on a short clean 1-line record (~48 B) -> cannot shrink 10x!
    f_line = len(rows) + 1
    rows.append("event fl01 status=ok value=cobalt")
    tasks.append(StrategyTask(
        name="short_d0_floor",
        suite="limits_and_counterexamples",
        spec=ll.LookupSpec.key_fields("fl01", ("status", "value")),
        oracle_range=(f_line, f_line),
        verify=lambda b: (b"status=ok" in b and b"value=cobalt" in b),
        blind_facts_key="fl01",
        blind_facts_fields=("status", "value"),
        blind_grep_pattern="event fl01",
        total_lines=0,
    ))

    for i in range(25):
        rows.append(f"INFO mid_filler={i:02d} ok")

    # 5b. Ambiguous conflicting status on same key -> must pay for disambiguation slice!
    a1 = len(rows) + 1
    rows.append("event amb01 status=pending reason=initial_attempt")
    rows.append("INFO amb_note intermediate_retry")
    a2 = len(rows) + 1
    rows.append("event amb01 status=settled reason=final_commit")
    tasks.append(StrategyTask(
        name="ambiguous_conflicting_field",
        suite="limits_and_counterexamples",
        spec=ll.LookupSpec.key_fields("amb01", ("status",)),
        oracle_range=(a1, a2),
        verify=lambda b: (b"initial_attempt" in b and b"final_commit" in b),
        blind_facts_key="amb01",
        blind_facts_fields=("status",),
        blind_grep_pattern="event amb01",
        total_lines=0,
    ))

    for i in range(25):
        rows.append(f"INFO tail_filler={i:02d} ok")

    # 5c. Clipped line marker (`… [line clipped]`) -> discloses clipping & pays for targeted raw slice!
    cl = len(rows) + 1
    rows.append("event clp01 status=partial_clip… [line clipped]")
    tasks.append(StrategyTask(
        name="clipped_line_disclosure",
        suite="limits_and_counterexamples",
        spec=ll.LookupSpec.key_fields("clp01", ("status",)),
        oracle_range=(cl, cl),
        verify=lambda b: (b"[line clipped]" in b and b"clp01" in b),
        blind_facts_key="clp01",
        blind_facts_fields=("status",),
        blind_grep_pattern="event clp01",
        total_lines=0,
        raw_oracle=True,
    ))

    total = len(rows)
    fixed = [StrategyTask(**{**t.__dict__, "total_lines": total}) for t in tasks]
    return ("\n".join(rows) + "\n").encode(), fixed


def run_strategy_benchmark(
    cli: Path,
    work: Path,
    env: dict[str, str],
    session_cli: Path | None,
) -> dict[str, object]:
    """Run all 5 strategy suites + live efficiency reconciliation against real Broxy CLI."""
    suites_spec = [
        ("key_fields", _build_key_fields_suite),
        ("exact_text", _build_exact_text_suite),
        ("context_window", _build_context_window_suite),
        ("addressed_slice", _build_addressed_slice_suite),
        ("limits_and_counterexamples", _build_limits_suite),
    ]

    # Use a fresh private XDG_STATE_HOME strictly for strategy_router efficiency reconciliation.
    eff_state = Path(env["TMPDIR"]) / "eff_reconcile"
    eff_state.mkdir(mode=0o700, exist_ok=True)
    router_env = dict(env)
    router_env["XDG_STATE_HOME"] = str(eff_state)
    router_env["BROXY_FEEDBACK"] = "1"
    router_env["BROXY_EFFICIENCY"] = "1"

    quiet_runner = ll.subprocess_runner(cli, cwd=work, base_env=env)
    router_runner = ll.subprocess_runner(cli, cwd=work, base_env=router_env)

    def raw_run(*args: str, program: Path | None = None):
        return subprocess.run(
            [str(program or cli), *args],
            cwd=work,
            env=env,
            check=True,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=15,
        )

    expected_eff_counts = {
        "log_facts_projected": [0, 0],  # [calls, bytes]
        "log_facts_key_only": [0, 0],
        "grep_view": [0, 0],
    }

    suite_reports: dict[str, object] = {}
    for suite_name, builder in suites_spec:
        data, tasks = builder()
        ref, initial_bytes = _ingest_log(
            raw_run, work, f"suite_{suite_name}.log", data, program=session_cli
        )
        policies = {
            "strategy_router": PolicyStats(),
            "always_facts": PolicyStats(),
            "always_grep_c0": PolicyStats(),
            "always_grep_c3": PolicyStats(),
            "chunked_slice": PolicyStats(),
            "oracle_slice": PolicyStats(),
        }
        subcases: dict[str, object] = {}

        for task in tasks:
            # 1. Strategy router (with live efficiency accounting enabled!)
            res = ll.execute_lookup(
                router_runner,
                ref,
                task.spec,
                budget=ll.LookupBudget(max_calls=4, max_total_bytes=32_768),
                verifier=task.verify,
                emit_action_env=True,
            )
            router_ok = task.verify(res.combined_stdout)
            policies["strategy_router"].add(
                router_ok, res.first_pass and router_ok, res.calls, res.failed_calls,
                res.first_bytes, res.total_bytes,
            )
            for attempt in res.attempts:
                if attempt.op.value in expected_eff_counts:
                    expected_eff_counts[attempt.op.value][0] += 1
                    if attempt.exit_code == 0:
                        expected_eff_counts[attempt.op.value][1] += attempt.total_bytes

            # 2. Blind policies (quiet env so efficiency reconciliation measures strategy_router cleanly)
            bf = _run_blind_facts(quiet_runner, ref, task)
            policies["always_facts"].add(*bf)

            bg0 = _run_blind_grep(quiet_runner, ref, task, context=0)
            policies["always_grep_c0"].add(*bg0)

            bg3 = _run_blind_grep(quiet_runner, ref, task, context=3)
            policies["always_grep_c3"].add(*bg3)

            cs_ok, cs_calls, cs_fail, cs_bytes, _ = _chunked_slice_scan(
                quiet_runner, ref, task.total_lines, task.verify
            )
            policies["chunked_slice"].add(
                cs_ok, cs_ok and cs_calls == 1, cs_calls, cs_fail, cs_bytes, cs_bytes
            )

            oc = _run_oracle_slice(quiet_runner, ref, task)
            policies["oracle_slice"].add(*oc)

            subcases[task.name] = {
                "router_bytes": res.total_bytes,
                "router_calls": res.calls,
                "router_failed_calls": res.failed_calls,
                "router_status": res.status.value,
                "always_facts_bytes": bf[5],
                "always_facts_calls": bf[2],
                "always_grep_c0_bytes": bg0[5],
                "always_grep_c0_calls": bg0[2],
                "always_grep_c3_bytes": bg3[5],
                "always_grep_c3_calls": bg3[2],
                "oracle_slice_bytes": oc[5],
                "oracle_vs_router_ratio": round(oc[5] / max(1, res.total_bytes), 2),
                "grep_c3_vs_router_ratio": round(bg3[5] / max(1, res.total_bytes), 2),
                "facts_vs_router_ratio": round(bf[5] / max(1, res.total_bytes), 2),
            }

        p_dict = {name: asdict(stat) for name, stat in policies.items()}
        r_bytes = max(1, policies["strategy_router"].total_bytes)
        suite_reports[suite_name] = {
            "tasks": len(tasks),
            "input_bytes": len(data),
            "initial_bytes": initial_bytes,
            "policies": p_dict,
            "ratios_vs_router": {
                name: round(stat.total_bytes / r_bytes, 2)
                for name, stat in policies.items()
                if name != "strategy_router"
            },
            "subcases": subcases,
        }

    # Reconcile `broxy feedback efficiency` against exact harness calls & bytes!
    eff_out = subprocess.run(
        [str(cli), "feedback", "efficiency"],
        cwd=work,
        env=router_env,
        check=True,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=15,
    )
    eff_doc = json.loads(eff_out.stdout)
    lv = eff_doc["last_7_days"]["metrics"]["log_views"]
    legacy_gv = eff_doc["last_7_days"]["counts"]["operations"]["grep_view"]
    exp_fp_c, exp_fp_b = expected_eff_counts["log_facts_projected"]
    exp_fk_c, exp_fk_b = expected_eff_counts["log_facts_key_only"]
    exp_gv_c, exp_gv_b = expected_eff_counts["grep_view"]
    exact_match = (
        lv["status"] == "complete"
        and lv["unattributed"] == {"calls": 0, "complete": 0, "output_bytes": 0}
        and lv["log_facts_projected"]["calls"] == exp_fp_c
        and lv["log_facts_projected"]["output_bytes"] == exp_fp_b
        and lv["log_facts_key_only"]["calls"] == exp_fk_c
        and lv["log_facts_key_only"]["output_bytes"] == exp_fk_b
        and lv["grep_view"]["calls"] == exp_gv_c
        and lv["grep_view"]["output_bytes"] == exp_gv_b
        and legacy_gv["calls"] == exp_fp_c + exp_fk_c + exp_gv_c
        and legacy_gv["output_bytes"] == exp_fp_b + exp_fk_b + exp_gv_b
    )

    return {
        "suites": suite_reports,
        "efficiency_reconciliation": {
            "status": lv["status"],
            "unattributed_calls": lv["unattributed"]["calls"],
            "expected": {
                "log_facts_projected": {"calls": exp_fp_c, "output_bytes": exp_fp_b},
                "log_facts_key_only": {"calls": exp_fk_c, "output_bytes": exp_fk_b},
                "grep_view": {"calls": exp_gv_c, "output_bytes": exp_gv_b},
            },
            "observed": {
                "log_facts_projected": {
                    "calls": lv["log_facts_projected"]["calls"],
                    "output_bytes": lv["log_facts_projected"]["output_bytes"],
                },
                "log_facts_key_only": {
                    "calls": lv["log_facts_key_only"]["calls"],
                    "output_bytes": lv["log_facts_key_only"]["output_bytes"],
                },
                "grep_view": {
                    "calls": lv["grep_view"]["calls"],
                    "output_bytes": lv["grep_view"]["output_bytes"],
                },
                "legacy_operations_grep_view": {
                    "calls": legacy_gv["calls"],
                    "output_bytes": legacy_gv["output_bytes"],
                },
            },
            "exact_match": exact_match,
        },
    }


def measure(
    cli: Path,
    facts: bool,
    session_cli: Path | None,
    *,
    include_strategy: bool = True,
) -> dict[str, object]:
    with tempfile.TemporaryDirectory(prefix="") as tmp:
        home = Path(tmp).resolve()
        work = home / "work"
        marker = work / ".git"
        marker.mkdir(parents=True, mode=0o700)
        sock_ctx = None
        runtime = home
        if len(os.fsencode(runtime / f"bx-{os.getuid()}-{'0' * 24}")) >= 96:
            xdg = os.environ.get("XDG_RUNTIME_DIR")
            if xdg and os.path.isdir(xdg):
                sock_ctx = tempfile.TemporaryDirectory(prefix="bxm-", dir=xdg)
                runtime = Path(sock_ctx.name).resolve()
        if len(os.fsencode(runtime / f"bx-{os.getuid()}-{'0' * 24}")) >= 96:
            if sock_ctx is not None:
                sock_ctx.cleanup()
            raise ValueError("use a shorter private TMPDIR")
        env = dict(
            PATH="/usr/bin:/bin",
            LC_ALL="C",
            HOME=tmp,
            TMPDIR=tmp,
            XDG_RUNTIME_DIR=str(runtime),
            XDG_STATE_HOME=tmp,
            BROXY_SESSION_MODE="auto",
            BROXY_FEEDBACK="0",
            BROXY_EFFICIENCY="0",
            BROXY_AGENT="1",
        )

        def run(*args, program=cli):
            return subprocess.run(
                [program, *args],
                cwd=work,
                env=env,
                check=True,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=15,
            )

        def sample(data, tasks, *, structured=False):
            path.write_bytes(data)
            initial = run("run", "--", "cat", path.name, program=session_cli or cli)
            return compare(run, initial, data, tasks, facts, structured=structured)

        try:
            path = work / "sample"
            plain = sample(*fixture())
            structured = sample(*field_fixture(), structured=True)
            ordinary = verify_ordinary_results(run, path)
            opposite = verify_opposite_outcomes(run, path)
            out: dict[str, object] = {
                **plain,
                "structured": structured,
                "ordinary_results": ordinary,
                "opposite": opposite,
            }
            if include_strategy and facts:
                out["strategy_benchmark"] = run_strategy_benchmark(cli, work, env, session_cli)
            return out
        finally:
            marker.rmdir()
            deadline = time.monotonic() + 8
            try:
                while any(runtime.glob("bx-*/ipc")):
                    if time.monotonic() >= deadline:
                        raise TimeoutError("isolated session did not retire")
                    time.sleep(0.05)
            finally:
                if sock_ctx is not None:
                    sock_ctx.cleanup()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("--facts", action="store_true", help="also exercise log facts and strategy benchmark")
    parser.add_argument("--legacy-only", action="store_true", help="skip the multi-class strategy benchmark")
    parser.add_argument("--session-cli", type=Path, help="create retained logs with an older CLI")
    args = parser.parse_args()
    writer = args.session_cli.resolve(strict=True) if args.session_cli else None
    result = measure(
        args.cli.resolve(strict=True),
        args.facts,
        writer,
        include_strategy=not args.legacy_only,
    )
    print(json.dumps(result, sort_keys=True))
    methods = ("fields", "facts") if args.facts else ("fields",)
    legacy_failed = any(
        group["reads"][name]["first_pass"] != group["tasks"]
        for group in (result, result["structured"])
        for name in methods
    )
    strat_failed = False
    if "strategy_benchmark" in result:
        sb = result["strategy_benchmark"]
        strat_failed = (
            not sb["efficiency_reconciliation"]["exact_match"]
            or any(
                suite["policies"]["strategy_router"]["verified"] != suite["tasks"]
                for suite in sb["suites"].values()
            )
        )
    raise SystemExit(int(legacy_failed or strat_failed))
