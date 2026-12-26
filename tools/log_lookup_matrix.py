"""Synthetic paired CLI experiment measuring verified-answer lookup cost across strategies.

Two explicit modes:
  1. Legacy `--facts` (100% compatible with older CLI `40d33fc` without `metrics.log_views`):
     compares slice, context grep, field grep, and `log facts` on plain + structured fixtures,
     plus ordinary-result and opposite-outcome guards.
  2. Extended `--strategy` (requires new CLI with `log facts` and `log_views` accounting):
     compares `strategy_router`, `always_facts`, `always_grep_c0`, `always_grep_c3`,
     `chunked_slice`, and `oracle_slice` using ONE unified budget-enforced executor
     (`tools/log_lookup.py`) with ZERO oracle knowledge in the executor and strictly
     post-execution owner/line/field verification. Ratios are computed ONLY over identically
     solved paired tasks, with unsolved tasks reported separately. Also reconciles
     `broxy feedback efficiency` across non-zero `log_facts_projected`, `log_facts_key_only`,
     and `grep_view`.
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
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent))

import log_lookup as ll
from efficiency_pilot import lab_session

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
# Extended `--strategy` benchmark: unified executor + post-execution verification
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ExpectedBinding:
    """Exact source-truth binding for one structured entity field."""

    record_start_line: int
    owner_line: int
    owner_marker: bytes
    projected_anchor: str
    field_line: int
    field: str
    value: str
    record_end_line: int | None = None


@dataclass(frozen=True)
class StrategyTask:
    name: str
    suite: str
    router_spec: ll.LookupSpec
    blind_facts_spec: ll.LookupSpec
    blind_grep_c0_spec: ll.LookupSpec
    blind_grep_c3_spec: ll.LookupSpec
    oracle_range: tuple[int, int]
    total_lines: int
    expected_bindings: tuple[ExpectedBinding, ...] = ()
    required_lines: tuple[int, ...] = ()
    custom_verify: Callable[[ll.LookupResult], bool] | None = None
    raw_oracle: bool = False

    def verify(self, res: ll.LookupResult, source_rows: Sequence[str]) -> bool:
        if self.custom_verify is not None:
            return self.custom_verify(res)
        if self.expected_bindings:
            return verify_key_fields_result(res, self.expected_bindings, source_rows=source_rows)
        return verify_source_lines(res, source_rows, self.required_lines)


@dataclass
class PolicyStats:
    tasks: int = 0
    solved: int = 0
    unsolved: int = 0
    first_pass: int = 0
    calls: int = 0
    failed_calls: int = 0
    first_bytes: int = 0
    total_bytes: int = 0

    def add(self, solved: bool, res: ll.LookupResult) -> None:
        self.tasks += 1
        self.solved += int(solved)
        self.unsolved += int(not solved)
        self.first_pass += int(solved and res.first_pass)
        self.calls += res.calls
        self.failed_calls += res.failed_calls
        self.first_bytes += res.first_bytes
        self.total_bytes += res.total_bytes


def _lines_map(res: ll.LookupResult) -> dict[int, bytes]:
    return dict(res.merged_lines)


def _json_path_matches(obj: object, field: str, val: str) -> bool:
    if not isinstance(obj, dict):
        return False
    cur: object = obj
    for part in field.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return False
    return cur is not None and not isinstance(cur, (dict, list)) and str(cur) == val


def _row_has_exact_field_value(row: bytes, field: str, val: str) -> bool:
    """Verify exact `field` -> `val` assignment on one numbered source line."""
    text = row.decode("utf-8", errors="replace").strip()
    if text.startswith("{") and text.endswith("}"):
        try:
            obj = json.loads(text)
        except json.JSONDecodeError:
            obj = None
        if isinstance(obj, dict):
            return _json_path_matches(obj, field, val)
    leaf = field.rsplit(".", 1)[-1]
    kv_pat = re.compile(
        rf"(?:^|[\s,;(\[])(?:{re.escape(field)}|\"{re.escape(leaf)}\")(?:\s*=\s*|\s*:\s*)"
        rf"(?:\"{re.escape(val)}\"|'{re.escape(val)}'|{re.escape(val)}(?=$|[\s,;)\]]))"
    )
    return kv_pat.search(text) is not None


def verify_key_fields_result(
    res: ll.LookupResult,
    expected_bindings: Sequence[ExpectedBinding],
    *,
    source_rows: Sequence[str] | None = None,
) -> bool:
    """Verify exact owner anchor, record start, field line, field name, and value.

    Accepts either:
      - clean `FOUND` with projected `bound_fields` matching EVERY `ExpectedBinding` on
        `anchor_line == record_start_line`, `anchor == projected_anchor`,
        `line_no == field_line`, `field`, exact non-truncated `value`, with no conflicting
        duplicate binding for the same `(line_no, field)`; OR
      - clean `FOUND` with raw/numbered `merged_lines` containing `record_start_line`,
        `owner_line` carrying `owner_marker`, `field_line` carrying the exact `field=val`
        or JSON member, contiguous continuation lines, and for multiline JSON blocks
        (`record_end_line` set with `{`/`[` opener) the entire valid JSON block from
        `record_start_line..=record_end_line`. Neighboring distractor lines (`ord010`)
        never falsely disqualify a valid `grep -C 3` or `slice` read.
    """
    if res.status is not ll.LookupStatus.FOUND or not expected_bindings:
        return False
    if res.bound_fields:
        by_key: dict[tuple[int, str], ll.BoundFieldValue] = {}
        for item in res.bound_fields:
            if item.truncated:
                return False
            key = (item.line_no, item.field)
            existing = by_key.get(key)
            if existing is not None and existing != item:
                return False
            by_key[key] = item
        for eb in expected_bindings:
            item = by_key.get((eb.field_line, eb.field))
            if item is None:
                return False
            if item.anchor_line != eb.record_start_line:
                return False
            if item.anchor != eb.projected_anchor:
                return False
            if item.value != eb.value:
                return False
        return True

    lines = _lines_map(res)
    for eb in expected_bindings:
        start_row = lines.get(eb.record_start_line)
        owner_row = lines.get(eb.owner_line)
        field_row = lines.get(eb.field_line)
        if start_row is None or owner_row is None or field_row is None:
            return False
        if eb.owner_marker and eb.owner_marker not in owner_row:
            return False
        if source_rows is not None:
            for check_ln in (eb.record_start_line, eb.owner_line, eb.field_line):
                if not (1 <= check_ln <= len(source_rows)):
                    return False
                if lines.get(check_ln) != source_rows[check_ln - 1].encode("utf-8"):
                    return False
        if eb.record_end_line is not None:
            if eb.record_end_line < eb.record_start_line:
                return False
            block_rows: list[bytes] = []
            for ln in range(eb.record_start_line, eb.record_end_line + 1):
                row = lines.get(ln)
                if row is None:
                    return False
                if source_rows is not None:
                    if not (1 <= ln <= len(source_rows)):
                        return False
                    if row != source_rows[ln - 1].encode("utf-8"):
                        return False
                block_rows.append(row)
            if start_row.strip().startswith((b"{", b"[")):
                try:
                    parsed_obj = json.loads(b"\n".join(block_rows).decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    return False
                if not isinstance(parsed_obj, (dict, list)):
                    return False
                if isinstance(parsed_obj, dict) and not _json_path_matches(parsed_obj, eb.field, eb.value):
                    return False
        elif eb.field_line > eb.record_start_line:
            for ln in range(eb.record_start_line, eb.field_line + 1):
                row = lines.get(ln)
                if row is None:
                    return False
                if source_rows is not None:
                    if not (1 <= ln <= len(source_rows)):
                        return False
                    if row != source_rows[ln - 1].encode("utf-8"):
                        return False
        if not _row_has_exact_field_value(field_row, eb.field, eb.value):
            return False
    return True


def verify_source_lines(
    res: ll.LookupResult,
    source_rows: Sequence[str],
    required_lines: Sequence[int],
    *,
    expected_status: ll.LookupStatus = ll.LookupStatus.FOUND,
) -> bool:
    """Verify every required 1-based line number matches exact source bytes after repeat expansion."""
    if res.status is not expected_status or not required_lines:
        return False
    lines = _lines_map(res)
    for ln in required_lines:
        if not (1 <= ln <= len(source_rows)):
            return False
        if lines.get(ln) != source_rows[ln - 1].encode("utf-8"):
            return False
    return True


def verify_key_only_control(
    res: ll.LookupResult,
    source_rows: Sequence[str],
    expected_line: int,
) -> bool:
    """Verify the `log_facts_key_only` control read returns FOUND with the exact marker line."""
    if res.query_kind is not ll.QueryKind.KEY_ONLY:
        return False
    return verify_source_lines(
        res,
        source_rows,
        (expected_line,),
        expected_status=ll.LookupStatus.FOUND,
    )


def _ingest_log(run_fn, work: Path, filename: str, data: bytes, *, program=None) -> tuple[str, int]:
    path = work / filename
    path.write_bytes(data)
    initial = run_fn("run", "--", "cat", path.name, program=program)
    match = re.search(rb"\{\{ref:log_[a-zA-Z0-9_]+\}\}", initial.stdout)
    if not match:
        raise ValueError(f"no retained log handle for {filename}")
    return match[0].decode("ascii"), len(initial.stdout) + len(initial.stderr)


def _build_key_fields_suite() -> tuple[bytes, list[StrategyTask]]:
    """Suite 1: Wide structured KV, JSONL, indented, tall multiline JSON, and long-value tasks."""
    rows: list[str] = []
    tasks: list[StrategyTask] = []
    pad_w = "padding_column_data=" + "x" * 540

    # 1a. Wide KV pairs across distances 8, 15, 45 (neighboring `ordXX0` distractor does NOT break grep -C 3!).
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
        bindings = (
            ExpectedBinding(
                record_start_line=ev_line,
                owner_line=ev_line,
                owner_marker=f"event {key} ".encode(),
                projected_anchor=f"event {key}",
                field_line=ev_line,
                field="status",
                value="settled",
            ),
            ExpectedBinding(
                record_start_line=pr_line,
                owner_line=pr_line,
                owner_marker=f"proof {key} ".encode(),
                projected_anchor=f"proof {key}",
                field_line=pr_line,
                field="amount",
                value=f"420{idx}",
            ),
        )
        pat = f"(event|proof) {key} "
        spec = ll.LookupSpec.key_fields(key, ("status", "amount"))
        tasks.append(StrategyTask(
            name=f"wide_kv_d{dist}",
            suite="key_fields",
            router_spec=spec,
            blind_facts_spec=spec,
            blind_grep_c0_spec=ll.LookupSpec.exact_text(pat, regex=True),
            blind_grep_c3_spec=ll.LookupSpec.context_window(pat, context=3, regex=True),
            oracle_range=(ev_line, pr_line),
            total_lines=0,
            expected_bindings=bindings,
        ))

    # 1b. Wide JSONL with nested dot-path fields separated by 25 lines.
    jkey = "tx88"
    rows.append(json.dumps({"id": f"{jkey}0", "meta": {"status": "wrong_json"}, "blob": "z" * 620}))
    jev = len(rows) + 1
    rows.append(json.dumps({"id": jkey, "meta": {"status": "captured"}, "blob": "z" * 620}))
    for j in range(25):
        rows.append(json.dumps({"worker": j, "path": f"/api/{jkey}/v1", "blob": "q" * 620}))
    jpr = len(rows) + 1
    rows.append(json.dumps({"id": jkey, "payment": {"amount": 7750}, "blob": "z" * 620}))
    j_bindings = (
        ExpectedBinding(
            record_start_line=jev,
            owner_line=jev,
            owner_marker=f'"id": "{jkey}"'.encode(),
            projected_anchor=f"id={jkey}",
            field_line=jev,
            field="meta.status",
            value="captured",
        ),
        ExpectedBinding(
            record_start_line=jpr,
            owner_line=jpr,
            owner_marker=f'"id": "{jkey}"'.encode(),
            projected_anchor=f"id={jkey}",
            field_line=jpr,
            field="payment.amount",
            value="7750",
        ),
    )
    jspec = ll.LookupSpec.key_fields(jkey, ("meta.status", "payment.amount"))
    tasks.append(StrategyTask(
        name="wide_jsonl_nested_d25",
        suite="key_fields",
        router_spec=jspec,
        blind_facts_spec=jspec,
        blind_grep_c0_spec=ll.LookupSpec.exact_text(f'"{jkey}"'),
        blind_grep_c3_spec=ll.LookupSpec.context_window(f'"{jkey}"', context=3),
        oracle_range=(jev, jpr),
        total_lines=0,
        expected_bindings=j_bindings,
    ))

    # 1c. Indented continuation KV (with near-key neighbor `job420` right before `job42`).
    ckey = "job42"
    rows.append(f"event {ckey}0 status=wrong_near {pad_w}")
    cev = len(rows) + 1
    rows.append(f"event {ckey} {pad_w}")
    rows.append("  status=verified")
    for j in range(18):
        rows.append(f"INFO heartbeat={j} {pad_w}")
    rows.append(f"proof {ckey} {pad_w}")
    rows.append("  amount=9100")
    cpr = len(rows)
    c_bindings = (
        ExpectedBinding(
            record_start_line=cev,
            owner_line=cev,
            owner_marker=f"event {ckey} ".encode(),
            projected_anchor=f"event {ckey}",
            field_line=cev + 1,
            field="status",
            value="verified",
        ),
        ExpectedBinding(
            record_start_line=cpr - 1,
            owner_line=cpr - 1,
            owner_marker=f"proof {ckey} ".encode(),
            projected_anchor=f"proof {ckey}",
            field_line=cpr,
            field="amount",
            value="9100",
        ),
    )
    cspec = ll.LookupSpec.key_fields(ckey, ("status", "amount"))
    cpat = f"(event|proof) {ckey} "
    tasks.append(StrategyTask(
        name="indented_continuation_d18",
        suite="key_fields",
        router_spec=cspec,
        blind_facts_spec=cspec,
        blind_grep_c0_spec=ll.LookupSpec.exact_text(cpat, regex=True),
        blind_grep_c3_spec=ll.LookupSpec.context_window(cpat, context=3, regex=True),
        oracle_range=(cev, cpr),
        total_lines=0,
        expected_bindings=c_bindings,
    ))

    # 1d. Tall 10-line multiline JSON (exercises real `-C 4` incomplete_block -> `-C 32` fallback!).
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
    t_bindings = (
        ExpectedBinding(
            record_start_line=tev,
            owner_line=tev + 6,
            owner_marker=f'"id": "{tkey}"'.encode(),
            projected_anchor=f"id={tkey}",
            field_line=tev + 7,
            field="status",
            value="tall_ok",
            record_end_line=tpr,
        ),
        ExpectedBinding(
            record_start_line=tev,
            owner_line=tev + 6,
            owner_marker=f'"id": "{tkey}"'.encode(),
            projected_anchor=f"id={tkey}",
            field_line=tev + 8,
            field="amount",
            value="5511",
            record_end_line=tpr,
        ),
    )
    tspec = ll.LookupSpec.key_fields(tkey, ("status", "amount"), context=4)
    tasks.append(StrategyTask(
        name="tall_multiline_json_fallback",
        suite="key_fields",
        router_spec=tspec,
        blind_facts_spec=tspec,
        blind_grep_c0_spec=ll.LookupSpec.exact_text(tkey),
        blind_grep_c3_spec=ll.LookupSpec.context_window(tkey, context=3),
        oracle_range=(tev, tpr),
        total_lines=0,
        expected_bindings=t_bindings,
    ))

    # 1e. Long field value (>256 B): triggers `long value truncated at line N` -> bounded single-line raw slice!
    lkey = "long55"
    long_val = "prefix_" + ("v" * 280) + "_TAIL_MARKER_99"
    lev = len(rows) + 1
    rows.append(f"event {lkey} status=ok_long {pad_w}")
    for j in range(18):
        rows.append(f"INFO long_spacer={j} {pad_w}")
    lpr = len(rows) + 1
    rows.append(f"proof {lkey} note={long_val}")
    l_bindings = (
        ExpectedBinding(
            record_start_line=lev,
            owner_line=lev,
            owner_marker=f"event {lkey} ".encode(),
            projected_anchor=f"event {lkey}",
            field_line=lev,
            field="status",
            value="ok_long",
        ),
        ExpectedBinding(
            record_start_line=lpr,
            owner_line=lpr,
            owner_marker=f"proof {lkey} ".encode(),
            projected_anchor=f"proof {lkey}",
            field_line=lpr,
            field="note",
            value=long_val,
        ),
    )
    lspec = ll.LookupSpec.key_fields(lkey, ("status", "note"))
    lpat = f"(event|proof) {lkey} "
    tasks.append(StrategyTask(
        name="long_value_targeted_raw_fallback",
        suite="key_fields",
        router_spec=lspec,
        blind_facts_spec=lspec,
        blind_grep_c0_spec=ll.LookupSpec.exact_text(lpat, regex=True),
        blind_grep_c3_spec=ll.LookupSpec.context_window(lpat, context=3, regex=True),
        oracle_range=(lev, lpr),
        total_lines=0,
        expected_bindings=l_bindings,
    ))

    total = len(rows)
    fixed = [StrategyTask(**{**t.__dict__, "total_lines": total}) for t in tasks]
    return ("\n".join(rows) + "\n").encode(), fixed


def _build_exact_text_suite() -> tuple[bytes, list[StrategyTask]]:
    """Suite 2: Exact literal/regex text where `grep -C 0` decisively beats `log facts`."""
    rows: list[str] = []
    tasks: list[StrategyTask] = []
    pad_fill = " detail_padding=" + ("p" * 120)
    for i in range(60):
        rows.append(f"INFO step={i:02d} module=worker_{i:02d} status=ok detail=routine_check{pad_fill}")

    l1 = len(rows) + 1
    rows.append("src/domain/parser.rs:88:12: error[E0308]: mismatched types expected u64 found i32")
    for i in range(25):
        rows.append(f"INFO compile_unit={i:02d} ok{pad_fill}")
    l2 = len(rows) + 1
    rows.append("src/domain/parser.rs:104:5: error[E0425]: cannot find value `quota` in this scope")
    pat_rx = r"error\[E0(308|425)\]"
    tasks.append(StrategyTask(
        name="regex_alternation",
        suite="exact_text",
        router_spec=ll.LookupSpec.exact_text(pat_rx, regex=True),
        blind_facts_spec=ll.LookupSpec.key_only(pat_rx),
        blind_grep_c0_spec=ll.LookupSpec.exact_text(pat_rx, regex=True),
        blind_grep_c3_spec=ll.LookupSpec.context_window(pat_rx, context=3, regex=True),
        oracle_range=(l1, l2),
        total_lines=0,
        required_lines=(l1, l2),
    ))

    for i in range(20):
        rows.append(f"INFO ping={i:02d} ok{pad_fill}")
    lq = len(rows) + 1
    rows.append('id=999 severity=err message="timeout connecting to db-primary shard-3" retry=false')
    qtext = "timeout connecting to db-primary"
    tasks.append(StrategyTask(
        name="quoted_message_foreign_id",
        suite="exact_text",
        router_spec=ll.LookupSpec.exact_text(qtext),
        blind_facts_spec=ll.LookupSpec.key_only(qtext),
        blind_grep_c0_spec=ll.LookupSpec.exact_text(qtext),
        blind_grep_c3_spec=ll.LookupSpec.context_window(qtext, context=3),
        oracle_range=(lq, lq),
        total_lines=0,
        required_lines=(lq,),
    ))

    for i in range(20):
        rows.append(f"INFO cfg_scan={i:02d} ok{pad_fill}")
    lj = len(rows) + 1
    rows.append('{"service":"gateway","retry_budget":17,"mode":"strict"}')
    tasks.append(StrategyTask(
        name="json_key_name",
        suite="exact_text",
        router_spec=ll.LookupSpec.exact_text('"retry_budget":'),
        blind_facts_spec=ll.LookupSpec.key_only("retry_budget"),
        blind_grep_c0_spec=ll.LookupSpec.exact_text('"retry_budget":'),
        blind_grep_c3_spec=ll.LookupSpec.context_window('"retry_budget":', context=3),
        oracle_range=(lj, lj),
        total_lines=0,
        required_lines=(lj,),
    ))

    for i in range(20):
        rows.append(f"INFO route_probe={i:02d} ok{pad_fill}")
    lu = len(rows) + 1
    rows.append("req=4012 method=POST path=https://api.example.invalid/api/v2/checkout/confirm code=503")
    tasks.append(StrategyTask(
        name="url_path_substring",
        suite="exact_text",
        router_spec=ll.LookupSpec.exact_text("/api/v2/checkout"),
        blind_facts_spec=ll.LookupSpec.key_only("/api/v2/checkout"),
        blind_grep_c0_spec=ll.LookupSpec.exact_text("/api/v2/checkout"),
        blind_grep_c3_spec=ll.LookupSpec.context_window("/api/v2/checkout", context=3),
        oracle_range=(lu, lu),
        total_lines=0,
        required_lines=(lu,),
    ))

    for i in range(20):
        rows.append(f"INFO pre_block={i:02d} ok{pad_fill}")
    ld = len(rows) + 1
    rows.append("marker_alpha summary=PASS score=98")
    for k in range(4):
        rows.append(f"  extra_detail_{k}=" + ("d" * 160))
    tasks.append(StrategyTask(
        name="single_line_no_continuation_bloat",
        suite="exact_text",
        router_spec=ll.LookupSpec.exact_text("marker_alpha"),
        blind_facts_spec=ll.LookupSpec.key_only("marker_alpha"),
        blind_grep_c0_spec=ll.LookupSpec.exact_text("marker_alpha"),
        blind_grep_c3_spec=ll.LookupSpec.context_window("marker_alpha", context=3),
        oracle_range=(ld, ld),
        total_lines=0,
        required_lines=(ld,),
    ))

    total = len(rows)
    fixed = [StrategyTask(**{**t.__dict__, "total_lines": total}) for t in tasks]
    return ("\n".join(rows) + "\n").encode(), fixed


def _build_context_window_suite() -> tuple[bytes, list[StrategyTask]]:
    """Suite 3: Multi-line diagnostic/traceback/diff blocks where `grep -C N` wins in 1 call."""
    rows: list[str] = []
    tasks: list[StrategyTask] = []
    pad_fill = " filler=" + ("f" * 140)
    for i in range(45):
        rows.append(f"INFO compile_stage={i:02d} crate=core status=ok{pad_fill}")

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
    anchor_c = "error[E0308]: mismatched types in balance check"
    tasks.append(StrategyTask(
        name="compiler_diagnostic_context",
        suite="context_window",
        router_spec=ll.LookupSpec.context_window(anchor_c, context=3),
        blind_facts_spec=ll.LookupSpec.key_only(anchor_c),
        blind_grep_c0_spec=ll.LookupSpec.exact_text(anchor_c),
        blind_grep_c3_spec=ll.LookupSpec.context_window(anchor_c, context=3),
        oracle_range=(c_start, c_end),
        total_lines=0,
        required_lines=tuple(range(c_start, c_end + 1)),
    ))

    for i in range(30):
        rows.append(f"INFO test_runner={i:02d} passed{pad_fill}")

    t_start = len(rows) + 1
    rows.extend([
        '  File "app/settlement.py", line 118, in settle_batch',
        "    ledger.commit(batch_id)",
        "ValueError: checksum mismatch on batch ledger",
        "  caused_by: stale_snapshot_epoch=19",
    ])
    t_end = len(rows)
    anchor_t = "ValueError: checksum mismatch on batch ledger"
    tasks.append(StrategyTask(
        name="traceback_context",
        suite="context_window",
        router_spec=ll.LookupSpec.context_window(anchor_t, context=2),
        blind_facts_spec=ll.LookupSpec.key_only(anchor_t),
        blind_grep_c0_spec=ll.LookupSpec.exact_text(anchor_t),
        blind_grep_c3_spec=ll.LookupSpec.context_window(anchor_t, context=3),
        oracle_range=(t_start, t_end),
        total_lines=0,
        required_lines=tuple(range(t_start, t_end + 1)),
    ))

    for i in range(30):
        rows.append(f"INFO diff_prep={i:02d} ok{pad_fill}")

    d_start = len(rows) + 1
    rows.extend([
        "@@ -10,4 +10,4 @@",
        " timeout_ms = 250",
        "-max_retries = 10",
        "+max_retries = 3",
        " fail_closed = true",
    ])
    d_end = len(rows)
    anchor_d = "-max_retries = 10"
    tasks.append(StrategyTask(
        name="diff_hunk_context",
        suite="context_window",
        router_spec=ll.LookupSpec.context_window(anchor_d, context=2),
        blind_facts_spec=ll.LookupSpec.key_only(anchor_d),
        blind_grep_c0_spec=ll.LookupSpec.exact_text(anchor_d),
        blind_grep_c3_spec=ll.LookupSpec.context_window(anchor_d, context=3),
        oracle_range=(d_start, d_end),
        total_lines=0,
        required_lines=tuple(range(d_start, d_end + 1)),
    ))

    total = len(rows)
    fixed = [StrategyTask(**{**t.__dict__, "total_lines": total}) for t in tasks]
    return ("\n".join(rows) + "\n").encode(), fixed


def _build_addressed_slice_suite() -> tuple[bytes, list[StrategyTask]]:
    """Suite 4: Known line range (e.g. from `[SECTIONS]`) with repeat folding."""
    rows: list[str] = []
    for i in range(1, 55):
        rows.append(f"INFO diagnostic probe_id={i:03d} payload=" + ("n" * 180))
    s_start = len(rows) + 1
    rows.append("SECTION_BEGIN diagnostic")
    for _ in range(25):
        rows.append("INFO heartbeat steady_state=ok")
    rows.append("RESULT diagnostic_verdict=PASS_CODE_73")
    s_end = len(rows)
    for i in range(55, 110):
        rows.append(f"INFO diagnostic probe_id={i:03d} payload=" + ("n" * 180))

    task = StrategyTask(
        name="addressed_section_with_repeats",
        suite="addressed_slice",
        router_spec=ll.LookupSpec.addressed_slice(s_start, s_end),
        blind_facts_spec=ll.LookupSpec.key_only("diagnostic"),
        blind_grep_c0_spec=ll.LookupSpec.exact_text("diagnostic"),
        blind_grep_c3_spec=ll.LookupSpec.context_window("diagnostic", context=3),
        oracle_range=(s_start, s_end),
        total_lines=len(rows),
        required_lines=tuple(range(s_start, s_end + 1)),
    )
    return ("\n".join(rows) + "\n").encode(), [task]


def _build_limits_suite() -> tuple[bytes, list[StrategyTask]]:
    """Suite 5: Honest physical floor and adversarial cases where 10x or `found` is impossible."""
    rows: list[str] = []
    tasks: list[StrategyTask] = []
    pad_fill = " pad=" + ("m" * 200)
    for i in range(40):
        rows.append(f"INFO filler={i:02d} status=ok{pad_fill}")

    f_line = len(rows) + 1
    rows.append("event fl01 status=ok value=cobalt")
    fl_bindings = (
        ExpectedBinding(
            record_start_line=f_line,
            owner_line=f_line,
            owner_marker=b"event fl01 ",
            projected_anchor="event fl01",
            field_line=f_line,
            field="status",
            value="ok",
        ),
        ExpectedBinding(
            record_start_line=f_line,
            owner_line=f_line,
            owner_marker=b"event fl01 ",
            projected_anchor="event fl01",
            field_line=f_line,
            field="value",
            value="cobalt",
        ),
    )
    fl_spec = ll.LookupSpec.key_fields("fl01", ("status", "value"))
    tasks.append(StrategyTask(
        name="short_d0_floor",
        suite="limits_and_counterexamples",
        router_spec=fl_spec,
        blind_facts_spec=fl_spec,
        blind_grep_c0_spec=ll.LookupSpec.exact_text("event fl01"),
        blind_grep_c3_spec=ll.LookupSpec.context_window("event fl01", context=3),
        oracle_range=(f_line, f_line),
        total_lines=0,
        expected_bindings=fl_bindings,
    ))

    for i in range(25):
        rows.append(f"INFO mid_filler={i:02d} ok{pad_fill}")

    # Conflicting status on same key -> honest router MUST report `inconclusive` (never `found`)!
    a1 = len(rows) + 1
    rows.append("event amb01 status=pending reason=initial_attempt")
    rows.append("INFO amb_note intermediate_retry")
    a2 = len(rows) + 1
    rows.append("event amb01 status=settled reason=final_commit")
    amb_spec = ll.LookupSpec.key_fields("amb01", ("status",))
    tasks.append(StrategyTask(
        name="ambiguous_conflicting_field",
        suite="limits_and_counterexamples",
        router_spec=amb_spec,
        blind_facts_spec=amb_spec,
        blind_grep_c0_spec=ll.LookupSpec.exact_text("event amb01"),
        blind_grep_c3_spec=ll.LookupSpec.context_window("event amb01", context=3),
        oracle_range=(a1, a2),
        total_lines=0,
        custom_verify=lambda r: (
            r.status is ll.LookupStatus.INCONCLUSIVE
            and ll.NoticeKind.AMBIGUOUS in r.notices
            and bool(r.diagnostic_lines)
        ),
    ))

    for i in range(25):
        rows.append(f"INFO tail_filler={i:02d} ok{pad_fill}")

    # Clipped line marker -> honest router MUST disclose `clipped_line` and return `inconclusive`!
    cl = len(rows) + 1
    rows.append("event clp01 status=partial_clip… [line clipped]")
    clp_spec = ll.LookupSpec.key_fields("clp01", ("status",))
    tasks.append(StrategyTask(
        name="clipped_line_disclosure",
        suite="limits_and_counterexamples",
        router_spec=clp_spec,
        blind_facts_spec=clp_spec,
        blind_grep_c0_spec=ll.LookupSpec.exact_text("event clp01"),
        blind_grep_c3_spec=ll.LookupSpec.context_window("event clp01", context=3),
        oracle_range=(cl, cl),
        total_lines=0,
        custom_verify=lambda r: (
            r.status is ll.LookupStatus.INCONCLUSIVE
            and ll.NoticeKind.CLIPPED_LINE in r.notices
        ),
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
    """Run all 5 suites through the unified executor + reconcile efficiency1 across all 3 view kinds."""
    suites_spec = [
        ("key_fields", _build_key_fields_suite),
        ("exact_text", _build_exact_text_suite),
        ("context_window", _build_context_window_suite),
        ("addressed_slice", _build_addressed_slice_suite),
        ("limits_and_counterexamples", _build_limits_suite),
    ]

    eff_state = Path(env["TMPDIR"]) / "eff_reconcile"
    eff_state.mkdir(mode=0o700, exist_ok=True)
    tracked_env = dict(env)
    tracked_env["XDG_STATE_HOME"] = str(eff_state)
    tracked_env["BROXY_FEEDBACK"] = "1"
    tracked_env["BROXY_EFFICIENCY"] = "1"

    quiet_runner = ll.subprocess_runner(cli, cwd=work, base_env=env)
    tracked_runner = ll.subprocess_runner(cli, cwd=work, base_env=tracked_env)
    std_budget = ll.LookupBudget(max_calls=4, max_total_bytes=32_768, max_slice_span=32)
    scan_budget = ll.LookupBudget(max_calls=24, max_total_bytes=262_144, max_slice_span=32)
    oracle_budget = ll.LookupBudget(max_calls=12, max_total_bytes=262_144, max_slice_span=64)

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
        "log_facts_projected": [0, 0],
        "log_facts_key_only": [0, 0],
        "grep_view": [0, 0],
    }

    def record_tracked(res: ll.LookupResult) -> None:
        for attempt in res.attempts:
            if attempt.op.value in expected_eff_counts:
                expected_eff_counts[attempt.op.value][0] += 1
                if attempt.exit_code == 0 and attempt.error is ll.CliErrorKind.NONE:
                    expected_eff_counts[attempt.op.value][1] += attempt.total_bytes

    suite_reports: dict[str, object] = {}
    key_only_control: dict[str, object] = {
        "verified": False,
        "status": "not_run",
        "calls": 0,
        "total_bytes": 0,
        "matched_lines": 0,
    }

    for suite_name, builder in suites_spec:
        data, tasks = builder()
        suite_rows = data.decode("utf-8").splitlines()
        ref, initial_bytes = _ingest_log(
            raw_run, work, f"suite_{suite_name}.log", data, program=session_cli
        )
        # Exercise and strictly verify a real non-zero `log_facts_key_only` control read.
        if suite_name == "exact_text":
            marker_task = next(
                t for t in tasks if t.name == "single_line_no_continuation_bloat"
            )
            probe = ll.execute_lookup(
                tracked_runner,
                ref,
                ll.LookupSpec.key_only("marker_alpha"),
                budget=std_budget,
                emit_action_env=True,
            )
            record_tracked(probe)
            key_only_ok = (
                any(a.op is ll.LookupOp.FACTS_KEY_ONLY for a in probe.attempts)
                and verify_key_only_control(probe, suite_rows, marker_task.oracle_range[0])
            )
            key_only_control = {
                "verified": key_only_ok,
                "status": probe.status.value,
                "calls": probe.calls,
                "total_bytes": probe.total_bytes,
                "matched_lines": len(probe.merged_lines),
            }

        policy_names = (
            "strategy_router",
            "always_facts",
            "always_grep_c0",
            "always_grep_c3",
            "chunked_slice",
            "oracle_slice",
        )
        policies = {name: PolicyStats() for name in policy_names}
        paired_totals = {name: [0, 0, 0] for name in policy_names if name != "strategy_router"}
        subcases: dict[str, object] = {}

        for task in tasks:
            r_res = ll.execute_lookup(
                tracked_runner, ref, task.router_spec, budget=std_budget, emit_action_env=True
            )
            record_tracked(r_res)
            r_ok = task.verify(r_res, suite_rows)
            policies["strategy_router"].add(r_ok, r_res)

            f_res = ll.execute_lookup(quiet_runner, ref, task.blind_facts_spec, budget=std_budget)
            f_ok = task.verify(f_res, suite_rows)
            policies["always_facts"].add(f_ok, f_res)

            g0_res = ll.execute_lookup(quiet_runner, ref, task.blind_grep_c0_spec, budget=std_budget)
            g0_ok = task.verify(g0_res, suite_rows)
            policies["always_grep_c0"].add(g0_ok, g0_res)

            g3_res = ll.execute_lookup(quiet_runner, ref, task.blind_grep_c3_spec, budget=std_budget)
            g3_ok = task.verify(g3_res, suite_rows)
            policies["always_grep_c3"].add(g3_ok, g3_res)

            # Non-oracle chunked slice through the exact same queue-driven executor (never skips lines!).
            cs_res = ll.execute_lookup(
                quiet_runner,
                ref,
                ll.LookupSpec.addressed_slice(1, task.total_lines, max_bytes=16_384),
                budget=scan_budget,
            )
            cs_ok = task.verify(cs_res, suite_rows)
            policies["chunked_slice"].add(cs_ok, cs_res)

            # Cheating lower-bound reference slice spanning exact `[a..b]`.
            a, b = task.oracle_range
            oc_spec = ll.LookupSpec.addressed_slice(
                a, b, max_bytes=262_144, raw=(task.raw_oracle and a == b)
            )
            oc_res = ll.execute_lookup(quiet_runner, ref, oc_spec, budget=oracle_budget)
            oc_ok = task.verify(oc_res, suite_rows)
            policies["oracle_slice"].add(oc_ok, oc_res)

            # Accumulate apples-to-apples paired totals ONLY on tasks solved by BOTH policies!
            for pname, pok, pres in (
                ("always_facts", f_ok, f_res),
                ("always_grep_c0", g0_ok, g0_res),
                ("always_grep_c3", g3_ok, g3_res),
                ("chunked_slice", cs_ok, cs_res),
                ("oracle_slice", oc_ok, oc_res),
            ):
                if r_ok and pok:
                    paired_totals[pname][0] += 1
                    paired_totals[pname][1] += pres.total_bytes
                    paired_totals[pname][2] += r_res.total_bytes

            subcases[task.name] = {
                "router": {"solved": r_ok, "status": r_res.status.value, "calls": r_res.calls, "bytes": r_res.total_bytes},
                "always_facts": {"solved": f_ok, "status": f_res.status.value, "calls": f_res.calls, "bytes": f_res.total_bytes},
                "always_grep_c0": {"solved": g0_ok, "status": g0_res.status.value, "calls": g0_res.calls, "bytes": g0_res.total_bytes},
                "always_grep_c3": {"solved": g3_ok, "status": g3_res.status.value, "calls": g3_res.calls, "bytes": g3_res.total_bytes},
                "chunked_slice": {"solved": cs_ok, "status": cs_res.status.value, "calls": cs_res.calls, "bytes": cs_res.total_bytes},
                "oracle_slice": {"solved": oc_ok, "status": oc_res.status.value, "calls": oc_res.calls, "bytes": oc_res.total_bytes},
                "oracle_vs_router_ratio": (
                    round(oc_res.total_bytes / max(1, r_res.total_bytes), 2) if (r_ok and oc_ok) else None
                ),
            }

        paired_ratios = {
            pname: {
                "paired_solved_tasks": count,
                "baseline_bytes": b_bytes,
                "router_bytes": r_bytes,
                "ratio": round(b_bytes / max(1, r_bytes), 2) if count > 0 else None,
            }
            for pname, (count, b_bytes, r_bytes) in paired_totals.items()
        }

        suite_reports[suite_name] = {
            "tasks": len(tasks),
            "input_bytes": len(data),
            "initial_bytes": initial_bytes,
            "policies": {name: asdict(stat) for name, stat in policies.items()},
            "paired_solved_ratios_vs_router": paired_ratios,
            "subcases": subcases,
        }

    eff_out = subprocess.run(
        [str(cli), "feedback", "efficiency"],
        cwd=work,
        env=tracked_env,
        check=True,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=15,
    )
    eff_doc = json.loads(eff_out.stdout)
    metrics_7d = eff_doc.get("last_7_days", {}).get("metrics", {})
    lv = metrics_7d.get("log_views")
    legacy_gv = eff_doc.get("last_7_days", {}).get("counts", {}).get("operations", {}).get("grep_view", {})
    exp_fp_c, exp_fp_b = expected_eff_counts["log_facts_projected"]
    exp_fk_c, exp_fk_b = expected_eff_counts["log_facts_key_only"]
    exp_gv_c, exp_gv_b = expected_eff_counts["grep_view"]

    if not isinstance(lv, dict):
        reconciliation: dict[str, object] = {
            "status": "legacy_cli_without_log_views",
            "unattributed_calls": None,
            "nonzero_all_three_kinds": False,
            "exact_match": False,
        }
    else:
        nonzero_all = exp_fp_c > 0 and exp_fk_c > 0 and exp_gv_c > 0
        exact_match = (
            nonzero_all
            and lv["status"] == "complete"
            and lv["unattributed"] == {"calls": 0, "complete": 0, "output_bytes": 0}
            and lv["log_facts_projected"]["calls"] == exp_fp_c
            and lv["log_facts_projected"]["output_bytes"] == exp_fp_b
            and lv["log_facts_key_only"]["calls"] == exp_fk_c
            and lv["log_facts_key_only"]["output_bytes"] == exp_fk_b
            and lv["grep_view"]["calls"] == exp_gv_c
            and lv["grep_view"]["output_bytes"] == exp_gv_b
            and legacy_gv.get("calls") == exp_fp_c + exp_fk_c + exp_gv_c
            and legacy_gv.get("output_bytes") == exp_fp_b + exp_fk_b + exp_gv_b
        )
        reconciliation = {
            "status": lv["status"],
            "unattributed_calls": lv["unattributed"]["calls"],
            "nonzero_all_three_kinds": nonzero_all,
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
                    "calls": legacy_gv.get("calls"),
                    "output_bytes": legacy_gv.get("output_bytes"),
                },
            },
            "exact_match": exact_match,
        }

    return {
        "suites": suite_reports,
        "key_only_control": key_only_control,
        "efficiency_reconciliation": reconciliation,
    }


def measure(
    cli: Path,
    facts: bool,
    session_cli: Path | None,
    *,
    strategy: bool = False,
) -> dict[str, object]:
    with tempfile.TemporaryDirectory(prefix="", dir=os.environ["TMPDIR"]) as tmp:
        home = Path(tmp).resolve()
        work = home / "work"
        marker = work / ".git"
        marker.mkdir(parents=True, mode=0o700)
        lab_session.check_runtime(home)
        env = dict(
            PATH="/usr/bin:/bin",
            LC_ALL="C",
            HOME=tmp,
            TMPDIR=tmp,
            XDG_RUNTIME_DIR=str(home),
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
            if strategy:
                out["strategy_benchmark"] = run_strategy_benchmark(cli, work, env, session_cli)
            return out
        finally:
            lab_session.retire(home, marker)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("--facts", action="store_true", help="also exercise legacy log facts matrix")
    parser.add_argument(
        "--strategy",
        action="store_true",
        help="run the extended multi-class strategy benchmark and efficiency1 log_views reconciliation",
    )
    parser.add_argument("--session-cli", type=Path, help="create retained logs with an older CLI")
    args = parser.parse_args()
    writer = args.session_cli.resolve(strict=True) if args.session_cli else None
    result = measure(
        args.cli.resolve(strict=True),
        args.facts,
        writer,
        strategy=args.strategy,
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
            or not sb["key_only_control"]["verified"]
            or any(
                suite["policies"]["strategy_router"]["solved"] != suite["tasks"]
                for suite in sb["suites"].values()
            )
        )
    raise SystemExit(int(legacy_failed or strat_failed))
