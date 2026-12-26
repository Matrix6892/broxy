"""Deterministic Broxy log lookup strategy router with hard byte/call budgets.

Selects the primary Broxy CLI log operation from a closed query specification:
  - known key + structured fields -> `log facts --field ...`
  - key-only structured lookup    -> `log facts ...` (opt-in control mode)
  - exact literal or regex text   -> `log grep -C 0 --max-bytes ...`
  - surrounding context window    -> `log grep -C N --max-bytes ...`
  - known line range / section    -> `log slice --max-bytes ...` (1-line `--raw` allowed)

Key invariants:
  - Single work-queue executor: enqueues every continuation (`next_slice_range` AND
    `--from`), deduplicates merged output by original 1-based line number.
  - Hard budget at the OS pipe boundary: kills child and returns `budget_exhausted` the
    moment cumulative `stdout + stderr` exceeds `max_total_bytes` (checked before success).
  - Honest terminal states: distinguishes `found`, `not_found`, `inconclusive`,
    `budget_exhausted`, and `cli_error`. Unresolved requirements, ambiguity, clipped lines,
    diagnostic-only fallbacks, and incomplete captures (`capture_incomplete`, `partial_log`,
    `gap_adjacent`, `partial_scan`) always yield `inconclusive`, never `found`.
  - Privacy: closed enums/counters in JSON; errors and timeouts never echo argv, keys,
    patterns, field names, handles, or log text.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import selectors
import subprocess
import time
from collections import deque
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Callable, Mapping, Sequence

MAX_KEY_BYTES = 256
MAX_FIELD_BYTES = 128
MAX_FIELDS = 32
MAX_CONTEXT = 32
MAX_BUDGET_BYTES = 262_144
MAX_LIMIT = 500
DEFAULT_FACTS_CONTEXT = 4
DEFAULT_MAX_BYTES = 16_384
DEFAULT_LIMIT = 50

_RE_CLIPPED = re.compile(r"clipped line at (\d+(?:,\s*\d+)*)")
_RE_LONG_VALUE = re.compile(r"long value truncated at line (\d+(?:,\s*\d+)*)")
_RE_INCOMPLETE_BLOCK = re.compile(r"incomplete block at line (\d+(?:,\s*\d+)*)")
_RE_AMBIGUOUS = re.compile(r"ambiguous:.*?at lines (\d+(?:,\s*\d+)*)")
_RE_DUPLICATE = re.compile(r"duplicate:.*?at lines (\d+(?:,\s*\d+)*)")
_RE_FROM = re.compile(r"--from (\d+)")
_RE_BYTE_LIMIT = re.compile(r"byte limit at line (\d+)")
_RE_NEXT_SLICE = re.compile(
    r"broxy log slice (?:(--raw)|--max-bytes \d+) (?:'[^']+'|\"\$log\") (\d+)\.\.(\d+)"
)
_RE_REQUESTED_THROUGH = re.compile(
    r"# requested through (\d+)|agent byte limit at line \d+ through (\d+)"
)
_RE_NUMBERED_LINE = re.compile(rb"^(\d+)(?:\.\.(\d+))?: (.*)$")


class QueryKind(str, Enum):
    """Closed taxonomy of exact log lookup questions."""

    KEY_FIELDS = "key_fields"
    KEY_ONLY = "key_only"
    EXACT_TEXT = "exact_text"
    CONTEXT_WINDOW = "context_window"
    ADDRESSED_SLICE = "addressed_slice"


class LookupOp(str, Enum):
    """Closed Broxy CLI log operations issued by the router."""

    FACTS_PROJECTED = "log_facts_projected"
    FACTS_KEY_ONLY = "log_facts_key_only"
    GREP_VIEW = "grep_view"
    SLICE_BUDGET = "slice_budget"
    SLICE_RAW = "slice_raw"


class NoticeKind(str, Enum):
    """Closed taxonomy of stderr notices emitted by Broxy log views."""

    NO_MATCHES = "no_matches"
    MISSING_FIELDS = "missing_fields"
    AMBIGUOUS = "ambiguous"
    DUPLICATE = "duplicate"
    CLIPPED_LINE = "clipped_line"
    LONG_VALUE = "long_value"
    INCOMPLETE_BLOCK = "incomplete_block"
    BYTE_LIMIT = "byte_limit"
    MATCH_LIMIT = "match_limit"
    CAPTURE_INCOMPLETE = "capture_incomplete"
    PARTIAL_LOG = "partial_log"
    GAP_ADJACENT = "gap_adjacent"
    PARTIAL_SCAN = "partial_scan"


class CliErrorKind(str, Enum):
    """Closed subprocess error codes that never leak argv or OS paths."""

    NONE = "none"
    NONZERO_EXIT = "nonzero_exit"
    TIMEOUT = "timeout"
    SPAWN_ERROR = "spawn_error"
    INVALID_REQUEST = "invalid_request"
    BUDGET_EXCEEDED = "budget_exceeded"


class LookupStatus(str, Enum):
    """Closed terminal status of one bounded lookup execution."""

    FOUND = "found"
    NOT_FOUND = "not_found"
    INCONCLUSIVE = "inconclusive"
    BUDGET_EXHAUSTED = "budget_exhausted"
    CLI_ERROR = "cli_error"


SOURCE_INCOMPLETE_NOTICES: frozenset[NoticeKind] = frozenset((
    NoticeKind.CAPTURE_INCOMPLETE,
    NoticeKind.PARTIAL_LOG,
    NoticeKind.GAP_ADJACENT,
))

UNRESOLVED_FACT_NOTICES: frozenset[NoticeKind] = frozenset((
    NoticeKind.AMBIGUOUS,
    NoticeKind.CLIPPED_LINE,
    NoticeKind.MISSING_FIELDS,
    NoticeKind.INCOMPLETE_BLOCK,
    NoticeKind.LONG_VALUE,
))


@dataclass(frozen=True)
class CliOutput:
    """Bounded output of one Broxy CLI invocation with closed error code."""

    returncode: int
    stdout: bytes
    stderr: bytes
    error: CliErrorKind = CliErrorKind.NONE


Runner = Callable[[Sequence[str], Mapping[str, str] | None, int], CliOutput]


def _has_control(text: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in text)


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_key(key: object) -> str:
    if not isinstance(key, str):
        raise ValueError("invalid key")
    raw_key = key.encode("utf-8")
    if not (1 <= len(raw_key) <= MAX_KEY_BYTES) or not key.strip() or _has_control(key):
        raise ValueError("invalid key")
    return key


@dataclass(frozen=True)
class LookupSpec:
    """Validated query specification (never echoes keys, patterns, or fields in errors)."""

    kind: QueryKind
    key: str | None = None
    fields: tuple[str, ...] = ()
    pattern: str | None = None
    regex: bool = False
    context: int = 0
    line_start: int | None = None
    line_end: int | None = None
    max_bytes: int = DEFAULT_MAX_BYTES
    limit: int = DEFAULT_LIMIT
    raw: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.kind, QueryKind):
            raise ValueError("invalid query kind")
        if not _is_int(self.max_bytes) or not (1 <= self.max_bytes <= MAX_BUDGET_BYTES):
            raise ValueError("invalid max_bytes")
        if not _is_int(self.limit) or not (1 <= self.limit <= MAX_LIMIT):
            raise ValueError("invalid limit")
        if not _is_int(self.context) or not (0 <= self.context <= MAX_CONTEXT):
            raise ValueError("invalid context")
        if not isinstance(self.regex, bool) or not isinstance(self.raw, bool):
            raise ValueError("invalid boolean option")

        if self.kind is QueryKind.KEY_FIELDS:
            _validate_key(self.key)
            if not (1 <= len(self.fields) <= MAX_FIELDS):
                raise ValueError("key_fields requires 1..=32 fields")
            seen: set[str] = set()
            for field in self.fields:
                if not isinstance(field, str):
                    raise ValueError("invalid field name")
                encoded = field.encode("utf-8")
                if (
                    not (1 <= len(encoded) <= MAX_FIELD_BYTES)
                    or field.strip() != field
                    or any(ch.isspace() for ch in field)
                    or _has_control(field)
                    or field in seen
                ):
                    raise ValueError("invalid or duplicate field name")
                seen.add(field)
        elif self.kind is QueryKind.KEY_ONLY:
            _validate_key(self.key)
            if self.fields:
                raise ValueError("key_only does not accept fields")
        elif self.kind is QueryKind.EXACT_TEXT:
            if not isinstance(self.pattern, str) or not self.pattern or "\x00" in self.pattern:
                raise ValueError("exact_text requires non-empty pattern")
            if self.context != 0:
                raise ValueError("exact_text requires context == 0")
        elif self.kind is QueryKind.CONTEXT_WINDOW:
            if not isinstance(self.pattern, str) or not self.pattern or "\x00" in self.pattern:
                raise ValueError("context_window requires non-empty pattern")
            if self.context < 1:
                raise ValueError("context_window requires context >= 1")
        elif self.kind is QueryKind.ADDRESSED_SLICE:
            if (
                not _is_int(self.line_start)
                or not _is_int(self.line_end)
                or self.line_start < 1
                or self.line_end < self.line_start
            ):
                raise ValueError("addressed_slice requires 1 <= line_start <= line_end")
            if self.raw and self.line_end != self.line_start:
                raise ValueError("raw slice is limited to a single line under bounded lookup")

    @classmethod
    def key_fields(
        cls,
        key: str,
        fields: Sequence[str],
        *,
        context: int = DEFAULT_FACTS_CONTEXT,
        max_bytes: int = DEFAULT_MAX_BYTES,
        limit: int = DEFAULT_LIMIT,
    ) -> LookupSpec:
        return cls(
            kind=QueryKind.KEY_FIELDS,
            key=key,
            fields=tuple(fields),
            context=context,
            max_bytes=max_bytes,
            limit=limit,
        )

    @classmethod
    def key_only(
        cls,
        key: str,
        *,
        context: int = DEFAULT_FACTS_CONTEXT,
        max_bytes: int = DEFAULT_MAX_BYTES,
        limit: int = DEFAULT_LIMIT,
    ) -> LookupSpec:
        return cls(
            kind=QueryKind.KEY_ONLY,
            key=key,
            context=context,
            max_bytes=max_bytes,
            limit=limit,
        )

    @classmethod
    def exact_text(
        cls,
        pattern: str,
        *,
        regex: bool = False,
        max_bytes: int = DEFAULT_MAX_BYTES,
        limit: int = DEFAULT_LIMIT,
    ) -> LookupSpec:
        return cls(
            kind=QueryKind.EXACT_TEXT,
            pattern=pattern,
            regex=regex,
            context=0,
            max_bytes=max_bytes,
            limit=limit,
        )

    @classmethod
    def context_window(
        cls,
        pattern: str,
        *,
        context: int = 3,
        regex: bool = False,
        max_bytes: int = DEFAULT_MAX_BYTES,
        limit: int = DEFAULT_LIMIT,
    ) -> LookupSpec:
        return cls(
            kind=QueryKind.CONTEXT_WINDOW,
            pattern=pattern,
            regex=regex,
            context=context,
            max_bytes=max_bytes,
            limit=limit,
        )

    @classmethod
    def addressed_slice(
        cls,
        start: int,
        end: int,
        *,
        max_bytes: int = DEFAULT_MAX_BYTES,
        raw: bool = False,
    ) -> LookupSpec:
        return cls(
            kind=QueryKind.ADDRESSED_SLICE,
            line_start=start,
            line_end=end,
            max_bytes=max_bytes,
            raw=raw,
        )


@dataclass(frozen=True)
class LookupBudget:
    """Hard bounds enforced at the process pipe boundary."""

    max_calls: int = 4
    max_total_bytes: int = 32_768
    max_slice_span: int = 32
    allow_raw_single_line: bool = True

    def __post_init__(self) -> None:
        if not _is_int(self.max_calls) or not (1 <= self.max_calls <= 32):
            raise ValueError("max_calls must be in 1..=32")
        if not _is_int(self.max_total_bytes) or not (16 <= self.max_total_bytes <= 1_048_576):
            raise ValueError("max_total_bytes must be in 16..=1048576")
        if not _is_int(self.max_slice_span) or not (1 <= self.max_slice_span <= 256):
            raise ValueError("max_slice_span must be in 1..=256")
        if not isinstance(self.allow_raw_single_line, bool):
            raise ValueError("allow_raw_single_line must be bool")


@dataclass(frozen=True)
class PlannedCall:
    """One concrete Broxy CLI log call selected by the router."""

    role: str
    op: LookupOp
    args: tuple[str, ...]
    action_label: str
    raw_line_no: int | None = None
    target_field_lines: tuple[int, ...] = ()
    diagnostic_only: bool = False


@dataclass(frozen=True)
class ParsedNotices:
    """Structured notice metadata parsed from Broxy stderr without echoing private values."""

    kinds: tuple[NoticeKind, ...] = ()
    clipped_lines: tuple[int, ...] = ()
    long_value_lines: tuple[int, ...] = ()
    incomplete_block_lines: tuple[int, ...] = ()
    ambiguous_lines: tuple[int, ...] = ()
    next_from: int | None = None
    next_slice_range: tuple[int, int, bool] | None = None
    requested_through: int | None = None
    byte_limit_line: int | None = None


@dataclass(frozen=True)
class BoundFieldValue:
    """One field value bound to a verified source line from `log facts --field`."""

    field: str
    value: str
    line_no: int
    anchor_line: int
    truncated: bool = False


@dataclass(frozen=True)
class AttemptRecord:
    """Measured cost and outcome of a single CLI read (including failed reads)."""

    index: int
    role: str
    op: LookupOp
    exit_code: int
    error: CliErrorKind
    stdout_bytes: int
    stderr_bytes: int
    total_bytes: int
    notices: tuple[NoticeKind, ...]


@dataclass(frozen=True)
class LookupResult:
    """Complete result, line-merged output, bound fields, and full read-cost accounting."""

    status: LookupStatus
    query_kind: QueryKind
    strategy: str
    attempts: tuple[AttemptRecord, ...]
    merged_lines: tuple[tuple[int, bytes], ...]
    diagnostic_lines: tuple[tuple[int, bytes], ...]
    bound_fields: tuple[BoundFieldValue, ...]
    notices: tuple[NoticeKind, ...]
    error: CliErrorKind = CliErrorKind.NONE

    @property
    def calls(self) -> int:
        return len(self.attempts)

    @property
    def failed_calls(self) -> int:
        return sum(
            1
            for item in self.attempts
            if item.exit_code != 0
            or item.error is not CliErrorKind.NONE
            or bool(
                set(item.notices)
                & (
                    UNRESOLVED_FACT_NOTICES
                    | SOURCE_INCOMPLETE_NOTICES
                    | {NoticeKind.NO_MATCHES, NoticeKind.BYTE_LIMIT, NoticeKind.MATCH_LIMIT}
                )
            )
        )

    @property
    def first_pass(self) -> bool:
        return (
            len(self.attempts) == 1
            and self.status in (LookupStatus.FOUND, LookupStatus.NOT_FOUND)
            and self.failed_calls == 0
        )

    @property
    def first_bytes(self) -> int:
        return self.attempts[0].total_bytes if self.attempts else 0

    @property
    def total_bytes(self) -> int:
        return sum(item.total_bytes for item in self.attempts)

    @property
    def combined_stdout(self) -> bytes:
        return b"".join(f"{line_no}: ".encode("ascii") + body + b"\n" for line_no, body in self.merged_lines)

    def bound_map(self) -> dict[str, tuple[BoundFieldValue, ...]]:
        grouped: dict[str, list[BoundFieldValue]] = {}
        for item in self.bound_fields:
            grouped.setdefault(item.field, []).append(item)
        return {k: tuple(v) for k, v in grouped.items()}

    def to_summary_dict(self) -> dict[str, object]:
        """Privacy-safe summary containing only closed enums and integer counts."""
        return {
            "status": self.status.value,
            "error": self.error.value,
            "query_kind": self.query_kind.value,
            "strategy": self.strategy,
            "calls": self.calls,
            "failed_calls": self.failed_calls,
            "first_pass": self.first_pass,
            "first_bytes": self.first_bytes,
            "total_bytes": self.total_bytes,
            "matched_lines": len(self.merged_lines),
            "diagnostic_lines": len(self.diagnostic_lines),
            "bound_field_count": len({item.field for item in self.bound_fields}),
            "notices": [n.value for n in self.notices],
            "attempts": [
                {
                    "index": item.index,
                    "role": item.role,
                    "op": item.op.value,
                    "exit_code": item.exit_code,
                    "error": item.error.value,
                    "stdout_bytes": item.stdout_bytes,
                    "stderr_bytes": item.stderr_bytes,
                    "total_bytes": item.total_bytes,
                    "notices": [n.value for n in item.notices],
                }
                for item in self.attempts
            ],
        }


def _parse_int_list(raw: str) -> tuple[int, ...]:
    return tuple(int(tok.strip()) for tok in raw.split(",") if tok.strip().isdigit())


def parse_notices(stderr: bytes) -> ParsedNotices:
    """Parse Broxy stderr notices into closed categories and exact line pointers."""
    if not stderr.strip():
        return ParsedNotices()
    text = stderr.decode("utf-8", errors="replace")
    kinds: list[NoticeKind] = []
    clipped: list[int] = []
    long_vals: list[int] = []
    incomplete_blocks: list[int] = []
    ambiguous: list[int] = []
    next_from: int | None = None
    next_slice: tuple[int, int, bool] | None = None
    requested_through: int | None = None
    byte_limit_line: int | None = None

    def add(kind: NoticeKind) -> None:
        if kind not in kinds:
            kinds.append(kind)

    for raw_line in text.splitlines():
        body = raw_line.strip()
        if body.startswith("broxy: "):
            body = body[len("broxy: "):]
        for seg in body.split(" | "):
            seg = seg.strip()
            if not seg:
                continue
            if seg == "no matches":
                add(NoticeKind.NO_MATCHES)
            if seg.startswith("missing fields:"):
                add(NoticeKind.MISSING_FIELDS)
            if seg.startswith("partial log:"):
                add(NoticeKind.PARTIAL_LOG)
            if seg.startswith("capture incomplete:"):
                add(NoticeKind.CAPTURE_INCOMPLETE)
            if seg.startswith("gap adjacent to line"):
                add(NoticeKind.GAP_ADJACENT)
            if seg.startswith("partial scan:"):
                add(NoticeKind.PARTIAL_SCAN)
            if m := _RE_CLIPPED.search(seg):
                add(NoticeKind.CLIPPED_LINE)
                clipped.extend(_parse_int_list(m.group(1)))
            if m := _RE_LONG_VALUE.search(seg):
                add(NoticeKind.LONG_VALUE)
                long_vals.extend(_parse_int_list(m.group(1)))
            if m := _RE_INCOMPLETE_BLOCK.search(seg):
                add(NoticeKind.INCOMPLETE_BLOCK)
                incomplete_blocks.extend(_parse_int_list(m.group(1)))
            if m := _RE_AMBIGUOUS.search(seg):
                add(NoticeKind.AMBIGUOUS)
                ambiguous.extend(_parse_int_list(m.group(1)))
            if _RE_DUPLICATE.search(seg):
                add(NoticeKind.DUPLICATE)
            if "match limit" in seg or "more matches" in seg:
                add(NoticeKind.MATCH_LIMIT)
            if "byte limit" in seg:
                add(NoticeKind.BYTE_LIMIT)
                if bm := _RE_BYTE_LIMIT.search(seg):
                    byte_limit_line = int(bm.group(1))
                if sm := _RE_NEXT_SLICE.search(seg):
                    is_raw = sm.group(1) == "--raw"
                    next_slice = (int(sm.group(2)), int(sm.group(3)), is_raw)
                if rm := _RE_REQUESTED_THROUGH.search(seg):
                    requested_through = int(rm.group(1) or rm.group(2))
            if fm := _RE_FROM.search(seg):
                candidate = int(fm.group(1))
                next_from = candidate if next_from is None else min(next_from, candidate)

    return ParsedNotices(
        kinds=tuple(kinds),
        clipped_lines=tuple(dict.fromkeys(clipped)),
        long_value_lines=tuple(dict.fromkeys(long_vals)),
        incomplete_block_lines=tuple(dict.fromkeys(incomplete_blocks)),
        ambiguous_lines=tuple(dict.fromkeys(ambiguous)),
        next_from=next_from,
        next_slice_range=next_slice,
        requested_through=requested_through,
        byte_limit_line=byte_limit_line,
    )


def _socket_flags(socket: str | None) -> tuple[str, ...]:
    return ("--socket", socket) if socket else ()


def _grep_pattern(pattern: str, *, regex: bool) -> str:
    return pattern if regex else re.escape(pattern)


def _cap_bytes(spec_max: int, remaining: int) -> int:
    return max(1, min(spec_max, remaining, MAX_BUDGET_BYTES))


def choose_initial_call(
    ref: str,
    spec: LookupSpec,
    *,
    socket: str | None = None,
    budget: LookupBudget | None = None,
) -> PlannedCall:
    """Deterministically choose the primary Broxy log command for a validated LookupSpec."""
    cap = _cap_bytes(spec.max_bytes, budget.max_total_bytes) if budget else spec.max_bytes
    sock = _socket_flags(socket)
    if spec.kind is QueryKind.KEY_FIELDS:
        assert spec.key is not None
        field_flags: list[str] = []
        for field in spec.fields:
            field_flags.extend(("--field", field))
        return PlannedCall(
            role="primary",
            op=LookupOp.FACTS_PROJECTED,
            args=(
                "log", "facts", *sock, *field_flags,
                "-C", str(spec.context), "--max-bytes", str(cap), "--limit", str(spec.limit),
                "--", ref, spec.key,
            ),
            action_label="check",
        )
    if spec.kind is QueryKind.KEY_ONLY:
        assert spec.key is not None
        return PlannedCall(
            role="primary",
            op=LookupOp.FACTS_KEY_ONLY,
            args=(
                "log", "facts", *sock,
                "-C", str(spec.context), "--max-bytes", str(cap), "--limit", str(spec.limit),
                "--", ref, spec.key,
            ),
            action_label="check",
        )
    if spec.kind in (QueryKind.EXACT_TEXT, QueryKind.CONTEXT_WINDOW):
        assert spec.pattern is not None
        return PlannedCall(
            role="primary",
            op=LookupOp.GREP_VIEW,
            args=(
                "log", "grep", *sock,
                "-C", str(spec.context), "--max-bytes", str(cap), "--limit", str(spec.limit),
                "--", ref, _grep_pattern(spec.pattern, regex=spec.regex),
            ),
            action_label="check",
        )
    assert spec.line_start is not None and spec.line_end is not None
    range_arg = f"{spec.line_start}..{spec.line_end}"
    if spec.raw:
        return PlannedCall(
            role="primary",
            op=LookupOp.SLICE_RAW,
            args=("log", "slice", *sock, "--raw", "--", ref, range_arg),
            action_label="check",
            raw_line_no=spec.line_start,
        )
    return PlannedCall(
        role="primary",
        op=LookupOp.SLICE_BUDGET,
        args=("log", "slice", *sock, "--max-bytes", str(cap), "--", ref, range_arg),
        action_label="check",
    )


def _merge_numbered_output(
    stdout: bytes,
    target: dict[int, bytes],
    *,
    raw_line_no: int | None = None,
) -> None:
    """Merge Broxy output into a line-indexed map, deduplicating overlapping windows."""
    if not stdout:
        return
    if raw_line_no is not None:
        lines = stdout.splitlines()
        if lines:
            target[raw_line_no] = lines[0]
        return
    for raw_row in stdout.splitlines():
        m = _RE_NUMBERED_LINE.match(raw_row)
        if m:
            start = int(m.group(1))
            end = int(m.group(2)) if m.group(2) else start
            body = m.group(3)
            for ln in range(start, end + 1):
                target.setdefault(ln, body)


def _parse_projected_head(raw_line: str) -> tuple[int, str] | None:
    """Parse `N: [anchor] tail` with balanced bracket scanning so `[tag]` in anchors works."""
    num_str, sep, rest = raw_line.partition(": [")
    if not sep or not num_str.isdigit():
        return None
    depth = 1
    for idx, ch in enumerate(rest):
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth == 0:
                return int(num_str), rest[idx + 1 :].strip()
    return None


def _unquote_projected_value(raw_val: str) -> tuple[str, bool]:
    """Decode `display_value` quoting and detect truncation ellipsis (`…`)."""
    truncated = raw_val.endswith("…")
    core = raw_val[:-1] if truncated else raw_val
    if len(core) >= 2 and core[0] == '"' and core[-1] == '"':
        try:
            decoded = json.loads(core)
            if isinstance(decoded, str):
                core = decoded
        except json.JSONDecodeError:
            core = core[1:-1]
    return (core + "…" if truncated else core), truncated


def _parse_projected_facts(
    stdout: bytes,
    fields: tuple[str, ...],
) -> list[BoundFieldValue]:
    """Parse exact `N: [anchor] field=value (@M)` bindings from `log facts --field` stdout."""
    if not stdout or not fields:
        return []
    wanted = set(fields)
    out: list[BoundFieldValue] = []
    for raw_line in stdout.decode("utf-8", errors="replace").splitlines():
        parsed_head = _parse_projected_head(raw_line)
        if parsed_head is None:
            continue
        anchor_line, tail = parsed_head
        if not tail or tail.startswith("(no requested fields)"):
            continue
        tokens = _split_projected_tokens(tail)
        idx = 0
        while idx < len(tokens):
            tok = tokens[idx]
            if tok in ("[clipped]", "[incomplete", "block]"):
                idx += 1
                continue
            name, sep, raw_val = tok.partition("=")
            if not sep or name not in wanted:
                idx += 1
                continue
            line_no = anchor_line
            if idx + 1 < len(tokens) and tokens[idx + 1].startswith("(@") and tokens[idx + 1].endswith(")"):
                num_str = tokens[idx + 1][2:-1]
                if num_str.isdigit():
                    line_no = int(num_str)
                    idx += 1
            val, truncated = _unquote_projected_value(raw_val)
            out.append(BoundFieldValue(name, val, line_no, anchor_line, truncated))
            idx += 1
    return out


def _split_projected_tokens(tail: str) -> list[str]:
    """Split projected `field=value` tokens while respecting quoted strings."""
    tokens: list[str] = []
    buf: list[str] = []
    in_quotes = False
    escaped = False
    for ch in tail:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if in_quotes:
            buf.append(ch)
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_quotes = False
            continue
        if ch == '"':
            in_quotes = True
            buf.append(ch)
        elif ch.isspace():
            if buf:
                tokens.append("".join(buf))
                buf.clear()
        else:
            buf.append(ch)
    if buf:
        tokens.append("".join(buf))
    return tokens


def _extract_raw_line_field(raw_line: bytes, field: str) -> str | None:
    """Extract an exact `field=value` or JSON field from one owner-verified intact raw line."""
    text = raw_line.decode("utf-8", errors="replace").strip()
    if not text or "[line clipped]" in text:
        return None
    if text.startswith("{") and text.endswith("}"):
        try:
            obj = json.loads(text)
        except json.JSONDecodeError:
            obj = None
        if isinstance(obj, dict):
            cur: object = obj
            for part in field.split("."):
                if isinstance(cur, dict) and part in cur:
                    cur = cur[part]
                else:
                    cur = None
                    break
            if cur is not None and not isinstance(cur, (dict, list)):
                return str(cur)
    # Match exact token boundary for `field=value` or `field: value`.
    pat = re.compile(
        rf"(?:^|[\s,;(\[])({re.escape(field)})(?:\s*=\s*|\s*:\s*)(?:\"((?:\\.|[^\"\\])*)\"|'([^']*)'|([^\s,;)\]]+))"
    )
    matches = list(pat.finditer(text))
    if len(matches) != 1:
        return None
    m = matches[0]
    if m.group(2) is not None:
        try:
            decoded = json.loads('"' + m.group(2) + '"')
            if isinstance(decoded, str):
                return decoded
        except json.JSONDecodeError:
            return m.group(2)
    return m.group(3) if m.group(3) is not None else m.group(4)


def _slice_call(
    ref: str,
    start: int,
    end: int,
    *,
    role: str,
    raw: bool,
    cap: int,
    socket: str | None,
    diagnostic_only: bool = False,
) -> PlannedCall:
    sock = _socket_flags(socket)
    if raw:
        return PlannedCall(
            role=role,
            op=LookupOp.SLICE_RAW,
            args=("log", "slice", *sock, "--raw", "--", ref, f"{start}..{end}"),
            action_label="read:missing_detail",
            raw_line_no=start if start == end else None,
            diagnostic_only=diagnostic_only,
        )
    return PlannedCall(
        role=role,
        op=LookupOp.SLICE_BUDGET,
        args=("log", "slice", *sock, "--max-bytes", str(cap), "--", ref, f"{start}..{end}"),
        action_label="read:missing_detail",
        diagnostic_only=diagnostic_only,
    )


def _enqueue_followups(
    queue: deque[PlannedCall],
    ref: str,
    spec: LookupSpec,
    plan: PlannedCall,
    parsed: ParsedNotices,
    cap: int,
    budget: LookupBudget,
    socket: str | None,
    seen_ranges: set[tuple[int, int, bool]],
    seen_froms: set[int],
    expanded_context: set[int],
    tried_grep_fallback: list[bool],
) -> tuple[int, bool]:
    """Enqueue ALL newly discovered continuations and bounded follow-ups.

    Returns `(added_count, skipped_required)` where `skipped_required` is True when a
    required continuation had to be skipped due to budget/raw constraints.
    """
    sock = _socket_flags(socket)
    added = 0
    skipped = False

    def push(call: PlannedCall) -> None:
        nonlocal added
        queue.append(call)
        added += 1

    def add_slice(a: int, b: int, *, role: str, raw: bool, diagnostic_only: bool = False) -> None:
        nonlocal skipped
        if raw and (a != b or not budget.allow_raw_single_line):
            skipped = True
            return
        if not raw and spec.kind is not QueryKind.ADDRESSED_SLICE:
            capped_b = min(b, a + budget.max_slice_span - 1)
            if capped_b < b:
                skipped = True
            b = capped_b
        key = (a, b, raw)
        if key not in seen_ranges:
            seen_ranges.add(key)
            push(
                _slice_call(
                    ref, a, b, role=role, raw=raw, cap=cap, socket=socket,
                    diagnostic_only=diagnostic_only,
                )
            )

    if spec.kind is QueryKind.KEY_FIELDS:
        assert spec.key is not None
        field_flags: list[str] = []
        for field in spec.fields:
            field_flags.extend(("--field", field))

        # 1. Single-line bounded recovery for truncated long values.
        for line in parsed.long_value_lines:
            add_slice(line, line, role="targeted_slice", raw=True)

        # 2. Tall multiline block cut off by `-C < 32`: expand context to `-C 32` once.
        if parsed.incomplete_block_lines and spec.context < MAX_CONTEXT and 0 not in expanded_context:
            expanded_context.add(0)
            push(
                PlannedCall(
                    role="expand_context",
                    op=LookupOp.FACTS_PROJECTED,
                    args=(
                        "log", "facts", *sock, *field_flags,
                        "-C", str(MAX_CONTEXT),
                        "--max-bytes", str(cap), "--limit", str(spec.limit),
                        "--", ref, spec.key,
                    ),
                    action_label="read:missing_detail",
                )
            )

        # 3. Conflicting field values -> bounded diagnostic slice only (never promotes to `found`).
        if NoticeKind.AMBIGUOUS in parsed.kinds and parsed.ambiguous_lines:
            lo, hi = min(parsed.ambiguous_lines), max(parsed.ambiguous_lines)
            if hi - lo + 1 <= budget.max_slice_span:
                add_slice(lo, hi, role="disambiguate_slice", raw=False, diagnostic_only=True)

        # 4. Paging continuation `--from M` (never dropped even if slice hints also exist!).
        if parsed.next_from is not None and parsed.next_from not in seen_froms:
            seen_froms.add(parsed.next_from)
            push(
                PlannedCall(
                    role="paging",
                    op=LookupOp.FACTS_PROJECTED,
                    args=(
                        "log", "facts", *sock, *field_flags,
                        "--from", str(parsed.next_from), "-C", str(spec.context),
                        "--max-bytes", str(cap), "--limit", str(spec.limit),
                        "--", ref, spec.key,
                    ),
                    action_label="read:missing_detail",
                )
            )

        # 5. Missing fields or no matches (when not already expanding a tall block or paging) ->
        #    one bounded diagnostic grep (never confirms missing fields).
        if (
            plan.role == "primary"
            and not parsed.incomplete_block_lines
            and parsed.next_from is None
            and (NoticeKind.NO_MATCHES in parsed.kinds or NoticeKind.MISSING_FIELDS in parsed.kinds)
            and not tried_grep_fallback[0]
        ):
            tried_grep_fallback[0] = True
            push(
                PlannedCall(
                    role="grep_fallback",
                    op=LookupOp.GREP_VIEW,
                    args=(
                        "log", "grep", *sock, "-C", "0",
                        "--max-bytes", str(cap), "--limit", str(spec.limit),
                        "--", ref, re.escape(spec.key),
                    ),
                    action_label="read:missing_detail",
                    diagnostic_only=True,
                )
            )
        if NoticeKind.BYTE_LIMIT in parsed.kinds and added == 0:
            skipped = True
        return added, skipped

    # Generic queue for KEY_ONLY, EXACT_TEXT, CONTEXT_WINDOW, ADDRESSED_SLICE:
    # Enqueue ALL continuations (`next_slice_range`, remaining `requested_through`, AND `next_from`).
    if parsed.next_slice_range is not None:
        a, b, is_raw = parsed.next_slice_range
        role = "paging" if spec.kind is QueryKind.ADDRESSED_SLICE else "targeted_slice"
        add_slice(a, b, role=role, raw=is_raw)
        if is_raw and parsed.requested_through is not None and b < parsed.requested_through:
            add_slice(b + 1, parsed.requested_through, role="paging", raw=False)

    if parsed.next_from is not None and parsed.next_from not in seen_froms:
        seen_froms.add(parsed.next_from)
        if spec.kind is QueryKind.KEY_ONLY:
            assert spec.key is not None
            push(
                PlannedCall(
                    role="paging",
                    op=LookupOp.FACTS_KEY_ONLY,
                    args=(
                        "log", "facts", *sock,
                        "--from", str(parsed.next_from), "-C", str(spec.context),
                        "--max-bytes", str(cap), "--limit", str(spec.limit),
                        "--", ref, spec.key,
                    ),
                    action_label="read:missing_detail",
                )
            )
        elif spec.kind in (QueryKind.EXACT_TEXT, QueryKind.CONTEXT_WINDOW):
            assert spec.pattern is not None
            push(
                PlannedCall(
                    role="paging",
                    op=LookupOp.GREP_VIEW,
                    args=(
                        "log", "grep", *sock,
                        "--from", str(parsed.next_from), "-C", str(spec.context),
                        "--max-bytes", str(cap), "--limit", str(spec.limit),
                        "--", ref, _grep_pattern(spec.pattern, regex=spec.regex),
                    ),
                    action_label="read:missing_detail",
                )
            )
    if (NoticeKind.BYTE_LIMIT in parsed.kinds or NoticeKind.MATCH_LIMIT in parsed.kinds) and added == 0:
        skipped = True
    return added, skipped


def _rewrite_call_budget(plan: PlannedCall, spec_max: int, remaining: int) -> PlannedCall:
    """Tighten `--max-bytes` on a queued call to match currently remaining byte budget."""
    cap = _cap_bytes(spec_max, remaining)
    args = list(plan.args)
    if "--max-bytes" in args:
        idx = args.index("--max-bytes")
        if idx + 1 < len(args):
            args[idx + 1] = str(cap)
    return PlannedCall(
        role=plan.role,
        op=plan.op,
        args=tuple(args),
        action_label=plan.action_label,
        raw_line_no=plan.raw_line_no,
        target_field_lines=plan.target_field_lines,
        diagnostic_only=plan.diagnostic_only,
    )


def execute_lookup(
    runner: Runner,
    ref: str,
    spec: LookupSpec,
    *,
    budget: LookupBudget | None = None,
    socket: str | None = None,
    emit_action_env: bool = False,
) -> LookupResult:
    """Execute one strategy-routed lookup under strict call/byte budgets without any oracle."""
    active_budget = budget or LookupBudget()
    initial = choose_initial_call(ref, spec, socket=socket, budget=active_budget)
    strategy = initial.op.value
    queue: deque[PlannedCall] = deque([initial])

    attempts: list[AttemptRecord] = []
    merged: dict[int, bytes] = {}
    diagnostic: dict[int, bytes] = {}
    bound: dict[tuple[str, int], BoundFieldValue] = {}
    all_notices: list[NoticeKind] = []
    unresolved_incomplete_blocks: set[int] = set()
    unresolved_long_lines: set[int] = set()
    primary_partial_scan = False
    skipped_followup = False
    seen_ranges: set[tuple[int, int, bool]] = set()
    seen_froms: set[int] = set()
    expanded_context: set[int] = set()
    tried_grep_fallback = [False]
    spent = 0

    def add_notices(kinds: tuple[NoticeKind, ...]) -> None:
        for k in kinds:
            if k not in all_notices:
                all_notices.append(k)

    def make_result(status: LookupStatus, error: CliErrorKind = CliErrorKind.NONE) -> LookupResult:
        return LookupResult(
            status=status,
            query_kind=spec.kind,
            strategy=strategy,
            attempts=tuple(attempts),
            merged_lines=tuple(sorted(merged.items())),
            diagnostic_lines=tuple(sorted(diagnostic.items())),
            bound_fields=tuple(sorted(bound.values(), key=lambda b: (b.line_no, b.field))),
            notices=tuple(all_notices),
            error=error,
        )

    while queue:
        if len(attempts) >= active_budget.max_calls or spent >= active_budget.max_total_bytes:
            return make_result(LookupStatus.BUDGET_EXHAUSTED)

        remaining = active_budget.max_total_bytes - spent
        plan = _rewrite_call_budget(queue.popleft(), spec.max_bytes, remaining)
        env = {"BROXY_EFFICIENCY_ACTION": plan.action_label} if emit_action_env else None
        out = runner(plan.args, env, remaining)
        parsed = parse_notices(out.stderr)
        total = len(out.stdout) + len(out.stderr)
        spent += total

        err = out.error
        if err is CliErrorKind.NONE and out.returncode != 0:
            err = CliErrorKind.NONZERO_EXIT
        if spent > active_budget.max_total_bytes and err is CliErrorKind.NONE:
            err = CliErrorKind.BUDGET_EXCEEDED

        attempts.append(
            AttemptRecord(
                index=len(attempts) + 1,
                role=plan.role,
                op=plan.op,
                exit_code=out.returncode,
                error=err,
                stdout_bytes=len(out.stdout),
                stderr_bytes=len(out.stderr),
                total_bytes=total,
                notices=parsed.kinds,
            )
        )
        add_notices(parsed.kinds)
        if plan.role == "primary" and NoticeKind.PARTIAL_SCAN in parsed.kinds:
            primary_partial_scan = True

        # Hard budget check ALWAYS precedes any result acceptance!
        if err is CliErrorKind.BUDGET_EXCEEDED or spent > active_budget.max_total_bytes:
            return make_result(LookupStatus.BUDGET_EXHAUSTED, CliErrorKind.BUDGET_EXCEEDED)
        if err is not CliErrorKind.NONE:
            return make_result(LookupStatus.CLI_ERROR, err)

        if plan.diagnostic_only:
            _merge_numbered_output(out.stdout, diagnostic, raw_line_no=plan.raw_line_no)
        elif plan.op is LookupOp.FACTS_PROJECTED:
            _merge_numbered_output(out.stdout, merged)
            for item in _parse_projected_facts(out.stdout, spec.fields):
                bound[(item.field, item.line_no)] = item
            for line in parsed.long_value_lines:
                unresolved_long_lines.add(line)
            if plan.role == "expand_context":
                if not parsed.incomplete_block_lines:
                    unresolved_incomplete_blocks.clear()
                else:
                    unresolved_incomplete_blocks.update(parsed.incomplete_block_lines)
            else:
                unresolved_incomplete_blocks.update(parsed.incomplete_block_lines)
        elif plan.op is LookupOp.SLICE_RAW and plan.raw_line_no is not None and spec.kind is QueryKind.KEY_FIELDS:
            _merge_numbered_output(out.stdout, merged, raw_line_no=plan.raw_line_no)
            raw_line = merged.get(plan.raw_line_no, b"")
            recovered_any = False
            for (field_name, line_no), existing in list(bound.items()):
                if line_no == plan.raw_line_no and existing.truncated:
                    full_val = _extract_raw_line_field(raw_line, field_name)
                    if full_val is not None:
                        bound[(field_name, line_no)] = BoundFieldValue(
                            field_name, full_val, line_no, existing.anchor_line, truncated=False
                        )
                        recovered_any = True
            still_truncated = any(
                ln == plan.raw_line_no and item.truncated
                for (_, ln), item in bound.items()
            )
            if recovered_any and not still_truncated:
                unresolved_long_lines.discard(plan.raw_line_no)
        else:
            _merge_numbered_output(out.stdout, merged, raw_line_no=plan.raw_line_no)

        next_rem = active_budget.max_total_bytes - spent
        if next_rem > 0 and len(attempts) < active_budget.max_calls:
            _, skipped = _enqueue_followups(
                queue,
                ref,
                spec,
                plan,
                parsed,
                _cap_bytes(spec.max_bytes, next_rem),
                active_budget,
                socket,
                seen_ranges,
                seen_froms,
                expanded_context,
                tried_grep_fallback,
            )
            skipped_followup |= skipped
        else:
            pending_probe: deque[PlannedCall] = deque()
            _, probe_skipped = _enqueue_followups(
                pending_probe,
                ref,
                spec,
                plan,
                parsed,
                1,
                active_budget,
                socket,
                set(seen_ranges),
                set(seen_froms),
                set(expanded_context),
                list(tried_grep_fallback),
            )
            if pending_probe or queue or probe_skipped:
                return make_result(LookupStatus.BUDGET_EXHAUSTED)

    return make_result(
        _classify_terminal_status(
            spec=spec,
            merged=merged,
            diagnostic=diagnostic,
            bound=bound,
            notices=tuple(all_notices),
            primary_partial_scan=primary_partial_scan,
            skipped_followup=skipped_followup,
            unresolved_long_lines=unresolved_long_lines,
            unresolved_incomplete_blocks=unresolved_incomplete_blocks,
        )
    )


def _classify_terminal_status(
    *,
    spec: LookupSpec,
    merged: dict[int, bytes],
    diagnostic: dict[int, bytes],
    bound: dict[tuple[str, int], BoundFieldValue],
    notices: tuple[NoticeKind, ...],
    primary_partial_scan: bool,
    skipped_followup: bool,
    unresolved_long_lines: set[int],
    unresolved_incomplete_blocks: set[int],
) -> LookupStatus:
    notice_set = set(notices)
    # Any incomplete capture / partial log / gap / skipped continuation prevents `found`/`not_found`.
    if (
        (notice_set & SOURCE_INCOMPLETE_NOTICES)
        or primary_partial_scan
        or skipped_followup
        or NoticeKind.CLIPPED_LINE in notice_set
    ):
        return LookupStatus.INCONCLUSIVE

    if spec.kind is QueryKind.KEY_FIELDS:
        if NoticeKind.AMBIGUOUS in notice_set or unresolved_long_lines or unresolved_incomplete_blocks:
            return LookupStatus.INCONCLUSIVE
        by_field: dict[str, set[str]] = {}
        for item in bound.values():
            if item.truncated:
                return LookupStatus.INCONCLUSIVE
            by_field.setdefault(item.field, set()).add(item.value)
        if any(len(vals) > 1 for vals in by_field.values()):
            return LookupStatus.INCONCLUSIVE
        if all(field in by_field for field in spec.fields):
            return LookupStatus.FOUND
        if not merged and not diagnostic and not by_field:
            return LookupStatus.NOT_FOUND
        return LookupStatus.INCONCLUSIVE

    if merged:
        return LookupStatus.FOUND
    return LookupStatus.NOT_FOUND


def subprocess_runner(
    cli: Path,
    *,
    cwd: Path | None = None,
    base_env: Mapping[str, str] | None = None,
    timeout: float = 15.0,
) -> Runner:
    """Create a hard-bounded subprocess Runner that never leaks argv or overflows byte budgets."""
    if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or not (0 < timeout <= 3600):
        raise ValueError("invalid timeout")
    resolved = str(cli.resolve(strict=True))

    def _run(
        args: Sequence[str],
        extra_env: Mapping[str, str] | None,
        max_total_bytes: int,
    ) -> CliOutput:
        env = dict(base_env) if base_env is not None else dict(os.environ)
        if extra_env:
            env.update(extra_env)
        try:
            proc = subprocess.Popen(
                [resolved, *args],
                cwd=cwd,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        except OSError:
            return CliOutput(127, b"", b"", CliErrorKind.SPAWN_ERROR)

        assert proc.stdout is not None and proc.stderr is not None
        out_buf = bytearray()
        err_buf = bytearray()
        sel = selectors.DefaultSelector()
        sel.register(proc.stdout, selectors.EVENT_READ, out_buf)
        sel.register(proc.stderr, selectors.EVENT_READ, err_buf)
        deadline = time.monotonic() + timeout
        error = CliErrorKind.NONE

        try:
            while sel.get_map():
                rem_time = deadline - time.monotonic()
                if rem_time <= 0:
                    error = CliErrorKind.TIMEOUT
                    proc.kill()
                    break
                events = sel.select(timeout=min(0.1, rem_time))
                for key, _ in events:
                    fd = key.fileobj.fileno()
                    allowed = max_total_bytes - (len(out_buf) + len(err_buf)) + 1
                    chunk = os.read(fd, max(1, min(4096, allowed)))
                    if not chunk:
                        sel.unregister(key.fileobj)
                        continue
                    key.data.extend(chunk)
                    if len(out_buf) + len(err_buf) > max_total_bytes:
                        error = CliErrorKind.BUDGET_EXCEEDED
                        proc.kill()
                        break
                if error is not CliErrorKind.NONE:
                    break
        finally:
            sel.close()
            proc.stdout.close()
            proc.stderr.close()
            try:
                rc = proc.wait(timeout=max(0.5, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                error = CliErrorKind.TIMEOUT
                rc = 124

        if error is CliErrorKind.TIMEOUT:
            return CliOutput(124, b"", b"", CliErrorKind.TIMEOUT)
        if error is CliErrorKind.BUDGET_EXCEEDED:
            return CliOutput(rc, bytes(out_buf), bytes(err_buf), CliErrorKind.BUDGET_EXCEEDED)
        return CliOutput(rc, bytes(out_buf), bytes(err_buf), CliErrorKind.NONE)

    return _run


def _parse_range(text: str) -> tuple[int, int]:
    left, sep, right = text.partition("..")
    if not sep or not left.isdigit() or not right.isdigit():
        raise ValueError("expected START..END")
    return int(left), int(right)


class _LookupParser(argparse.ArgumentParser):
    def error(self, message: str):
        # argparse normally includes the offending value in stderr.
        raise ValueError("invalid_request")


def main(argv: Sequence[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    parser = _LookupParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--cli", type=Path, required=True, help="path to broxy CLI")
    parser.add_argument("--ref", required=True, help="retained log reference")
    parser.add_argument("--socket", default=None, help="optional daemon socket path")
    parser.add_argument("--max-calls", type=int, default=4)
    parser.add_argument("--max-total-bytes", type=int, default=32_768)
    parser.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES)
    parser.add_argument("--limit", type=int, default=DEFAULT_LIMIT)
    parser.add_argument("--timeout", type=float, default=15.0)
    parser.add_argument("--json", action="store_true", help="print summary metadata as JSON")
    sub = parser.add_subparsers(dest="mode", required=True)

    p_facts = sub.add_parser("facts", help="known key + structured fields -> log facts --field")
    p_facts.add_argument("--key", required=True)
    p_facts.add_argument("--field", action="append", required=True)
    p_facts.add_argument("-C", "--context", type=int, default=DEFAULT_FACTS_CONTEXT)

    p_grep = sub.add_parser("grep", help="exact text or regex -> log grep -C 0")
    p_grep.add_argument("--pattern", required=True)
    p_grep.add_argument("--regex", action="store_true")

    p_ctx = sub.add_parser("context", help="anchor + surrounding context -> log grep -C N")
    p_ctx.add_argument("--pattern", required=True)
    p_ctx.add_argument("-C", "--context", type=int, default=3)
    p_ctx.add_argument("--regex", action="store_true")

    p_slice = sub.add_parser("slice", help="known line range -> log slice")
    p_slice.add_argument("--range", required=True, dest="line_range")
    p_slice.add_argument("--raw", action="store_true")

    try:
        args = parser.parse_args(argv)
        if args.mode == "facts":
            spec = LookupSpec.key_fields(
                args.key, args.field, context=args.context, max_bytes=args.max_bytes, limit=args.limit
            )
        elif args.mode == "grep":
            spec = LookupSpec.exact_text(
                args.pattern, regex=args.regex, max_bytes=args.max_bytes, limit=args.limit
            )
        elif args.mode == "context":
            spec = LookupSpec.context_window(
                args.pattern, context=args.context, regex=args.regex,
                max_bytes=args.max_bytes, limit=args.limit,
            )
        else:
            start, end = _parse_range(args.line_range)
            spec = LookupSpec.addressed_slice(start, end, max_bytes=args.max_bytes, raw=args.raw)
        budget = LookupBudget(max_calls=args.max_calls, max_total_bytes=args.max_total_bytes)
        runner = subprocess_runner(args.cli, timeout=args.timeout)
        result = execute_lookup(runner, args.ref, spec, budget=budget, socket=args.socket)
    except (ValueError, OSError, OverflowError) as error:
        code = CliErrorKind.SPAWN_ERROR if isinstance(error, OSError) else CliErrorKind.INVALID_REQUEST
        if "--json" in argv:
            print(json.dumps({"status": LookupStatus.CLI_ERROR.value, "error": code.value}, sort_keys=True))
        else:
            os.write(2, b"broxy-lookup: invalid arguments or unavailable cli\n")
        return 2

    if args.json:
        print(json.dumps(result.to_summary_dict(), sort_keys=True))
    else:
        os.write(1, result.combined_stdout)
        if result.notices or result.status is not LookupStatus.FOUND:
            note = f"broxy-lookup: status={result.status.value}"
            if result.notices:
                note += " notices=" + ",".join(n.value for n in result.notices)
            os.write(2, (note + "\n").encode("ascii"))

    if result.status is LookupStatus.FOUND:
        return 0
    if result.status is LookupStatus.NOT_FOUND:
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
