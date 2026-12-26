"""Deterministic Broxy log lookup strategy router with bounded, notice-driven fallback.

Selects the lowest-cost Broxy CLI log operation from a closed query specification:
  - known key + structured fields -> `log facts --field ...`
  - exact literal or regex text   -> `log grep -C 0 --max-bytes ...`
  - surrounding context window    -> `log grep -C N --max-bytes ...`
  - known line range / section    -> `log slice --max-bytes ...` (or `--raw` for 1 line)

All fallback reads are driven strictly by actual Broxy stdout/stderr notices and capped by
`LookupBudget(max_calls, max_total_bytes)`. Never uses hidden line numbers and never echoes
keys, patterns, field names, or raw log lines in validation errors or summary dicts.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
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

_RE_LINE_LIST = re.compile(r"\d+(?:,\s*\d+)*")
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
_RE_STDOUT_LINE = re.compile(rb"^(\d+)(?:\.\.\d+)?: ", re.MULTILINE)


class QueryKind(str, Enum):
    """Closed taxonomy of exact log lookup questions."""

    KEY_FIELDS = "key_fields"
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


class LookupStatus(str, Enum):
    """Closed terminal status of one bounded lookup execution."""

    COMPLETE = "complete"
    COMPLETE_WITH_FALLBACK = "complete_with_fallback"
    INCOMPLETE_NOTICE = "incomplete_notice"
    NO_MATCHES = "no_matches"
    BUDGET_EXHAUSTED = "budget_exhausted"
    CLI_ERROR = "cli_error"


# Notices that mean the single answer cannot be treated as complete without follow-up.
BLOCKING_NOTICES: frozenset[NoticeKind] = frozenset((
    NoticeKind.NO_MATCHES,
    NoticeKind.MISSING_FIELDS,
    NoticeKind.AMBIGUOUS,
    NoticeKind.CLIPPED_LINE,
    NoticeKind.LONG_VALUE,
    NoticeKind.INCOMPLETE_BLOCK,
    NoticeKind.BYTE_LIMIT,
    NoticeKind.MATCH_LIMIT,
))


@dataclass(frozen=True)
class CliOutput:
    """Raw output of one Broxy CLI invocation."""

    returncode: int
    stdout: bytes
    stderr: bytes


Runner = Callable[[Sequence[str], Mapping[str, str] | None], CliOutput]


def _has_control(text: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in text)


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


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
            if not isinstance(self.key, str):
                raise ValueError("key_fields requires key")
            raw_key = self.key.encode("utf-8")
            if not (1 <= len(raw_key) <= MAX_KEY_BYTES) or not self.key.strip() or _has_control(self.key):
                raise ValueError("invalid key")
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
    """Hard bounds preventing unbounded fallback loops or whole-log dumps."""

    max_calls: int = 3
    max_total_bytes: int = 32_768
    max_slice_span: int = 32

    def __post_init__(self) -> None:
        if not _is_int(self.max_calls) or not (1 <= self.max_calls <= 12):
            raise ValueError("max_calls must be in 1..=12")
        if not _is_int(self.max_total_bytes) or not (64 <= self.max_total_bytes <= 524_288):
            raise ValueError("max_total_bytes must be in 64..=524288")
        if not _is_int(self.max_slice_span) or not (1 <= self.max_slice_span <= 128):
            raise ValueError("max_slice_span must be in 1..=128")


@dataclass(frozen=True)
class PlannedCall:
    """One concrete Broxy CLI log call selected by the router."""

    role: str
    op: LookupOp
    args: tuple[str, ...]
    action_label: str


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
    byte_limit_line: int | None = None

    @property
    def has_blocking(self) -> bool:
        return any(kind in BLOCKING_NOTICES for kind in self.kinds)


@dataclass(frozen=True)
class AttemptRecord:
    """Measured cost and outcome of a single CLI read (including failed reads)."""

    index: int
    role: str
    op: LookupOp
    exit_code: int
    stdout_bytes: int
    stderr_bytes: int
    total_bytes: int
    notices: tuple[NoticeKind, ...]
    stdout: bytes
    stderr: bytes


@dataclass(frozen=True)
class LookupResult:
    """Complete result and full read-cost accounting for one bounded lookup."""

    status: LookupStatus
    query_kind: QueryKind
    strategy: str
    attempts: tuple[AttemptRecord, ...]
    combined_stdout: bytes

    @property
    def calls(self) -> int:
        return len(self.attempts)

    @property
    def failed_calls(self) -> int:
        return sum(
            1
            for item in self.attempts
            if item.exit_code != 0 or any(n in BLOCKING_NOTICES for n in item.notices)
        )

    @property
    def first_pass(self) -> bool:
        return (
            len(self.attempts) == 1
            and self.attempts[0].exit_code == 0
            and not any(n in BLOCKING_NOTICES for n in self.attempts[0].notices)
        )

    @property
    def first_bytes(self) -> int:
        return self.attempts[0].total_bytes if self.attempts else 0

    @property
    def total_bytes(self) -> int:
        return sum(item.total_bytes for item in self.attempts)

    @property
    def all_notices(self) -> tuple[NoticeKind, ...]:
        seen: list[NoticeKind] = []
        for item in self.attempts:
            for notice in item.notices:
                if notice not in seen:
                    seen.append(notice)
        return tuple(seen)

    def to_summary_dict(self) -> dict[str, object]:
        """Privacy-safe machine summary containing only closed enums and integer counts."""
        return {
            "status": self.status.value,
            "query_kind": self.query_kind.value,
            "strategy": self.strategy,
            "calls": self.calls,
            "failed_calls": self.failed_calls,
            "first_pass": self.first_pass,
            "first_bytes": self.first_bytes,
            "total_bytes": self.total_bytes,
            "notices": [n.value for n in self.all_notices],
            "attempts": [
                {
                    "index": item.index,
                    "role": item.role,
                    "op": item.op.value,
                    "exit_code": item.exit_code,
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
            if fm := _RE_FROM.search(seg):
                candidate = int(fm.group(1))
                next_from = candidate if next_from is None else min(next_from, candidate)
            if sm := _RE_NEXT_SLICE.search(seg):
                is_raw = sm.group(1) == "--raw"
                next_slice = (int(sm.group(2)), int(sm.group(3)), is_raw)

    return ParsedNotices(
        kinds=tuple(kinds),
        clipped_lines=tuple(dict.fromkeys(clipped)),
        long_value_lines=tuple(dict.fromkeys(long_vals)),
        incomplete_block_lines=tuple(dict.fromkeys(incomplete_blocks)),
        ambiguous_lines=tuple(dict.fromkeys(ambiguous)),
        next_from=next_from,
        next_slice_range=next_slice,
        byte_limit_line=byte_limit_line,
    )


def _socket_flags(socket: str | None) -> tuple[str, ...]:
    return ("--socket", socket) if socket else ()


def _grep_pattern(pattern: str, *, regex: bool) -> str:
    return pattern if regex else re.escape(pattern)


def choose_initial_call(
    ref: str,
    spec: LookupSpec,
    *,
    socket: str | None = None,
    budget: LookupBudget | None = None,
) -> PlannedCall:
    """Deterministically choose the primary Broxy log command for a validated LookupSpec."""
    cap = min(spec.max_bytes, budget.max_total_bytes) if budget else spec.max_bytes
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
                "log",
                "facts",
                *sock,
                *field_flags,
                "-C",
                str(spec.context),
                "--max-bytes",
                str(cap),
                "--limit",
                str(spec.limit),
                "--",
                ref,
                spec.key,
            ),
            action_label="check",
        )
    if spec.kind is QueryKind.EXACT_TEXT:
        assert spec.pattern is not None
        return PlannedCall(
            role="primary",
            op=LookupOp.GREP_VIEW,
            args=(
                "log",
                "grep",
                *sock,
                "-C",
                "0",
                "--max-bytes",
                str(cap),
                "--limit",
                str(spec.limit),
                "--",
                ref,
                _grep_pattern(spec.pattern, regex=spec.regex),
            ),
            action_label="check",
        )
    if spec.kind is QueryKind.CONTEXT_WINDOW:
        assert spec.pattern is not None
        return PlannedCall(
            role="primary",
            op=LookupOp.GREP_VIEW,
            args=(
                "log",
                "grep",
                *sock,
                "-C",
                str(spec.context),
                "--max-bytes",
                str(cap),
                "--limit",
                str(spec.limit),
                "--",
                ref,
                _grep_pattern(spec.pattern, regex=spec.regex),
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
        )
    return PlannedCall(
        role="primary",
        op=LookupOp.SLICE_BUDGET,
        args=("log", "slice", *sock, "--max-bytes", str(cap), "--", ref, range_arg),
        action_label="check",
    )


def _first_stdout_lines(stdout: bytes) -> tuple[int, ...]:
    return tuple(int(m.group(1)) for m in _RE_STDOUT_LINE.finditer(stdout))


def _slice_call(
    ref: str,
    start: int,
    end: int,
    *,
    role: str,
    raw: bool,
    cap: int,
    socket: str | None,
) -> PlannedCall:
    sock = _socket_flags(socket)
    if raw:
        return PlannedCall(
            role=role,
            op=LookupOp.SLICE_RAW,
            args=("log", "slice", *sock, "--raw", "--", ref, f"{start}..{end}"),
            action_label="read:missing_detail",
        )
    return PlannedCall(
        role=role,
        op=LookupOp.SLICE_BUDGET,
        args=("log", "slice", *sock, "--max-bytes", str(cap), "--", ref, f"{start}..{end}"),
        action_label="read:missing_detail",
    )


def _plan_key_fields_fallback(
    ref: str,
    spec: LookupSpec,
    parsed: ParsedNotices,
    cap: int,
    budget: LookupBudget,
    socket: str | None,
    seen_ranges: set[tuple[int, int, bool]],
    seen_froms: set[int],
    expanded_context: set[int],
    tried_grep_fallback: bool,
) -> PlannedCall | None:
    assert spec.key is not None
    sock = _socket_flags(socket)
    # 1. Exact single-line raw recovery for truncated long values or clipped lines.
    for line in (*parsed.long_value_lines, *parsed.clipped_lines):
        key = (line, line, True)
        if key not in seen_ranges:
            seen_ranges.add(key)
            return _slice_call(
                ref, line, line, role="targeted_slice", raw=True, cap=cap, socket=socket
            )

    # 2. Tall multiline JSON/block cut off by default -C 4 -> bounded context expansion, then slice.
    for line in parsed.incomplete_block_lines:
        if line not in expanded_context:
            expanded_context.add(line)
            field_flags: list[str] = []
            for field in spec.fields:
                field_flags.extend(("--field", field))
            start_from = max(1, line - 16)
            return PlannedCall(
                role="expand_context",
                op=LookupOp.FACTS_PROJECTED,
                args=(
                    "log",
                    "facts",
                    *sock,
                    *field_flags,
                    "--from",
                    str(start_from),
                    "-C",
                    str(MAX_CONTEXT),
                    "--max-bytes",
                    str(cap),
                    "--limit",
                    str(spec.limit),
                    "--",
                    ref,
                    spec.key,
                ),
                action_label="read:missing_detail",
            )
        lo = max(1, line - 4)
        hi = line + min(budget.max_slice_span - 1, 16)
        rkey = (lo, hi, False)
        if rkey not in seen_ranges:
            seen_ranges.add(rkey)
            return _slice_call(
                ref, lo, hi, role="targeted_slice", raw=False, cap=cap, socket=socket
            )

    # 3. Conflicting field values -> bounded disambiguation slice on the reported lines.
    if NoticeKind.AMBIGUOUS in parsed.kinds and parsed.ambiguous_lines:
        lo = min(parsed.ambiguous_lines)
        hi = max(parsed.ambiguous_lines)
        if hi - lo + 1 <= budget.max_slice_span:
            rkey = (lo, hi, False)
            if rkey not in seen_ranges:
                seen_ranges.add(rkey)
                return _slice_call(
                    ref, lo, hi, role="disambiguate_slice", raw=False, cap=cap, socket=socket
                )

    # 4. Paging continuation from `--from N`.
    if parsed.next_from is not None and parsed.next_from not in seen_froms:
        seen_froms.add(parsed.next_from)
        field_flags = []
        for field in spec.fields:
            field_flags.extend(("--field", field))
        return PlannedCall(
            role="paging",
            op=LookupOp.FACTS_PROJECTED,
            args=(
                "log",
                "facts",
                *sock,
                *field_flags,
                "--from",
                str(parsed.next_from),
                "-C",
                str(spec.context),
                "--max-bytes",
                str(cap),
                "--limit",
                str(spec.limit),
                "--",
                ref,
                spec.key,
            ),
            action_label="read:missing_detail",
        )

    # 5. Missing fields or no matches -> one bounded `grep -C 0` check for literal key.
    if (
        NoticeKind.NO_MATCHES in parsed.kinds or NoticeKind.MISSING_FIELDS in parsed.kinds
    ) and not tried_grep_fallback:
        return PlannedCall(
            role="grep_fallback",
            op=LookupOp.GREP_VIEW,
            args=(
                "log",
                "grep",
                *sock,
                "-C",
                "0",
                "--max-bytes",
                str(cap),
                "--limit",
                str(spec.limit),
                "--",
                ref,
                re.escape(spec.key),
            ),
            action_label="read:missing_detail",
        )

    # 6. Explicit next slice hint from byte limit.
    if parsed.next_slice_range is not None:
        a, b, is_raw = parsed.next_slice_range
        b = min(b, a + budget.max_slice_span - 1)
        rkey = (a, b, is_raw)
        if rkey not in seen_ranges:
            seen_ranges.add(rkey)
            return _slice_call(
                ref, a, b, role="targeted_slice", raw=is_raw, cap=cap, socket=socket
            )
    return None


def _plan_generic_fallback(
    ref: str,
    spec: LookupSpec,
    parsed: ParsedNotices,
    cap: int,
    budget: LookupBudget,
    socket: str | None,
    seen_ranges: set[tuple[int, int, bool]],
    seen_froms: set[int],
) -> PlannedCall | None:
    sock = _socket_flags(socket)
    if parsed.next_slice_range is not None:
        a, b, is_raw = parsed.next_slice_range
        b = min(b, a + budget.max_slice_span - 1)
        rkey = (a, b, is_raw)
        if rkey not in seen_ranges:
            seen_ranges.add(rkey)
            role = "paging" if spec.kind is QueryKind.ADDRESSED_SLICE else "targeted_slice"
            return _slice_call(ref, a, b, role=role, raw=is_raw, cap=cap, socket=socket)
    if (
        spec.kind in (QueryKind.EXACT_TEXT, QueryKind.CONTEXT_WINDOW)
        and parsed.next_from is not None
        and parsed.next_from not in seen_froms
    ):
        assert spec.pattern is not None
        seen_froms.add(parsed.next_from)
        return PlannedCall(
            role="paging",
            op=LookupOp.GREP_VIEW,
            args=(
                "log",
                "grep",
                *sock,
                "--from",
                str(parsed.next_from),
                "-C",
                str(spec.context),
                "--max-bytes",
                str(cap),
                "--limit",
                str(spec.limit),
                "--",
                ref,
                _grep_pattern(spec.pattern, regex=spec.regex),
            ),
            action_label="read:missing_detail",
        )
    return None


def execute_lookup(
    runner: Runner,
    ref: str,
    spec: LookupSpec,
    *,
    budget: LookupBudget | None = None,
    socket: str | None = None,
    verifier: Callable[[bytes], bool] | None = None,
    emit_action_env: bool = False,
) -> LookupResult:
    """Execute a strategy-routed lookup with bounded notice-driven fallback.

    If `verifier` is supplied (for benchmark/oracle verification), fallback stops as soon as
    `verifier(combined_stdout)` returns True AND no unresolved blocking notice remains on the
    final step, or when `budget` is exhausted.
    """
    active_budget = budget or LookupBudget()
    plan: PlannedCall | None = choose_initial_call(
        ref, spec, socket=socket, budget=active_budget
    )
    strategy = plan.op.value
    attempts: list[AttemptRecord] = []
    chunks: list[bytes] = []
    spent = 0
    seen_ranges: set[tuple[int, int, bool]] = set()
    seen_froms: set[int] = set()
    expanded_context: set[int] = set()
    tried_grep_fallback = False

    while plan is not None and len(attempts) < active_budget.max_calls:
        env = {"BROXY_EFFICIENCY_ACTION": plan.action_label} if emit_action_env else None
        out = runner(plan.args, env)
        parsed = parse_notices(out.stderr)
        total = len(out.stdout) + len(out.stderr)
        spent += total
        attempt = AttemptRecord(
            index=len(attempts) + 1,
            role=plan.role,
            op=plan.op,
            exit_code=out.returncode,
            stdout_bytes=len(out.stdout),
            stderr_bytes=len(out.stderr),
            total_bytes=total,
            notices=parsed.kinds,
            stdout=out.stdout,
            stderr=out.stderr,
        )
        attempts.append(attempt)
        if out.stdout:
            chunks.append(out.stdout)
        if plan.role == "grep_fallback":
            tried_grep_fallback = True
        combined = b"".join(chunks)

        if out.returncode != 0:
            return LookupResult(
                status=LookupStatus.CLI_ERROR,
                query_kind=spec.kind,
                strategy=strategy,
                attempts=tuple(attempts),
                combined_stdout=combined,
            )

        verified_now = verifier(combined) if verifier is not None else None
        needs_followup = parsed.has_blocking or (verified_now is False)
        if not needs_followup:
            status = (
                LookupStatus.COMPLETE
                if len(attempts) == 1
                else LookupStatus.COMPLETE_WITH_FALLBACK
            )
            return LookupResult(
                status=status,
                query_kind=spec.kind,
                strategy=strategy,
                attempts=tuple(attempts),
                combined_stdout=combined,
            )

        if len(attempts) >= active_budget.max_calls or spent >= active_budget.max_total_bytes:
            return LookupResult(
                status=LookupStatus.BUDGET_EXHAUSTED,
                query_kind=spec.kind,
                strategy=strategy,
                attempts=tuple(attempts),
                combined_stdout=combined,
            )

        remaining = active_budget.max_total_bytes - spent
        if remaining < 64:
            return LookupResult(
                status=LookupStatus.BUDGET_EXHAUSTED,
                query_kind=spec.kind,
                strategy=strategy,
                attempts=tuple(attempts),
                combined_stdout=combined,
            )
        cap = min(spec.max_bytes, remaining)

        if spec.kind is QueryKind.KEY_FIELDS:
            plan = _plan_key_fields_fallback(
                ref,
                spec,
                parsed,
                cap,
                active_budget,
                socket,
                seen_ranges,
                seen_froms,
                expanded_context,
                tried_grep_fallback,
            )
            # If notice-based fallback didn't trigger (e.g. verifier saw incomplete evidence),
            # try one bounded slice around the first reported hit line.
            if plan is None and verified_now is False:
                lines = _first_stdout_lines(out.stdout)
                if lines:
                    lo = max(1, lines[0] - 4)
                    hi = lines[0] + min(active_budget.max_slice_span - 1, 12)
                    rkey = (lo, hi, False)
                    if rkey not in seen_ranges:
                        seen_ranges.add(rkey)
                        plan = _slice_call(
                            ref, lo, hi, role="targeted_slice", raw=False, cap=cap, socket=socket
                        )
        else:
            plan = _plan_generic_fallback(
                ref, spec, parsed, cap, active_budget, socket, seen_ranges, seen_froms
            )
            if plan is None and verified_now is False:
                lines = _first_stdout_lines(out.stdout)
                if lines:
                    lo = max(1, lines[0] - 4)
                    hi = lines[0] + min(active_budget.max_slice_span - 1, 8)
                    rkey = (lo, hi, False)
                    if rkey not in seen_ranges:
                        seen_ranges.add(rkey)
                        plan = _slice_call(
                            ref, lo, hi, role="targeted_slice", raw=False, cap=cap, socket=socket
                        )

    combined = b"".join(chunks)
    if verifier is not None and verifier(combined):
        status = (
            LookupStatus.COMPLETE
            if len(attempts) == 1
            else LookupStatus.COMPLETE_WITH_FALLBACK
        )
    elif attempts and NoticeKind.NO_MATCHES in attempts[-1].notices and not combined:
        status = LookupStatus.NO_MATCHES
    else:
        status = LookupStatus.INCOMPLETE_NOTICE
    return LookupResult(
        status=status,
        query_kind=spec.kind,
        strategy=strategy,
        attempts=tuple(attempts),
        combined_stdout=combined,
    )


def subprocess_runner(
    cli: Path,
    *,
    cwd: Path | None = None,
    base_env: Mapping[str, str] | None = None,
    timeout: float = 15.0,
) -> Runner:
    """Create a real subprocess Runner around a Broxy CLI executable."""
    resolved = str(cli.resolve(strict=True))

    def _run(args: Sequence[str], extra_env: Mapping[str, str] | None) -> CliOutput:
        env = dict(base_env) if base_env is not None else dict(os.environ)
        if extra_env:
            env.update(extra_env)
        proc = subprocess.run(
            [resolved, *args],
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
        return CliOutput(proc.returncode, proc.stdout, proc.stderr)

    return _run


def _parse_range(text: str) -> tuple[int, int]:
    left, sep, right = text.partition("..")
    if not sep or not left.isdigit() or not right.isdigit():
        raise ValueError("expected START..END")
    return int(left), int(right)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True, help="path to broxy CLI")
    parser.add_argument("--ref", required=True, help="retained log reference")
    parser.add_argument("--socket", default=None, help="optional daemon socket path")
    parser.add_argument("--max-calls", type=int, default=3)
    parser.add_argument("--max-total-bytes", type=int, default=32_768)
    parser.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES)
    parser.add_argument("--limit", type=int, default=DEFAULT_LIMIT)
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

    args = parser.parse_args(argv)
    if args.mode == "facts":
        spec = LookupSpec.key_fields(
            args.key,
            args.field,
            context=args.context,
            max_bytes=args.max_bytes,
            limit=args.limit,
        )
    elif args.mode == "grep":
        spec = LookupSpec.exact_text(
            args.pattern, regex=args.regex, max_bytes=args.max_bytes, limit=args.limit
        )
    elif args.mode == "context":
        spec = LookupSpec.context_window(
            args.pattern,
            context=args.context,
            regex=args.regex,
            max_bytes=args.max_bytes,
            limit=args.limit,
        )
    else:
        start, end = _parse_range(args.line_range)
        spec = LookupSpec.addressed_slice(
            start, end, max_bytes=args.max_bytes, raw=args.raw
        )

    budget = LookupBudget(max_calls=args.max_calls, max_total_bytes=args.max_total_bytes)
    result = execute_lookup(
        subprocess_runner(args.cli), args.ref, spec, budget=budget, socket=args.socket
    )
    if args.json:
        print(json.dumps(result.to_summary_dict(), sort_keys=True))
    else:
        os.write(1, result.combined_stdout)
    return 0 if result.status in (LookupStatus.COMPLETE, LookupStatus.COMPLETE_WITH_FALLBACK) else 2


if __name__ == "__main__":
    raise SystemExit(main())
