"""Pure domain model, strict schema parsers, and formal conservation/linearizability oracles.

No filesystem or subprocess I/O lives in this module: every check is a pure function
over typed snapshots, ledgers, and classified CLI receipts.
"""

from __future__ import annotations

from bisect import bisect_left
from dataclasses import dataclass, field
from enum import Enum
import json
import math
from typing import Any, Mapping, Sequence


SCHEMA_VERSION = "telemetry_reliability.v1"
COMPARE_SCHEMA_VERSION = "telemetry_reliability_compare.v1"

STEP_CODES: tuple[str, ...] = (
    "first_pass",
    "recovered",
    "unresolved",
    "abandoned",
    "unknown",
)
STEP_CODE_SET = frozenset(STEP_CODES)

STEP_CONFIRMED_STDOUT = b"recorded locally\n"
STEP_LOCK_TIMEOUT_STDERR = b"broxy: could not record local step (lock_timeout)\n"
LEGACY_STEP_STDERR = b"broxy: could not record local step\n"

EFFICIENCY_LOCK_TIMEOUT_STDERR = b"broxy: efficiency snapshot unavailable (lock_timeout)\n"
LEGACY_EFFICIENCY_STDERR = b"broxy: invalid or unavailable efficiency counters\n"

STORAGE_STATUSES = frozenset({"best_effort", "degraded"})
DROP_REASONS = frozenset(
    {"lock_timeout", "store_invalid", "clock_skew", "size_limit", "io_error"}
)
TOP_LEVEL_EFFICIENCY_KEYS = frozenset({"build", "utc_day", "last_7_days", "last_30_days"})
BUILD_SUFFIX = "-efficiency1"
FLOAT_TOL = 1e-12


class LockMode(str, Enum):
    FREE = "free"
    SHARED = "shared"
    EXCLUSIVE = "exclusive"


class StepOutcomeClass(str, Enum):
    CONFIRMED = "confirmed"
    LOCK_TIMEOUT = "lock_timeout"
    LEGACY_STEP_ERROR = "legacy_step_error"
    PARTIAL_OUTPUT_ON_ERROR = "partial_output_on_error"
    EXIT0_BAD_OUTPUT = "exit0_bad_output"
    UNEXPECTED_EXIT2_STDERR = "unexpected_exit2_stderr"
    UNEXPECTED_EXIT_CODE = "unexpected_exit_code"
    PROCESS_TIMEOUT = "process_timeout"


class ReadOutcomeClass(str, Enum):
    READ_OK = "read_ok"
    READ_LOCK_TIMEOUT = "read_lock_timeout"
    LEGACY_UNAVAILABLE_ERROR = "legacy_unavailable_error"
    PARTIAL_REPORT_ON_ERROR = "partial_report_on_error"
    INVALID_JSON_OR_SCHEMA = "invalid_json_or_schema"
    UNEXPECTED_EXIT2_STDERR = "unexpected_exit2_stderr"
    UNEXPECTED_EXIT_CODE = "unexpected_exit_code"
    PROCESS_TIMEOUT = "process_timeout"


def zero_steps() -> dict[str, int]:
    return {code: 0 for code in STEP_CODES}


def add_steps(lhs: Mapping[str, int], rhs: Mapping[str, int]) -> dict[str, int]:
    return {code: lhs.get(code, 0) + rhs.get(code, 0) for code in STEP_CODES}


def sub_steps(after: Mapping[str, int], before: Mapping[str, int]) -> dict[str, int]:
    return {code: after.get(code, 0) - before.get(code, 0) for code in STEP_CODES}


def total_steps(counts: Mapping[str, int]) -> int:
    return sum(counts.get(code, 0) for code in STEP_CODES)


def _is_u64(value: Any) -> bool:
    return type(value) is int and 0 <= value < 2**64


def _is_finite_float_or_none(value: Any) -> bool:
    if value is None:
        return True
    return type(value) in (int, float) and math.isfinite(float(value))


def _approx_opt(actual: Any, expected: float | None, *, tol: float = FLOAT_TOL) -> bool:
    if expected is None:
        return actual is None
    if type(actual) not in (int, float):
        return False
    value = float(actual)
    return math.isfinite(value) and abs(value - expected) <= tol


def parse_json_unique(raw: bytes) -> Any:
    """Parse UTF-8 JSON while rejecting duplicate object keys at every nesting level."""

    def _reject_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError("duplicate_json_key")
            obj[key] = value
        return obj

    text = raw.decode("utf-8")
    return json.loads(text, object_pairs_hook=_reject_dups)


@dataclass(frozen=True)
class SchemaHealthView:
    fallback_writes: int
    dropped: int
    dropped_by_reason: dict[str, int]


@dataclass(frozen=True)
class WindowSnapshot:
    steps: dict[str, int]
    storage_status: str
    efficiency_health: SchemaHealthView
    reasons_health: SchemaHealthView
    run_calls: int


@dataclass(frozen=True)
class EfficiencySnapshot:
    build_version: str
    utc_day: int
    last_7_days: WindowSnapshot
    last_30_days: WindowSnapshot


def _parse_schema_health(obj: Any) -> SchemaHealthView | None:
    if not isinstance(obj, dict):
        return None
    fw = obj.get("fallback_writes")
    dropped = obj.get("dropped")
    by_reason = obj.get("dropped_by_reason")
    if not (_is_u64(fw) and _is_u64(dropped) and isinstance(by_reason, dict)):
        return None
    parsed_reasons: dict[str, int] = {}
    for key, val in by_reason.items():
        if type(key) is not str or key not in DROP_REASONS or not _is_u64(val):
            return None
        parsed_reasons[key] = val
    return SchemaHealthView(
        fallback_writes=fw,
        dropped=dropped,
        dropped_by_reason=parsed_reasons,
    )


def _validate_step_metrics(metrics: Mapping[str, Any], steps: Mapping[str, int]) -> bool:
    sm = metrics.get("steps")
    if not isinstance(sm, dict):
        return False

    fp = steps["first_pass"]
    rec = steps["recovered"]
    unres = steps["unresolved"]
    aband = steps["abandoned"]
    unk = steps["unknown"]
    solved = fp + rec
    evaluable = solved + unres
    uncertain = aband + unk
    total = evaluable + uncertain

    expected_ints = {
        "first_pass": fp,
        "recovered": rec,
        "unresolved": unres,
        "abandoned": aband,
        "unknown": unk,
        "solved": solved,
        "evaluable": evaluable,
        "total": total,
    }
    for key, expected in expected_ints.items():
        actual = sm.get(key)
        if type(actual) is not int or actual != expected:
            return False

    exp_cov = None if total == 0 else evaluable / total
    exp_ab = None if total == 0 else aband / total
    exp_unk = None if total == 0 else unk / total
    exp_fpr = None if evaluable == 0 else fp / evaluable
    exp_lo = None if total == 0 else fp / total
    exp_hi = None if total == 0 else (fp + uncertain) / total

    if not _approx_opt(sm.get("coverage"), exp_cov):
        return False
    if not _approx_opt(sm.get("abandoned_share"), exp_ab):
        return False
    if not _approx_opt(sm.get("unknown_share"), exp_unk):
        return False
    if not _approx_opt(metrics.get("first_pass_rate"), exp_fpr):
        return False

    bounds = sm.get("first_pass_bounds")
    if not isinstance(bounds, dict) or set(bounds.keys()) != {"lower", "upper"}:
        return False
    if not (_is_finite_float_or_none(bounds["lower"]) and _is_finite_float_or_none(bounds["upper"])):
        return False
    if not (_approx_opt(bounds["lower"], exp_lo) and _approx_opt(bounds["upper"], exp_hi)):
        return False
    return True


def _parse_window(obj: Any) -> WindowSnapshot | None:
    if not isinstance(obj, dict):
        return None
    counts = obj.get("counts")
    metrics = obj.get("metrics")
    storage = obj.get("storage")
    if not (isinstance(counts, dict) and isinstance(metrics, dict) and isinstance(storage, dict)):
        return None

    raw_steps = counts.get("steps")
    if not isinstance(raw_steps, dict):
        return None
    steps = zero_steps()
    for key, val in raw_steps.items():
        if type(key) is not str or key not in STEP_CODE_SET or not _is_u64(val):
            return None
        steps[key] = val

    if not _validate_step_metrics(metrics, steps):
        return None

    status = storage.get("status")
    if type(status) is not str or status not in STORAGE_STATUSES:
        return None
    eff_health = _parse_schema_health(storage.get("efficiency"))
    rsn_health = _parse_schema_health(storage.get("reasons"))
    if eff_health is None or rsn_health is None:
        return None

    run_calls = 0
    ops = counts.get("operations")
    if not isinstance(ops, dict):
        return None
    run_entry = ops.get("run")
    if run_entry is not None:
        if not isinstance(run_entry, dict) or not _is_u64(run_entry.get("calls")):
            return None
        run_calls = run_entry["calls"]

    return WindowSnapshot(
        steps=steps,
        storage_status=status,
        efficiency_health=eff_health,
        reasons_health=rsn_health,
        run_calls=run_calls,
    )


def parse_efficiency_snapshot(raw: bytes) -> EfficiencySnapshot | None:
    """Strictly parse and arithmetically validate `feedback efficiency` JSON output."""
    if not raw or not raw.endswith(b"\n"):
        return None
    try:
        doc = parse_json_unique(raw)
    except (UnicodeDecodeError, ValueError):
        return None

    if not isinstance(doc, dict) or set(doc.keys()) != TOP_LEVEL_EFFICIENCY_KEYS:
        return None

    build = doc.get("build")
    utc_day = doc.get("utc_day")
    if not isinstance(build, str) or not build.endswith(BUILD_SUFFIX):
        return None
    version = build[: -len(BUILD_SUFFIX)]
    if not version or any(ch not in "0123456789.-abcdefghijklmnopqrstuvwxyz" for ch in version):
        return None
    if not _is_u64(utc_day):
        return None

    w7 = _parse_window(doc.get("last_7_days"))
    w30 = _parse_window(doc.get("last_30_days"))
    if w7 is None or w30 is None:
        return None

    return EfficiencySnapshot(
        build_version=version,
        utc_day=utc_day,
        last_7_days=w7,
        last_30_days=w30,
    )


def classify_step_response(
    returncode: int | None,
    stdout: bytes,
    stderr: bytes,
    *,
    timed_out: bool = False,
) -> StepOutcomeClass:
    """Map raw `feedback step` process output into a closed algebraic outcome."""
    if timed_out or returncode is None:
        return StepOutcomeClass.PROCESS_TIMEOUT
    if returncode == 0:
        if stdout == STEP_CONFIRMED_STDOUT and stderr == b"":
            return StepOutcomeClass.CONFIRMED
        return StepOutcomeClass.EXIT0_BAD_OUTPUT
    if stdout != b"":
        return StepOutcomeClass.PARTIAL_OUTPUT_ON_ERROR
    if returncode == 2:
        if stderr == STEP_LOCK_TIMEOUT_STDERR:
            return StepOutcomeClass.LOCK_TIMEOUT
        if stderr == LEGACY_STEP_STDERR:
            return StepOutcomeClass.LEGACY_STEP_ERROR
        return StepOutcomeClass.UNEXPECTED_EXIT2_STDERR
    return StepOutcomeClass.UNEXPECTED_EXIT_CODE


def classify_efficiency_response(
    returncode: int | None,
    stdout: bytes,
    stderr: bytes,
    *,
    timed_out: bool = False,
) -> tuple[ReadOutcomeClass, EfficiencySnapshot | None]:
    """Map raw `feedback efficiency` process output into a closed outcome + parsed snapshot."""
    if timed_out or returncode is None:
        return ReadOutcomeClass.PROCESS_TIMEOUT, None
    if returncode == 0:
        if stderr != b"":
            return ReadOutcomeClass.INVALID_JSON_OR_SCHEMA, None
        snap = parse_efficiency_snapshot(stdout)
        if snap is None:
            return ReadOutcomeClass.INVALID_JSON_OR_SCHEMA, None
        return ReadOutcomeClass.READ_OK, snap
    if stdout != b"":
        return ReadOutcomeClass.PARTIAL_REPORT_ON_ERROR, None
    if returncode == 2:
        if stderr == EFFICIENCY_LOCK_TIMEOUT_STDERR:
            return ReadOutcomeClass.READ_LOCK_TIMEOUT, None
        if stderr == LEGACY_EFFICIENCY_STDERR:
            return ReadOutcomeClass.LEGACY_UNAVAILABLE_ERROR, None
        return ReadOutcomeClass.UNEXPECTED_EXIT2_STDERR, None
    return ReadOutcomeClass.UNEXPECTED_EXIT_CODE, None


def expected_step_for_lock_state(primary: LockMode, fallback: LockMode) -> StepOutcomeClass:
    """Exact POSIX flock algebra for `feedback step` across all 9 (primary, fallback) states."""
    if primary == LockMode.FREE or fallback == LockMode.FREE:
        return StepOutcomeClass.CONFIRMED
    return StepOutcomeClass.LOCK_TIMEOUT


def expected_read_for_lock_state(primary: LockMode, fallback: LockMode) -> ReadOutcomeClass:
    """Exact POSIX flock algebra for `feedback efficiency` across all 9 states."""
    if primary == LockMode.EXCLUSIVE or fallback == LockMode.EXCLUSIVE:
        return ReadOutcomeClass.READ_LOCK_TIMEOUT
    return ReadOutcomeClass.READ_OK


@dataclass(frozen=True)
class StepLedgerEntry:
    seq: int
    code: str
    t_start_ns: int
    t_end_ns: int
    outcome: StepOutcomeClass
    expected_shard: str = "any"


@dataclass(frozen=True)
class ReadTraceEntry:
    seq: int
    reader_id: int
    r_start_ns: int
    r_end_ns: int
    outcome: ReadOutcomeClass
    steps_7d: dict[str, int] | None
    steps_30d: dict[str, int] | None


@dataclass(frozen=True)
class ConservationAudit:
    ok: bool
    submitted_by_code: dict[str, int]
    confirmed_by_code: dict[str, int]
    lock_timeout_by_code: dict[str, int]
    unexpected_by_code: dict[str, int]
    delta_7d_by_code: dict[str, int]
    delta_30d_by_code: dict[str, int]
    silent_losses: int
    phantom_or_double_writes: int
    window_discrepancies: int
    outcome_counts: dict[str, int]


def check_conservation(
    before_7d: Mapping[str, int],
    before_30d: Mapping[str, int],
    after_7d: Mapping[str, int],
    after_30d: Mapping[str, int],
    ledger: Sequence[StepLedgerEntry],
    *,
    expected_extra_7d: Mapping[str, int] | None = None,
    expected_extra_30d: Mapping[str, int] | None = None,
) -> ConservationAudit:
    """Verify the 3-way conservation invariant: Ledger == CLI Receipts == Both Windows."""
    submitted = zero_steps()
    confirmed = zero_steps()
    timeouts = zero_steps()
    unexpected = zero_steps()
    outcome_counts: dict[str, int] = {item.value: 0 for item in StepOutcomeClass}

    for entry in ledger:
        submitted[entry.code] += 1
        outcome_counts[entry.outcome.value] += 1
        if entry.outcome == StepOutcomeClass.CONFIRMED:
            confirmed[entry.code] += 1
        elif entry.outcome == StepOutcomeClass.LOCK_TIMEOUT:
            timeouts[entry.code] += 1
        else:
            unexpected[entry.code] += 1

    extra_7d = expected_extra_7d if expected_extra_7d is not None else zero_steps()
    extra_30d = expected_extra_30d if expected_extra_30d is not None else zero_steps()

    delta_7d = sub_steps(after_7d, before_7d)
    delta_30d = sub_steps(after_30d, before_30d)

    silent_losses = 0
    phantom_or_double = 0
    window_discrepancies = 0

    for code in STEP_CODES:
        exp_7 = confirmed[code] + extra_7d.get(code, 0)
        exp_30 = confirmed[code] + extra_30d.get(code, 0)
        d7 = delta_7d[code]
        d30 = delta_30d[code]

        if d7 < exp_7:
            silent_losses += exp_7 - d7
        elif d7 > exp_7:
            phantom_or_double += d7 - exp_7

        if d30 < exp_30:
            silent_losses += exp_30 - d30
        elif d30 > exp_30:
            phantom_or_double += d30 - exp_30

        if (d7 - extra_7d.get(code, 0)) != (d30 - extra_30d.get(code, 0)):
            window_discrepancies += 1

    all_accounted = all(
        submitted[code] == confirmed[code] + timeouts[code] + unexpected[code]
        for code in STEP_CODES
    )
    ok = (
        all_accounted
        and total_steps(unexpected) == 0
        and silent_losses == 0
        and phantom_or_double == 0
        and window_discrepancies == 0
    )
    return ConservationAudit(
        ok=ok,
        submitted_by_code=submitted,
        confirmed_by_code=confirmed,
        lock_timeout_by_code=timeouts,
        unexpected_by_code=unexpected,
        delta_7d_by_code=delta_7d,
        delta_30d_by_code=delta_30d,
        silent_losses=silent_losses,
        phantom_or_double_writes=phantom_or_double,
        window_discrepancies=window_discrepancies,
        outcome_counts=outcome_counts,
    )


@dataclass(frozen=True)
class LinearizabilityAudit:
    ok: bool
    reads_checked: int
    lower_bound_violations: int
    upper_bound_violations: int
    monotonicity_violations: int
    cross_window_violations: int


def _has_linearizable_schedule(
    vecs: Sequence[tuple[int, ...]],
    bucket_bounds: Mapping[tuple[int, ...], tuple[int, int]],
    starts_by_code: Sequence[list[int]],
    by_end_by_code: Sequence[list[tuple[int, int]]],
    ends_by_code: Sequence[list[int]],
) -> bool:
    """Decide existence of a valid multi-counter linearization schedule via exact fixpoint.

    Reads sharing an identical observed increment vector form a contiguous bucket with no
    writes between them. For a fixed boundary schedule
    L_0 <= U_0 <= L_1 <= U_1 <= ... <= L_{m-1} <= U_{m-1},
    Hall's theorem for convex bipartite graphs proves a valid gap assignment of all
    confirmed writes exists across every code iff for every code c and 0 <= p <= q < m:
      - |{w in W_c : e_w < U_q}| <= vecs[q][c]
      - |{w in W_c : s_w <= L_p}| >= vecs[p][c]
      - |{w in W_c : L_p < s_w and e_w < U_q}| <= vecs[q][c] - vecs[p][c]
    Because the feasible set of schedules is closed under componentwise minimum, monotone
    lower-bound propagation converges to the unique least feasible schedule iff one exists.
    """
    m = len(vecs)
    num_codes = len(STEP_CODES)
    totals = [len(starts_by_code[c]) for c in range(num_codes)]

    lower_bounds: list[int | None] = [None] * m
    upper_bounds: list[int] = [bucket_bounds[v][0] for v in vecs]
    max_lower: list[int] = [bucket_bounds[v][1] for v in vecs]
    max_upper: list[int | None] = [None] * m

    for idx, vec in enumerate(vecs):
        lo: int | None = None
        hi: int | None = None
        for c in range(num_codes):
            cnt = vec[c]
            if cnt > 0:
                sv = starts_by_code[c][cnt - 1]
                if lo is None or sv > lo:
                    lo = sv
            if cnt < totals[c]:
                ev = ends_by_code[c][cnt]
                if hi is None or ev < hi:
                    hi = ev
        lower_bounds[idx] = lo
        max_upper[idx] = hi

    last_k = [[0] * num_codes for _ in range(m)]
    prefix_starts_cache: list[dict[int, list[int]]] = [{} for _ in range(num_codes)]

    def _prefix_starts(c: int, k: int) -> list[int]:
        cached = prefix_starts_cache[c].get(k)
        if cached is None:
            cached = sorted(by_end_by_code[c][j][0] for j in range(k))
            prefix_starts_cache[c][k] = cached
        return cached

    while True:
        for i in range(m):
            lo_i = lower_bounds[i]
            if lo_i is not None:
                if lo_i > max_lower[i]:
                    return False
                if lo_i > upper_bounds[i]:
                    upper_bounds[i] = lo_i
            hi_i = max_upper[i]
            if hi_i is not None and upper_bounds[i] > hi_i:
                return False
            if i + 1 < m:
                next_lo = lower_bounds[i + 1]
                if next_lo is None or upper_bounds[i] > next_lo:
                    lower_bounds[i + 1] = upper_bounds[i]

        changed = False
        for q in range(m):
            uq = upper_bounds[q]
            vq = vecs[q]
            for c in range(num_codes):
                k = bisect_left(ends_by_code[c], uq)
                if k == last_k[q][c]:
                    continue
                last_k[q][c] = k
                if k > vq[c]:
                    return False
                sp = _prefix_starts(c, k)
                for p in range(q, -1, -1):
                    delta = vq[c] - vecs[p][c]
                    if k <= delta:
                        break
                    req = sp[k - delta - 1]
                    cur_lo = lower_bounds[p]
                    if cur_lo is None or req > cur_lo:
                        lower_bounds[p] = req
                        if req > max_lower[p]:
                            return False
                        changed = True
        if not changed:
            return True


def check_linearizability(
    base_steps: Mapping[str, int],
    ledger: Sequence[StepLedgerEntry],
    reads: Sequence[ReadTraceEntry],
) -> LinearizabilityAudit:
    """Check whether observed totals admit a linearizable history across counters and readers."""
    code_to_idx = {code: idx for idx, code in enumerate(STEP_CODES)}
    writes_by_code: list[list[tuple[int, int]]] = [[] for _ in STEP_CODES]

    reads_checked = 0
    lower_violations = 0
    upper_violations = 0
    mono_violations = 0
    cross_window_violations = 0
    invalid_writes = 0

    for entry in ledger:
        if entry.outcome != StepOutcomeClass.CONFIRMED:
            continue
        idx = code_to_idx.get(entry.code)
        if idx is None or entry.t_start_ns > entry.t_end_ns:
            invalid_writes += 1
            mono_violations += 1
            continue
        writes_by_code[idx].append((entry.t_start_ns, entry.t_end_ns))

    starts_by_code = [sorted(s for s, _ in ivs) for ivs in writes_by_code]
    by_end_by_code = [sorted(ivs, key=lambda iv: (iv[1], iv[0])) for ivs in writes_by_code]
    ends_by_code = [[e for _, e in ivs] for ivs in by_end_by_code]
    totals = [len(ivs) for ivs in writes_by_code]

    bucket_bounds: dict[tuple[int, ...], tuple[int, int]] = {}
    for read in reads:
        if read.outcome != ReadOutcomeClass.READ_OK:
            continue
        reads_checked += 1
        # The parser expands absent counters to zero. A missing normalized
        # window cannot serve as proof, even when both windows are missing.
        if read.steps_7d is None or read.steps_30d is None or any(
            window.keys() != STEP_CODE_SET
            or not all(_is_u64(count) for count in window.values())
            for window in (read.steps_7d, read.steps_30d)
        ):
            cross_window_violations += 1
            continue
        if read.steps_7d != read.steps_30d:
            cross_window_violations += 1
        if read.r_start_ns > read.r_end_ns:
            mono_violations += 1
            continue

        deltas: list[int] = []
        in_range = True
        for idx, code in enumerate(STEP_CODES):
            seen = read.steps_7d[code] - base_steps.get(code, 0)
            deltas.append(seen)
            if seen < 0:
                lower_violations += 1
                in_range = False
                continue
            if seen > totals[idx]:
                upper_violations += 1
                in_range = False
                continue
            if seen > 0 and starts_by_code[idx][seen - 1] > read.r_end_ns:
                upper_violations += 1
            if seen < totals[idx] and ends_by_code[idx][seen] < read.r_start_ns:
                lower_violations += 1

        if in_range:
            vec = tuple(deltas)
            prev_bounds = bucket_bounds.get(vec)
            if prev_bounds is None:
                bucket_bounds[vec] = (read.r_start_ns, read.r_end_ns)
            else:
                prev_s, prev_e = prev_bounds
                bucket_bounds[vec] = (
                    read.r_start_ns if read.r_start_ns > prev_s else prev_s,
                    read.r_end_ns if read.r_end_ns < prev_e else prev_e,
                )

    if invalid_writes == 0 and bucket_bounds:
        vecs = sorted(bucket_bounds.keys(), key=lambda v: (sum(v), v))
        incomparable = False
        for i in range(len(vecs) - 1):
            if any(a > b for a, b in zip(vecs[i], vecs[i + 1])):
                mono_violations += 1
                incomparable = True
        if not incomparable and not _has_linearizable_schedule(
            vecs,
            bucket_bounds,
            starts_by_code,
            by_end_by_code,
            ends_by_code,
        ):
            mono_violations += 1

    ok = (
        lower_violations == 0
        and upper_violations == 0
        and mono_violations == 0
        and cross_window_violations == 0
    )
    return LinearizabilityAudit(
        ok=ok,
        reads_checked=reads_checked,
        lower_bound_violations=lower_violations,
        upper_bound_violations=upper_violations,
        monotonicity_violations=mono_violations,
        cross_window_violations=cross_window_violations,
    )


def expected_window_steps(
    seeded_days: Mapping[int, Mapping[str, int]],
    confirmed_today: Mapping[str, int],
    utc_day: int,
    window_days: int,
) -> dict[str, int]:
    """Compute midnight-safe expected step totals for a rolling UTC window."""
    start = max(0, utc_day - (window_days - 1))
    totals = zero_steps()
    for day, counts in seeded_days.items():
        if start <= day <= utc_day:
            for code in STEP_CODES:
                totals[code] += counts.get(code, 0)
    for code in STEP_CODES:
        totals[code] += confirmed_today.get(code, 0)
    return totals


@dataclass
class CheckRecorder:
    """Tracks pass/fail totals and strictly safe closed-vocabulary failure records."""

    passed: int = 0
    failed: int = 0
    failure_counts: dict[str, int] = field(default_factory=dict)

    def expect(self, check_code: str, condition: bool) -> bool:
        if condition:
            self.passed += 1
            return True
        self.failed += 1
        self.failure_counts[check_code] = self.failure_counts.get(check_code, 0) + 1
        return False

    def expect_eq(self, check_code: str, actual: Any, expected: Any) -> bool:
        same = type(actual) is type(expected) and actual == expected
        return self.expect(check_code, same)


def audit_no_leaks(serialized_json: str, forbidden_tokens: Sequence[str]) -> int:
    """Count any forbidden path, environment, or canary token present in serialized output."""
    leaks = 0
    for token in forbidden_tokens:
        if token and len(token) > 1 and token in serialized_json:
            leaks += 1
    return leaks


def compare_reports(
    baseline: Mapping[str, Any],
    candidate: Mapping[str, Any],
) -> dict[str, Any]:
    """Produce an aggregate-only comparison between two single-trial reports."""
    base_scenarios = baseline.get("scenarios", {})
    cand_scenarios = candidate.get("scenarios", {})
    all_names = sorted(set(base_scenarios.keys()) | set(cand_scenarios.keys()))

    flipped_fail_to_pass = 0
    flipped_pass_to_fail = 0
    stayed_pass = 0
    stayed_fail = 0
    scenario_diff: dict[str, dict[str, Any]] = {}

    for name in all_names:
        b = base_scenarios.get(name, {})
        c = cand_scenarios.get(name, {})
        b_ok = b.get("ok") is True
        c_ok = c.get("ok") is True
        if not b_ok and c_ok:
            transition = "fail_to_pass"
            flipped_fail_to_pass += 1
        elif b_ok and not c_ok:
            transition = "pass_to_fail"
            flipped_pass_to_fail += 1
        elif b_ok and c_ok:
            transition = "pass_to_pass"
            stayed_pass += 1
        else:
            transition = "fail_to_fail"
            stayed_fail += 1

        scenario_diff[name] = {
            "baseline_ok": b_ok,
            "candidate_ok": c_ok,
            "transition": transition,
            "baseline_checks_failed": int(b.get("checks_failed", 0)),
            "candidate_checks_failed": int(c.get("checks_failed", 0)),
            "delta_checks_failed": int(c.get("checks_failed", 0)) - int(b.get("checks_failed", 0)),
        }

    base_sum = baseline.get("summary", {})
    cand_sum = candidate.get("summary", {})
    comparable = (
        bool(base_scenarios) and base_scenarios.keys() == cand_scenarios.keys()
        and type(baseline.get("ok")) is bool
        and type(baseline.get("seed")) is int and type(candidate.get("seed")) is int
        and baseline["seed"] == candidate["seed"]
        and isinstance(baseline.get("profile"), str)
        and baseline["profile"] == candidate.get("profile")
        and all(type(s.get("ok")) is bool for s in base_scenarios.values())
    )
    candidate_ok = candidate.get("ok") is True and all(s.get("ok") is True for s in cand_scenarios.values())
    no_regressions = comparable and flipped_pass_to_fail == 0

    return {
        "ok": candidate_ok and no_regressions,
        "schema": COMPARE_SCHEMA_VERSION,
        "trial": {
            "profile_match": baseline.get("profile") == candidate.get("profile"),
            "seed_match": baseline.get("seed") == candidate.get("seed"),
            "profile": candidate.get("profile"),
            "seed": candidate.get("seed"),
        },
        "comparison": {
            "baseline_ok": baseline.get("ok") is True,
            "candidate_ok": candidate_ok,
            "no_regressions": no_regressions,
            "scenarios_fail_to_pass": flipped_fail_to_pass,
            "scenarios_pass_to_fail": flipped_pass_to_fail,
            "scenarios_stayed_pass": stayed_pass,
            "scenarios_stayed_fail": stayed_fail,
            "baseline_checks_failed": int(base_sum.get("checks_failed", 0)),
            "candidate_checks_failed": int(cand_sum.get("checks_failed", 0)),
            "delta_checks_failed": int(cand_sum.get("checks_failed", 0))
            - int(base_sum.get("checks_failed", 0)),
        },
        "scenarios": scenario_diff,
        "baseline": baseline,
        "candidate": candidate,
    }
