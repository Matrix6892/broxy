"""Pure Sans-I/O whole-step accounting types and Broxy CLI group classification.

Stores only closed categories, non-negative integer counts, byte totals, and
elapsed millisecond durations. Never stores commands, arguments, handles,
paths, IDs, free text, or wall-clock timestamps.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from typing import Callable, Mapping, Protocol, Sequence, runtime_checkable

if __package__:
    from .model import (
        ActionSpec,
        ENV_EFFICIENCY,
        ENV_FEEDBACK,
        Reason,
        StepDelivery,
        StepOutcome,
        is_collection_enabled,
    )
else:
    from model import (  # type: ignore[no-redef]
        ActionSpec,
        ENV_EFFICIENCY,
        ENV_FEEDBACK,
        Reason,
        StepDelivery,
        StepOutcome,
        is_collection_enabled,
    )


FORCED_RECOVERY_REASONS: frozenset[Reason] = frozenset((
    Reason.MISSING_DETAIL,
    Reason.CAPTURE_GAP,
    Reason.REFERENCE_UNAVAILABLE,
    Reason.FILTER_FAILURE,
))

TASK_FIX_RECOVERY_REASONS: frozenset[Reason] = frozenset((
    Reason.CHILD_FAILURE,
    Reason.WRONG_REQUEST,
    Reason.CHANGED_INPUT,
))

UNKNOWN_RECOVERY_REASONS: frozenset[Reason] = frozenset((
    Reason.OTHER,
    Reason.UNKNOWN,
))

_RUN_VALUE_FLAGS: frozenset[str] = frozenset((
    "--config",
    "--socket",
    "--snapshot",
    "--tx-dir",
))

_SCAN_VALUE_FLAGS: frozenset[str] = frozenset((
    "--config",
    "--socket",
    "--compare",
))

_LOG_SUBCOMMANDS: frozenset[str] = frozenset(("slice", "grep", "facts", "triage"))


class VerificationVerdict(str, Enum):
    """Closed independent-verification outcome for a whole logical step."""

    VERIFIED_CORRECT = "verified_correct"
    VERIFIED_WRONG = "verified_wrong"
    UNVERIFIED = "unverified"
    VERIFICATION_ERROR = "verification_error"


class RecoveredCause(str, Enum):
    """Closed attribution of why a step required recovery."""

    NONE = "none"
    BROXY_FORCED = "broxy_forced"
    TASK_FIX = "task_fix"
    MIXED = "mixed"
    UNKNOWN_CAUSE = "unknown_cause"


class BroxyGroup(str, Enum):
    """Closed Broxy operation group matching efficiency1 plus excluded commands."""

    PAIRS = "pairs"
    LOGS = "logs"
    RAW = "raw"
    LOCAL = "local"
    OTHER = "other"


class CallDeliveryOutcome(str, Enum):
    """Closed controller-side delivery outcome for one Broxy CLI invocation."""

    COMPLETE = "complete"
    PARTIAL = "partial"
    FAILED = "failed"
    UNKNOWN = "unknown"


def _is_strict_nonneg_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def parse_verification(value: VerificationVerdict | str) -> VerificationVerdict:
    """Strictly parse a canonical VerificationVerdict without silent fallback."""
    if isinstance(value, VerificationVerdict):
        return value
    if not isinstance(value, str):
        raise ValueError("invalid verification verdict type")
    try:
        return VerificationVerdict(value)
    except ValueError as exc:
        raise ValueError("invalid verification verdict") from exc


def parse_recovered_cause(value: RecoveredCause | str) -> RecoveredCause:
    """Strictly parse a canonical RecoveredCause without silent fallback."""
    if isinstance(value, RecoveredCause):
        return value
    if not isinstance(value, str):
        raise ValueError("invalid recovered cause type")
    try:
        return RecoveredCause(value)
    except ValueError as exc:
        raise ValueError("invalid recovered cause") from exc


def classify_reason_family(reason: Reason) -> str:
    """Map a canonical Reason into its closed attribution family."""
    if reason in FORCED_RECOVERY_REASONS:
        return "broxy_forced"
    if reason in TASK_FIX_RECOVERY_REASONS:
        return "task_fix"
    if reason is Reason.PLANNED:
        return "planned"
    return "unknown"


def resolve_recovered_cause(
    *,
    had_recovery: bool,
    had_broxy_forced: bool,
    had_task_fix: bool,
    had_unknown: bool,
) -> RecoveredCause:
    """Resolve the step's closed recovery cause from monotonic recovery flags."""
    if not had_recovery:
        return RecoveredCause.NONE
    if had_broxy_forced and had_task_fix:
        return RecoveredCause.MIXED
    if had_unknown:
        return RecoveredCause.UNKNOWN_CAUSE
    if had_broxy_forced:
        return RecoveredCause.BROXY_FORCED
    if had_task_fix:
        return RecoveredCause.TASK_FIX
    return RecoveredCause.UNKNOWN_CAUSE


def _classify_run_args(rest: Sequence[str]) -> BroxyGroup:
    raw = False
    idx = 0
    while idx < len(rest):
        token = rest[idx]
        if token == "--":
            break
        if token in ("--help", "-h"):
            return BroxyGroup.OTHER
        if token == "--raw":
            raw = True
            idx += 1
            continue
        if token in _RUN_VALUE_FLAGS:
            idx += 2
            continue
        if token.startswith("-") and token != "-":
            flag_name, sep, _ = token.partition("=")
            if sep and flag_name in _RUN_VALUE_FLAGS:
                idx += 1
                continue
            idx += 1
            continue
        # First positional operand starts the child command (see Rust args::parse).
        break
    return BroxyGroup.RAW if raw else BroxyGroup.PAIRS


def _classify_scan_args(rest: Sequence[str]) -> BroxyGroup:
    rehydrate = False
    local_op = False
    idx = 0
    while idx < len(rest):
        token = rest[idx]
        if token == "--":
            break
        if token in ("--help", "-h"):
            return BroxyGroup.OTHER
        if token == "--rehydrate":
            rehydrate = True
        elif token in ("--handoff", "--project"):
            local_op = True
        elif token in _SCAN_VALUE_FLAGS:
            idx += 2
            continue
        idx += 1
    if rehydrate:
        return BroxyGroup.OTHER
    return BroxyGroup.LOCAL if local_op else BroxyGroup.PAIRS


def _has_help_before_ddash(rest: Sequence[str]) -> bool:
    for token in rest:
        if token == "--":
            return False
        if token in ("--help", "-h"):
            return True
    return False


def classify_broxy_group(args: Sequence[str]) -> BroxyGroup:
    """Classify Broxy CLI arguments (excluding binary path) into an efficiency1 group.

    Matches Rust `Operation::of` and `broxy-vint` `--` / `-` shorthands without
    retaining or inspecting child command text.
    """
    if not args:
        return BroxyGroup.OTHER
    first = args[0]
    rest = args[1:]
    if first == "--":
        return BroxyGroup.PAIRS
    if first == "-":
        return _classify_scan_args(rest)
    if first == "run":
        return _classify_run_args(rest)
    if first == "scan":
        return _classify_scan_args(rest)
    if first == "log":
        if len(rest) >= 1 and rest[0] in _LOG_SUBCOMMANDS and not _has_help_before_ddash(rest[1:]):
            return BroxyGroup.LOGS
        return BroxyGroup.OTHER
    if first == "reconcile":
        return BroxyGroup.OTHER if _has_help_before_ddash(rest) else BroxyGroup.LOCAL
    return BroxyGroup.OTHER


@dataclass(frozen=True)
class StepSummarySnapshot:
    """Non-sensitive whole-step summary containing only closed enums, counts, bytes, and ms."""

    outcome: StepOutcome | None
    effective_outcome: StepOutcome
    delivery: StepDelivery
    verification: VerificationVerdict
    recovered_cause: RecoveredCause
    calls: int
    collected_calls: int
    efficiency_calls: int
    log_reads: int
    raw_calls: int
    raw_switch_calls: int
    other_broxy_calls: int
    external_calls: int
    observed_output_bytes: int
    unmeasured_output_calls: int
    wall_duration_ms: int | None
    broxy_duration_ms: int | None
    broxy_duration_missing_calls: int
    lifecycle_complete: bool
    observer_failed: bool = False
    collection_disabled: bool = False
    external_in_flight: int = 0
    max_call_duration_ms: int = 0

    def __post_init__(self) -> None:
        if self.outcome is not None and not isinstance(self.outcome, StepOutcome):
            raise ValueError("invalid outcome")
        if not isinstance(self.effective_outcome, StepOutcome):
            raise ValueError("invalid effective_outcome")
        if not isinstance(self.delivery, StepDelivery):
            raise ValueError("invalid delivery")
        if not isinstance(self.verification, VerificationVerdict):
            raise ValueError("invalid verification")
        if not isinstance(self.recovered_cause, RecoveredCause):
            raise ValueError("invalid recovered_cause")
        for field_name in (
            "calls",
            "collected_calls",
            "efficiency_calls",
            "log_reads",
            "raw_calls",
            "raw_switch_calls",
            "other_broxy_calls",
            "external_calls",
            "observed_output_bytes",
            "unmeasured_output_calls",
            "broxy_duration_missing_calls",
            "external_in_flight",
            "max_call_duration_ms",
        ):
            if not _is_strict_nonneg_int(getattr(self, field_name)):
                raise ValueError(f"{field_name} must be a non-negative int")
        if self.collected_calls > self.calls:
            raise ValueError("collected_calls exceeds calls")
        if self.efficiency_calls + self.other_broxy_calls > self.calls:
            raise ValueError("group call counts exceed total calls")
        if self.external_in_flight > self.external_calls:
            raise ValueError("external_in_flight exceeds external_calls")
        if self.wall_duration_ms is not None and not _is_strict_nonneg_int(self.wall_duration_ms):
            raise ValueError("wall_duration_ms must be a non-negative int or None")
        if self.broxy_duration_ms is not None and not _is_strict_nonneg_int(self.broxy_duration_ms):
            raise ValueError("broxy_duration_ms must be a non-negative int or None")
        if (
            self.broxy_duration_ms is not None
            and self.external_calls == 0
            and self.max_call_duration_ms > self.broxy_duration_ms
        ):
            raise ValueError("max_call_duration_ms exceeds total broxy_duration_ms")
        if not isinstance(self.lifecycle_complete, bool):
            raise ValueError("lifecycle_complete must be bool")
        if not isinstance(self.observer_failed, bool):
            raise ValueError("observer_failed must be bool")
        if not isinstance(self.collection_disabled, bool):
            raise ValueError("collection_disabled must be bool")

    @property
    def zero_broxy_call(self) -> bool:
        return self.calls == 0

    @property
    def zero_read(self) -> bool:
        return self.log_reads == 0

    @property
    def had_raw_fallback(self) -> bool:
        return self.raw_calls > 0 or self.raw_switch_calls > 0

    @property
    def is_false_pass(self) -> bool:
        return (
            self.effective_outcome in (StepOutcome.FIRST_PASS, StepOutcome.RECOVERED)
            and self.verification is VerificationVerdict.VERIFIED_WRONG
        )


@runtime_checkable
class StepObserver(Protocol):
    """Opt-in observer receiving closed-enum whole-step lifecycle events (no text/IDs).

    Call-fenced observers (such as `efficiency_pilot.step_ledger.StepLease`) may
    return a monotonic `call_seq` integer from `on_call_before` /
    `on_external_call_before` and accept a keyword `call_seq` argument on
    `on_call_after` / `on_external_call_after`; `Step` forwards that token to
    every matching `after` callback when accepted while keeping legacy observers
    without `call_seq` valid.
    """

    def on_step_started(self) -> None: ...

    def on_call_before(
        self,
        group: BroxyGroup,
        action: ActionSpec,
        *,
        collected: bool,
    ) -> int | None: ...

    def on_call_after(
        self,
        group: BroxyGroup,
        action: ActionSpec,
        outcome: CallDeliveryOutcome,
        *,
        output_bytes: int | None,
        duration_ms: int | None,
        collected: bool,
    ) -> None: ...

    def on_external_call_before(self) -> int | None: ...

    def on_external_call_after(
        self,
        *,
        output_bytes: int | None,
        duration_ms: int | None,
    ) -> None: ...

    def on_lifecycle_incomplete(self) -> None: ...

    def on_step_closed(self, snapshot: StepSummarySnapshot) -> None: ...


@runtime_checkable
class ConsentGate(Protocol):
    """Optional consent capability exposed by observers and observer factories."""

    def is_collection_allowed(self) -> bool: ...


@runtime_checkable
class ConsentObserver(StepObserver, ConsentGate, Protocol):
    """StepObserver participating in bidirectional monotonic consent alignment."""

    def bind_consent_source(
        self, source: Callable[[], Mapping[str, str]]
    ) -> Callable[[], bool] | None: ...

    def on_collection_disabled(self) -> None: ...


_CONSENT_ENABLED_ENV: Mapping[str, str] = MappingProxyType({
    ENV_FEEDBACK: "1",
    ENV_EFFICIENCY: "1",
})
_CONSENT_DISABLED_ENV: Mapping[str, str] = MappingProxyType({
    ENV_FEEDBACK: "0",
    ENV_EFFICIENCY: "0",
})


def consent_flags_env(enabled: bool) -> Mapping[str, str]:
    """Return a secret-free 2-flag mapping representing current consent state."""
    return _CONSENT_ENABLED_ENV if enabled else _CONSENT_DISABLED_ENV


def disable_collection_in_env(base_env: Mapping[str, str]) -> Mapping[str, str]:
    """Return an env mapping guaranteed not to satisfy double opt-in.

    Preserves existing disabled flag values unchanged; only overwrites
    `BROXY_FEEDBACK` and `BROXY_EFFICIENCY` to `"0"` when both were `"1"`.
    """
    if not is_collection_enabled(base_env):
        return base_env
    disabled = dict(base_env)
    disabled[ENV_FEEDBACK] = "0"
    disabled[ENV_EFFICIENCY] = "0"
    return disabled


def query_consent_gate(target: object) -> bool:
    """Query an optional `ConsentGate` strictly fail-closed.

    Returns True when `target` exposes no independent consent gate, or when
    `target.is_collection_allowed()` returns strictly `True`.
    """
    hook = getattr(target, "is_collection_allowed", None)
    if not callable(hook):
        return True
    return hook() is True


def notify_collection_disabled(observer: object | None) -> None:
    """Propagate monotonic opt-out to an observer if it supports notification."""
    if observer is None:
        return
    hook = getattr(observer, "on_collection_disabled", None)
    if callable(hook):
        hook()


def bind_observer_consent_source(
    observer: object | None,
    source: Callable[[], Mapping[str, str]],
) -> Callable[[], bool] | None:
    """Bind live flags and optionally return a nonblocking same-thread lock probe."""
    hook = getattr(observer, "bind_consent_source", None)
    if callable(hook):
        probe = hook(source)
        if callable(probe):
            return probe
    return None
