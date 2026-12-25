"""Pure Sans-I/O domain model for Broxy agent step action labeling.

No subprocess execution, no filesystem I/O, no global os.environ access,
and no storage of commands, handles, IDs, paths, or command output.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Mapping


ENV_FEEDBACK = "BROXY_FEEDBACK"
ENV_EFFICIENCY = "BROXY_EFFICIENCY"
ENV_ACTION = "BROXY_EFFICIENCY_ACTION"
ENV_PURPOSE = "BROXY_EFFICIENCY_PURPOSE"
ENV_REASON = "BROXY_EFFICIENCY_REASON"
ENV_SWITCH = "BROXY_EFFICIENCY_SWITCH"

LABEL_ENV_KEYS: tuple[str, ...] = (
    ENV_ACTION,
    ENV_PURPOSE,
    ENV_REASON,
    ENV_SWITCH,
)

MAX_LABEL_BYTES = 32
STEP_CONFIRMATION_LINE = b"recorded locally"


class Purpose(str, Enum):
    """Canonical Broxy efficiency1 purpose categories."""

    INITIAL = "initial"
    VERIFY = "verify"
    DRILL = "drill"
    RETRY = "retry"
    UNKNOWN = "unknown"


class Reason(str, Enum):
    """Canonical Broxy efficiency1 reason categories."""

    PLANNED = "planned"
    MISSING_DETAIL = "missing_detail"
    CAPTURE_GAP = "capture_gap"
    REFERENCE_UNAVAILABLE = "reference_unavailable"
    FILTER_FAILURE = "filter_failure"
    CHILD_FAILURE = "child_failure"
    WRONG_REQUEST = "wrong_request"
    CHANGED_INPUT = "changed_input"
    OTHER = "other"
    UNKNOWN = "unknown"


class Switch(str, Enum):
    """Canonical Broxy efficiency1 mode-switch categories (direct data only)."""

    UNCHANGED = "unchanged"
    TO_RAW = "to_raw"
    TO_SUMMARY = "to_summary"
    TO_TRIAGE = "to_triage"
    OTHER = "other"
    UNKNOWN = "unknown"


class StepOutcome(str, Enum):
    """Canonical Broxy efficiency1 step outcome codes for `feedback step --case`."""

    FIRST_PASS = "first_pass"
    RECOVERED = "recovered"
    UNRESOLVED = "unresolved"
    ABANDONED = "abandoned"
    UNKNOWN = "unknown"


class ActionKind(str, Enum):
    """UNKNOWN is local only. It never emits a purpose or reason."""

    UNKNOWN = "unknown"
    START = "start"
    CHECK = "check"
    READ = "read"
    REPEAT = "repeat"


class LabelProtocol(str, Enum):
    """Wire format used to pass per-call labels to a Broxy CLI process."""

    ACTION = "action"
    LEGACY_PAIR = "legacy_pair"


class StepDelivery(str, Enum):
    """Observed delivery status of the single end-of-step `feedback step` call."""

    CONFIRMED = "confirmed"
    FAILED = "failed"
    LOST = "lost"
    SKIPPED_EMPTY = "skipped_empty"
    SKIPPED_DISABLED = "skipped_disabled"
    SKIPPED_SCOPE = "skipped_scope"


class DeclaredOutcome(str, Enum):
    """Explicit outcome events supplied directly by the step owner."""

    SOLVED = "solved"
    UNRESOLVED = "unresolved"
    ABANDONED = "abandoned"
    UNKNOWN = "unknown"


class StepStateError(RuntimeError):
    """Raised when an invalid step lifecycle transition is attempted."""


class StepClosedError(StepStateError):
    """Raised when attempting to execute actions or mutate state on a closed step."""


def parse_reason(value: Reason | str) -> Reason:
    """Strictly parse a canonical Reason value without silent fallback."""
    if isinstance(value, Reason):
        return value
    if not isinstance(value, str):
        raise ValueError("invalid reason type")
    try:
        return Reason(value)
    except ValueError as exc:
        raise ValueError("invalid efficiency reason") from exc


def parse_switch(value: Switch | str | None) -> Switch | None:
    """Strictly parse an optional direct-data Switch value."""
    if value is None:
        return None
    if isinstance(value, Switch):
        return value
    if not isinstance(value, str):
        raise ValueError("invalid mode switch type")
    try:
        return Switch(value)
    except ValueError as exc:
        raise ValueError("invalid efficiency mode switch") from exc


def parse_protocol(value: LabelProtocol | str) -> LabelProtocol:
    """Strictly parse a wire label protocol mode."""
    if isinstance(value, LabelProtocol):
        return value
    if not isinstance(value, str):
        raise ValueError("invalid label protocol type")
    try:
        return LabelProtocol(value)
    except ValueError as exc:
        raise ValueError("invalid label protocol") from exc


@dataclass(frozen=True)
class ActionSpec:
    """Validated per-call action and optional direct mode switch."""

    kind: ActionKind
    reason: Reason = Reason.UNKNOWN
    switch: Switch | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.kind, ActionKind):
            raise ValueError("invalid action kind")
        if not isinstance(self.reason, Reason):
            raise ValueError("invalid efficiency reason")
        if self.switch is not None and not isinstance(self.switch, Switch):
            raise ValueError("invalid efficiency mode switch")
        if self.kind in (ActionKind.START, ActionKind.UNKNOWN) and self.reason is not Reason.UNKNOWN:
            raise ValueError("unexpected reason on initial or unlabelled call")
        if self.kind is ActionKind.CHECK and self.reason is not Reason.PLANNED:
            raise ValueError("check action requires planned reason")

    @classmethod
    def start(cls, *, switch: Switch | str | None = None) -> ActionSpec:
        return cls(ActionKind.START, Reason.UNKNOWN, parse_switch(switch))

    @classmethod
    def check(cls, *, switch: Switch | str | None = None) -> ActionSpec:
        return cls(ActionKind.CHECK, Reason.PLANNED, parse_switch(switch))

    @classmethod
    def read(
        cls,
        *,
        reason: Reason | str = Reason.UNKNOWN,
        switch: Switch | str | None = None,
    ) -> ActionSpec:
        return cls(ActionKind.READ, parse_reason(reason), parse_switch(switch))

    @classmethod
    def repeat(
        cls,
        *,
        reason: Reason | str = Reason.UNKNOWN,
        switch: Switch | str | None = None,
    ) -> ActionSpec:
        return cls(ActionKind.REPEAT, parse_reason(reason), parse_switch(switch))

    @classmethod
    def parse(cls, raw: str, *, switch: Switch | str | None = None) -> ActionSpec:
        """Parse a canonical BROXY_EFFICIENCY_ACTION string."""
        if not isinstance(raw, str) or not raw or len(raw.encode("utf-8")) > MAX_LABEL_BYTES:
            raise ValueError("invalid action token")
        if raw == ActionKind.START.value:
            return cls.start(switch=switch)
        if raw == ActionKind.CHECK.value:
            return cls.check(switch=switch)
        if raw == ActionKind.READ.value:
            return cls.read(reason=Reason.UNKNOWN, switch=switch)
        if raw == ActionKind.REPEAT.value:
            return cls.repeat(reason=Reason.UNKNOWN, switch=switch)
        if ":" in raw:
            prefix, suffix = raw.split(":", 1)
            if not suffix:
                raise ValueError("empty reason suffix in action token")
            if prefix == ActionKind.READ.value:
                return cls.read(reason=parse_reason(suffix), switch=switch)
            if prefix == ActionKind.REPEAT.value:
                return cls.repeat(reason=parse_reason(suffix), switch=switch)
        raise ValueError("invalid action token")

    @property
    def purpose(self) -> Purpose:
        if self.kind is ActionKind.UNKNOWN:
            return Purpose.UNKNOWN
        if self.kind is ActionKind.START:
            return Purpose.INITIAL
        if self.kind is ActionKind.CHECK:
            return Purpose.VERIFY
        if self.kind is ActionKind.READ:
            return Purpose.DRILL
        return Purpose.RETRY

    @property
    def is_recovery(self) -> bool:
        """Return True if this action represents follow-up recovery rather than first pass."""
        if self.reason is Reason.PLANNED:
            return False
        if self.kind is ActionKind.REPEAT:
            return True
        if self.kind is ActionKind.READ:
            return self.reason not in (Reason.UNKNOWN, Reason.OTHER)
        return False

    def to_action_value(self) -> str | None:
        """Encode as canonical BROXY_EFFICIENCY_ACTION value."""
        if self.kind is ActionKind.UNKNOWN:
            return None
        if self.kind is ActionKind.START:
            return ActionKind.START.value
        if self.kind is ActionKind.CHECK:
            return ActionKind.CHECK.value
        if self.reason is Reason.UNKNOWN:
            return self.kind.value
        token = f"{self.kind.value}:{self.reason.value}"
        if len(token.encode("utf-8")) > MAX_LABEL_BYTES:
            raise ValueError("encoded action exceeds Broxy label byte limit")
        return token

    def to_legacy_pair(self) -> tuple[str, str]:
        """Encode as canonical (BROXY_EFFICIENCY_PURPOSE, BROXY_EFFICIENCY_REASON) pair."""
        return (self.purpose.value, self.reason.value)


@dataclass(frozen=True)
class StepReceipt:
    """In-memory, non-sensitive summary of a closed step."""

    outcome: StepOutcome | None
    delivery: StepDelivery
    calls: int
    collected_calls: int
    had_recovery: bool
    lifecycle_complete: bool
    feedback_returncode: int | None = None


def is_collection_enabled(env: Mapping[str, str]) -> bool:
    """Return True strictly when double opt-in (BROXY_FEEDBACK=1 and BROXY_EFFICIENCY=1) holds."""
    return env.get(ENV_FEEDBACK) == "1" and env.get(ENV_EFFICIENCY) == "1"


def _scrubbed_env(base_env: Mapping[str, str]) -> dict[str, str]:
    copied = dict(base_env)
    for key in LABEL_ENV_KEYS:
        copied.pop(key, None)
    return copied


def prepare_call_env(
    base_env: Mapping[str, str],
    action: ActionSpec,
    protocol: LabelProtocol = LabelProtocol.ACTION,
) -> tuple[dict[str, str], bool]:
    """Build a fresh per-call env dict without mutating base_env or enabling opt-in flags.

    Stale inherited BROXY_EFFICIENCY_{ACTION,PURPOSE,REASON,SWITCH} variables are always
    removed so old pairs cannot shadow BROXY_EFFICIENCY_ACTION and switches never leak.
    """
    env = _scrubbed_env(base_env)
    enabled = is_collection_enabled(env)
    if not enabled:
        # A launcher can default absent or empty flags to 1. Carry the refusal across it.
        for key in (ENV_FEEDBACK, ENV_EFFICIENCY):
            if not env.get(key):
                env[key] = "0"
        return env, False
    if protocol is LabelProtocol.ACTION:
        token = action.to_action_value()
        if token is not None:
            env[ENV_ACTION] = token
    elif protocol is LabelProtocol.LEGACY_PAIR:
        purpose, reason = action.to_legacy_pair()
        env[ENV_PURPOSE] = purpose
        env[ENV_REASON] = reason
    else:
        raise ValueError("invalid label protocol")
    if action.switch is not None:
        env[ENV_SWITCH] = action.switch.value
    return env, True


def prepare_feedback_env(base_env: Mapping[str, str]) -> tuple[dict[str, str], bool]:
    """Build a fresh env dict for `feedback step --case <...>` without enabling opt-in flags."""
    env = _scrubbed_env(base_env)
    return env, is_collection_enabled(env)


def classify_feedback_result(returncode: int, stdout: bytes) -> StepDelivery:
    """Classify the delivery status of a completed `feedback step` subprocess."""
    if returncode == 0:
        if stdout.strip() == STEP_CONFIRMATION_LINE:
            return StepDelivery.CONFIRMED
        return StepDelivery.LOST
    if returncode < 0:
        return StepDelivery.LOST
    return StepDelivery.FAILED


class StepMachine:
    """Pure Sans-I/O finite state machine for a single logical step.

    Tracks only closed categories and counts (zero commands, IDs, paths, or logs).
    """

    def __init__(self, *, complete_lifecycle: bool = True) -> None:
        if not isinstance(complete_lifecycle, bool):
            raise ValueError("complete_lifecycle must be a bool")
        self._calls: int = 0
        self._collected_calls: int = 0
        self._had_recovery: bool = False
        self._uncertain_attempt = False
        self._lifecycle_complete: bool = complete_lifecycle
        self._retry_reason: Reason | None = None
        self._declared: DeclaredOutcome | None = None
        self._closed: bool = False
        self._receipt: StepReceipt | None = None

    @property
    def is_closed(self) -> bool:
        return self._closed

    @property
    def calls(self) -> int:
        return self._calls

    @property
    def collected_calls(self) -> int:
        return self._collected_calls

    @property
    def had_recovery(self) -> bool:
        return self._had_recovery

    @property
    def lifecycle_complete(self) -> bool:
        return self._lifecycle_complete

    @property
    def active_retry_reason(self) -> Reason | None:
        return self._retry_reason

    @property
    def receipt(self) -> StepReceipt | None:
        return self._receipt

    def _require_open(self) -> None:
        if self._closed:
            raise StepClosedError("step is already closed")

    def plan_call(self, *, switch: Switch | str | None = None, known: bool = True) -> ActionSpec:
        """Only label a new action when its owner can distinguish it from a retry."""
        self._require_open()
        if not isinstance(known, bool):
            raise ValueError("known must be a bool")
        if not known or (not self._lifecycle_complete and self._retry_reason is None):
            return ActionSpec(ActionKind.UNKNOWN, switch=parse_switch(switch))
        if self._retry_reason is not None:
            return ActionSpec.repeat(reason=self._retry_reason, switch=switch)
        return ActionSpec.start(switch=switch)

    def plan_check(self, *, switch: Switch | str | None = None) -> ActionSpec:
        self._require_open()
        return ActionSpec.check(switch=switch)

    def plan_read(
        self,
        *,
        reason: Reason | str = Reason.UNKNOWN,
        switch: Switch | str | None = None,
    ) -> ActionSpec:
        self._require_open()
        return ActionSpec.read(reason=reason, switch=switch)

    def plan_repeat(
        self,
        *,
        reason: Reason | str | None = None,
        switch: Switch | str | None = None,
    ) -> ActionSpec:
        self._require_open()
        if reason is None:
            resolved = self._retry_reason if self._retry_reason is not None else Reason.UNKNOWN
        else:
            resolved = parse_reason(reason)
        return ActionSpec.repeat(reason=resolved, switch=switch)

    def begin_retry_attempt(self, *, reason: Reason | str = Reason.UNKNOWN) -> Reason:
        """Enter an explicitly declared retry attempt scope."""
        self._require_open()
        if self._retry_reason is not None:
            raise StepStateError("retry attempt is already active")
        parsed = parse_reason(reason)
        self._retry_reason = parsed
        # Owners may fix the problem outside Broxy and only run a planned check here.
        if parsed is not Reason.PLANNED:
            self._had_recovery = True
            self._declared = None
        return parsed

    def end_retry_attempt(self) -> None:
        """Leave the active retry attempt scope (safe if step was already closed)."""
        self._retry_reason = None

    def record_call_started(self, action: ActionSpec, *, collected: bool) -> None:
        """Record that a Broxy CLI invocation was launched for this step."""
        self._require_open()
        self._calls += 1
        if collected:
            self._collected_calls += 1
        if action.is_recovery:
            self._had_recovery = True
        if action.kind is ActionKind.UNKNOWN or (
            action.kind is ActionKind.READ and action.reason in (Reason.UNKNOWN, Reason.OTHER)
        ):
            self._uncertain_attempt = True
        # Any new command invalidates a previously declared outcome until re-confirmed.
        self._declared = None

    def confirm_solved(self) -> None:
        self._require_open()
        self._declared = DeclaredOutcome.SOLVED

    def mark_unresolved(self) -> None:
        self._require_open()
        self._declared = DeclaredOutcome.UNRESOLVED

    def abandon(self) -> None:
        self._require_open()
        self._declared = DeclaredOutcome.ABANDONED

    def mark_unknown(self) -> None:
        self._require_open()
        self._declared = DeclaredOutcome.UNKNOWN

    def mark_confirmation_lost(self) -> None:
        self._require_open()
        self._declared = DeclaredOutcome.UNKNOWN

    def mark_lifecycle_incomplete(self) -> None:
        """Monotonically mark that attempt history is incomplete (blocks first_pass/recovered)."""
        self._require_open()
        self._lifecycle_complete = False

    def resolve_outcome(self, *, aborted_by_exception: bool = False) -> StepOutcome | None:
        """Determine the exact step outcome purely from explicit lifecycle facts."""
        if self._calls == 0 and self._declared is None:
            return None
        if self._declared is DeclaredOutcome.SOLVED:
            if not self._lifecycle_complete or (self._uncertain_attempt and not self._had_recovery):
                return StepOutcome.UNKNOWN
            return StepOutcome.RECOVERED if self._had_recovery else StepOutcome.FIRST_PASS
        if self._declared is DeclaredOutcome.UNRESOLVED:
            return StepOutcome.UNRESOLVED
        if self._declared is DeclaredOutcome.ABANDONED:
            return StepOutcome.ABANDONED
        if self._declared is DeclaredOutcome.UNKNOWN:
            return StepOutcome.UNKNOWN
        if aborted_by_exception:
            return StepOutcome.ABANDONED
        return StepOutcome.UNKNOWN

    def begin_close(self, *, aborted_by_exception: bool = False) -> StepOutcome | None:
        """Transition OPEN -> CLOSED once and return the outcome to emit, if any."""
        if self._closed:
            raise StepClosedError("step is already closed")
        self._retry_reason = None
        outcome = self.resolve_outcome(aborted_by_exception=aborted_by_exception)
        self._closed = True
        return outcome

    def finish_close(
        self,
        outcome: StepOutcome | None,
        delivery: StepDelivery,
        *,
        feedback_returncode: int | None = None,
    ) -> StepReceipt:
        """Record the immutable receipt once after finalization."""
        if not self._closed or self._receipt is not None:
            raise StepStateError("close receipt can only be finalized once")
        receipt = StepReceipt(
            outcome=outcome,
            delivery=delivery,
            calls=self._calls,
            collected_calls=self._collected_calls,
            had_recovery=self._had_recovery,
            lifecycle_complete=self._lifecycle_complete,
            feedback_returncode=feedback_returncode,
        )
        self._receipt = receipt
        return receipt
