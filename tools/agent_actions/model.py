"""Pure Sans-I/O domain model for Broxy agent step action labeling.

No subprocess execution, no filesystem I/O, no global os.environ access,
and no storage of commands, handles, IDs, paths, or command output.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from enum import Enum
import threading
from types import MappingProxyType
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
STEP_CONFIRMATION_STDOUT = b"recorded locally\n"
STEP_REFUSAL_EXIT_CODE = 2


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


class StepPhase(str, Enum):
    """Explicit lifecycle phase of a single logical step."""

    OPEN = "open"
    CLOSING = "closing"
    CLOSED = "closed"


class StepDelivery(str, Enum):
    """Observed delivery status of the single end-of-step `feedback step` call."""

    CONFIRMED = "confirmed"
    FAILED = "failed"
    LOST = "lost"
    SKIPPED_EMPTY = "skipped_empty"
    SKIPPED_DISABLED = "skipped_disabled"
    SKIPPED_SCOPE = "skipped_scope"


class FeedbackFailureReason(str, Enum):
    """Closed set of provable pre-write refusal reasons for `feedback step`."""

    LOCK_TIMEOUT = "lock_timeout"
    STORE_INVALID = "store_invalid"
    SIZE_LIMIT = "size_limit"
    CLOCK_SKEW = "clock_skew"
    IO_ERROR = "io_error"
    UNAVAILABLE = "unavailable"
    SPAWN_FAILED = "spawn_failed"


class FeedbackLossReason(str, Enum):
    """Closed set of reasons why `feedback step` confirmation was lost or ambiguous."""

    TIMEOUT = "timeout"
    SIGNAL = "signal"
    INTERRUPTED = "interrupted"
    LAUNCH = "spawn_uncertain"
    LEGACY = "legacy_unknown"
    POST_SPAWN_ERROR = "post_spawn_error"
    UNEXPECTED_STDOUT = "unexpected_stdout"
    CONTRADICTORY_REPLY = "contradictory_reply"
    UNPROVEN_FAILURE = "unproven_failure"


# Exact byte-for-byte Rust CLI stderr protocol for provable pre-write refusal (exit 2, empty stdout).
# SPAWN_FAILED is intentionally excluded: a subprocess can never forge a kernel pre-spawn refusal.
STEP_REFUSAL_STDERR: Mapping[bytes, FeedbackFailureReason] = MappingProxyType({
    b"broxy: could not record local step (lock_timeout)\n": FeedbackFailureReason.LOCK_TIMEOUT,
    b"broxy: could not record local step (store_invalid)\n": FeedbackFailureReason.STORE_INVALID,
    b"broxy: could not record local step (size_limit)\n": FeedbackFailureReason.SIZE_LIMIT,
    b"broxy: could not record local step (clock_skew)\n": FeedbackFailureReason.CLOCK_SKEW,
    b"broxy: could not record local step (io_error)\n": FeedbackFailureReason.IO_ERROR,
    b"broxy: could not record local step (unavailable)\n": FeedbackFailureReason.UNAVAILABLE,
})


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


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_failure_returncode(
    reason: FeedbackFailureReason,
    returncode: int | None,
) -> None:
    if reason is FeedbackFailureReason.SPAWN_FAILED:
        if returncode is not None:
            raise ValueError("spawn_failed must not carry a process returncode")
    elif returncode != STEP_REFUSAL_EXIT_CODE:
        raise ValueError("protocol pre-write refusal requires returncode 2")


def _validate_loss_returncode(
    reason: FeedbackLossReason,
    returncode: int | None,
) -> None:
    if reason in (
        FeedbackLossReason.TIMEOUT,
        FeedbackLossReason.INTERRUPTED,
        FeedbackLossReason.LAUNCH,
        FeedbackLossReason.LEGACY,
        FeedbackLossReason.POST_SPAWN_ERROR,
    ):
        if returncode is not None:
            raise ValueError(f"{reason.value} loss must not carry a process returncode")
        return
    if returncode is None:
        raise ValueError(f"{reason.value} loss requires a process returncode")
    if reason is FeedbackLossReason.SIGNAL:
        if returncode >= 0:
            raise ValueError("signal loss requires a negative returncode")
    elif reason is FeedbackLossReason.UNEXPECTED_STDOUT:
        if returncode != 0:
            raise ValueError("unexpected_stdout loss requires returncode 0")
    elif reason is FeedbackLossReason.CONTRADICTORY_REPLY:
        if returncode < 0:
            raise ValueError("contradictory_reply loss requires a non-negative returncode")
    elif reason is FeedbackLossReason.UNPROVEN_FAILURE:
        if returncode <= 0:
            raise ValueError("unproven_failure loss requires a positive returncode")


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
class FeedbackClassification:
    """Validated, raw-output-free classification of one `feedback step` attempt."""

    delivery: StepDelivery
    returncode: int | None = None
    failure_reason: FeedbackFailureReason | None = None
    loss_reason: FeedbackLossReason | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.delivery, StepDelivery):
            raise ValueError("invalid delivery status")
        if self.returncode is not None and not _is_strict_int(self.returncode):
            raise ValueError("returncode must be an int or None")
        if self.failure_reason is not None and not isinstance(
            self.failure_reason, FeedbackFailureReason
        ):
            raise ValueError("invalid feedback failure reason")
        if self.loss_reason is not None and not isinstance(
            self.loss_reason, FeedbackLossReason
        ):
            raise ValueError("invalid feedback loss reason")

        if self.delivery is StepDelivery.CONFIRMED:
            if self.returncode != 0 or self.failure_reason is not None or self.loss_reason is not None:
                raise ValueError("confirmed delivery requires returncode 0 and no failure/loss reason")
        elif self.delivery is StepDelivery.FAILED:
            if self.failure_reason is None or self.loss_reason is not None:
                raise ValueError("failed delivery requires a provable failure_reason and no loss_reason")
            _validate_failure_returncode(self.failure_reason, self.returncode)
        elif self.delivery is StepDelivery.LOST:
            if self.loss_reason is None or self.failure_reason is not None:
                raise ValueError("lost delivery requires a loss_reason and no failure_reason")
            _validate_loss_returncode(self.loss_reason, self.returncode)
        else:
            raise ValueError("FeedbackClassification only represents attempted emissions")

    @classmethod
    def confirmed(cls) -> FeedbackClassification:
        return cls(delivery=StepDelivery.CONFIRMED, returncode=0)

    @classmethod
    def spawn_failed(cls) -> FeedbackClassification:
        return cls(
            delivery=StepDelivery.FAILED,
            returncode=None,
            failure_reason=FeedbackFailureReason.SPAWN_FAILED,
        )

    @classmethod
    def refused_before_write(cls, reason: FeedbackFailureReason) -> FeedbackClassification:
        if not isinstance(reason, FeedbackFailureReason) or reason is FeedbackFailureReason.SPAWN_FAILED:
            raise ValueError("protocol refusal requires a CLI pre-write failure reason")
        return cls(
            delivery=StepDelivery.FAILED,
            returncode=STEP_REFUSAL_EXIT_CODE,
            failure_reason=reason,
        )

    @classmethod
    def lost(
        cls,
        reason: FeedbackLossReason,
        *,
        returncode: int | None = None,
    ) -> FeedbackClassification:
        return cls(
            delivery=StepDelivery.LOST,
            returncode=returncode,
            loss_reason=reason,
        )


@dataclass(frozen=True)
class StepReceipt:
    """In-memory, non-sensitive summary of a closed step.

    Stores only closed categories, counts, and exit status — never raw commands,
    paths, handles, IDs, or subprocess stdout/stderr output.
    """

    outcome: StepOutcome | None
    delivery: StepDelivery
    calls: int
    collected_calls: int
    had_recovery: bool
    lifecycle_complete: bool
    feedback_returncode: int | None = None
    failure_reason: FeedbackFailureReason | None = None
    loss_reason: FeedbackLossReason | None = None

    def __post_init__(self) -> None:
        if self.outcome is not None and not isinstance(self.outcome, StepOutcome):
            raise ValueError("invalid step outcome")
        if not isinstance(self.delivery, StepDelivery):
            raise ValueError("invalid step delivery")
        if not _is_strict_int(self.calls) or self.calls < 0:
            raise ValueError("calls must be a non-negative int")
        if (
            not _is_strict_int(self.collected_calls)
            or self.collected_calls < 0
            or self.collected_calls > self.calls
        ):
            raise ValueError("collected_calls must be within 0..calls")
        if not isinstance(self.had_recovery, bool) or not isinstance(self.lifecycle_complete, bool):
            raise ValueError("had_recovery and lifecycle_complete must be bool")
        if self.feedback_returncode is not None and not _is_strict_int(self.feedback_returncode):
            raise ValueError("feedback_returncode must be an int or None")
        if self.failure_reason is not None and not isinstance(
            self.failure_reason, FeedbackFailureReason
        ):
            raise ValueError("invalid failure_reason")
        if self.loss_reason is not None and not isinstance(
            self.loss_reason, FeedbackLossReason
        ):
            raise ValueError("invalid loss_reason")

        if self.delivery is StepDelivery.SKIPPED_EMPTY:
            if (
                self.outcome is not None
                or self.calls != 0
                or self.collected_calls != 0
                or self.feedback_returncode is not None
                or self.failure_reason is not None
                or self.loss_reason is not None
            ):
                raise ValueError("skipped_empty receipt forbids outcome, calls, returncode, and reasons")
        elif self.delivery is StepDelivery.SKIPPED_DISABLED:
            if (
                self.outcome is None
                or self.feedback_returncode is not None
                or self.failure_reason is not None
                or self.loss_reason is not None
            ):
                raise ValueError("skipped_disabled receipt requires outcome and forbids emission fields")
        elif self.delivery is StepDelivery.SKIPPED_SCOPE:
            if (
                self.outcome is None
                or self.collected_calls != self.calls
                or self.feedback_returncode is not None
                or self.failure_reason is not None
                or self.loss_reason is not None
            ):
                raise ValueError("skipped_scope receipt requires collected step and no emission fields")
        elif self.delivery is StepDelivery.CONFIRMED:
            if (
                self.outcome is None
                or self.collected_calls != self.calls
                or self.feedback_returncode != 0
                or self.failure_reason is not None
                or self.loss_reason is not None
            ):
                raise ValueError("confirmed receipt requires outcome, returncode 0, and no error reasons")
        elif self.delivery is StepDelivery.FAILED:
            if (
                self.outcome is None
                or self.collected_calls != self.calls
                or self.failure_reason is None
                or self.loss_reason is not None
            ):
                raise ValueError("failed receipt requires outcome and provable pre-write failure_reason")
            _validate_failure_returncode(self.failure_reason, self.feedback_returncode)
        elif self.delivery is StepDelivery.LOST:
            if (
                self.outcome is None
                or self.collected_calls != self.calls
                or self.failure_reason is not None
                or self.loss_reason is None
            ):
                raise ValueError("lost receipt requires outcome and loss_reason without failure_reason")
            _validate_loss_returncode(self.loss_reason, self.feedback_returncode)

    @property
    def is_confirmed(self) -> bool:
        """True only when exact protocol confirmation was observed."""
        return self.delivery is StepDelivery.CONFIRMED

    @property
    def failed_before_write(self) -> bool:
        """True only when refusal was proven to happen before any disk write."""
        return self.delivery is StepDelivery.FAILED

    @property
    def confirmation_lost(self) -> bool:
        """True when emission was attempted but confirmation was lost or contradictory."""
        return self.delivery is StepDelivery.LOST

    @property
    def may_be_recorded(self) -> bool:
        """True when a step counter increment may exist on disk (confirmed or lost)."""
        return self.delivery in (StepDelivery.CONFIRMED, StepDelivery.LOST)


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


def classify_feedback_reply(
    returncode: int,
    stdout: bytes,
    stderr: bytes,
) -> FeedbackClassification:
    """Classify a completed `feedback step` subprocess strictly by exact protocol.

    - Exact confirmation: exit 0, stdout == b"recorded locally\\n", stderr == b"".
    - Provable pre-write refusal: exit 2, stdout == b"", stderr matching one of the
      six canonical Rust `broxy: could not record local step (<code>)\\n` messages.
    - Everything else (truncated/noisy stdout, non-empty stderr on exit 0, non-empty
      stdout on non-zero exit, unknown or uncoded errors, other exit codes, signals)
      is classified as `StepDelivery.LOST` with a closed-enum loss reason and zero
      raw bytes copied into the result.
    """
    if not _is_strict_int(returncode):
        raise ValueError("returncode must be an int")
    if not isinstance(stdout, bytes) or not isinstance(stderr, bytes):
        raise ValueError("stdout and stderr must be bytes")

    if returncode < 0:
        return FeedbackClassification.lost(FeedbackLossReason.SIGNAL, returncode=returncode)

    if returncode == 0:
        if stderr:
            return FeedbackClassification.lost(
                FeedbackLossReason.CONTRADICTORY_REPLY, returncode=0
            )
        if stdout == STEP_CONFIRMATION_STDOUT:
            return FeedbackClassification.confirmed()
        return FeedbackClassification.lost(
            FeedbackLossReason.UNEXPECTED_STDOUT, returncode=0
        )

    refusal = STEP_REFUSAL_STDERR.get(stderr)
    if returncode == STEP_REFUSAL_EXIT_CODE and stdout == b"" and refusal is not None:
        return FeedbackClassification.refused_before_write(refusal)

    if stdout or refusal is not None:
        return FeedbackClassification.lost(
            FeedbackLossReason.CONTRADICTORY_REPLY, returncode=returncode
        )
    return FeedbackClassification.lost(
        FeedbackLossReason.UNPROVEN_FAILURE, returncode=returncode
    )


def classify_feedback_result(
    returncode: int,
    stdout: bytes,
    stderr: bytes = b"",
) -> StepDelivery:
    """Classify the delivery status of a completed `feedback step` subprocess."""
    return classify_feedback_reply(returncode, stdout, stderr).delivery


_TICKET_SEAL = object()


class EmissionTicket:
    """One-shot linear capability granting at most one `feedback step` emission.

    Only `StepMachine.plan_close()` can mint a ticket, and at most once per step.
    `claim_outcome()` consumes the launch right atomically so duplicate launches
    for one logical step are rejected structurally.
    """

    __slots__ = ("_machine", "_outcome", "_state", "_rlock")

    def __init__(
        self,
        *,
        _seal: object,
        machine: StepMachine,
        outcome: StepOutcome,
    ) -> None:
        if _seal is not _TICKET_SEAL:
            raise TypeError("EmissionTicket can only be minted by StepMachine.plan_close()")
        self._machine = machine
        self._outcome = outcome
        # Immutable (claimed, settled) tuple swapped atomically for lock-free signal-safe reads.
        self._state: tuple[bool, bool] = (False, False)
        self._rlock = threading.RLock()

    @property
    def outcome(self) -> StepOutcome:
        return self._outcome

    @property
    def is_claimed(self) -> bool:
        return self._state[0]

    @property
    def is_settled(self) -> bool:
        return self._state[1]

    def claim_outcome(self) -> StepOutcome:
        """Consume the single launch right; raises StepStateError on any second call."""
        if self._rlock._is_owned():
            raise StepStateError("re-entrant emission ticket claim on same thread")
        try:
            with self._rlock:
                claimed, settled = self._state
                if settled:
                    raise StepStateError("emission ticket is already settled")
                if claimed:
                    raise StepStateError("emission ticket launch right already consumed")
                self._state = (True, False)
                return self._outcome
        except BaseException:
            if self._rlock._is_owned():
                self._rlock.release()
            raise

    def _mark_settled(self, machine: StepMachine) -> None:
        if self._rlock._is_owned():
            raise StepStateError("re-entrant emission ticket settlement on same thread")
        try:
            with self._rlock:
                if self._machine is not machine:
                    raise StepStateError("emission ticket does not belong to this step")
                # Closing may unwind after settling and before publishing its receipt.
                # Repeating this internal revocation cannot grant another launch.
                claimed, _ = self._state
                self._state = (claimed, True)
        except BaseException:
            if self._rlock._is_owned():
                self._rlock.release()
            raise

    def __copy__(self) -> EmissionTicket:
        raise TypeError("EmissionTicket is a linear one-shot right and cannot be copied")

    def __deepcopy__(self, memo: object) -> EmissionTicket:
        raise TypeError("EmissionTicket is a linear one-shot right and cannot be copied")


@dataclass(frozen=True)
class CloseDecision:
    """Result of leaving `StepPhase.OPEN` via `StepMachine.plan_close()`."""

    receipt: StepReceipt | None
    ticket: EmissionTicket | None

    def __post_init__(self) -> None:
        if (self.receipt is None) == (self.ticket is None):
            raise ValueError("CloseDecision must carry either a final receipt or an emission ticket")


@dataclass(frozen=True)
class _Pending:
    outcome: StepOutcome | None
    ticket: EmissionTicket | None = None


@dataclass(frozen=True)
class _StepState:
    """Immutable state snapshot swapped atomically so interruptions never tear state."""

    calls: int = 0
    collected_calls: int = 0
    had_recovery: bool = False
    had_broxy_forced_recovery: bool = False
    had_task_fix_recovery: bool = False
    had_unknown_recovery: bool = False
    uncertain_attempt: bool = False
    lifecycle_complete: bool = True
    retry_reason: Reason | None = None
    declared: DeclaredOutcome | None = None
    verification: str = "unverified"
    collection_disabled: bool = False
    scope_inconsistent: bool = False
    unaccounted_launches: int = 0
    closing: _Pending | StepReceipt | None = None


_FORCED_RECOVERY_REASONS: frozenset[Reason] = frozenset((
    Reason.MISSING_DETAIL,
    Reason.CAPTURE_GAP,
    Reason.REFERENCE_UNAVAILABLE,
    Reason.FILTER_FAILURE,
))
_TASK_FIX_RECOVERY_REASONS: frozenset[Reason] = frozenset((
    Reason.CHILD_FAILURE,
    Reason.WRONG_REQUEST,
    Reason.CHANGED_INPUT,
))
_VERIFICATION_CODES: frozenset[str] = frozenset((
    "verified_correct",
    "verified_wrong",
    "unverified",
    "verification_error",
))


def _recovery_flags_for_reason(reason: Reason) -> tuple[bool, bool, bool]:
    if reason in _FORCED_RECOVERY_REASONS:
        return True, False, False
    if reason in _TASK_FIX_RECOVERY_REASONS:
        return False, True, False
    return False, False, True


class StepMachine:
    """Pure Sans-I/O finite state machine for a single logical step.

    Tracks only closed categories and counts (zero commands, IDs, paths, or logs).
    Phases transition monotonically: OPEN -> CLOSED (skipped) or OPEN -> CLOSING -> CLOSED.
    Every state transition publishes a fresh frozen `_StepState` in one reference swap
    so asynchronous interruptions cannot leave half-updated state, and opt-out /
    scope-mismatch / aborted-launch taints are strictly monotonic.
    """

    def __init__(self, *, complete_lifecycle: bool = True) -> None:
        if not isinstance(complete_lifecycle, bool):
            raise ValueError("complete_lifecycle must be a bool")
        self._state = _StepState(lifecycle_complete=complete_lifecycle)

    @property
    def phase(self) -> StepPhase:
        closing = self._state.closing
        if closing is None:
            return StepPhase.OPEN
        return StepPhase.CLOSING if isinstance(closing, _Pending) else StepPhase.CLOSED

    @property
    def is_closed(self) -> bool:
        # Legacy begin_close() immediately closed the machine to new calls.
        closing = self._state.closing
        return isinstance(closing, StepReceipt) or (
            isinstance(closing, _Pending) and closing.ticket is None
        )

    @property
    def calls(self) -> int:
        return self._state.calls

    @property
    def collected_calls(self) -> int:
        return self._state.collected_calls

    @property
    def had_recovery(self) -> bool:
        return self._state.had_recovery

    @property
    def had_broxy_forced_recovery(self) -> bool:
        return self._state.had_broxy_forced_recovery

    @property
    def had_task_fix_recovery(self) -> bool:
        return self._state.had_task_fix_recovery

    @property
    def had_unknown_recovery(self) -> bool:
        return self._state.had_unknown_recovery

    @property
    def verification_code(self) -> str:
        return self._state.verification

    @property
    def lifecycle_complete(self) -> bool:
        state = self._state
        return state.lifecycle_complete and state.unaccounted_launches == 0

    @property
    def collection_disabled(self) -> bool:
        state = self._state
        return state.collection_disabled or state.collected_calls != state.calls

    @property
    def scope_inconsistent(self) -> bool:
        return self._state.scope_inconsistent

    @property
    def active_retry_reason(self) -> Reason | None:
        return self._state.retry_reason

    @property
    def receipt(self) -> StepReceipt | None:
        closing = self._state.closing
        return closing if isinstance(closing, StepReceipt) else None

    def _require_open(self) -> _StepState:
        state = self._state
        if state.closing is not None:
            raise StepClosedError("step is already closed")
        return state

    def plan_call(self, *, switch: Switch | str | None = None, known: bool = True) -> ActionSpec:
        """Only label a new action when its owner can distinguish it from a retry."""
        state = self._require_open()
        if not isinstance(known, bool):
            raise ValueError("known must be a bool")
        effective_complete = state.lifecycle_complete and state.unaccounted_launches == 0
        if not known or (not effective_complete and state.retry_reason is None):
            return ActionSpec(ActionKind.UNKNOWN, switch=parse_switch(switch))
        if state.retry_reason is not None:
            return ActionSpec.repeat(reason=state.retry_reason, switch=switch)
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
        state = self._require_open()
        if reason is None:
            resolved = state.retry_reason if state.retry_reason is not None else Reason.UNKNOWN
        else:
            resolved = parse_reason(reason)
        return ActionSpec.repeat(reason=resolved, switch=switch)

    def begin_retry_attempt(self, *, reason: Reason | str = Reason.UNKNOWN) -> Reason:
        """Enter an explicitly declared retry attempt scope."""
        state = self._require_open()
        if state.retry_reason is not None:
            raise StepStateError("retry attempt is already active")
        parsed = parse_reason(reason)
        # Owners may fix the problem outside Broxy and only run a planned check here.
        if parsed is not Reason.PLANNED:
            bf, tf, unk = _recovery_flags_for_reason(parsed)
            self._state = replace(
                state,
                retry_reason=parsed,
                had_recovery=True,
                had_broxy_forced_recovery=state.had_broxy_forced_recovery or bf,
                had_task_fix_recovery=state.had_task_fix_recovery or tf,
                had_unknown_recovery=state.had_unknown_recovery or unk,
                declared=None,
                verification="verified_wrong" if state.verification == "verified_wrong" else "unverified",
            )
        else:
            self._state = replace(state, retry_reason=parsed)
        return parsed

    def end_retry_attempt(self) -> None:
        """Leave the active retry attempt scope (safe if step is closing or closed)."""
        state = self._state
        if state.retry_reason is not None:
            self._state = replace(state, retry_reason=None)

    def record_collection_disabled(self) -> None:
        """Monotonically latch collection opt-out before any potential side effect."""
        state = self._require_open()
        if not state.collection_disabled:
            self._state = replace(state, collection_disabled=True)

    def record_scope_mismatch(self) -> None:
        """Remember a change of storage scope even if closing is interrupted."""
        state = self._require_open()
        if not state.scope_inconsistent:
            self._state = replace(state, scope_inconsistent=True)

    def begin_call_launch(self, *, collected: bool, scope_consistent: bool = True) -> None:
        """Atomically publish pessimistic launch state before spawning a subprocess.

        Latches collection opt-out and scope mismatch, invalidates any prior declared
        outcome (preventing false `first_pass` if launch raises or is interrupted),
        and marks the launch unaccounted until `record_call_started()` commits it.
        """
        state = self._require_open()
        if not isinstance(collected, bool) or not isinstance(scope_consistent, bool):
            raise ValueError("collected and scope_consistent must be bool")
        self._state = replace(
            state,
            lifecycle_complete=state.lifecycle_complete and state.unaccounted_launches == 0,
            declared=None,
            verification="unverified",
            collection_disabled=state.collection_disabled or not collected,
            scope_inconsistent=state.scope_inconsistent or not scope_consistent,
            unaccounted_launches=state.unaccounted_launches + 1,
        )

    def record_call_started(self, action: ActionSpec, *, collected: bool) -> None:
        """Record that a Broxy CLI invocation was launched for this step."""
        state = self._require_open()
        if not isinstance(action, ActionSpec):
            raise ValueError("invalid action spec")
        if not isinstance(collected, bool):
            raise ValueError("collected must be a bool")
        uncertain = state.uncertain_attempt or (
            action.kind is ActionKind.UNKNOWN
            or (action.kind is ActionKind.READ and action.reason in (Reason.UNKNOWN, Reason.OTHER))
        )
        bf, tf, unk = _recovery_flags_for_reason(action.reason) if action.is_recovery else (False, False, False)
        # Any new command invalidates a previously declared outcome and verification until re-confirmed.
        self._state = replace(
            state,
            calls=state.calls + 1,
            collected_calls=state.collected_calls + (1 if collected else 0),
            had_recovery=state.had_recovery or action.is_recovery,
            had_broxy_forced_recovery=state.had_broxy_forced_recovery or bf,
            had_task_fix_recovery=state.had_task_fix_recovery or tf,
            had_unknown_recovery=state.had_unknown_recovery or unk,
            uncertain_attempt=uncertain,
            declared=None,
            verification="unverified",
            collection_disabled=state.collection_disabled or not collected,
            unaccounted_launches=(
                state.unaccounted_launches - 1 if state.unaccounted_launches > 0 else 0
            ),
        )

    def record_verification(self, verdict: str) -> None:
        """Record an independent verification verdict (closed enum value) for this step."""
        state = self._require_open()
        code = verdict.value if isinstance(verdict, Enum) else verdict
        if not isinstance(code, str) or code not in _VERIFICATION_CODES:
            raise ValueError("invalid verification verdict")
        if state.verification == "verified_wrong" and code != state.verification:
            raise StepStateError("a wrong answer requires new work before verification")
        self._state = replace(state, verification=code)

    def record_external_start(self) -> None:
        """The previous grade covers the result before this external action."""
        self._state = replace(self._require_open(), verification="unverified")

    def confirm_solved(self) -> None:
        state = self._require_open()
        self._state = replace(state, declared=DeclaredOutcome.SOLVED)

    def mark_unresolved(self) -> None:
        state = self._require_open()
        self._state = replace(state, declared=DeclaredOutcome.UNRESOLVED)

    def abandon(self) -> None:
        state = self._require_open()
        self._state = replace(state, declared=DeclaredOutcome.ABANDONED)

    def mark_unknown(self) -> None:
        state = self._require_open()
        self._state = replace(state, declared=DeclaredOutcome.UNKNOWN)

    def mark_confirmation_lost(self) -> None:
        state = self._require_open()
        self._state = replace(state, declared=DeclaredOutcome.UNKNOWN)

    def mark_lifecycle_incomplete(self) -> None:
        """Monotonically mark that attempt history is incomplete (blocks first_pass/recovered)."""
        state = self._require_open()
        self._state = replace(state, lifecycle_complete=False)

    def resolve_outcome(self, *, aborted_by_exception: bool = False) -> StepOutcome | None:
        """Determine the exact step outcome purely from explicit lifecycle facts."""
        if not isinstance(aborted_by_exception, bool):
            raise ValueError("aborted_by_exception must be a bool")
        state = self._state
        if state.calls == 0 and state.declared is None and state.unaccounted_launches == 0:
            return None
        if state.declared is DeclaredOutcome.SOLVED:
            effective_complete = state.lifecycle_complete and state.unaccounted_launches == 0
            if not effective_complete or (state.uncertain_attempt and not state.had_recovery):
                return StepOutcome.UNKNOWN
            return StepOutcome.RECOVERED if state.had_recovery else StepOutcome.FIRST_PASS
        if state.declared is DeclaredOutcome.UNRESOLVED:
            return StepOutcome.UNRESOLVED
        if state.declared is DeclaredOutcome.ABANDONED:
            return StepOutcome.ABANDONED
        if state.declared is DeclaredOutcome.UNKNOWN:
            return StepOutcome.UNKNOWN
        if aborted_by_exception:
            return StepOutcome.ABANDONED
        return StepOutcome.UNKNOWN

    def _finalize_skipped(
        self,
        state: _StepState,
        outcome: StepOutcome | None,
        delivery: StepDelivery,
        lifecycle_complete: bool,
    ) -> CloseDecision:
        receipt = StepReceipt(
            outcome=outcome,
            delivery=delivery,
            calls=state.calls,
            collected_calls=state.collected_calls,
            had_recovery=state.had_recovery,
            lifecycle_complete=lifecycle_complete,
        )
        self._state = replace(
            state,
            lifecycle_complete=lifecycle_complete,
            retry_reason=None,
            closing=receipt,
        )
        return CloseDecision(receipt=receipt, ticket=None)

    def plan_close(
        self,
        *,
        aborted_by_exception: bool = False,
        feedback_enabled: bool,
        scope_consistent: bool,
    ) -> CloseDecision:
        """Atomically leave OPEN, either skipping directly to CLOSED or minting one ticket."""
        state = self._require_open()
        if not isinstance(feedback_enabled, bool) or not isinstance(scope_consistent, bool):
            raise ValueError("feedback_enabled and scope_consistent must be bool")
        outcome = self.resolve_outcome(aborted_by_exception=aborted_by_exception)
        effective_complete = state.lifecycle_complete and state.unaccounted_launches == 0

        if outcome is None:
            return self._finalize_skipped(
                state, None, StepDelivery.SKIPPED_EMPTY, effective_complete
            )
        if state.collection_disabled or state.collected_calls != state.calls or not feedback_enabled:
            return self._finalize_skipped(
                state, outcome, StepDelivery.SKIPPED_DISABLED, effective_complete
            )
        if state.scope_inconsistent or not scope_consistent:
            return self._finalize_skipped(
                state, outcome, StepDelivery.SKIPPED_SCOPE, effective_complete
            )
        ticket = EmissionTicket(_seal=_TICKET_SEAL, machine=self, outcome=outcome)
        self._state = replace(
            state,
            lifecycle_complete=effective_complete,
            retry_reason=None,
            closing=_Pending(outcome, ticket),
        )
        return CloseDecision(receipt=None, ticket=ticket)

    def complete_close(
        self,
        ticket: EmissionTicket,
        classification: FeedbackClassification,
    ) -> StepReceipt:
        """Consume the active emission ticket and finalize CLOSING -> CLOSED once."""
        state = self._state
        if not isinstance(state.closing, _Pending):
            raise StepStateError("close receipt can only be finalized once from CLOSING")
        if not isinstance(ticket, EmissionTicket) or state.closing.ticket is not ticket:
            raise StepStateError("invalid or foreign emission ticket")
        if not isinstance(classification, FeedbackClassification):
            raise ValueError("classification must be a FeedbackClassification")
        if not ticket.is_claimed and classification.delivery is not StepDelivery.LOST:
            raise StepStateError("an unclaimed ticket cannot establish a delivery result")

        receipt = StepReceipt(
            outcome=ticket.outcome,
            delivery=classification.delivery,
            calls=state.calls,
            collected_calls=state.collected_calls,
            had_recovery=state.had_recovery,
            lifecycle_complete=state.lifecycle_complete,
            feedback_returncode=classification.returncode,
            failure_reason=classification.failure_reason,
            loss_reason=classification.loss_reason,
        )
        ticket._mark_settled(self)
        self._state = replace(state, closing=receipt)
        return receipt

    def abort_closing(self, classification: FeedbackClassification) -> StepReceipt:
        """Fail-closed settlement from CLOSING if control unwinds before normal completion."""
        state = self._state
        if not isinstance(state.closing, _Pending):
            raise StepStateError("abort_closing is only valid while CLOSING")
        if (
            not isinstance(classification, FeedbackClassification)
            or classification.delivery is not StepDelivery.LOST
        ):
            raise ValueError("abort_closing requires a LOST FeedbackClassification")
        if state.closing.ticket is not None:
            return self.complete_close(state.closing.ticket, classification)
        return self.finish_close(
            state.closing.outcome,
            classification.delivery,
            feedback_returncode=classification.returncode,
            loss_reason=classification.loss_reason,
        )

    def begin_close(self, *, aborted_by_exception: bool = False) -> StepOutcome | None:
        """Transition OPEN -> CLOSING once and return the resolved outcome, if any."""
        state = self._require_open()
        outcome = self.resolve_outcome(aborted_by_exception=aborted_by_exception)
        effective_complete = state.lifecycle_complete and state.unaccounted_launches == 0
        self._state = replace(
            state,
            lifecycle_complete=effective_complete,
            retry_reason=None,
            closing=_Pending(outcome),
        )
        return outcome

    def finish_close(
        self,
        outcome: StepOutcome | None,
        delivery: StepDelivery,
        *,
        feedback_returncode: int | None = None,
        failure_reason: FeedbackFailureReason | None = None,
        loss_reason: FeedbackLossReason | None = None,
    ) -> StepReceipt:
        """Record the immutable receipt once after `begin_close()` finalization."""
        state = self._state
        if not isinstance(state.closing, _Pending) or state.closing.ticket is not None:
            raise StepStateError("close receipt can only be finalized once")
        if outcome != state.closing.outcome:
            raise StepStateError("finish_close outcome must match begin_close outcome")
        # Legacy callers only supplied a status and a process return code.
        if delivery in (StepDelivery.LOST, StepDelivery.FAILED) and failure_reason is None and loss_reason is None:
            delivery = StepDelivery.LOST
            if feedback_returncode is None:
                loss_reason = FeedbackLossReason.LEGACY
            elif not _is_strict_int(feedback_returncode):
                raise ValueError("invalid feedback return code")
            else:
                loss_reason = classify_feedback_reply(feedback_returncode, b"", b"").loss_reason
        receipt = StepReceipt(
            outcome=outcome,
            delivery=delivery,
            calls=state.calls,
            collected_calls=state.collected_calls,
            had_recovery=state.had_recovery,
            lifecycle_complete=state.lifecycle_complete,
            feedback_returncode=feedback_returncode,
            failure_reason=failure_reason,
            loss_reason=loss_reason,
        )
        self._state = replace(state, closing=receipt)
        return receipt
