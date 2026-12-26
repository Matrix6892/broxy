"""Durable private fact-gap storage and single-owner controller adapter for Broxy steps.

Wraps `agent_actions.BroxyActions` / `Step` and `step_ledger.TrialStore` /
`ArmLedger` / `StepLease` without modifying existing trial files or re-running commands.

Core lifecycle invariants:
- Single ownership: `FactArmLedger.begin_step()` / `step()` / `observer_factory()` are
  the sole creators of `FactStepLease` and exclusively own any inner `StepLease`.
  Split-ownership attachment (`observe_step`) and raw `.trial_lease` access do not exist.
- Pre-call sealing: verifiable conditions are declared strictly before the first Broxy
  call or any stage payload; post-call questions are typed as `new_question`.
- Monotonic consent: `BROXY_FEEDBACK=1` and `BROXY_EFFICIENCY=1` are checked before and
  after every callback and at every stage; denial permanently latches opt-out for the
  lease and immediately releases all in-memory conditions.
- Frozen partial settlement: `FINISHING` / `EXPIRING` freeze the commit decision once
  the inner trial ledger settles and strictly separate `finish()` from `expire()`.
- Cancellation honesty: non-`Exception` `BaseException` marks incompleteness and always
  re-raises the cancellation.
- First-call fencing: auto-observed `broxy_first` is bound strictly to the first
  reserved `call_seq` even under direct `session.step.call`, exceptions, or concurrent
  reverse return order; otherwise it stays honestly `unknown`.
"""

from __future__ import annotations

from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass
from enum import Enum
import math
import os
from pathlib import Path
import subprocess
import sys
import threading
from types import MappingProxyType
from typing import Any, Callable, Iterator, Mapping, Sequence

_TOOLS_DIR = Path(__file__).resolve().parent.parent
if str(_TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(_TOOLS_DIR))

from agent_actions import (  # noqa: E402
    ActionSpec,
    BroxyActions,
    BroxyGroup,
    CallDeliveryOutcome,
    ExternalCallScope,
    Purpose,
    Reason,
    RecoveredCause,
    Step,
    StepDelivery,
    StepOutcome,
    StepSummarySnapshot,
    VerificationVerdict,
    is_collection_enabled,
    parse_recovered_cause,
    parse_verification,
)
from agent_actions.accounting import consent_flags_env  # noqa: E402

if __package__:
    from . import fact_schema as _fs
    from . import step_ledger as _sl
    from . import step_schema as _ss
    from .fact_predicates import FactCondition, StageEvaluation
else:
    import fact_schema as _fs  # type: ignore[no-redef]
    import step_ledger as _sl  # type: ignore[no-redef]
    import step_schema as _ss  # type: ignore[no-redef]
    from fact_predicates import FactCondition, StageEvaluation  # type: ignore[no-redef]

ArmLedger = _sl.ArmLedger
StepLease = _sl.StepLease
TrialStore = _sl.TrialStore
Busy = _fs.Busy
CheckClassification = _fs.CheckClassification
Refusal = _fs.Refusal
number = _fs.number
require = _fs.require

_OWNER_SEAL = object()
_VALID_STREAMS = frozenset(("combined", "stdout", "stderr"))
_FORCED_OTHER_REASONS = frozenset((
    Reason.CAPTURE_GAP,
    Reason.REFERENCE_UNAVAILABLE,
    Reason.FILTER_FAILURE,
))


class DetailClaim(str, Enum):
    """Closed claim category linking a check or step to Broxy missing-detail drills."""

    MISSING_DETAIL = "missing_detail"
    OTHER_FORCED = "other_forced"
    NON_FORCED = "non_forced"
    UNKNOWN_CLAIM = "unknown_claim"


def parse_detail_claim(value: DetailClaim | str) -> DetailClaim:
    if isinstance(value, DetailClaim):
        return value
    if type(value) is not str or value not in _fs.DETAIL_CLAIMS:
        raise Refusal("invalid_claim")
    return DetailClaim(value)


@dataclass(frozen=True)
class ConditionHandle:
    """Opaque in-memory handle for a declared condition or new question (never persisted)."""

    index: int
    is_new_question: bool = False

    def __repr__(self) -> str:
        return f"<ConditionHandle:{'new#' if self.is_new_question else '#'}{self.index}>"

    __str__ = __repr__


class _LeaseState(str, Enum):
    ACTIVE = "active"
    FINISHING = "finishing"
    EXPIRING = "expiring"
    SETTLED = "settled"
    UNCERTAIN = "uncertain"


@dataclass
class _TrackedCondition:
    handle: ConditionHandle
    condition: FactCondition
    source: StageEvaluation = StageEvaluation("unknown")
    broxy_first: StageEvaluation = StageEvaluation("unknown")
    client_visible: StageEvaluation = StageEvaluation("unknown")
    final_answer: StageEvaluation = StageEvaluation("unknown")
    explicit_claim: str | None = None


@dataclass
class _TrackedNewQuestion:
    handle: ConditionHandle
    explicit_claim: str | None = None


@dataclass
class _SessionCallToken:
    broxy_stream: str
    call_seq: int | None = None


@dataclass(frozen=True)
class _FrozenFinish:
    classifications: tuple[CheckClassification, ...]
    verification: str
    step_had_missing_detail: bool
    effective_day: int
    resolved_outcome: str
    resolved_ack: str
    resolved_recovered_cause: str
    req_wall_duration_ms: int | None
    req_tokens: tuple[int, int, int] | None
    side_effect: str | None
    repeated_effect_count: int


def _validate_step_env_mapping(env: Mapping[str, str]) -> Mapping[str, str]:
    require(isinstance(env, Mapping), "invalid_config")
    copied: dict[str, str] = {}
    for key, value in env.items():
        require(
            type(key) is str and type(value) is str
            and bool(key) and "=" not in key and "\x00" not in key and "\x00" not in value,
            "invalid_config",
        )
        try:
            os.fsencode(key)
            os.fsencode(value)
        except UnicodeEncodeError:
            pass
        else:
            copied[key] = value
            continue
        # Do not retain the source value through an exception chain.
        raise Refusal("invalid_config")
    return MappingProxyType(copied)


def _validate_step_cwd(cwd: str | os.PathLike[str] | None) -> str | None:
    if cwd is None:
        return None
    require(not isinstance(cwd, (bytes, bytearray)), "invalid_config")
    try:
        raw = os.fspath(cwd)
        require(type(raw) is str and bool(raw) and "\x00" not in raw, "invalid_config")
        os.fsencode(raw)
    except (TypeError, UnicodeEncodeError):
        pass
    else:
        return raw
    raise Refusal("invalid_config")


def _validate_step_timeout(timeout: float | None) -> float | None:
    if timeout is None:
        return None
    require(not isinstance(timeout, bool) and isinstance(timeout, (int, float)), "invalid_config")
    num = float(timeout)
    require(math.isfinite(num) and num > 0.0, "invalid_config")
    return num


def _compose_env_providers(
    first: Callable[[], Mapping[str, str]],
    second: Callable[[], Mapping[str, str]],
) -> Callable[[], Mapping[str, str]]:
    """Conjunctively compose two consent providers, checking before and after each callback."""

    def _combined() -> Mapping[str, str]:
        env1 = first()
        require(isinstance(env1, Mapping), "invalid_config")
        if not is_collection_enabled(env1):
            return consent_flags_env(False)
        env2 = second()
        require(isinstance(env2, Mapping), "invalid_config")
        if not is_collection_enabled(env2) or not is_collection_enabled(env1):
            return consent_flags_env(False)
        env1_after = first()
        require(isinstance(env1_after, Mapping), "invalid_config")
        if not is_collection_enabled(env1_after) or not is_collection_enabled(env2):
            return consent_flags_env(False)
        return consent_flags_env(True)

    return _combined


def _combine_streams(
    stdout: bytes | str | None, stderr: bytes | str | None, *, stream: str
) -> bytes | str | None:
    require(stream in _VALID_STREAMS, "invalid_config")
    if stream == "stdout":
        if stdout is not None:
            require(type(stdout) in (bytes, str), "invalid_payload")
        return stdout
    if stream == "stderr":
        if stderr is not None:
            require(type(stderr) in (bytes, str), "invalid_payload")
        return stderr
    if stdout is None and stderr is None:
        return None
    if stdout is None:
        require(type(stderr) in (bytes, str), "invalid_payload")
        return stderr
    if stderr is None:
        require(type(stdout) in (bytes, str), "invalid_payload")
        return stdout
    require(type(stdout) in (bytes, str) and type(stderr) is type(stdout), "invalid_payload")
    if not stdout:
        return stderr
    if not stderr:
        return stdout
    return (stdout + b"\n" + stderr) if type(stdout) is bytes else (stdout + "\n" + stderr)  # type: ignore[operator]


def _extract_broxy_payload(
    payload: subprocess.CompletedProcess[Any] | bytes | str | None,
    *,
    stderr: bytes | str | None,
    stream: str,
) -> bytes | str | None:
    require(stream in _VALID_STREAMS, "invalid_config")
    if isinstance(payload, subprocess.CompletedProcess):
        require(stderr is None, "invalid_payload")
        return _combine_streams(payload.stdout, payload.stderr, stream=stream)
    return None if (payload is None and stderr is None) else _combine_streams(payload, stderr, stream=stream)


def _classify_action_claim(action: ActionSpec) -> str:
    if action.purpose in (Purpose.DRILL, Purpose.RETRY):
        if action.reason is Reason.MISSING_DETAIL:
            return DetailClaim.MISSING_DETAIL.value
        if action.reason in _FORCED_OTHER_REASONS:
            return DetailClaim.OTHER_FORCED.value
        if action.reason in (Reason.UNKNOWN, Reason.OTHER):
            return DetailClaim.UNKNOWN_CLAIM.value
        return DetailClaim.NON_FORCED.value
    return DetailClaim.UNKNOWN_CLAIM.value if action.purpose is Purpose.UNKNOWN else DetailClaim.NON_FORCED.value


class FactStepLease:
    """Single-owner, fenced controller lease for 4-stage fact-gap observation."""

    def __init__(
        self,
        fact_ledger: FactArmLedger,
        *,
        step_seq: int,
        initial_conditions: Sequence[FactCondition] = (),
        trial_lease: StepLease | None = None,
        auto_finish: bool = True,
        _owner_seal: object = None,
    ) -> None:
        require(_owner_seal is _OWNER_SEAL, "invalid_config")
        require(number(step_seq) >= 1 and type(auto_finish) is bool, "invalid_config")
        self._fact_ledger = fact_ledger
        self._step_seq = step_seq
        self._trial_lease = trial_lease
        self._auto_finish = auto_finish
        self._lock = threading.RLock()
        self._call_tokens = threading.local()

        self._state = _LeaseState.ACTIVE
        self._frozen_finish: _FrozenFinish | None = None
        self._frozen_expire_day: int | None = None

        self._pre_call_sealed = False
        self._accounting_incomplete = False
        self._disk_incomplete = False
        self._opted_out = False
        self._step_env_source: Callable[[], Mapping[str, str]] | None = None
        self._step_attached = False
        self._step_closed = False
        self._step_snapshot: StepSummarySnapshot | None = None

        self._conditions: list[_TrackedCondition] = []
        self._new_questions: list[_TrackedNewQuestion] = []
        for idx, cond in enumerate(initial_conditions, 1):
            require(type(cond) is FactCondition, "invalid_condition")
            self._conditions.append(_TrackedCondition(ConditionHandle(idx, False), cond))

        self._observed_stages: set[str] = set()
        self._first_call_seen = False
        self._first_call_seq: int | None = None
        self._first_call_locked_unobserved = False
        self._first_broxy_delivery = "no_broxy_call"
        self._first_broxy_incomplete_capture = False

        self._in_flight_broxy_calls = 0
        self._standalone_call_seq = 0
        self._standalone_active_calls: dict[int, str] = {}
        self._standalone_opt_out: dict[str, int] = {"broxy": 0, "external": 0}

        self._observed_claims: Counter[str] = Counter()
        self._session_owns_first = False
        self._explicit_step_missing_detail = False
        self._last_classifications: tuple[CheckClassification, ...] = ()

    @property
    def step_seq(self) -> int:
        return self._step_seq

    @property
    def verification_conflict(self) -> bool:
        return self._trial_lease is not None and self._trial_lease.verification_conflict

    @property
    def trial_step_seq(self) -> int | None:
        return None if self._trial_lease is None else self._trial_lease.step_seq

    @property
    def is_settled(self) -> bool:
        return self._state is _LeaseState.SETTLED

    @property
    def is_uncertain(self) -> bool:
        return self._state is _LeaseState.UNCERTAIN

    @property
    def accounting_incomplete(self) -> bool:
        return self._accounting_incomplete

    @property
    def pre_call_sealed(self) -> bool:
        return self._pre_call_sealed

    @property
    def condition_handles(self) -> tuple[ConditionHandle, ...]:
        with self._lock:
            return tuple(item.handle for item in self._conditions)

    @property
    def last_classifications(self) -> tuple[CheckClassification, ...]:
        """Closed-enum classifications produced at finish() (zero text/IDs/keys)."""
        return self._last_classifications

    def _release_conditions_locked(self) -> None:
        self._conditions.clear()
        self._new_questions.clear()

    def _require_mutable_locked(self) -> None:
        if self._state is _LeaseState.SETTLED:
            raise Refusal("already_finished")
        if self._state is _LeaseState.UNCERTAIN:
            raise Refusal("ambiguous_fact_lease")
        if self._state is _LeaseState.FINISHING:
            raise Refusal("already_finishing")
        if self._state is _LeaseState.EXPIRING:
            raise Refusal("already_expiring")

    def _mark_uncertain(self) -> None:
        with self._lock:
            self._state = _LeaseState.UNCERTAIN
            self._release_conditions_locked()

    def owns_step_lock(self) -> bool:
        """Non-blocking lock ownership probe for signal re-entry protection."""
        return self._lock._is_owned() or (
            self._trial_lease is not None and self._trial_lease.owns_step_lock()
        )

    def _extra_step_consent(self) -> bool:
        if self._opted_out:
            return False
        source = self._step_env_source
        if source is None:
            return True
        env = source()
        require(isinstance(env, Mapping), "invalid_config")
        return is_collection_enabled(env)

    def _latch_opt_out_locked(self) -> None:
        self._opted_out = True
        self._accounting_incomplete = True
        self._release_conditions_locked()
        if self._trial_lease is not None:
            self._trial_lease.on_collection_disabled()

    def _has_consent_locked(self, env: Mapping[str, str] | None = None) -> bool:
        if self._opted_out:
            self._release_conditions_locked()
            return False
        try:
            with self._fact_ledger._scoped_consent(
                self._extra_step_consent, on_denied=self._latch_opt_out_locked
            ):
                if not self._fact_ledger.has_consent(env):
                    self._latch_opt_out_locked()
                    return False
                if self._trial_lease is not None:
                    if not self._trial_lease.is_collection_allowed() or not self._fact_ledger.has_consent(env):
                        self._latch_opt_out_locked()
                        return False
        except BaseException:
            self._latch_opt_out_locked()
            raise
        if self._opted_out:
            self._release_conditions_locked()
            return False
        return True

    def bind_consent_source(self, source: Callable[[], Mapping[str, str]]) -> Callable[[], bool]:
        require(callable(source), "invalid_config")
        with self._lock:
            previous = self._step_env_source
            self._step_env_source = source if previous is None else _compose_env_providers(previous, source)
            if self._trial_lease is not None:
                self._trial_lease.bind_consent_source(source)
            self._has_consent_locked()
            return self.owns_step_lock

    def on_collection_disabled(self) -> None:
        with self._lock:
            self._latch_opt_out_locked()

    def is_collection_allowed(self) -> bool:
        with self._lock:
            return self._has_consent_locked()

    def _mutate_fact_locked(
        self,
        fn: Callable[[dict[str, Any], int], None],
        *,
        day: int | None = None,
        env: Mapping[str, str] | None = None,
        require_consent: bool = True,
        allow_flags_off: bool = False,
    ) -> dict[str, Any] | None:
        prev_state = self._state

        def writing() -> None:
            # Until publication returns, the outcome of a write is unknown.
            # Its conditions still belong to this lease on successful return.
            self._state = _LeaseState.UNCERTAIN

        try:
            with self._fact_ledger._scoped_consent(
                self._extra_step_consent, on_denied=self._latch_opt_out_locked
            ):
                state = self._fact_ledger._mutate(
                    fn, day=day, require_consent=require_consent,
                    env=env, on_before_write=writing,
                )
        except BaseException as exc:
            if self._state is _LeaseState.UNCERTAIN:
                self._release_conditions_locked()
            elif allow_flags_off and isinstance(exc, Refusal) and str(exc) == "flags_off":
                self._latch_opt_out_locked()
                return None
            elif self._state is _LeaseState.ACTIVE and not isinstance(exc, Exception):
                self._mark_incomplete_on_cancel_locked()
            raise
        self._state = prev_state
        return state

    def _call_trial_locked(self, fn: Callable[[StepLease], Any], *, taint_on_exc: bool = False) -> Any:
        assert self._trial_lease is not None
        try:
            return fn(self._trial_lease)
        except BaseException as exc:
            if taint_on_exc:
                self._accounting_incomplete = True
            if not isinstance(exc, Exception):
                self._mark_incomplete_on_cancel_locked()
            raise

    def _persist_incomplete_locked(self) -> None:
        if self._disk_incomplete or self._opted_out or self._state is not _LeaseState.ACTIVE:
            return
        if not self._has_consent_locked():
            return
        res = self._mutate_fact_locked(
            lambda st, d: _fs.apply_fact_mark_incomplete(
                st, d, expected_step_seq=self._step_seq, expected_owner="controller"
            ),
            allow_flags_off=True,
        )
        if res is not None:
            self._disk_incomplete = True

    def _mark_incomplete_on_cancel_locked(self) -> None:
        """Best-effort durable incompleteness taint on BaseException cancellation."""
        self._accounting_incomplete = True
        if self._state is not _LeaseState.ACTIVE or self._opted_out:
            return
        try:
            if not self._has_consent_locked():
                return
            if (
                self._trial_lease is not None
                and not self._trial_lease.is_settled
                and not self._trial_lease.is_uncertain
            ):
                try:
                    self._trial_lease.on_lifecycle_incomplete()
                except Exception:
                    pass
            if self._has_consent_locked():
                try:
                    self._persist_incomplete_locked()
                except Exception:
                    pass
        except Exception:
            pass

    def _mark_incomplete_on_cancel(self) -> None:
        with self._lock:
            self._mark_incomplete_on_cancel_locked()

    def _seal_pre_call_locked(self, *, persist: bool = True) -> bool:
        if self._pre_call_sealed:
            return self._has_consent_locked()
        if not self._has_consent_locked():
            self._pre_call_sealed = True
            return False
        if persist:
            res = self._mutate_fact_locked(
                lambda st, d: _fs.apply_fact_seal(
                    st, d, expected_step_seq=self._step_seq, expected_owner="controller"
                ),
                allow_flags_off=True,
            )
            if res is None:
                self._pre_call_sealed = True
                return False
        self._pre_call_sealed = True
        return self._has_consent_locked()

    def seal_pre_call(self) -> None:
        """Explicitly seal pre-call declarations (called automatically on first call or observe_*)."""
        with self._lock:
            self._require_mutable_locked()
            require(self._has_consent_locked(), "flags_off")
            if not self._seal_pre_call_locked(persist=True):
                raise Refusal("flags_off")

    def declare_condition(self, condition: FactCondition) -> ConditionHandle:
        """Register one verifiable condition strictly BEFORE the first call and any stage observation."""
        require(type(condition) is FactCondition, "invalid_condition")
        with self._lock:
            self._require_mutable_locked()
            require(not self._step_closed, "already_finished")
            require(not self._pre_call_sealed, "pre_call_sealed")
            require(self._has_consent_locked(), "flags_off")
            self._mutate_fact_locked(
                lambda st, d: _fs.apply_fact_declare(
                    st, d, expected_step_seq=self._step_seq, expected_owner="controller", count=1
                ),
            )
            require(self._has_consent_locked(), "flags_off")
            handle = ConditionHandle(len(self._conditions) + 1, False)
            self._conditions.append(_TrackedCondition(handle, condition))
            return handle

    def record_new_question(self, *, claim: DetailClaim | str | None = None) -> ConditionHandle:
        """Record a post-call new question (only valid after pre-call is sealed)."""
        parsed_claim = parse_detail_claim(claim).value if claim is not None else None
        with self._lock:
            self._require_mutable_locked()
            require(self._pre_call_sealed, "pre_call_not_sealed")
            require(self._has_consent_locked(), "flags_off")
            self._mutate_fact_locked(
                lambda st, d: _fs.apply_fact_new_question(
                    st, d, expected_step_seq=self._step_seq, expected_owner="controller", count=1
                ),
            )
            require(self._has_consent_locked(), "flags_off")
            handle = ConditionHandle(len(self._new_questions) + 1, True)
            self._new_questions.append(_TrackedNewQuestion(handle, parsed_claim))
            return handle

    def _lookup_handle_locked(self, handle: ConditionHandle) -> _TrackedCondition | _TrackedNewQuestion:
        require(type(handle) is ConditionHandle, "unknown_handle")
        items = self._new_questions if handle.is_new_question else self._conditions
        for item in items:
            if item.handle is handle:
                return item
        raise Refusal("unknown_handle")

    def mark_claim(self, handle: ConditionHandle, claim: DetailClaim | str) -> None:
        """Attach an explicit closed claim category to one in-memory condition handle."""
        require(isinstance(handle, ConditionHandle), "unknown_handle")
        parsed = parse_detail_claim(claim).value
        with self._lock:
            self._require_mutable_locked()
            if not self._has_consent_locked():
                return
            self._lookup_handle_locked(handle).explicit_claim = parsed

    def note_missing_detail(self, handle: ConditionHandle | None = None) -> None:
        """Note a `missing_detail` claim (optionally bound directly to one handle)."""
        if handle is not None:
            require(isinstance(handle, ConditionHandle), "unknown_handle")
        with self._lock:
            self._require_mutable_locked()
            if not self._has_consent_locked():
                return
            if handle is not None:
                self._lookup_handle_locked(handle).explicit_claim = DetailClaim.MISSING_DETAIL.value
            else:
                self._explicit_step_missing_detail = True

    def _observe_stage_locked(
        self,
        *,
        stage: str,
        payload: bytes | str | None,
        complete: bool,
        from_session_first_call: bool = False,
    ) -> None:
        """Single audited stage evaluator checking consent before/after every callback."""
        self._require_mutable_locked()
        if not self._has_consent_locked():
            return
        already = stage in self._observed_stages or (
            stage == "broxy_first" and self._first_call_locked_unobserved
        )
        if already:
            if from_session_first_call:
                return
            raise Refusal("already_observed")
        try:
            evaluated: list[tuple[_TrackedCondition, StageEvaluation]] = []
            for item in list(self._conditions):
                if not self._has_consent_locked():
                    return
                ev = (
                    item.condition.evaluate_answer(payload, complete=complete)
                    if stage == "final_answer"
                    else item.condition.evaluate_evidence(payload, complete=complete)
                )
                if not self._has_consent_locked():
                    return
                evaluated.append((item, ev))
            # The closed predicates run under our lock. Publish the seal
            # only after the last consent check on this observation.
            if not self._has_consent_locked() or not self._seal_pre_call_locked(persist=True):
                return
            for item, ev in evaluated:
                setattr(item, stage, ev)
            if stage == "broxy_first" and not complete:
                self._first_broxy_incomplete_capture = True
            self._observed_stages.add(stage)
        except BaseException as exc:
            if not isinstance(exc, Exception):
                self._mark_incomplete_on_cancel_locked()
            raise

    def observe_source(self, payload: bytes | str | None, *, complete: bool = True) -> None:
        """Evaluate all pre-call conditions on raw source bytes and immediately drop payload."""
        require(type(complete) is bool and (payload is None or type(payload) in (bytes, str)), "invalid_payload")
        with self._lock:
            self._observe_stage_locked(stage="source", payload=payload, complete=complete)

    def observe_broxy_first(
        self,
        payload: subprocess.CompletedProcess[Any] | bytes | str | None,
        *,
        stderr: bytes | str | None = None,
        stream: str = "combined",
        complete: bool = True,
    ) -> None:
        """Evaluate all pre-call conditions on Broxy's FIRST output and immediately drop payload."""
        require(type(complete) is bool, "invalid_payload")
        extracted = _extract_broxy_payload(payload, stderr=stderr, stream=stream)
        with self._lock:
            if self._has_consent_locked() and (
                self._session_owns_first or self._in_flight_broxy_calls
                or (self._step_attached and not self._first_call_seen)
                or sum(self._observed_claims.values()) > 1
            ):
                raise Refusal("already_observed")
            self._observe_stage_locked(stage="broxy_first", payload=extracted, complete=complete)

    def observe_client_visible(self, payload: bytes | str | None, *, complete: bool = True) -> None:
        """Evaluate all pre-call conditions on client-visible output and immediately drop payload."""
        require(type(complete) is bool and (payload is None or type(payload) in (bytes, str)), "invalid_payload")
        with self._lock:
            self._observe_stage_locked(stage="client_visible", payload=payload, complete=complete)

    def observe_final_answer(self, payload: bytes | str | None, *, complete: bool = True) -> None:
        """Evaluate all pre-call conditions on final answer and immediately drop payload."""
        require(type(complete) is bool and (payload is None or type(payload) in (bytes, str)), "invalid_payload")
        with self._lock:
            self._observe_stage_locked(stage="final_answer", payload=payload, complete=complete)

    # --- Thread-local exact first-reserved-call fencing for FactStepSession ---

    @contextmanager
    def _track_session_call(self, broxy_stream: str) -> Iterator[_SessionCallToken]:
        stack: list[_SessionCallToken] | None = getattr(self._call_tokens, "stack", None)
        if stack is None:
            stack = []
            self._call_tokens.stack = stack
        token = _SessionCallToken(broxy_stream=broxy_stream)
        stack.append(token)
        try:
            yield token
        except BaseException as exc:
            with self._lock:
                if (
                    token.call_seq is not None
                    and self._first_call_seen
                    and token.call_seq == self._first_call_seq
                    and "broxy_first" not in self._observed_stages
                ):
                    self._first_call_locked_unobserved = True
                if not isinstance(exc, Exception):
                    self._mark_incomplete_on_cancel_locked()
            raise
        finally:
            stack.pop()

    def _observe_session_call_result(
        self, token: _SessionCallToken, result: subprocess.CompletedProcess[Any]
    ) -> None:
        with self._lock:
            if (
                token.call_seq is None
                or not self._first_call_seen
                or token.call_seq != self._first_call_seq
                or self._first_call_locked_unobserved
                or self._state is not _LeaseState.ACTIVE
            ):
                return
            extracted = _extract_broxy_payload(result, stderr=None, stream=token.broxy_stream)
            self._observe_stage_locked(
                stage="broxy_first", payload=extracted, complete=True, from_session_first_call=True
            )

    # --- agent_actions.StepObserver + ConsentObserver implementation ---

    def on_step_started(self) -> None:
        with self._lock:
            self._require_mutable_locked()
            require(not self._step_attached, "step_already_attached")
            self._step_attached = True
            if not self._has_consent_locked():
                return
            if self._trial_lease is not None:
                self._call_trial_locked(lambda tl: tl.on_step_started())
            self._has_consent_locked()

    def on_lifecycle_incomplete(self) -> None:
        with self._lock:
            self._require_mutable_locked()
            self._accounting_incomplete = True
            if not self._has_consent_locked():
                return
            if self._trial_lease is not None:
                self._call_trial_locked(lambda tl: tl.on_lifecycle_incomplete())
            if self._has_consent_locked():
                self._persist_incomplete_locked()

    def _opt_out_call_before_locked(self, group: BroxyGroup, action: ActionSpec) -> None:
        self._latch_opt_out_locked()
        self._pre_call_sealed = True
        if self._trial_lease is not None:
            self._trial_lease.on_call_before(group, action, collected=False)
        else:
            self._standalone_opt_out["broxy"] += 1

    def on_call_before(self, group: BroxyGroup, action: ActionSpec, *, collected: bool) -> int | None:
        with self._lock:
            self._require_mutable_locked()
            if self._step_closed:
                raise Refusal("already_finished")
            if not collected or not self._has_consent_locked():
                self._opt_out_call_before_locked(group, action)
                return None
            if not self._first_call_seen and not self._seal_pre_call_locked(persist=True):
                self._opt_out_call_before_locked(group, action)
                return None

            if self._trial_lease is not None:
                call_seq = self._call_trial_locked(lambda tl: tl.on_call_before(group, action, collected=True))
                if call_seq is None:
                    self._latch_opt_out_locked()
                    return None
            else:
                self._standalone_call_seq += 1
                call_seq = self._standalone_call_seq
                self._standalone_active_calls[call_seq] = "broxy"

            if not self._first_call_seen:
                self._first_call_seen = True
                self._first_call_seq = call_seq
                self._first_broxy_delivery = "unknown"

            stack: list[_SessionCallToken] | None = getattr(self._call_tokens, "stack", None)
            if stack and stack[-1].call_seq is None:
                stack[-1].call_seq = call_seq
                if call_seq == self._first_call_seq:
                    self._session_owns_first = True

            self._in_flight_broxy_calls += 1
            self._observed_claims[_classify_action_claim(action)] += 1
            self._has_consent_locked()
            return call_seq

    def _settle_call_after_locked(
        self,
        channel: str,
        call_seq: int | None,
        *,
        collected: bool,
        trial_fn: Callable[[StepLease], None],
    ) -> bool:
        """Settle a Broxy or external call completion; returns False for unreserved opt-out."""
        self._require_mutable_locked()
        if call_seq is None:
            if self._trial_lease is not None:
                trial_fn(self._trial_lease)
                return False
            if self._opted_out and self._standalone_opt_out[channel] > 0:
                self._standalone_opt_out[channel] -= 1
                return False
            raise Refusal("missing_call_seq")
        if not collected or not self._has_consent_locked():
            self._latch_opt_out_locked()
            raise Refusal("flags_off")
        if self._trial_lease is not None:
            self._call_trial_locked(trial_fn, taint_on_exc=True)
        else:
            try:
                seq = number(call_seq)
                require(seq >= 1, "invalid_number")
                existing = self._standalone_active_calls.get(seq)
                if existing is None:
                    if seq <= self._standalone_call_seq:
                        raise Refusal("stale_call_lease")
                    raise Refusal("no_external_call_in_flight" if channel == "external" else "no_call_in_flight")
                require(existing == channel, "call_group_mismatch")
                del self._standalone_active_calls[seq]
            except BaseException as exc:
                self._accounting_incomplete = True
                if not isinstance(exc, Exception):
                    self._mark_incomplete_on_cancel_locked()
                raise
        return True

    def on_call_after(
        self,
        group: BroxyGroup,
        action: ActionSpec,
        outcome: CallDeliveryOutcome,
        *,
        output_bytes: int | None,
        duration_ms: int | None,
        collected: bool,
        call_seq: int | None = None,
    ) -> None:
        with self._lock:
            settled = self._settle_call_after_locked(
                "broxy",
                call_seq,
                collected=collected,
                trial_fn=lambda tl: tl.on_call_after(
                    group, action, outcome,
                    output_bytes=output_bytes, duration_ms=duration_ms,
                    collected=collected, call_seq=call_seq,
                ),
            )
            if not settled:
                return
            if self._in_flight_broxy_calls > 0:
                self._in_flight_broxy_calls -= 1
            if self._first_call_seen and call_seq == self._first_call_seq:
                self._first_broxy_delivery = outcome.value
                if output_bytes is None and outcome is CallDeliveryOutcome.PARTIAL:
                    self._first_broxy_incomplete_capture = True
            self._has_consent_locked()

    def on_external_call_before(self) -> int | None:
        with self._lock:
            self._require_mutable_locked()
            if not self._has_consent_locked():
                self._latch_opt_out_locked()
                if self._trial_lease is not None:
                    return self._trial_lease.on_external_call_before()
                self._standalone_opt_out["external"] += 1
                return None
            if self._trial_lease is not None:
                ext_seq = self._call_trial_locked(lambda tl: tl.on_external_call_before())
                if ext_seq is None:
                    self._latch_opt_out_locked()
                    return None
                self._has_consent_locked()
                return ext_seq
            self._standalone_call_seq += 1
            self._standalone_active_calls[self._standalone_call_seq] = "external"
            return self._standalone_call_seq

    def on_external_call_after(
        self,
        *,
        output_bytes: int | None,
        duration_ms: int | None,
        call_seq: int | None = None,
    ) -> None:
        with self._lock:
            settled = self._settle_call_after_locked(
                "external",
                call_seq,
                collected=True,
                trial_fn=lambda tl: tl.on_external_call_after(
                    output_bytes=output_bytes, duration_ms=duration_ms, call_seq=call_seq
                ),
            )
            if settled:
                self._has_consent_locked()

    def on_step_closed(self, snapshot: StepSummarySnapshot) -> None:
        with self._lock:
            self._require_mutable_locked()
            if self._step_closed:
                raise Refusal("already_finished")
            self._step_snapshot = snapshot
            self._step_closed = True
            opted_out_now = (
                self._opted_out
                or snapshot.collection_disabled
                or snapshot.delivery is StepDelivery.SKIPPED_DISABLED
                or not self._has_consent_locked()
            )
            if opted_out_now:
                self._latch_opt_out_locked()
            if self._trial_lease is not None:
                self._call_trial_locked(lambda tl: tl.on_step_closed(snapshot))
            if opted_out_now or not self._has_consent_locked():
                self._latch_opt_out_locked()
                return
            if not snapshot.lifecycle_complete or snapshot.observer_failed or snapshot.external_in_flight > 0:
                self._accounting_incomplete = True
            if self._accounting_incomplete:
                self._persist_incomplete_locked()
            should_finish = self._auto_finish
        if should_finish:
            self.finish()

    def _build_classifications_locked(self) -> tuple[list[CheckClassification], bool]:
        all_claims = [c.explicit_claim for c in self._conditions] + [q.explicit_claim for q in self._new_questions]
        has_bound_md = DetailClaim.MISSING_DETAIL.value in all_claims
        has_bound_other = DetailClaim.OTHER_FORCED.value in all_claims
        step_had_md = (
            self._explicit_step_missing_detail
            or DetailClaim.MISSING_DETAIL.value in self._observed_claims
            or has_bound_md
        )
        step_had_other = DetailClaim.OTHER_FORCED.value in self._observed_claims
        step_had_unk = DetailClaim.UNKNOWN_CLAIM.value in self._observed_claims

        if step_had_md:
            step_claim = DetailClaim.MISSING_DETAIL.value
        elif step_had_other or has_bound_other:
            step_claim = DetailClaim.OTHER_FORCED.value
        elif step_had_unk:
            step_claim = DetailClaim.UNKNOWN_CLAIM.value
        else:
            step_claim = DetailClaim.NON_FORCED.value

        total_items = len(self._conditions) + len(self._new_questions)
        delivery = self._first_broxy_delivery
        if total_items == 0:
            if step_had_md:
                return ([
                    CheckClassification(
                        outcome="unknown", unknown_reason="unverifiable_question",
                        claim=DetailClaim.MISSING_DETAIL.value,
                        source_state="unknown", broxy_first_state="unknown",
                        client_visible_state="unknown", final_answer_state="unknown",
                        broxy_delivery=delivery, is_new_question=False, is_undeclared_fallback=True,
                    )
                ], True)
            return [], False

        if total_items == 1:
            fallback_claim = step_claim
        else:
            # Multiple conditions without explicit per-check binding remain unknown_claim.
            unbound = any(
                self._observed_claims[kind] > all_claims.count(kind)
                for kind in (DetailClaim.MISSING_DETAIL.value, DetailClaim.OTHER_FORCED.value)
            )
            if unbound or (step_had_md and not has_bound_md) or step_had_unk:
                fallback_claim = DetailClaim.UNKNOWN_CLAIM.value
            else:
                fallback_claim = DetailClaim.NON_FORCED.value

        results: list[CheckClassification] = []
        for item in self._conditions:
            ev_err = item.source.error or item.broxy_first.error or item.client_visible.error or item.final_answer.error
            outcome, unk_reason = _fs.classify_chain(
                source=item.source.state,
                broxy_first=item.broxy_first.state,
                client_visible=item.client_visible.state,
                final_answer=item.final_answer.state,
                declared_before_first_call=True,
                verifiable=item.condition.is_verifiable,
                source_incomplete_capture=item.source.incomplete_capture,
                broxy_first_incomplete_capture=(
                    item.broxy_first.incomplete_capture or self._first_broxy_incomplete_capture
                ),
                evaluator_error=ev_err,
                step_incomplete=self._accounting_incomplete,
            )
            results.append(CheckClassification(
                outcome=outcome, unknown_reason=unk_reason,
                claim=item.explicit_claim if item.explicit_claim is not None else fallback_claim,
                source_state=item.source.state, broxy_first_state=item.broxy_first.state,
                client_visible_state=item.client_visible.state, final_answer_state=item.final_answer.state,
                broxy_delivery=delivery, is_new_question=False, is_undeclared_fallback=False,
            ))
        for nq in self._new_questions:
            results.append(CheckClassification(
                outcome="new_question", unknown_reason=None,
                claim=nq.explicit_claim if nq.explicit_claim is not None else fallback_claim,
                source_state="unknown", broxy_first_state="unknown",
                client_visible_state="unknown", final_answer_state="unknown",
                broxy_delivery=delivery, is_new_question=True, is_undeclared_fallback=False,
            ))
        return results, step_had_md

    def _resolve_finish_params_locked(
        self,
        *,
        outcome: StepOutcome | str | None,
        verification: VerificationVerdict | str | None,
        ack: StepDelivery | str | None,
        recovered_cause: RecoveredCause | str | None,
    ) -> tuple[str, str, str, str]:
        snap = self._step_snapshot
        r_out = (
            (outcome.value if isinstance(outcome, StepOutcome) else str(outcome))
            if outcome is not None
            else (snap.effective_outcome.value if snap is not None else StepOutcome.UNKNOWN.value)
        )
        if verification is not None:
            r_ver = parse_verification(verification).value
        elif self._trial_lease is not None:
            r_ver = self._trial_lease.verification.value
        else:
            r_ver = snap.verification.value if snap is not None else VerificationVerdict.UNVERIFIED.value
        r_ack = (
            (ack.value if isinstance(ack, StepDelivery) else str(ack))
            if ack is not None
            else (snap.delivery.value if snap is not None else "not_sent")
        )
        if recovered_cause is not None:
            r_cause = parse_recovered_cause(recovered_cause).value
        elif r_out == StepOutcome.RECOVERED.value:
            r_cause = (
                snap.recovered_cause.value
                if (snap is not None and snap.recovered_cause is not RecoveredCause.NONE)
                else RecoveredCause.UNKNOWN_CAUSE.value
            )
        else:
            r_cause = RecoveredCause.NONE.value
        return r_out, r_ver, r_ack, r_cause

    @staticmethod
    def _verify_finish_retry_matches(
        frozen: _FrozenFinish,
        *,
        outcome: StepOutcome | str | None,
        verification: VerificationVerdict | str | None,
        ack: StepDelivery | str | None,
        recovered_cause: RecoveredCause | str | None,
        side_effect: str | None,
        repeated_effect_count: int | None,
        wall_duration_ms: int | None,
        tokens: tuple[int, int, int] | None,
        day: int | None,
    ) -> None:
        checks = (
            outcome is None or (outcome.value if isinstance(outcome, StepOutcome) else str(outcome)) == frozen.resolved_outcome,
            verification is None or parse_verification(verification).value == frozen.verification,
            ack is None or (ack.value if isinstance(ack, StepDelivery) else str(ack)) == frozen.resolved_ack,
            recovered_cause is None or parse_recovered_cause(recovered_cause).value == frozen.resolved_recovered_cause,
            side_effect is None or side_effect == frozen.side_effect,
            repeated_effect_count is None or number(repeated_effect_count) == frozen.repeated_effect_count,
            wall_duration_ms is None or (type(wall_duration_ms) is int and wall_duration_ms == frozen.req_wall_duration_ms),
            tokens is None or (
                isinstance(tokens, tuple) and frozen.req_tokens is not None
                and len(tokens) == len(frozen.req_tokens)
                and all(type(a) is int and a == b for a, b in zip(tokens, frozen.req_tokens))
            ),
            day is None or number(day) == frozen.effective_day,
        )
        require(all(checks), "inconsistent_finish_retry")

    def _settle_trial_locked(
        self,
        op: Callable[[StepLease], Any],
        *,
        target_state: _LeaseState,
        on_committed: Callable[[], None],
        mark_cancel: bool,
    ) -> None:
        assert self._trial_lease is not None
        if self._trial_lease.is_uncertain or self._trial_lease.is_settled:
            self._mark_uncertain()
            raise Refusal("ambiguous_fact_lease")
        try:
            op(self._trial_lease)
        except BaseException as exc:
            if self._trial_lease.is_uncertain:
                self._mark_uncertain()
            elif self._trial_lease.is_settled:
                on_committed()
                self._state = target_state
                self._release_conditions_locked()
            elif isinstance(exc, Refusal) and str(exc) == "flags_off":
                self._latch_opt_out_locked()
            elif mark_cancel and not isinstance(exc, Exception):
                self._mark_incomplete_on_cancel_locked()
            raise
        on_committed()
        self._state = target_state
        self._release_conditions_locked()

    def finish(
        self,
        *,
        outcome: StepOutcome | str | None = None,
        verification: VerificationVerdict | str | None = None,
        ack: StepDelivery | str | None = None,
        recovered_cause: RecoveredCause | str | None = None,
        side_effect: str | None = None,
        repeated_effect_count: int | None = None,
        wall_duration_ms: int | None = None,
        tokens: tuple[int, int, int] | None = None,
        day: int | None = None,
        env: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        """Settle the owned trial once and then publish its frozen fact grades."""
        with self._lock, self._fact_ledger._scoped_consent(
            self._extra_step_consent, on_denied=self._latch_opt_out_locked
        ):
            if self._state is _LeaseState.SETTLED:
                raise Refusal("already_finished")
            if self._state is _LeaseState.UNCERTAIN:
                raise Refusal("ambiguous_fact_lease")
            if self._state is _LeaseState.EXPIRING:
                raise Refusal("already_expiring")
            if self._opted_out or not self._has_consent_locked(env):
                raise Refusal("flags_off")

            if self._state is _LeaseState.FINISHING:
                frozen = self._frozen_finish
                assert frozen is not None
                self._verify_finish_retry_matches(
                    frozen, outcome=outcome, verification=verification, ack=ack,
                    recovered_cause=recovered_cause, wall_duration_ms=wall_duration_ms,
                    side_effect=side_effect, repeated_effect_count=repeated_effect_count,
                    tokens=tokens, day=day,
                )
            else:
                if self._step_attached and not self._step_closed:
                    raise Refusal("step_not_closed")
                if self._accounting_incomplete:
                    raise Refusal("incomplete_step_accounting")
                if self._in_flight_broxy_calls > 0 or self._standalone_active_calls:
                    raise Refusal("call_in_flight")
                effective_day = self._fact_ledger._day_provider() if day is None else number(day)
                if not self._has_consent_locked(env):
                    raise Refusal("flags_off")
                r_out, r_ver, r_ack, r_cause = self._resolve_finish_params_locked(
                    outcome=outcome, verification=verification, ack=ack, recovered_cause=recovered_cause
                )
                checks, had_md = self._build_classifications_locked()
                repeats = 0 if repeated_effect_count is None else number(repeated_effect_count)
                if self._trial_lease is None:
                    require(side_effect is None and repeats == 0, "invalid_config")
                frozen = _FrozenFinish(
                    tuple(checks), r_ver, had_md, effective_day, r_out, r_ack, r_cause, wall_duration_ms, tokens,
                    side_effect, repeats,
                )
                if self._trial_lease is not None:
                    self._fact_ledger._preflight_slot(
                        expected_step_seq=self._step_seq,
                        effective_day=effective_day,
                        checks=frozen.classifications,
                        step_had_missing_detail=frozen.step_had_missing_detail,
                        for_expire=False,
                    )
                    if not self._has_consent_locked(env):
                        raise Refusal("flags_off")
                    self._settle_trial_locked(
                        lambda tl: tl.finish(
                            outcome=outcome, verification=verification, ack=ack,
                            recovered_cause=recovered_cause, wall_duration_ms=wall_duration_ms,
                            side_effect=side_effect, repeated_effect_count=repeats,
                            tokens=tokens, day=effective_day, env=env,
                        ),
                        target_state=_LeaseState.FINISHING,
                        on_committed=lambda: setattr(self, "_frozen_finish", frozen),
                        mark_cancel=True,
                    )

            if self._opted_out or not self._has_consent_locked(env):
                raise Refusal("flags_off")
            state = self._mutate_fact_locked(
                lambda st, d: _fs.apply_fact_finish(
                    st, d, expected_step_seq=self._step_seq, expected_owner="controller",
                    checks=frozen.classifications, verification=frozen.verification,
                    step_had_missing_detail_claim=frozen.step_had_missing_detail,
                ),
                day=frozen.effective_day,
                env=env,
            )
            assert state is not None
            self._state = _LeaseState.SETTLED
            self._last_classifications = frozen.classifications
            self._release_conditions_locked()
            return state

    def expire(self, *, day: int | None = None) -> dict[str, Any]:
        """Expire an abandoned active step after the 30-day window (allowed with flags off)."""
        with self._lock:
            if self._state is _LeaseState.SETTLED:
                raise Refusal("already_finished")
            if self._state is _LeaseState.UNCERTAIN:
                raise Refusal("ambiguous_fact_lease")
            if self._state is _LeaseState.FINISHING:
                raise Refusal("already_finishing")

            if self._state is _LeaseState.EXPIRING:
                effective_day = self._frozen_expire_day
                assert effective_day is not None
                if day is not None:
                    require(number(day) == effective_day, "inconsistent_expire_retry")
            else:
                effective_day = self._fact_ledger._day_provider() if day is None else number(day)
                if self._trial_lease is not None:
                    self._fact_ledger._preflight_slot(
                        expected_step_seq=self._step_seq, effective_day=effective_day, for_expire=True
                    )
                    self._settle_trial_locked(
                        lambda tl: tl.expire(day=effective_day),
                        target_state=_LeaseState.EXPIRING,
                        on_committed=lambda: setattr(self, "_frozen_expire_day", effective_day),
                        mark_cancel=False,
                    )

            state = self._fact_ledger._mutate(
                lambda st, d: _fs.apply_fact_expire(st, d, expected_step_seq=self._step_seq),
                day=effective_day,
                require_consent=False,
                on_before_write=self._mark_uncertain,
            )
            self._state = _LeaseState.SETTLED
            self._release_conditions_locked()
            return state


class FactStepSession:
    """Ergonomic controller wrapper over `agent_actions.Step` + `FactStepLease`.

    Automatically passes ONLY the FIRST reserved Broxy call's returned
    `CompletedProcess` to `lease.observe_broxy_first(...)` without re-running commands.
    """

    def __init__(self, step: Step, lease: FactStepLease, *, broxy_stream: str = "combined") -> None:
        require(isinstance(step, Step) and isinstance(lease, FactStepLease), "invalid_config")
        require(broxy_stream in _VALID_STREAMS, "invalid_config")
        self._step = step
        self._lease = lease
        self._broxy_stream = broxy_stream

    @property
    def step(self) -> Step:
        return self._step

    @property
    def lease(self) -> FactStepLease:
        return self._lease

    def _run_tracked_call(
        self, fn: Callable[..., subprocess.CompletedProcess[Any]], args: Sequence[str], kwargs: dict[str, Any]
    ) -> subprocess.CompletedProcess[Any]:
        with self._lease._track_session_call(self._broxy_stream) as token:
            result = fn(args, **kwargs)
            self._lease._observe_session_call_result(token, result)
            return result

    def declare_condition(self, condition: FactCondition) -> ConditionHandle:
        return self._lease.declare_condition(condition)

    def observe_source(self, payload: bytes | str | None, *, complete: bool = True) -> None:
        self._lease.observe_source(payload, complete=complete)

    def observe_broxy_first(
        self,
        payload: subprocess.CompletedProcess[Any] | bytes | str | None,
        *,
        stderr: bytes | str | None = None,
        stream: str | None = None,
        complete: bool = True,
    ) -> None:
        self._lease.observe_broxy_first(
            payload, stderr=stderr, stream=self._broxy_stream if stream is None else stream, complete=complete
        )

    def observe_client_visible(self, payload: bytes | str | None, *, complete: bool = True) -> None:
        self._lease.observe_client_visible(payload, complete=complete)

    def observe_final_answer(self, payload: bytes | str | None, *, complete: bool = True) -> None:
        self._lease.observe_final_answer(payload, complete=complete)

    def record_new_question(self, *, claim: DetailClaim | str | None = None) -> ConditionHandle:
        return self._lease.record_new_question(claim=claim)

    def mark_claim(self, handle: ConditionHandle, claim: DetailClaim | str) -> None:
        self._lease.mark_claim(handle, claim)

    def note_missing_detail(self, handle: ConditionHandle | None = None) -> None:
        self._lease.note_missing_detail(handle=handle)

    def call(self, args: Sequence[str], **kwargs: Any) -> subprocess.CompletedProcess[Any]:
        return self._run_tracked_call(self._step.call, args, kwargs)

    def check(self, args: Sequence[str], **kwargs: Any) -> subprocess.CompletedProcess[Any]:
        return self._run_tracked_call(self._step.check, args, kwargs)

    def read(self, args: Sequence[str], **kwargs: Any) -> subprocess.CompletedProcess[Any]:
        return self._run_tracked_call(self._step.read, args, kwargs)

    def repeat(self, args: Sequence[str], **kwargs: Any) -> subprocess.CompletedProcess[Any]:
        return self._run_tracked_call(self._step.repeat, args, kwargs)

    def retry_attempt(self, *, reason: Reason | str = Reason.UNKNOWN) -> Any:
        return self._step.retry_attempt(reason=reason)

    def external_call(self, *, env: Mapping[str, str] | None = None) -> Iterator[ExternalCallScope]:
        return self._step.external_call(env=env)

    def confirm_solved(self) -> None:
        self._step.confirm_solved()

    def mark_unresolved(self) -> None:
        self._step.mark_unresolved()

    def abandon(self) -> None:
        self._step.abandon()

    def mark_unknown(self) -> None:
        self._step.mark_unknown()

    def record_verification(self, verdict: VerificationVerdict | str) -> None:
        self._step.record_verification(verdict)

    def verify_correct(self) -> None:
        self._step.verify_correct()

    def verify_wrong(self) -> None:
        self._step.verify_wrong()


class _FactObserverFactory:
    """Consent-aware observer factory compatible with `BroxyActions(..., observer_factory=...)`."""

    def __init__(
        self,
        ledger: FactArmLedger,
        *,
        conditions_factory: Callable[[], Sequence[FactCondition]] | None = None,
        auto_finish: bool = True,
        env: Mapping[str, str] | None = None,
    ) -> None:
        require(conditions_factory is None or callable(conditions_factory), "invalid_config")
        require(type(auto_finish) is bool, "invalid_config")
        self._ledger = ledger
        self._conditions_factory = conditions_factory
        self._auto_finish = auto_finish
        self._env = _sl._freeze_env_mapping(env) if env is not None else None

    def is_collection_allowed(self) -> bool:
        return self._ledger.has_consent(self._env)

    def try_begin_step(
        self, *, step_env_source: Callable[[], Mapping[str, str]] | None = None
    ) -> FactStepLease | None:
        def _step_ok() -> bool:
            if step_env_source is None:
                return True
            src = step_env_source()
            require(isinstance(src, Mapping), "invalid_config")
            return is_collection_enabled(src)

        with self._ledger._scoped_consent(_step_ok):
            if not self._ledger.has_consent(self._env):
                return None
            conds = tuple(self._conditions_factory()) if self._conditions_factory is not None else ()
            if not self._ledger.has_consent(self._env):
                return None
            try:
                return self._ledger.begin_step(conditions=conds, auto_finish=self._auto_finish, env=self._env)
            except Refusal as exc:
                if str(exc) == "flags_off":
                    return None
                raise

    def __call__(self) -> FactStepLease:
        self._ledger._require_consent(self._env)
        conds = tuple(self._conditions_factory()) if self._conditions_factory is not None else ()
        self._ledger._require_consent(self._env)
        return self._ledger.begin_step(conditions=conds, auto_finish=self._auto_finish, env=self._env)


class FactArmLedger:
    """Durable, locked closed-sum fact-gap ledger (`pilot-facts-v1.json`) for one arm."""

    def __init__(
        self,
        arm_root: str | os.PathLike[str],
        *,
        sample: str,
        arm: str = "standalone",
        env: Mapping[str, str] | None = None,
        env_provider: Callable[[], Mapping[str, str]] | None = None,
        day_provider: Callable[[], int] = _sl._utc_day,
        trial_arm: ArmLedger | None = None,
    ) -> None:
        self._root = Path(os.fspath(arm_root))
        require(sample in _fs.FACT_SAMPLES, "wrong_sample")
        require(arm in _fs.FACT_ARMS, "invalid_arm")
        require(callable(day_provider), "invalid_config")
        self._sample = sample
        self._arm = arm
        self._trial_arm = trial_arm
        if trial_arm is not None:
            require(isinstance(trial_arm, ArmLedger), "invalid_config")
            require(
                trial_arm.root == self._root and trial_arm.sample == self._sample and trial_arm.arm == self._arm,
                "inconsistent_trial_state",
            )
        if env is None and env_provider is None and trial_arm is not None:
            self._env_provider = trial_arm._env_provider
        else:
            local_prov = _sl._resolve_env_provider(env, env_provider)
            self._env_provider = (
                _compose_env_providers(trial_arm._env_provider, local_prov)
                if trial_arm is not None
                else local_prov
            )
        self._day_provider = day_provider
        self._local_consent = threading.local()

    @classmethod
    def from_arm(
        cls,
        trial_arm: ArmLedger,
        *,
        env: Mapping[str, str] | None = None,
        env_provider: Callable[[], Mapping[str, str]] | None = None,
        day_provider: Callable[[], int] | None = None,
    ) -> FactArmLedger:
        require(isinstance(trial_arm, ArmLedger), "invalid_config")
        return cls(
            trial_arm.root,
            sample=trial_arm.sample,
            arm=trial_arm.arm,
            env=env,
            env_provider=env_provider,
            day_provider=trial_arm._day_provider if day_provider is None else day_provider,
            trial_arm=trial_arm,
        )

    @classmethod
    def init(
        cls,
        arm_root: str | os.PathLike[str],
        *,
        sample: str,
        arm: str = "standalone",
        env: Mapping[str, str],
        day: int | None = None,
        day_provider: Callable[[], int] = _sl._utc_day,
        env_provider: Callable[[], Mapping[str, str]] | None = None,
        trial_arm: ArmLedger | None = None,
    ) -> FactArmLedger:
        """Explicitly initialize an empty `pilot-facts-v1.json` in a private 0700 directory."""
        frozen_env = _sl._freeze_env_mapping(env)
        require(env_provider is None or callable(env_provider), "invalid_config")
        require(callable(day_provider), "invalid_config")
        root = Path(os.fspath(arm_root))
        if trial_arm is not None:
            require(isinstance(trial_arm, ArmLedger), "invalid_config")
            require(
                trial_arm.root == root and trial_arm.sample == sample and trial_arm.arm == arm,
                "inconsistent_trial_state",
            )

        def _require_init_consent() -> None:
            require(is_collection_enabled(frozen_env) and is_collection_enabled(env), "flags_off")
            if env_provider is not None:
                prov = env_provider()
                require(isinstance(prov, Mapping), "invalid_config")
                require(is_collection_enabled(prov) and is_collection_enabled(env), "flags_off")
            if trial_arm is not None:
                require(trial_arm.has_consent(env) and is_collection_enabled(env), "flags_off")
                if env_provider is not None:
                    prov_after = env_provider()
                    require(isinstance(prov_after, Mapping), "invalid_config")
                    require(is_collection_enabled(prov_after) and is_collection_enabled(env), "flags_off")

        _require_init_consent()
        effective_day = day_provider() if day is None else number(day)
        _require_init_consent()
        state = _fs.fresh_fact_state(sample, arm, effective_day)
        _fs.validate_fact_state(state, sample, arm)
        with _sl._locked_dir(root) as directory:
            target = root / _fs.FACT_FILE
            require(not target.exists() and not target.is_symlink(), "fact_ledger_exists")
            _require_init_consent()
            _sl._write_private_json(root, directory, _fs.FACT_FILE, state)
        return cls(
            root, sample=sample, arm=arm,
            env=None if env_provider is not None else frozen_env,
            env_provider=env_provider, day_provider=day_provider, trial_arm=trial_arm,
        )

    @property
    def root(self) -> Path:
        return self._root

    @property
    def sample(self) -> str:
        return self._sample

    @property
    def arm(self) -> str:
        return self._arm

    @property
    def trial_arm(self) -> ArmLedger | None:
        return self._trial_arm

    @contextmanager
    def _scoped_consent(
        self, check: Callable[[], bool], *, on_denied: Callable[[], None] | None = None
    ) -> Iterator[None]:
        stack: list[tuple[Callable[[], bool], Callable[[], None] | None]] | None = getattr(
            self._local_consent, "checks", None
        )
        if stack is None:
            stack = []
            self._local_consent.checks = stack
        stack.append((check, on_denied))
        try:
            if self._trial_arm is not None:
                with self._trial_arm._scoped_consent(check, on_denied=on_denied):
                    yield
            else:
                yield
        finally:
            stack.pop()

    def _notify_scoped_denied(self) -> None:
        for _, on_denied in tuple(getattr(self._local_consent, "checks", ())):
            if on_denied is not None:
                on_denied()

    def _sources_enabled(self, env: Mapping[str, str] | None) -> bool:
        if env is not None:
            require(isinstance(env, Mapping), "invalid_config")
            if not is_collection_enabled(env):
                return False
        return all(check() is True for check, _ in tuple(getattr(self._local_consent, "checks", ())))

    def has_consent(self, env: Mapping[str, str] | None = None) -> bool:
        try:
            if not self._sources_enabled(env):
                self._notify_scoped_denied()
                return False
            provider_env = self._env_provider()
            require(isinstance(provider_env, Mapping), "invalid_config")
            if not is_collection_enabled(provider_env) or not self._sources_enabled(env):
                self._notify_scoped_denied()
                return False
            if self._trial_arm is not None:
                if not self._trial_arm.has_consent(env):
                    self._notify_scoped_denied()
                    return False
                if not is_collection_enabled(provider_env) or not self._sources_enabled(env):
                    self._notify_scoped_denied()
                    return False
                provider_after = self._env_provider()
                require(isinstance(provider_after, Mapping), "invalid_config")
                if not is_collection_enabled(provider_after) or not self._sources_enabled(env):
                    self._notify_scoped_denied()
                    return False
            return True
        except BaseException:
            self._notify_scoped_denied()
            raise

    def _require_consent(self, env: Mapping[str, str] | None = None) -> None:
        require(self.has_consent(env), "flags_off")

    def load(self, *, required: bool = False) -> dict[str, Any] | None:
        """Load and strictly validate `pilot-facts-v1.json` (allowed with flags off)."""
        with _sl._locked_dir(self._root):
            path = self._root / _fs.FACT_FILE
            if not path.exists() and not path.is_symlink():
                if required:
                    raise Refusal("missing_fact_ledger")
                return None
            state = _sl._read_private_json(path)
            _fs.validate_fact_state(state, self._sample, self._arm)
            return state

    def _ensure_state_locked(self, effective_day: int) -> dict[str, Any]:
        path = self._root / _fs.FACT_FILE
        if path.exists() or path.is_symlink():
            state = _sl._read_private_json(path)
            _fs.validate_fact_state(state, self._sample, self._arm)
            return state
        start_day = effective_day
        if self._trial_arm is not None:
            trial_path = self._root / _ss.ARM_FILE
            if trial_path.exists():
                trial_data = _sl._read_private_json(trial_path)
                _ss.validate_arm_state(trial_data, self._sample, self._arm)
                start_day = number(trial_data["start"])
                require(start_day <= effective_day, "outside_window")
        state = _fs.fresh_fact_state(self._sample, self._arm, start_day)
        _fs.validate_fact_state(state, self._sample, self._arm)
        return state

    def _mutate(
        self,
        fn: Callable[[dict[str, Any], int], None],
        *,
        day: int | None = None,
        require_consent: bool = True,
        auto_create: bool = False,
        env: Mapping[str, str] | None = None,
        on_before_write: Callable[[], None] | None = None,
    ) -> dict[str, Any]:
        if require_consent:
            self._require_consent(env)
        effective_day = self._day_provider() if day is None else number(day)
        if require_consent:
            self._require_consent(env)
        with _sl._locked_dir(self._root) as directory:
            state = self._ensure_state_locked(effective_day) if auto_create else _sl._read_private_json(self._root / _fs.FACT_FILE)
            _fs.validate_fact_state(state, self._sample, self._arm)
            fn(state, effective_day)
            _fs.validate_fact_state(state, self._sample, self._arm)
            if require_consent:
                self._require_consent(env)
            if on_before_write is not None:
                on_before_write()
            _sl._write_private_json(self._root, directory, _fs.FACT_FILE, state)
        return state

    def _preflight_begin(self, *, day: int | None, env: Mapping[str, str] | None) -> int:
        self._require_consent(env)
        effective_day = self._day_provider() if day is None else number(day)
        self._require_consent(env)
        if self._trial_arm is not None and self._trial_arm._check_trial_day is not None:
            self._trial_arm._check_trial_day(effective_day)
            self._require_consent(env)
        with _sl._locked_dir(self._root):
            path = self._root / _fs.FACT_FILE
            if path.exists() or path.is_symlink():
                state = _sl._read_private_json(path)
                _fs.validate_fact_state(state, self._sample, self._arm)
                require(state["last"] <= effective_day < state["start"] + 30, "outside_window")
                require(state["active_step"] is None and state["steps"]["in_flight"] == 0, "step_already_active")
            if self._trial_arm is not None:
                trial_state = _sl._read_private_json(self._root / _ss.ARM_FILE)
                _ss.validate_arm_state(trial_state, self._sample, self._arm)
                require(trial_state["last"] <= effective_day < trial_state["start"] + 30, "outside_window")
                require(trial_state["active_step"] is None and trial_state["steps"]["in_flight"] == 0, "step_already_active")
        self._require_consent(env)
        return effective_day

    def _preflight_slot(
        self,
        *,
        expected_step_seq: int,
        effective_day: int,
        for_expire: bool,
        checks: Sequence[CheckClassification] = (),
        step_had_missing_detail: bool = False,
    ) -> None:
        with _sl._locked_dir(self._root):
            state = _sl._read_private_json(self._root / _fs.FACT_FILE)
            _fs.validate_fact_state(state, self._sample, self._arm)
            require(effective_day >= state["last"], "outside_window")
            if for_expire:
                require(effective_day >= state["start"] + 30, "window_open")
            active = state["active_step"]
            require(active is not None and state["steps"]["in_flight"] == 1, "no_step_in_flight")
            require(active["step_seq"] == expected_step_seq, "stale_step_lease")
            if not for_expire:
                require(active["owner"] == "controller", "step_owner_mismatch")
                require(active["accounting_complete"], "incomplete_step_accounting")
                pre_n = sum(1 for c in checks if not c.is_new_question and not c.is_undeclared_fallback)
                new_n = sum(1 for c in checks if c.is_new_question)
                und_n = sum(1 for c in checks if c.is_undeclared_fallback)
                require(pre_n == active["declared_conditions"] and new_n == active["new_questions"], "incomplete_step_accounting")
                expected_und = 1 if (step_had_missing_detail and pre_n == 0 and new_n == 0) else 0
                require(und_n == expected_und, "incomplete_step_accounting")

    def begin_step(
        self,
        conditions: Sequence[FactCondition] = (),
        *,
        profile: _ss.TaskProfile | None = None,
        auto_finish: bool = True,
        day: int | None = None,
        env: Mapping[str, str] | None = None,
    ) -> FactStepLease:
        """Reserve a controller-owned fact step (and owned trial step if attached) BEFORE first call."""
        cond_tuple = tuple(conditions)
        for cond in cond_tuple:
            require(type(cond) is FactCondition, "invalid_condition")
        require(type(auto_finish) is bool, "invalid_config")
        require(profile is None or self._trial_arm is not None, "invalid_config")
        effective_day = self._preflight_begin(day=day, env=env)

        trial_lease: StepLease | None = None
        trial_step_seq: int | None = None
        if self._trial_arm is not None:
            trial_lease = self._trial_arm.begin_step(auto_finish=False, profile=profile, day=effective_day, env=env)
            trial_step_seq = trial_lease.step_seq

        try:
            state = self._mutate(
                lambda st, d: _fs.apply_fact_begin(
                    st, d, owner="controller", trial_step_seq=trial_step_seq, declared_conditions=len(cond_tuple)
                ),
                day=effective_day, require_consent=True, auto_create=True, env=env,
            )
        except BaseException as exc:
            if trial_lease is not None:
                if isinstance(exc, Refusal) and str(exc) == "flags_off":
                    trial_lease.on_collection_disabled()
                elif not isinstance(exc, Busy) and self.has_consent(env):
                    try:
                        trial_lease.on_lifecycle_incomplete()
                    except Exception:
                        pass
            raise

        return FactStepLease(
            self, step_seq=state["steps"]["started"], initial_conditions=cond_tuple,
            trial_lease=trial_lease, auto_finish=auto_finish, _owner_seal=_OWNER_SEAL,
        )

    @contextmanager
    def step(
        self,
        actions: BroxyActions,
        conditions: Sequence[FactCondition] = (),
        *,
        profile: _ss.TaskProfile | None = None,
        broxy_stream: str = "combined",
        day: int | None = None,
        env: Mapping[str, str] | None = None,
        step_env: Mapping[str, str] | None = None,
        cwd: str | os.PathLike[str] | None = None,
        timeout: float | None = None,
        complete_lifecycle: bool = True,
    ) -> Iterator[FactStepSession]:
        """Wrap `actions.step(observer=lease)` after pre-validating flags, stream, and options."""
        require(isinstance(actions, BroxyActions), "invalid_config")
        require(broxy_stream in _VALID_STREAMS, "invalid_config")
        require(type(complete_lifecycle) is bool, "invalid_config")
        validated_cwd = _validate_step_cwd(cwd)
        validated_timeout = _validate_step_timeout(timeout)
        cli_path = Path(actions.cli)
        require(cli_path.is_file() and os.access(actions.cli, os.X_OK), "invalid_config")

        cond_tuple = tuple(conditions)
        for cond in cond_tuple:
            require(type(cond) is FactCondition, "invalid_condition")
        frozen_step_env = _validate_step_env_mapping(step_env) if step_env is not None else None
        actions_env = getattr(actions, "_env", None)

        def _step_env_consent() -> bool:
            if actions_env is not None and not is_collection_enabled(actions_env):
                return False
            if step_env is not None:
                assert frozen_step_env is not None
                return is_collection_enabled(frozen_step_env) and is_collection_enabled(step_env)
            return True if actions_env is not None else is_collection_enabled(os.environ)

        with self._scoped_consent(_step_env_consent):
            self._require_consent(env)
            lease = self.begin_step(conditions=cond_tuple, auto_finish=False, profile=profile, day=day, env=env)
            lease.bind_consent_source(lambda: consent_flags_env(_step_env_consent()))
            conditions = ()
            cond_tuple = ()
            if not _step_env_consent():
                lease.on_collection_disabled()

        try:
            with actions.step(
                complete_lifecycle=complete_lifecycle, cwd=validated_cwd,
                env=frozen_step_env, timeout=validated_timeout, observer=lease,
            ) as raw_step:
                session = FactStepSession(raw_step, lease, broxy_stream=broxy_stream)
                try:
                    yield session
                except BaseException as exc:
                    if not isinstance(exc, Exception):
                        try:
                            raw_step.mark_lifecycle_incomplete()
                        except Exception:
                            pass
                        lease._mark_incomplete_on_cancel()
                    raise
        except BaseException as exc:
            if not isinstance(exc, Exception):
                lease._mark_incomplete_on_cancel()
            raise

    def observer_factory(
        self,
        *,
        conditions_factory: Callable[[], Sequence[FactCondition]] | None = None,
        auto_finish: bool = True,
        env: Mapping[str, str] | None = None,
    ) -> Callable[[], FactStepLease]:
        return _FactObserverFactory(self, conditions_factory=conditions_factory, auto_finish=auto_finish, env=env)


class FactTrialAdapter:
    """Zero-modification adapter attaching fact-gap observation to an existing `TrialStore`."""

    def __init__(self, store: TrialStore) -> None:
        require(isinstance(store, TrialStore), "invalid_config")
        self._store = store

    @property
    def store(self) -> TrialStore:
        return self._store

    def arm(
        self,
        arm_name: str,
        *,
        env: Mapping[str, str] | None = None,
        env_provider: Callable[[], Mapping[str, str]] | None = None,
    ) -> FactArmLedger:
        require(arm_name in _ss.ARMS, "invalid_arm")
        return FactArmLedger.from_arm(self._store.arm(arm_name, env=env, env_provider=env_provider))

    def load_arm_states(self) -> dict[str, tuple[dict[str, Any] | None, dict[str, Any]]]:
        """Return `{arm: (fact_state_or_None, trial_arm_state)}` for both arms (flags-off safe)."""
        out: dict[str, tuple[dict[str, Any] | None, dict[str, Any]]] = {}
        for name in _ss.ARMS:
            trial_arm = self._store.arm(name)
            out[name] = (FactArmLedger.from_arm(trial_arm).load(required=False), trial_arm.load())
        return out

    def status(self, arm_name: str | None = None, *, day: int | None = None) -> dict[str, Any]:
        """Return reconciled fact-gap status for one arm or both arms (flags-off safe)."""
        if __package__:
            from . import fact_compare as _fc
        else:
            import fact_compare as _fc  # type: ignore[no-redef]
        if arm_name is not None:
            require(arm_name in _ss.ARMS, "invalid_arm")
            trial_arm = self._store.arm(arm_name)
            return _fc.reconcile_fact_arm_with_trial(
                FactArmLedger.from_arm(trial_arm).load(required=False), trial_arm.load(), day=day
            )
        states = self.load_arm_states()
        return {
            "sample": self._store.sample,
            "arms": {name: _fc.reconcile_fact_arm_with_trial(*states[name], day=day) for name in _ss.ARMS},
        }

    def compare(self, *, day: int | None = None) -> dict[str, Any]:
        """Reconcile both arms against trial ledgers and compare Control vs Variant (flags-off safe)."""
        if __package__:
            from . import fact_compare as _fc
        else:
            import fact_compare as _fc  # type: ignore[no-redef]
        states = self.load_arm_states()
        return _fc.compare_trial_facts(*states["control"], *states["variant"], day=day)
