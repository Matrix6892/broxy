"""Durable private fact-gap storage and controller-ready adapter for real Broxy steps.

Wraps `agent_actions.BroxyActions` / `Step` and existing `step_ledger.TrialStore` /
`ArmLedger` / `StepLease` without modifying any existing trial files or re-running
any commands.

Every pre-call verifiable condition MUST be declared before the first Broxy call
(and before observing any stage payload). Once the first call starts, pre-call
declarations are permanently sealed; post-call questions are typed as
`new_question`. Stage payloads (`source`, `broxy_first`, `client_visible`,
`final_answer`) are evaluated immediately in memory and discarded — ONLY closed
joint integer sums and whole UTC day numbers are written to `pilot-facts-v1.json`
(mode `0600`) under explicit double opt-in (`BROXY_FEEDBACK=1` and
`BROXY_EFFICIENCY=1`).
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from enum import Enum
import fcntl
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import threading
import time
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
    Switch,
    VerificationVerdict,
    is_collection_enabled,
    parse_verification,
)
from agent_actions.accounting import consent_flags_env  # noqa: E402

if __package__:
    from . import pilot as _pilot
    from .fact_predicates import FactCondition, StageEvaluation
    from .fact_schema import (
        DETAIL_CLAIMS,
        FACT_ARMS,
        FACT_FILE,
        FACT_SAMPLES,
        MAX_FACT_LEDGER_BYTES,
        Busy,
        CheckClassification,
        Refusal,
        apply_fact_begin,
        apply_fact_declare,
        apply_fact_expire,
        apply_fact_finish,
        apply_fact_mark_incomplete,
        apply_fact_new_question,
        apply_fact_seal,
        classify_chain,
        fresh_fact_state,
        number,
        require,
        validate_fact_state,
    )
    from .step_ledger import ArmLedger, StepLease, TrialStore
    from .step_schema import ARMS, TaskProfile
else:
    import pilot as _pilot  # type: ignore[no-redef]
    from fact_predicates import FactCondition, StageEvaluation  # type: ignore[no-redef]
    from fact_schema import (  # type: ignore[no-redef]
        DETAIL_CLAIMS,
        FACT_ARMS,
        FACT_FILE,
        FACT_SAMPLES,
        MAX_FACT_LEDGER_BYTES,
        Busy,
        CheckClassification,
        Refusal,
        apply_fact_begin,
        apply_fact_declare,
        apply_fact_expire,
        apply_fact_finish,
        apply_fact_mark_incomplete,
        apply_fact_new_question,
        apply_fact_seal,
        classify_chain,
        fresh_fact_state,
        number,
        require,
        validate_fact_state,
    )
    from step_ledger import ArmLedger, StepLease, TrialStore  # type: ignore[no-redef]
    from step_schema import ARMS, TaskProfile  # type: ignore[no-redef]


_CLAIM_PRIORITY: dict[str, int] = {
    "non_forced": 0,
    "unknown_claim": 1,
    "other_forced": 2,
    "missing_detail": 3,
}

_FORCED_OTHER_REASONS = frozenset((
    Reason.CAPTURE_GAP,
    Reason.REFERENCE_UNAVAILABLE,
    Reason.FILTER_FAILURE,
))


def _utc_day() -> int:
    return int(time.time()) // 86400


class DetailClaim(str, Enum):
    """Closed claim category linking a check or step to Broxy missing-detail drills."""

    MISSING_DETAIL = "missing_detail"
    OTHER_FORCED = "other_forced"
    NON_FORCED = "non_forced"
    UNKNOWN_CLAIM = "unknown_claim"


def parse_detail_claim(value: DetailClaim | str) -> DetailClaim:
    if isinstance(value, DetailClaim):
        return value
    if type(value) is not str or value not in DETAIL_CLAIMS:
        raise Refusal("invalid_claim")
    return DetailClaim(value)


@dataclass(frozen=True)
class ConditionHandle:
    """Opaque in-memory handle for a declared condition or new question (never persisted)."""

    index: int
    is_new_question: bool = False

    def __repr__(self) -> str:
        prefix = "new#" if self.is_new_question else "#"
        return f"<ConditionHandle:{prefix}{self.index}>"

    __str__ = __repr__


class _LeaseState(str, Enum):
    ACTIVE = "active"
    UNCERTAIN = "uncertain"
    SETTLED = "settled"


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


def _freeze_env_mapping(env: Mapping[str, str]) -> Mapping[str, str]:
    require(isinstance(env, Mapping), "invalid_config")
    copied: dict[str, str] = {}
    for key, value in env.items():
        require(type(key) is str and type(value) is str, "invalid_config")
        copied[key] = value
    return MappingProxyType(copied)


def _resolve_env_provider(
    env: Mapping[str, str] | None,
    env_provider: Callable[[], Mapping[str, str]] | None,
) -> Callable[[], Mapping[str, str]]:
    require(not (env is not None and env_provider is not None), "invalid_config")
    if env_provider is not None:
        require(callable(env_provider), "invalid_config")
        return env_provider
    if env is not None:
        frozen = _freeze_env_mapping(env)
        return lambda: frozen
    return lambda: os.environ


def _compose_env_providers(
    first: Callable[[], Mapping[str, str]],
    second: Callable[[], Mapping[str, str]],
) -> Callable[[], Mapping[str, str]]:
    def _combined() -> Mapping[str, str]:
        env1 = first()
        require(isinstance(env1, Mapping), "invalid_config")
        if not is_collection_enabled(env1):
            return consent_flags_env(False)
        env2 = second()
        require(isinstance(env2, Mapping), "invalid_config")
        if is_collection_enabled(env1) and is_collection_enabled(env2):
            return env2
        return consent_flags_env(False)

    return _combined


def _validate_private_dir(root: Path) -> int:
    require(
        root.is_absolute()
        and root.resolve(strict=True) == root
        and not any((p / ".git").exists() for p in (root, *root.parents)),
        "unsafe_root",
    )
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(directory)
        require(
            info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
            "unsafe_root",
        )
        return directory
    except BaseException:
        os.close(directory)
        raise


@contextmanager
def _locked_dir(root: Path) -> Iterator[int]:
    directory = _validate_private_dir(root)
    locked = False
    try:
        try:
            fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise Busy from exc
        locked = True
        yield directory
    finally:
        if locked:
            try:
                fcntl.flock(directory, fcntl.LOCK_UN)
            except OSError:
                pass
        os.close(directory)


def _read_private_json(path: Path) -> dict[str, Any]:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(fd)
        require(
            stat.S_ISREG(info.st_mode)
            and info.st_nlink == 1
            and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o600,
            "unsafe_ledger",
        )
        require(info.st_size <= MAX_FACT_LEDGER_BYTES, "invalid_data")
        raw = source.read(MAX_FACT_LEDGER_BYTES + 1)
        require(len(raw) <= MAX_FACT_LEDGER_BYTES, "invalid_data")
        return json.loads(raw, object_pairs_hook=_pilot.unique)


def _write_private_json(
    root: Path, directory: int, name: str, data: dict[str, Any]
) -> None:
    payload = json.dumps(data, sort_keys=True).encode("ascii")
    require(len(payload) <= MAX_FACT_LEDGER_BYTES, "invalid_data")
    with tempfile.NamedTemporaryFile(dir=root, prefix=".pilot-fact-", delete=False) as tmp:
        try:
            os.fchmod(tmp.fileno(), 0o600)
            tmp.write(payload)
            tmp.flush()
            os.fsync(tmp.fileno())
            os.replace(tmp.name, root / name)
            os.fsync(directory)
        finally:
            Path(tmp.name).unlink(missing_ok=True)


def _combine_streams(
    stdout: bytes | str | None,
    stderr: bytes | str | None,
    *,
    stream: str,
) -> bytes | str | None:
    require(stream in ("combined", "stdout", "stderr"), "invalid_config")
    if stream == "stdout":
        if stdout is not None:
            require(type(stdout) in (bytes, str), "invalid_payload")
        return stdout
    if stream == "stderr":
        if stderr is not None:
            require(type(stderr) in (bytes, str), "invalid_payload")
        return stderr
    # Combined mode: None/None means capture_output=False -> unobserved!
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
    if type(stdout) is bytes:
        assert type(stderr) is bytes
        return stdout + b"\n" + stderr
    assert type(stdout) is str and type(stderr) is str
    return stdout + "\n" + stderr


def _extract_broxy_payload(
    payload: subprocess.CompletedProcess[Any] | bytes | str | None,
    *,
    stderr: bytes | str | None,
    stream: str,
) -> bytes | str | None:
    require(stream in ("combined", "stdout", "stderr"), "invalid_config")
    if isinstance(payload, subprocess.CompletedProcess):
        require(stderr is None, "invalid_payload")
        return _combine_streams(payload.stdout, payload.stderr, stream=stream)
    if payload is None and stderr is None:
        return None
    return _combine_streams(payload, stderr, stream=stream)


def _classify_action_claim(action: ActionSpec) -> str:
    if action.purpose in (Purpose.DRILL, Purpose.RETRY):
        if action.reason is Reason.MISSING_DETAIL:
            return DetailClaim.MISSING_DETAIL.value
        if action.reason in _FORCED_OTHER_REASONS:
            return DetailClaim.OTHER_FORCED.value
        if action.reason in (Reason.UNKNOWN, Reason.OTHER):
            return DetailClaim.UNKNOWN_CLAIM.value
        return DetailClaim.NON_FORCED.value
    if action.purpose is Purpose.UNKNOWN:
        return DetailClaim.UNKNOWN_CLAIM.value
    return DetailClaim.NON_FORCED.value


class FactStepLease:
    """Linear, fenced one-shot controller lease for 4-stage fact-gap observation.

    Implements `agent_actions.ConsentObserver` plus `owns_step_lock()` and
    optionally wraps a `step_ledger.StepLease` so both `pilot-steps-v1.json`
    and `pilot-facts-v1.json` stay aligned across calls, consent changes,
    interruptions, verification, and expiration.
    """

    def __init__(
        self,
        fact_ledger: FactArmLedger,
        *,
        step_seq: int,
        initial_conditions: Sequence[FactCondition] = (),
        trial_lease: StepLease | None = None,
        auto_finish: bool = True,
    ) -> None:
        require(number(step_seq) >= 1, "invalid_data")
        require(type(auto_finish) is bool, "invalid_config")
        self._fact_ledger = fact_ledger
        self._step_seq = step_seq
        self._trial_lease = trial_lease
        self._auto_finish = auto_finish
        self._lock = threading.RLock()
        self._state = _LeaseState.ACTIVE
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
            self._conditions.append(
                _TrackedCondition(handle=ConditionHandle(idx, False), condition=cond)
            )

        self._source_observed = False
        self._broxy_first_observed = False
        self._client_visible_observed = False
        self._final_answer_observed = False

        self._first_call_seen = False
        self._first_call_seq: int | None = None
        self._standalone_call_seq = 0
        self._standalone_active_calls: set[int] = set()
        self._in_flight_broxy_calls = 0
        self._first_broxy_delivery = "no_broxy_call"
        self._first_broxy_incomplete_capture = False

        self._observed_step_claim = DetailClaim.NON_FORCED.value
        self._explicit_missing_detail = False
        self._last_classifications: tuple[CheckClassification, ...] = ()

    @property
    def step_seq(self) -> int:
        return self._step_seq

    @property
    def trial_lease(self) -> StepLease | None:
        return self._trial_lease

    @property
    def is_settled(self) -> bool:
        return self._state is _LeaseState.SETTLED

    @property
    def is_uncertain(self) -> bool:
        return self._state is _LeaseState.UNCERTAIN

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

    def _require_usable_locked(self) -> None:
        if self._state is _LeaseState.SETTLED:
            raise Refusal("already_finished")
        if self._state is _LeaseState.UNCERTAIN:
            raise Refusal("ambiguous_fact_lease")

    def _mark_uncertain(self) -> None:
        with self._lock:
            self._state = _LeaseState.UNCERTAIN

    def owns_step_lock(self) -> bool:
        """Non-blocking lock ownership probe for signal re-entry protection."""
        if self._lock._is_owned():
            return True
        if self._trial_lease is not None:
            return self._trial_lease.owns_step_lock()
        return False

    def _extra_step_consent(self) -> bool:
        source = self._step_env_source
        if source is None:
            return True
        env = source()
        require(isinstance(env, Mapping), "invalid_config")
        return is_collection_enabled(env)

    def _latch_opt_out_locked(self) -> None:
        self._opted_out = True
        self._accounting_incomplete = True
        if self._trial_lease is not None:
            self._trial_lease.on_collection_disabled()

    def _has_consent_locked(self, env: Mapping[str, str] | None = None) -> bool:
        if self._opted_out:
            return False
        try:
            with self._fact_ledger._scoped_consent(
                self._extra_step_consent,
                on_denied=self._latch_opt_out_locked,
            ):
                allowed = self._fact_ledger.has_consent(env)
                if allowed and self._trial_lease is not None:
                    allowed = self._trial_lease.is_collection_allowed()
        except BaseException:
            self._latch_opt_out_locked()
            raise
        if not allowed:
            self._latch_opt_out_locked()
            return False
        return True

    def bind_consent_source(
        self, source: Callable[[], Mapping[str, str]]
    ) -> Callable[[], bool]:
        require(callable(source), "invalid_config")
        with self._lock:
            if self._step_env_source is None:
                self._step_env_source = source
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

    def _persist_incomplete_locked(self) -> None:
        if (
            self._disk_incomplete
            or self._opted_out
            or self._state is not _LeaseState.ACTIVE
        ):
            return
        if not self._has_consent_locked():
            return
        try:
            with self._fact_ledger._scoped_consent(
                self._extra_step_consent,
                on_denied=self._latch_opt_out_locked,
            ):
                self._fact_ledger.record_mark_incomplete(
                    expected_step_seq=self._step_seq,
                    expected_owner="controller",
                    on_before_write=self._mark_uncertain,
                )
        except Refusal as exc:
            if str(exc) == "flags_off" and self._state is _LeaseState.ACTIVE:
                self._latch_opt_out_locked()
                return
            raise
        self._state = _LeaseState.ACTIVE
        self._disk_incomplete = True

    def _seal_pre_call_locked(self, *, persist: bool = True) -> None:
        if self._pre_call_sealed:
            return
        if persist and not self._opted_out and self._has_consent_locked():
            try:
                with self._fact_ledger._scoped_consent(
                    self._extra_step_consent,
                    on_denied=self._latch_opt_out_locked,
                ):
                    self._fact_ledger.record_seal(
                        expected_step_seq=self._step_seq,
                        expected_owner="controller",
                        on_before_write=self._mark_uncertain,
                    )
            except Refusal as exc:
                if str(exc) == "flags_off" and self._state is _LeaseState.ACTIVE:
                    self._latch_opt_out_locked()
                    self._pre_call_sealed = True
                    return
                raise
            self._state = _LeaseState.ACTIVE
        self._pre_call_sealed = True

    def seal_pre_call(self) -> None:
        """Explicitly seal pre-call declarations (called automatically on first call or observe_*)."""
        with self._lock:
            self._require_usable_locked()
            self._seal_pre_call_locked(persist=True)

    def declare_condition(self, condition: FactCondition) -> ConditionHandle:
        """Register one verifiable condition strictly BEFORE the first call and any stage observation."""
        require(type(condition) is FactCondition, "invalid_condition")
        with self._lock:
            self._require_usable_locked()
            require(not self._step_closed, "already_finished")
            require(not self._pre_call_sealed, "pre_call_sealed")
            require(self._has_consent_locked(), "flags_off")
            with self._fact_ledger._scoped_consent(
                self._extra_step_consent,
                on_denied=self._latch_opt_out_locked,
            ):
                self._fact_ledger.record_declare(
                    expected_step_seq=self._step_seq,
                    expected_owner="controller",
                    count=1,
                    on_before_write=self._mark_uncertain,
                )
            self._state = _LeaseState.ACTIVE
            handle = ConditionHandle(len(self._conditions) + 1, False)
            self._conditions.append(_TrackedCondition(handle=handle, condition=condition))
            return handle

    def record_new_question(
        self,
        *,
        claim: DetailClaim | str | None = None,
    ) -> ConditionHandle:
        """Record a post-call new question (only valid after pre-call is sealed)."""
        parsed_claim = parse_detail_claim(claim).value if claim is not None else None
        with self._lock:
            self._require_usable_locked()
            require(self._pre_call_sealed, "pre_call_not_sealed")
            require(self._has_consent_locked(), "flags_off")
            with self._fact_ledger._scoped_consent(
                self._extra_step_consent,
                on_denied=self._latch_opt_out_locked,
            ):
                self._fact_ledger.record_new_question(
                    expected_step_seq=self._step_seq,
                    expected_owner="controller",
                    count=1,
                    on_before_write=self._mark_uncertain,
                )
            self._state = _LeaseState.ACTIVE
            handle = ConditionHandle(len(self._new_questions) + 1, True)
            self._new_questions.append(
                _TrackedNewQuestion(handle=handle, explicit_claim=parsed_claim)
            )
            if parsed_claim == DetailClaim.MISSING_DETAIL.value:
                self._explicit_missing_detail = True
            return handle

    def mark_claim(
        self,
        handle: ConditionHandle,
        claim: DetailClaim | str,
    ) -> None:
        """Attach an explicit closed claim category to one in-memory condition handle."""
        require(isinstance(handle, ConditionHandle), "unknown_handle")
        parsed = parse_detail_claim(claim).value
        with self._lock:
            self._require_usable_locked()
            if handle.is_new_question:
                idx = handle.index - 1
                require(0 <= idx < len(self._new_questions), "unknown_handle")
                self._new_questions[idx].explicit_claim = parsed
            else:
                idx = handle.index - 1
                require(0 <= idx < len(self._conditions), "unknown_handle")
                self._conditions[idx].explicit_claim = parsed
            if parsed == DetailClaim.MISSING_DETAIL.value:
                self._explicit_missing_detail = True

    def note_missing_detail(self) -> None:
        """Explicitly note a step-level `missing_detail` claim (even without a Broxy drill call)."""
        with self._lock:
            self._require_usable_locked()
            self._explicit_missing_detail = True

    def observe_source(
        self,
        payload: bytes | str | None,
        *,
        complete: bool = True,
    ) -> None:
        """Evaluate all pre-call conditions locally on raw source bytes and immediately drop payload."""
        require(type(complete) is bool, "invalid_payload")
        if payload is not None:
            require(type(payload) in (bytes, str), "invalid_payload")
        with self._lock:
            self._require_usable_locked()
            require(not self._source_observed, "already_observed")
            self._seal_pre_call_locked(persist=True)
            for item in self._conditions:
                item.source = item.condition.evaluate_evidence(payload, complete=complete)
            self._source_observed = True

    def observe_broxy_first(
        self,
        payload: subprocess.CompletedProcess[Any] | bytes | str | None,
        *,
        stderr: bytes | str | None = None,
        stream: str = "combined",
        complete: bool = True,
    ) -> None:
        """Evaluate all pre-call conditions locally on Broxy's FIRST output and immediately drop payload."""
        require(type(complete) is bool, "invalid_payload")
        extracted = _extract_broxy_payload(payload, stderr=stderr, stream=stream)
        with self._lock:
            self._require_usable_locked()
            require(not self._broxy_first_observed, "already_observed")
            self._seal_pre_call_locked(persist=True)
            for item in self._conditions:
                item.broxy_first = item.condition.evaluate_evidence(extracted, complete=complete)
            if not complete:
                self._first_broxy_incomplete_capture = True
            self._broxy_first_observed = True

    def observe_client_visible(
        self,
        payload: bytes | str | None,
        *,
        complete: bool = True,
    ) -> None:
        """Evaluate all pre-call conditions locally on client-visible output and immediately drop payload."""
        require(type(complete) is bool, "invalid_payload")
        if payload is not None:
            require(type(payload) in (bytes, str), "invalid_payload")
        with self._lock:
            self._require_usable_locked()
            require(not self._client_visible_observed, "already_observed")
            self._seal_pre_call_locked(persist=True)
            for item in self._conditions:
                item.client_visible = item.condition.evaluate_evidence(payload, complete=complete)
            self._client_visible_observed = True

    def observe_final_answer(
        self,
        payload: bytes | str | None,
        *,
        complete: bool = True,
    ) -> None:
        """Evaluate all pre-call conditions locally on final answer and immediately drop payload."""
        require(type(complete) is bool, "invalid_payload")
        if payload is not None:
            require(type(payload) in (bytes, str), "invalid_payload")
        with self._lock:
            self._require_usable_locked()
            require(not self._final_answer_observed, "already_observed")
            self._seal_pre_call_locked(persist=True)
            for item in self._conditions:
                item.final_answer = item.condition.evaluate_answer(payload, complete=complete)
            self._final_answer_observed = True

    def _bump_step_claim_locked(self, claim: str) -> None:
        if _CLAIM_PRIORITY[claim] > _CLAIM_PRIORITY[self._observed_step_claim]:
            self._observed_step_claim = claim

    # --- agent_actions.StepObserver + ConsentObserver implementation ---

    def on_step_started(self) -> None:
        with self._lock:
            self._require_usable_locked()
            require(not self._step_attached, "step_already_attached")
            self._step_attached = True
            if self._trial_lease is not None:
                self._trial_lease.on_step_started()
            self._has_consent_locked()

    def on_lifecycle_incomplete(self) -> None:
        with self._lock:
            self._require_usable_locked()
            self._accounting_incomplete = True
            if self._trial_lease is not None:
                self._trial_lease.on_lifecycle_incomplete()
            self._persist_incomplete_locked()

    def on_call_before(
        self,
        group: BroxyGroup,
        action: ActionSpec,
        *,
        collected: bool,
    ) -> int | None:
        with self._lock:
            self._require_usable_locked()
            if self._step_closed:
                raise Refusal("already_finished")
            if not collected or not self._has_consent_locked():
                self._latch_opt_out_locked()
                self._pre_call_sealed = True
                if self._trial_lease is not None:
                    return self._trial_lease.on_call_before(group, action, collected=False)
                return None

            # Seal pre-call conditions BEFORE the very first Broxy call launches.
            if not self._first_call_seen:
                self._seal_pre_call_locked(persist=True)

            call_seq: int | None
            if self._trial_lease is not None:
                call_seq = self._trial_lease.on_call_before(group, action, collected=True)
                if call_seq is None:
                    self._latch_opt_out_locked()
                    return None
            else:
                self._standalone_call_seq += 1
                call_seq = self._standalone_call_seq
                self._standalone_active_calls.add(call_seq)

            if not self._first_call_seen:
                self._first_call_seen = True
                self._first_call_seq = call_seq
                self._first_broxy_delivery = "unknown"

            self._in_flight_broxy_calls += 1
            self._bump_step_claim_locked(_classify_action_claim(action))
            return call_seq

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
            self._require_usable_locked()
            try:
                if self._trial_lease is not None:
                    self._trial_lease.on_call_after(
                        group,
                        action,
                        outcome,
                        output_bytes=output_bytes,
                        duration_ms=duration_ms,
                        collected=collected,
                        call_seq=call_seq,
                    )
                else:
                    if call_seq is None:
                        if self._opted_out:
                            return
                        raise Refusal("missing_call_seq")
                    seq = number(call_seq)
                    if seq not in self._standalone_active_calls:
                        if seq <= self._standalone_call_seq:
                            raise Refusal("stale_call_lease")
                        raise Refusal("no_call_in_flight")
                    self._standalone_active_calls.remove(seq)
            except BaseException:
                self._accounting_incomplete = True
                raise

            if self._in_flight_broxy_calls > 0:
                self._in_flight_broxy_calls -= 1
            if self._first_call_seen and call_seq == self._first_call_seq:
                self._first_broxy_delivery = outcome.value
                if output_bytes is None and outcome is CallDeliveryOutcome.PARTIAL:
                    self._first_broxy_incomplete_capture = True

    def on_external_call_before(self) -> int | None:
        with self._lock:
            self._require_usable_locked()
            if not self._has_consent_locked():
                self._latch_opt_out_locked()
                if self._trial_lease is not None:
                    return self._trial_lease.on_external_call_before()
                return None
            if self._trial_lease is not None:
                return self._trial_lease.on_external_call_before()
            return None

    def on_external_call_after(
        self,
        *,
        output_bytes: int | None,
        duration_ms: int | None,
        call_seq: int | None = None,
    ) -> None:
        with self._lock:
            self._require_usable_locked()
            if self._trial_lease is not None:
                try:
                    self._trial_lease.on_external_call_after(
                        output_bytes=output_bytes,
                        duration_ms=duration_ms,
                        call_seq=call_seq,
                    )
                except BaseException:
                    self._accounting_incomplete = True
                    raise

    def on_step_closed(self, snapshot: StepSummarySnapshot) -> None:
        with self._lock:
            self._require_usable_locked()
            if self._step_closed:
                raise Refusal("already_finished")
            self._step_snapshot = snapshot
            self._step_closed = True
            if self._trial_lease is not None:
                self._trial_lease.on_step_closed(snapshot)
            if (
                self._opted_out
                or snapshot.collection_disabled
                or snapshot.delivery is StepDelivery.SKIPPED_DISABLED
                or not self._has_consent_locked()
            ):
                self._latch_opt_out_locked()
                return
            if (
                not snapshot.lifecycle_complete
                or snapshot.observer_failed
                or snapshot.external_in_flight > 0
            ):
                self._accounting_incomplete = True
            if self._accounting_incomplete:
                self._persist_incomplete_locked()
            should_finish = self._auto_finish
        if should_finish:
            self.finish()

    def _resolve_step_claim_locked(self) -> str:
        if self._explicit_missing_detail:
            return DetailClaim.MISSING_DETAIL.value
        return self._observed_step_claim

    def _build_classifications_locked(self) -> tuple[list[CheckClassification], bool]:
        step_claim = self._resolve_step_claim_locked()
        step_had_missing_detail = step_claim == DetailClaim.MISSING_DETAIL.value
        total_items = len(self._conditions) + len(self._new_questions)
        delivery = self._first_broxy_delivery

        if total_items == 0:
            if step_had_missing_detail:
                return (
                    [
                        CheckClassification(
                            outcome="unknown",
                            unknown_reason="unverifiable_question",
                            claim=DetailClaim.MISSING_DETAIL.value,
                            source_state="unknown",
                            broxy_first_state="unknown",
                            client_visible_state="unknown",
                            final_answer_state="unknown",
                            broxy_delivery=delivery,
                            is_new_question=False,
                            is_undeclared_fallback=True,
                        )
                    ],
                    True,
                )
            return [], False

        any_explicit_step_claim = any(
            c.explicit_claim == step_claim for c in self._conditions
        ) or any(q.explicit_claim == step_claim for q in self._new_questions)

        def _default_claim() -> str:
            if total_items == 1:
                return step_claim
            if step_claim in (
                DetailClaim.MISSING_DETAIL.value,
                DetailClaim.OTHER_FORCED.value,
            ) and not any_explicit_step_claim:
                return DetailClaim.UNKNOWN_CLAIM.value
            if step_claim == DetailClaim.UNKNOWN_CLAIM.value:
                return DetailClaim.UNKNOWN_CLAIM.value
            return DetailClaim.NON_FORCED.value

        fallback_claim = _default_claim()
        results: list[CheckClassification] = []

        for item in self._conditions:
            ev_err = (
                item.source.error
                or item.broxy_first.error
                or item.client_visible.error
                or item.final_answer.error
            )
            outcome, unk_reason = classify_chain(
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
            claim = item.explicit_claim if item.explicit_claim is not None else fallback_claim
            results.append(
                CheckClassification(
                    outcome=outcome,
                    unknown_reason=unk_reason,
                    claim=claim,
                    source_state=item.source.state,
                    broxy_first_state=item.broxy_first.state,
                    client_visible_state=item.client_visible.state,
                    final_answer_state=item.final_answer.state,
                    broxy_delivery=delivery,
                    is_new_question=False,
                    is_undeclared_fallback=False,
                )
            )

        for nq in self._new_questions:
            claim = nq.explicit_claim if nq.explicit_claim is not None else fallback_claim
            results.append(
                CheckClassification(
                    outcome="new_question",
                    unknown_reason=None,
                    claim=claim,
                    source_state="unknown",
                    broxy_first_state="unknown",
                    client_visible_state="unknown",
                    final_answer_state="unknown",
                    broxy_delivery=delivery,
                    is_new_question=True,
                    is_undeclared_fallback=False,
                )
            )

        return results, step_had_missing_detail

    def finish(
        self,
        *,
        outcome: StepOutcome | str | None = None,
        verification: VerificationVerdict | str | None = None,
        ack: StepDelivery | str | None = None,
        recovered_cause: RecoveredCause | str | None = None,
        side_effect: str | None = None,
        repeated_effect_count: int = 0,
        wall_duration_ms: int | None = None,
        tokens: tuple[int, int, int] | None = None,
        day: int | None = None,
        env: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        """Atomically settle wrapped Trial StepLease (if any) and pilot-facts-v1.json."""
        with self._lock, self._fact_ledger._scoped_consent(
            self._extra_step_consent,
            on_denied=self._latch_opt_out_locked,
        ):
            self._require_usable_locked()
            if self._step_attached and not self._step_closed:
                raise Refusal("step_not_closed")
            if self._opted_out or not self._has_consent_locked(env):
                raise Refusal("flags_off")
            if self._accounting_incomplete:
                raise Refusal("incomplete_step_accounting")
            if self._in_flight_broxy_calls > 0:
                raise Refusal("call_in_flight")

            snap = self._step_snapshot
            if verification is not None:
                resolved_ver = parse_verification(verification).value
            elif self._trial_lease is not None:
                resolved_ver = self._trial_lease.verification.value
            elif snap is not None:
                resolved_ver = snap.verification.value
            else:
                resolved_ver = VerificationVerdict.UNVERIFIED.value

            if self._trial_lease is None:
                require(side_effect is None and repeated_effect_count == 0, "invalid_config")
            classifications, step_had_missing_detail = self._build_classifications_locked()

            # Settle wrapped trial StepLease FIRST so any trial refusal leaves
            # pilot-facts-v1.json untouched.
            if self._trial_lease is not None and not self._trial_lease.is_settled:
                self._trial_lease.finish(
                    outcome=outcome,
                    verification=verification,
                    ack=ack,
                    recovered_cause=recovered_cause,
                    side_effect=side_effect,
                    repeated_effect_count=repeated_effect_count,
                    wall_duration_ms=wall_duration_ms,
                    tokens=tokens,
                    day=day,
                    env=env,
                )

            state = self._fact_ledger.record_finish(
                expected_step_seq=self._step_seq,
                expected_owner="controller",
                checks=classifications,
                verification=resolved_ver,
                step_had_missing_detail_claim=step_had_missing_detail,
                day=day,
                env=env,
                on_before_write=self._mark_uncertain,
            )
            self._state = _LeaseState.SETTLED
            self._last_classifications = tuple(classifications)
            # Drop all in-memory condition references immediately on settlement.
            self._conditions.clear()
            self._new_questions.clear()
            return state

    def expire(self, *, day: int | None = None) -> dict[str, Any]:
        """Expire an abandoned active step after the 30-day window (allowed with flags off)."""
        with self._lock:
            self._require_usable_locked()
            if self._trial_lease is not None and not self._trial_lease.is_settled:
                self._trial_lease.expire(day=day)
            state = self._fact_ledger.record_expire(
                expected_step_seq=self._step_seq,
                day=day,
                on_before_write=self._mark_uncertain,
            )
            self._state = _LeaseState.SETTLED
            self._conditions.clear()
            self._new_questions.clear()
            return state


class FactStepSession:
    """Ergonomic controller wrapper over `agent_actions.Step` + `FactStepLease`.

    Automatically passes the FIRST Broxy call's returned `CompletedProcess` to
    `lease.observe_broxy_first(...)` without ever re-running any command.
    """

    def __init__(
        self,
        step: Step,
        lease: FactStepLease,
        *,
        broxy_stream: str = "combined",
    ) -> None:
        require(broxy_stream in ("combined", "stdout", "stderr"), "invalid_config")
        self._step = step
        self._lease = lease
        self._broxy_stream = broxy_stream
        self._captured_first = False

    @property
    def step(self) -> Step:
        return self._step

    @property
    def lease(self) -> FactStepLease:
        return self._lease

    def _capture_first_result(self, result: subprocess.CompletedProcess[Any]) -> subprocess.CompletedProcess[Any]:
        if not self._captured_first:
            self._captured_first = True
            if not self._lease._broxy_first_observed:
                self._lease.observe_broxy_first(result, stream=self._broxy_stream)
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
        self._captured_first = True
        self._lease.observe_broxy_first(
            payload,
            stderr=stderr,
            stream=self._broxy_stream if stream is None else stream,
            complete=complete,
        )

    def observe_client_visible(self, payload: bytes | str | None, *, complete: bool = True) -> None:
        self._lease.observe_client_visible(payload, complete=complete)

    def observe_final_answer(self, payload: bytes | str | None, *, complete: bool = True) -> None:
        self._lease.observe_final_answer(payload, complete=complete)

    def record_new_question(self, *, claim: DetailClaim | str | None = None) -> ConditionHandle:
        return self._lease.record_new_question(claim=claim)

    def mark_claim(self, handle: ConditionHandle, claim: DetailClaim | str) -> None:
        self._lease.mark_claim(handle, claim)

    def note_missing_detail(self) -> None:
        self._lease.note_missing_detail()

    def call(self, args: Sequence[str], **kwargs: Any) -> subprocess.CompletedProcess[Any]:
        return self._capture_first_result(self._step.call(args, **kwargs))

    def check(self, args: Sequence[str], **kwargs: Any) -> subprocess.CompletedProcess[Any]:
        return self._capture_first_result(self._step.check(args, **kwargs))

    def read(self, args: Sequence[str], **kwargs: Any) -> subprocess.CompletedProcess[Any]:
        return self._capture_first_result(self._step.read(args, **kwargs))

    def repeat(self, args: Sequence[str], **kwargs: Any) -> subprocess.CompletedProcess[Any]:
        return self._capture_first_result(self._step.repeat(args, **kwargs))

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
        self._ledger = ledger
        self._conditions_factory = conditions_factory
        self._auto_finish = auto_finish
        self._env = _freeze_env_mapping(env) if env is not None else None

    def is_collection_allowed(self) -> bool:
        return self._ledger.has_consent(self._env)

    def try_begin_step(
        self,
        *,
        step_env_source: Callable[[], Mapping[str, str]] | None = None,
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
            conds = self._conditions_factory() if self._conditions_factory is not None else ()
            try:
                return self._ledger.begin_step(
                    conditions=conds,
                    auto_finish=self._auto_finish,
                    env=self._env,
                )
            except Refusal as exc:
                if str(exc) == "flags_off":
                    return None
                raise

    def __call__(self) -> FactStepLease:
        conds = self._conditions_factory() if self._conditions_factory is not None else ()
        return self._ledger.begin_step(
            conditions=conds,
            auto_finish=self._auto_finish,
            env=self._env,
        )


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
        day_provider: Callable[[], int] = _utc_day,
        trial_arm: ArmLedger | None = None,
    ) -> None:
        self._root = Path(os.fspath(arm_root))
        require(sample in FACT_SAMPLES, "wrong_sample")
        require(arm in FACT_ARMS, "invalid_arm")
        self._sample = sample
        self._arm = arm
        self._trial_arm = trial_arm
        if trial_arm is not None:
            require(
                trial_arm.root == self._root
                and trial_arm.sample == self._sample
                and trial_arm.arm == self._arm,
                "inconsistent_trial_state",
            )
        if env is None and env_provider is None and trial_arm is not None:
            self._env_provider = trial_arm._env_provider
        else:
            local_prov = _resolve_env_provider(env, env_provider)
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
        """Attach a FactArmLedger to an existing `step_ledger.ArmLedger` without editing it."""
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
        day_provider: Callable[[], int] = _utc_day,
        env_provider: Callable[[], Mapping[str, str]] | None = None,
        trial_arm: ArmLedger | None = None,
    ) -> FactArmLedger:
        """Explicitly initialize an empty `pilot-facts-v1.json` in a private 0700 directory."""
        frozen_env = _freeze_env_mapping(env)
        if env_provider is not None:
            require(callable(env_provider), "invalid_config")
        require(is_collection_enabled(frozen_env), "flags_off")
        if env_provider is not None:
            prov = env_provider()
            require(isinstance(prov, Mapping) and is_collection_enabled(prov), "flags_off")
        if trial_arm is not None:
            require(trial_arm.has_consent(frozen_env), "flags_off")
        root = Path(os.fspath(arm_root))
        effective_day = day_provider() if day is None else day
        state = fresh_fact_state(sample, arm, effective_day)
        validate_fact_state(state, sample, arm)
        with _locked_dir(root) as directory:
            target = root / FACT_FILE
            require(not target.exists() and not target.is_symlink(), "fact_ledger_exists")
            _write_private_json(root, directory, FACT_FILE, state)
        return cls(
            root,
            sample=sample,
            arm=arm,
            env=None if env_provider is not None else frozen_env,
            env_provider=env_provider,
            day_provider=day_provider,
            trial_arm=trial_arm,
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
        self,
        check: Callable[[], bool],
        *,
        on_denied: Callable[[], None] | None = None,
    ) -> Iterator[None]:
        stack: list[tuple[Callable[[], bool], Callable[[], None] | None]] | None = getattr(
            self._local_consent, "checks", None
        )
        if stack is None:
            stack = []
            self._local_consent.checks = stack
        stack.append((check, on_denied))
        try:
            yield
        finally:
            stack.pop()

    def _notify_scoped_denied(self) -> None:
        checks: list[tuple[Callable[[], bool], Callable[[], None] | None]] | None = getattr(
            self._local_consent, "checks", None
        )
        if checks:
            for _, on_denied in checks:
                if on_denied is not None:
                    on_denied()

    def _sources_enabled(self, env: Mapping[str, str] | None) -> bool:
        if env is not None:
            require(isinstance(env, Mapping), "invalid_config")
            if not is_collection_enabled(env):
                return False
        checks = getattr(self._local_consent, "checks", ())
        return all(check() is True for check, _ in tuple(checks))

    def has_consent(self, env: Mapping[str, str] | None = None) -> bool:
        try:
            if self._sources_enabled(env):
                provider_env = self._env_provider()
                require(isinstance(provider_env, Mapping), "invalid_config")
                if is_collection_enabled(provider_env) and self._sources_enabled(env):
                    if self._trial_arm is None or self._trial_arm.has_consent(env):
                        return True
        except BaseException:
            self._notify_scoped_denied()
            raise
        self._notify_scoped_denied()
        return False

    def _require_consent(self, env: Mapping[str, str] | None = None) -> None:
        require(self.has_consent(env), "flags_off")

    def load(self, *, required: bool = False) -> dict[str, Any] | None:
        """Load and strictly validate `pilot-facts-v1.json` (allowed with flags off)."""
        with _locked_dir(self._root):
            path = self._root / FACT_FILE
            if not path.exists() and not path.is_symlink():
                if required:
                    raise Refusal("missing_fact_ledger")
                return None
            state = _read_private_json(path)
            validate_fact_state(state, self._sample, self._arm)
            return state

    def _ensure_state_locked(self, effective_day: int) -> dict[str, Any]:
        path = self._root / FACT_FILE
        if path.exists() or path.is_symlink():
            state = _read_private_json(path)
            validate_fact_state(state, self._sample, self._arm)
            return state
        start_day = effective_day
        if self._trial_arm is not None:
            # Align start day to the existing trial arm without holding two locks.
            # We already hold arm.root's flock; read pilot-steps-v1.json directly
            # only if present (validated by step_schema).
            trial_path = self._root / "pilot-steps-v1.json"
            if trial_path.exists():
                trial_data = _read_private_json(trial_path)
                require(type(trial_data) is dict and "start" in trial_data, "invalid_data")
                start_day = number(trial_data["start"])
                require(start_day <= effective_day, "outside_window")
        state = fresh_fact_state(self._sample, self._arm, start_day)
        validate_fact_state(state, self._sample, self._arm)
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
        effective_day = self._day_provider() if day is None else day
        with _locked_dir(self._root) as directory:
            if auto_create:
                state = self._ensure_state_locked(effective_day)
            else:
                state = _read_private_json(self._root / FACT_FILE)
                validate_fact_state(state, self._sample, self._arm)
            fn(state, effective_day)
            validate_fact_state(state, self._sample, self._arm)
            if require_consent:
                self._require_consent(env)
            if on_before_write is not None:
                on_before_write()
            _write_private_json(self._root, directory, FACT_FILE, state)
        return state

    def _preflight_begin(self, *, day: int | None, env: Mapping[str, str] | None) -> int:
        self._require_consent(env)
        effective_day = self._day_provider() if day is None else day
        with _locked_dir(self._root):
            path = self._root / FACT_FILE
            if path.exists() or path.is_symlink():
                state = _read_private_json(path)
                validate_fact_state(state, self._sample, self._arm)
                require(state["last"] <= effective_day < state["start"] + 30, "outside_window")
                require(
                    state["active_step"] is None and state["steps"]["in_flight"] == 0,
                    "step_already_active",
                )
        return effective_day

    def begin_step(
        self,
        conditions: Sequence[FactCondition] = (),
        *,
        profile: TaskProfile | None = None,
        auto_finish: bool = True,
        day: int | None = None,
        env: Mapping[str, str] | None = None,
    ) -> FactStepLease:
        """Reserve a controller-owned fact step (and wrapped trial step if attached) BEFORE first call."""
        cond_tuple = tuple(conditions)
        for cond in cond_tuple:
            require(type(cond) is FactCondition, "invalid_condition")
        require(type(auto_finish) is bool, "invalid_config")

        require(profile is None or self._trial_arm is not None, "invalid_config")
        effective_day = self._preflight_begin(day=day, env=env)

        trial_lease: StepLease | None = None
        trial_step_seq: int | None = None
        if self._trial_arm is not None:
            # Always reserve inner StepLease with auto_finish=False so FactStepLease
            # owns the atomic settlement ordering of both ledgers.
            trial_lease = self._trial_arm.begin_step(
                auto_finish=False,
                profile=profile,
                day=effective_day,
                env=env,
            )
            trial_step_seq = trial_lease.step_seq

        state = self._mutate(
            lambda st, d: apply_fact_begin(
                st,
                d,
                owner="controller",
                trial_step_seq=trial_step_seq,
                declared_conditions=len(cond_tuple),
            ),
            day=effective_day,
            require_consent=True,
            auto_create=True,
            env=env,
        )
        return FactStepLease(
            self,
            step_seq=state["steps"]["started"],
            initial_conditions=cond_tuple,
            trial_lease=trial_lease,
            auto_finish=auto_finish,
        )

    def observe_step(
        self,
        trial_lease: StepLease,
        conditions: Sequence[FactCondition] = (),
        *,
        auto_finish: bool = False,
        day: int | None = None,
        env: Mapping[str, str] | None = None,
    ) -> FactStepLease:
        """Attach fact observation to an already-begun `step_ledger.StepLease` (must be pre-call)."""
        require(isinstance(trial_lease, StepLease), "invalid_config")
        require(not trial_lease.is_settled and not trial_lease.is_uncertain, "stale_step_lease")
        require(not trial_lease._auto_finish, "invalid_config")
        require(not trial_lease._step_attached, "pre_call_sealed")
        cond_tuple = tuple(conditions)
        for cond in cond_tuple:
            require(type(cond) is FactCondition, "invalid_condition")
        effective_day = self._preflight_begin(day=day, env=env)
        state = self._mutate(
            lambda st, d: apply_fact_begin(
                st,
                d,
                owner="controller",
                trial_step_seq=trial_lease.step_seq,
                declared_conditions=len(cond_tuple),
            ),
            day=effective_day,
            require_consent=True,
            auto_create=True,
            env=env,
        )
        return FactStepLease(
            self,
            step_seq=state["steps"]["started"],
            initial_conditions=cond_tuple,
            trial_lease=trial_lease,
            auto_finish=auto_finish,
        )

    @contextmanager
    def step(
        self,
        actions: BroxyActions,
        conditions: Sequence[FactCondition] = (),
        *,
        profile: TaskProfile | None = None,
        broxy_stream: str = "combined",
        day: int | None = None,
        env: Mapping[str, str] | None = None,
        step_env: Mapping[str, str] | None = None,
        cwd: str | os.PathLike[str] | None = None,
        timeout: float | None = None,
        complete_lifecycle: bool = True,
    ) -> Iterator[FactStepSession]:
        """Context manager wrapping `actions.step(observer=lease)` with automatic first-output observation.

        Never re-runs any command. After exiting the `with` block, call
        `session.observe_final_answer(...)` (if not called inside) and
        `session.lease.finish(verification=...)`.
        """
        require(isinstance(actions, BroxyActions), "invalid_config")
        lease = self.begin_step(
            conditions=conditions,
            profile=profile,
            auto_finish=False,
            day=day,
            env=env,
        )
        with actions.step(
            complete_lifecycle=complete_lifecycle,
            cwd=cwd,
            env=step_env,
            timeout=timeout,
            observer=lease,
        ) as raw_step:
            yield FactStepSession(raw_step, lease, broxy_stream=broxy_stream)

    def observer_factory(
        self,
        *,
        conditions_factory: Callable[[], Sequence[FactCondition]] | None = None,
        auto_finish: bool = True,
        env: Mapping[str, str] | None = None,
    ) -> Callable[[], FactStepLease]:
        return _FactObserverFactory(
            self,
            conditions_factory=conditions_factory,
            auto_finish=auto_finish,
            env=env,
        )

    def record_declare(
        self,
        *,
        expected_step_seq: int,
        expected_owner: str = "controller",
        count: int = 1,
        day: int | None = None,
        env: Mapping[str, str] | None = None,
        on_before_write: Callable[[], None] | None = None,
    ) -> dict[str, Any]:
        return self._mutate(
            lambda st, d: apply_fact_declare(
                st,
                d,
                expected_step_seq=expected_step_seq,
                expected_owner=expected_owner,
                count=count,
            ),
            day=day,
            require_consent=True,
            env=env,
            on_before_write=on_before_write,
        )

    def record_seal(
        self,
        *,
        expected_step_seq: int,
        expected_owner: str = "controller",
        day: int | None = None,
        env: Mapping[str, str] | None = None,
        on_before_write: Callable[[], None] | None = None,
    ) -> dict[str, Any]:
        return self._mutate(
            lambda st, d: apply_fact_seal(
                st,
                d,
                expected_step_seq=expected_step_seq,
                expected_owner=expected_owner,
            ),
            day=day,
            require_consent=True,
            env=env,
            on_before_write=on_before_write,
        )

    def record_new_question(
        self,
        *,
        expected_step_seq: int,
        expected_owner: str = "controller",
        count: int = 1,
        day: int | None = None,
        env: Mapping[str, str] | None = None,
        on_before_write: Callable[[], None] | None = None,
    ) -> dict[str, Any]:
        return self._mutate(
            lambda st, d: apply_fact_new_question(
                st,
                d,
                expected_step_seq=expected_step_seq,
                expected_owner=expected_owner,
                count=count,
            ),
            day=day,
            require_consent=True,
            env=env,
            on_before_write=on_before_write,
        )

    def record_mark_incomplete(
        self,
        *,
        expected_step_seq: int,
        expected_owner: str = "controller",
        day: int | None = None,
        env: Mapping[str, str] | None = None,
        on_before_write: Callable[[], None] | None = None,
    ) -> dict[str, Any]:
        return self._mutate(
            lambda st, d: apply_fact_mark_incomplete(
                st,
                d,
                expected_step_seq=expected_step_seq,
                expected_owner=expected_owner,
            ),
            day=day,
            require_consent=True,
            env=env,
            on_before_write=on_before_write,
        )

    def record_finish(
        self,
        *,
        expected_step_seq: int,
        expected_owner: str = "controller",
        checks: Sequence[CheckClassification],
        verification: str,
        step_had_missing_detail_claim: bool,
        day: int | None = None,
        env: Mapping[str, str] | None = None,
        on_before_write: Callable[[], None] | None = None,
    ) -> dict[str, Any]:
        return self._mutate(
            lambda st, d: apply_fact_finish(
                st,
                d,
                expected_step_seq=expected_step_seq,
                expected_owner=expected_owner,
                checks=checks,
                verification=verification,
                step_had_missing_detail_claim=step_had_missing_detail_claim,
            ),
            day=day,
            require_consent=True,
            env=env,
            on_before_write=on_before_write,
        )

    def record_expire(
        self,
        *,
        expected_step_seq: int,
        day: int | None = None,
        on_before_write: Callable[[], None] | None = None,
    ) -> dict[str, Any]:
        return self._mutate(
            lambda st, d: apply_fact_expire(
                st,
                d,
                expected_step_seq=expected_step_seq,
            ),
            day=day,
            require_consent=False,
            on_before_write=on_before_write,
        )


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
        require(arm_name in ARMS, "invalid_arm")
        trial_arm = self._store.arm(arm_name, env=env, env_provider=env_provider)
        return FactArmLedger.from_arm(trial_arm)

    def load_arm_states(self) -> dict[str, tuple[dict[str, Any] | None, dict[str, Any]]]:
        """Return `{arm: (fact_state_or_None, trial_arm_state)}` for both arms (flags-off safe)."""
        out: dict[str, tuple[dict[str, Any] | None, dict[str, Any]]] = {}
        for name in ARMS:
            trial_arm = self._store.arm(name)
            fact_arm = FactArmLedger.from_arm(trial_arm)
            out[name] = (fact_arm.load(required=False), trial_arm.load())
        return out

    def status(
        self,
        arm_name: str | None = None,
        *,
        day: int | None = None,
    ) -> dict[str, Any]:
        """Return reconciled fact-gap status for one arm or both arms (flags-off safe)."""
        if __package__:
            from . import fact_compare as _fc
        else:
            import fact_compare as _fc  # type: ignore[no-redef]
        if arm_name is not None:
            require(arm_name in ARMS, "invalid_arm")
            trial_arm = self._store.arm(arm_name)
            fact_arm = FactArmLedger.from_arm(trial_arm)
            return _fc.reconcile_fact_arm_with_trial(
                fact_arm.load(required=False), trial_arm.load(), day=day
            )
        states = self.load_arm_states()
        return {
            "sample": self._store.sample,
            "arms": {
                name: _fc.reconcile_fact_arm_with_trial(
                    states[name][0], states[name][1], day=day
                )
                for name in ARMS
            },
        }

    def compare(self, *, day: int | None = None) -> dict[str, Any]:
        """Reconcile both arms against trial ledgers and compare Control vs Variant (flags-off safe)."""
        if __package__:
            from . import fact_compare as _fc
        else:
            import fact_compare as _fc  # type: ignore[no-redef]
        states = self.load_arm_states()
        return _fc.compare_trial_facts(
            states["control"][0],
            states["control"][1],
            states["variant"][0],
            states["variant"][1],
            day=day,
        )
