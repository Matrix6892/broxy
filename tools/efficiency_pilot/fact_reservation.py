"""Single-lock dual-ledger reservation and deterministic recovery for `FactArmLedger`.

Serializes paired (`pilot-facts-v1.json` + `pilot-steps-v1.json`) and standalone
step reservations under ONE real OS directory lock (`step_ledger._locked_dir`),
eliminating the `Busy` lock gap and TOCTOU window between trial and fact
reservations without adding WAL files, daemons, or disk schema changes.

Design invariants:
- Pre-write validation: both current states, `profile`, window bounds, slot
  exclusivity, next states, serialized payload limits, and double opt-in
  consent are validated in memory strictly before any byte is written.
- Write order (`pilot-facts-v1.json` first, `pilot-steps-v1.json` second):
  exploits the exact algebraic asymmetry between the two schemas. An
  uncommitted fact reservation (`trial.active_step is None` and
  `fact.active_step.trial_step_seq == trial.steps.started + 1`, unsealed,
  controller-owned, accounting complete, zero new questions) is mathematically
  disjoint from idle, external trial-only steps, standalone fact steps, paired
  active steps, and partial finish/expire states, and is algebraically
  invertible from disk alone even after a hard crash.
- Same-lock rollback & explicit partial failure: if the second write or
  `_advance_trial_day` fails while the directory lock is still held, rollback
  runs in strict reverse order (`ARM_FILE` then `FACT_FILE`), re-checking disk
  after post-replace errors (e.g. directory `fsync`) so the two ledgers are
  never silently desynchronized. If rollback cannot clear the pending intent,
  `IncompleteReservation` (or `AmbiguousReservation` if `ARM_FILE` committed
  and could not be reverted) is raised explicitly without exposing any inner
  `StepLease`.
- Deterministic recovery without repeated work: retrying `begin_step()` with
  matching condition count completes ONLY `pilot-steps-v1.json` without
  incrementing `fact.steps.started`; mismatched condition count fails closed
  (`inconsistent_begin_retry`); `abort_pending_reservation()` algebraically
  reverts an uncommitted pending intent back to idle.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from enum import Enum
import json
import os
from pathlib import Path
from typing import TYPE_CHECKING, Any, Mapping

if __package__:
    from . import fact_schema as _fs
    from . import step_ledger as _sl
    from . import step_schema as _ss
else:
    import fact_schema as _fs  # type: ignore[no-redef]
    import step_ledger as _sl  # type: ignore[no-redef]
    import step_schema as _ss  # type: ignore[no-redef]

if TYPE_CHECKING:
    from .fact_ledger import FactArmLedger

Busy = _fs.Busy
Refusal = _fs.Refusal
number = _fs.number
require = _fs.require


class ReservationStatus(str, Enum):
    """Closed partition of valid on-disk reservation states for an arm directory."""

    IDLE = "idle"
    PAIRED_ACTIVE = "paired_active"
    PENDING_TRIAL_COMMIT = "pending_trial_commit"
    FOREIGN_TRIAL_ACTIVE = "foreign_trial_active"
    FOREIGN_FACT_ACTIVE = "foreign_fact_active"
    STANDALONE_IDLE = "standalone_idle"
    STANDALONE_ACTIVE = "standalone_active"


@dataclass(frozen=True)
class ReservationSnapshot:
    """Privacy-safe, closed-enum inspection view of one arm's reservation slot."""

    status: ReservationStatus
    trial_started: int | None
    trial_step_seq: int | None
    fact_started: int
    fact_step_seq: int | None
    expected_trial_step_seq: int | None
    declared_conditions: int | None
    last_day: int | None


class IncompleteReservation(Refusal):
    """Explicit failure: `pilot-facts-v1.json` holds an uncommitted intent,
    `pilot-steps-v1.json` was NOT committed, and same-lock rollback did not clear it.

    Recoverable without repeating work:
    - retry `begin_step(...)` with matching condition count to commit `pilot-steps-v1.json`, or
    - call `abort_pending_reservation(ledger)` to invert `pilot-facts-v1.json` to idle.
    Never exposes any inner `StepLease`.
    """

    def __init__(
        self,
        *,
        fact_step_seq: int,
        trial_step_seq: int,
        declared_conditions: int,
        day: int,
        rollback_error: BaseException | None = None,
    ) -> None:
        super().__init__("incomplete_reservation")
        self.fact_step_seq = fact_step_seq
        self.trial_step_seq = trial_step_seq
        self.declared_conditions = declared_conditions
        self.day = day
        self.rollback_error = rollback_error


class AmbiguousReservation(Refusal):
    """Explicit failure: commit status could not be verified or rolled back after
    a post-replace I/O error. Preserves cross-ledger alignment and never exposes
    any inner `StepLease`.
    """

    def __init__(
        self,
        *,
        fact_step_seq: int,
        trial_step_seq: int | None,
        day: int,
        rollback_error: BaseException | None = None,
    ) -> None:
        super().__init__("ambiguous_reservation")
        self.fact_step_seq = fact_step_seq
        self.trial_step_seq = trial_step_seq
        self.day = day
        self.rollback_error = rollback_error


def _check_payload_bounds(data: Mapping[str, Any], *, max_bytes: int) -> None:
    payload = json.dumps(data, sort_keys=True).encode("ascii")
    require(len(payload) <= max_bytes, "invalid_data")


def is_pending_fact_reservation(
    trial_state: Mapping[str, Any],
    fact_state: Mapping[str, Any] | None,
) -> bool:
    """Return True iff `(trial_state, fact_state)` is an uncommitted paired begin intent."""
    if fact_state is None:
        return False
    f_active = fact_state["active_step"]
    return (
        trial_state["active_step"] is None
        and trial_state["steps"]["in_flight"] == 0
        and f_active is not None
        and fact_state["steps"]["in_flight"] == 1
        and f_active["owner"] == "controller"
        and f_active["trial_step_seq"] == trial_state["steps"]["started"] + 1
        and not f_active["pre_call_sealed"]
        and f_active["new_questions"] == 0
        and f_active["accounting_complete"] is True
    )


def classify_reservation(
    trial_state: Mapping[str, Any] | None,
    fact_state: Mapping[str, Any] | None,
) -> ReservationSnapshot:
    """Pure Sans-I/O classifier partitioning every valid disk state into one slot state."""
    f_started = 0 if fact_state is None else fact_state["steps"]["started"]
    f_active = None if fact_state is None else fact_state["active_step"]
    f_seq = None if f_active is None else f_active["step_seq"]
    f_tseq = None if f_active is None else f_active["trial_step_seq"]
    f_decl = None if f_active is None else f_active["declared_conditions"]
    f_last = None if fact_state is None else fact_state["last"]

    if trial_state is None:
        status = (
            ReservationStatus.STANDALONE_IDLE
            if f_active is None
            else ReservationStatus.STANDALONE_ACTIVE
        )
        return ReservationSnapshot(
            status=status,
            trial_started=None,
            trial_step_seq=None,
            fact_started=f_started,
            fact_step_seq=f_seq,
            expected_trial_step_seq=f_tseq,
            declared_conditions=f_decl,
            last_day=f_last,
        )

    t_started = trial_state["steps"]["started"]
    t_active = trial_state["active_step"]
    t_seq = None if t_active is None else t_active["step_seq"]
    last_day = trial_state["last"] if f_last is None else max(trial_state["last"], f_last)

    if t_active is not None:
        status = (
            ReservationStatus.PAIRED_ACTIVE
            if f_active is not None
            else ReservationStatus.FOREIGN_TRIAL_ACTIVE
        )
    elif f_active is None:
        status = ReservationStatus.IDLE
    elif is_pending_fact_reservation(trial_state, fact_state):
        status = ReservationStatus.PENDING_TRIAL_COMMIT
    else:
        status = ReservationStatus.FOREIGN_FACT_ACTIVE

    return ReservationSnapshot(
        status=status,
        trial_started=t_started,
        trial_step_seq=t_seq,
        fact_started=f_started,
        fact_step_seq=f_seq,
        expected_trial_step_seq=f_tseq,
        declared_conditions=f_decl,
        last_day=last_day,
    )


def _read_existing_fact_locked(
    root: Path,
    sample: str,
    arm: str,
) -> tuple[bool, dict[str, Any] | None]:
    path = root / _fs.FACT_FILE
    if not path.exists() and not path.is_symlink():
        return False, None
    state = _sl._read_private_json(path)
    _fs.validate_fact_state(state, sample, arm)
    return True, state


def inspect_reservation(ledger: FactArmLedger) -> ReservationSnapshot:
    """Inspect the arm's current reservation slot under one real directory lock (flags-off safe)."""
    root = ledger.root
    trial_arm = ledger.trial_arm
    with _sl._locked_dir(root):
        trial_state: dict[str, Any] | None = None
        if trial_arm is not None:
            trial_state = _sl._read_private_json(root / _ss.ARM_FILE)
            _ss.validate_arm_state(trial_state, ledger.sample, ledger.arm)
        _, fact_state = _read_existing_fact_locked(root, ledger.sample, ledger.arm)
        return classify_reservation(trial_state, fact_state)


def abort_pending_reservation(ledger: FactArmLedger) -> bool:
    """Explicitly revert an uncommitted `PENDING_TRIAL_COMMIT` fact intent back to `IDLE`.

    Returns `True` if a pending intent was reverted, `False` if already idle.
    Refuses (`step_already_active`) if any live, foreign, standalone, or
    partial-settlement step occupies the slot. Allowed with flags off because it
    records zero measurements and strictly removes an uncommitted intent.
    """
    root = ledger.root
    trial_arm = ledger.trial_arm
    with _sl._locked_dir(root) as directory:
        trial_state: dict[str, Any] | None = None
        if trial_arm is not None:
            trial_state = _sl._read_private_json(root / _ss.ARM_FILE)
            _ss.validate_arm_state(trial_state, ledger.sample, ledger.arm)
        _, fact_state = _read_existing_fact_locked(root, ledger.sample, ledger.arm)
        snap = classify_reservation(trial_state, fact_state)
        if snap.status in (ReservationStatus.IDLE, ReservationStatus.STANDALONE_IDLE):
            return False
        if snap.status is not ReservationStatus.PENDING_TRIAL_COMMIT:
            raise Refusal("step_already_active")
        assert fact_state is not None
        reverted = copy.deepcopy(fact_state)
        reverted["steps"]["started"] -= 1
        reverted["steps"]["in_flight"] = 0
        reverted["active_step"] = None
        _fs.validate_fact_state(reverted, ledger.sample, ledger.arm)
        _check_payload_bounds(reverted, max_bytes=min(_ss.MAX_LEDGER_BYTES, _fs.MAX_FACT_LEDGER_BYTES))
        _sl._write_private_json(root, directory, _fs.FACT_FILE, reverted)
        return True


def preflight_begin(
    ledger: FactArmLedger,
    *,
    day: int | None,
    env: Mapping[str, str] | None,
) -> int:
    """Pre-lock consent, day resolution, and trial-root day-watermark check (zero writes)."""
    ledger._require_consent(env)
    effective_day = number(ledger._day_provider()) if day is None else number(day)
    ledger._require_consent(env)
    trial_arm = ledger.trial_arm
    if trial_arm is not None and trial_arm._check_trial_day is not None:
        trial_arm._check_trial_day(effective_day)
        ledger._require_consent(env)
    return effective_day


def _rollback_fact_locked(
    root: Path,
    directory: int,
    *,
    fact_existed: bool,
    fact_before: dict[str, Any] | None,
) -> BaseException | None:
    """Revert `pilot-facts-v1.json` under the still-held arm directory lock."""
    try:
        if not fact_existed:
            fact_path = root / _fs.FACT_FILE
            fact_path.unlink(missing_ok=True)
            os.fsync(directory)
            return None
        assert fact_before is not None
        _sl._write_private_json(root, directory, _fs.FACT_FILE, fact_before)
        return None
    except Exception as exc:
        return exc


def _rollback_trial_locked(
    root: Path,
    directory: int,
    *,
    trial_before: dict[str, Any],
) -> BaseException | None:
    """Revert `pilot-steps-v1.json` under the still-held arm directory lock."""
    try:
        _sl._write_private_json(root, directory, _ss.ARM_FILE, trial_before)
        return None
    except Exception as exc:
        return exc


def _probe_fact_committed_locked(
    root: Path,
    sample: str,
    arm: str,
    expected_fact_seq: int,
) -> bool | None:
    """Return True if `FACT_FILE` shows `expected_fact_seq` active, False if not, None if unreadable."""
    try:
        existed, state = _read_existing_fact_locked(root, sample, arm)
        if not existed or state is None:
            return False
        active = state["active_step"]
        return (
            active is not None
            and state["steps"]["in_flight"] == 1
            and active["step_seq"] == expected_fact_seq
        )
    except Exception:
        return None


def _probe_trial_committed_locked(
    root: Path,
    sample: str,
    arm: str,
    expected_trial_seq: int,
) -> bool | None:
    """Return True if `ARM_FILE` shows `expected_trial_seq` active, False if not, None if unreadable."""
    try:
        state = _sl._read_private_json(root / _ss.ARM_FILE)
        _ss.validate_arm_state(state, sample, arm)
        active = state["active_step"]
        return (
            active is not None
            and state["steps"]["in_flight"] == 1
            and active["step_seq"] == expected_trial_seq
        )
    except Exception:
        return None


def _is_flags_off(exc: BaseException) -> bool:
    return isinstance(exc, Refusal) and str(exc) == "flags_off"


def _reserve_standalone(
    ledger: FactArmLedger,
    *,
    declared_conditions: int,
    effective_day: int,
    env: Mapping[str, str] | None,
) -> tuple[int, None]:
    root = ledger.root
    sample = ledger.sample
    arm = ledger.arm
    fact_max = min(_ss.MAX_LEDGER_BYTES, _fs.MAX_FACT_LEDGER_BYTES)

    with _sl._locked_dir(root) as directory:
        fact_existed, fact_before = _read_existing_fact_locked(root, sample, arm)
        base_fact = (
            _fs.fresh_fact_state(sample, arm, effective_day)
            if fact_before is None
            else fact_before
        )
        _fs.validate_fact_state(base_fact, sample, arm)
        fact_next = copy.deepcopy(base_fact)
        _fs.apply_fact_begin(
            fact_next,
            effective_day,
            owner="controller",
            trial_step_seq=None,
            declared_conditions=declared_conditions,
        )
        _fs.validate_fact_state(fact_next, sample, arm)
        _check_payload_bounds(fact_next, max_bytes=fact_max)
        ledger._require_consent(env)

        fact_seq: int = fact_next["steps"]["started"]
        try:
            _sl._write_private_json(root, directory, _fs.FACT_FILE, fact_next)
        except BaseException as exc:
            committed = _probe_fact_committed_locked(root, sample, arm, fact_seq)
            if committed is False:
                raise
            if committed is True and not _is_flags_off(exc):
                rb_err = _rollback_fact_locked(
                    root, directory, fact_existed=fact_existed, fact_before=fact_before
                )
                if rb_err is None:
                    raise
                if not isinstance(exc, Exception):
                    raise
                raise AmbiguousReservation(
                    fact_step_seq=fact_seq,
                    trial_step_seq=None,
                    day=effective_day,
                    rollback_error=rb_err,
                ) from exc
            if not isinstance(exc, Exception) or _is_flags_off(exc):
                raise
            raise AmbiguousReservation(
                fact_step_seq=fact_seq,
                trial_step_seq=None,
                day=effective_day,
            ) from exc

        return fact_seq, None


def _raise_fact_rollback_failure(
    root: Path,
    exc: BaseException,
    rb_fact: BaseException,
    *,
    fact_existed: bool,
    fact_seq: int,
    trial_seq: int,
    declared_conditions: int,
    effective_day: int,
) -> None:
    """Raise `IncompleteReservation` iff `FACT_FILE` still remains on disk, else `AmbiguousReservation`."""
    if not isinstance(exc, Exception):
        raise exc
    if not fact_existed and not (root / _fs.FACT_FILE).exists():
        raise AmbiguousReservation(
            fact_step_seq=fact_seq,
            trial_step_seq=trial_seq,
            day=effective_day,
            rollback_error=rb_fact,
        ) from exc
    raise IncompleteReservation(
        fact_step_seq=fact_seq,
        trial_step_seq=trial_seq,
        declared_conditions=declared_conditions,
        day=effective_day,
        rollback_error=rb_fact,
    ) from exc


def _handle_trial_write_failure_locked(
    ledger: FactArmLedger,
    directory: int,
    exc: BaseException,
    *,
    resuming_pending: bool,
    fact_existed: bool,
    fact_before: dict[str, Any] | None,
    trial_before: dict[str, Any],
    fact_seq: int,
    trial_seq: int,
    declared_conditions: int,
    effective_day: int,
) -> None:
    """Resolve a failed `ARM_FILE` write under the still-held directory lock and always raise."""
    root = ledger.root
    sample = ledger.sample
    arm = ledger.arm
    committed = _probe_trial_committed_locked(root, sample, arm, trial_seq)

    if committed is None:
        if not isinstance(exc, Exception) or _is_flags_off(exc):
            raise exc
        raise AmbiguousReservation(
            fact_step_seq=fact_seq,
            trial_step_seq=trial_seq,
            day=effective_day,
        ) from exc

    if committed is True:
        if _is_flags_off(exc):
            raise exc
        rb_trial = _rollback_trial_locked(root, directory, trial_before=trial_before)
        if rb_trial is not None:
            # Never desync FACT_FILE when ARM_FILE remains committed on disk.
            if not isinstance(exc, Exception):
                raise exc
            raise AmbiguousReservation(
                fact_step_seq=fact_seq,
                trial_step_seq=trial_seq,
                day=effective_day,
                rollback_error=rb_trial,
            ) from exc
        if resuming_pending:
            if not isinstance(exc, Exception):
                raise exc
            raise IncompleteReservation(
                fact_step_seq=fact_seq,
                trial_step_seq=trial_seq,
                declared_conditions=declared_conditions,
                day=effective_day,
            ) from exc
        rb_fact = _rollback_fact_locked(
            root, directory, fact_existed=fact_existed, fact_before=fact_before
        )
        if rb_fact is None:
            raise exc
        _raise_fact_rollback_failure(
            root,
            exc,
            rb_fact,
            fact_existed=fact_existed,
            fact_seq=fact_seq,
            trial_seq=trial_seq,
            declared_conditions=declared_conditions,
            effective_day=effective_day,
        )

    # committed is False: ARM_FILE was definitely NOT replaced.
    if resuming_pending:
        if not isinstance(exc, Exception) or _is_flags_off(exc):
            raise exc
        raise IncompleteReservation(
            fact_step_seq=fact_seq,
            trial_step_seq=trial_seq,
            declared_conditions=declared_conditions,
            day=effective_day,
        ) from exc

    if _is_flags_off(exc):
        if not fact_existed:
            _rollback_fact_locked(root, directory, fact_existed=False, fact_before=None)
        raise exc

    rb_fact = _rollback_fact_locked(
        root, directory, fact_existed=fact_existed, fact_before=fact_before
    )
    if rb_fact is None:
        raise exc
    _raise_fact_rollback_failure(
        root,
        exc,
        rb_fact,
        fact_existed=fact_existed,
        fact_seq=fact_seq,
        trial_seq=trial_seq,
        declared_conditions=declared_conditions,
        effective_day=effective_day,
    )


def _handle_advance_day_failure_locked(
    ledger: FactArmLedger,
    directory: int,
    exc: BaseException,
    *,
    resuming_pending: bool,
    fact_existed: bool,
    fact_before: dict[str, Any] | None,
    trial_before: dict[str, Any],
    fact_seq: int,
    trial_seq: int,
    declared_conditions: int,
    effective_day: int,
) -> None:
    """Revert committed arm writes in reverse order when `_advance_trial_day` fails under lock."""
    if _is_flags_off(exc):
        raise exc
    root = ledger.root
    rb_trial = _rollback_trial_locked(root, directory, trial_before=trial_before)
    if rb_trial is not None:
        if not isinstance(exc, Exception):
            raise exc
        raise AmbiguousReservation(
            fact_step_seq=fact_seq,
            trial_step_seq=trial_seq,
            day=effective_day,
            rollback_error=rb_trial,
        ) from exc
    if resuming_pending:
        if not isinstance(exc, Exception):
            raise exc
        raise IncompleteReservation(
            fact_step_seq=fact_seq,
            trial_step_seq=trial_seq,
            declared_conditions=declared_conditions,
            day=effective_day,
        ) from exc
    rb_fact = _rollback_fact_locked(
        root, directory, fact_existed=fact_existed, fact_before=fact_before
    )
    if rb_fact is None:
        raise exc
    _raise_fact_rollback_failure(
        root,
        exc,
        rb_fact,
        fact_existed=fact_existed,
        fact_seq=fact_seq,
        trial_seq=trial_seq,
        declared_conditions=declared_conditions,
        effective_day=effective_day,
    )


def reserve_step(
    ledger: FactArmLedger,
    *,
    declared_conditions: int,
    profile: _ss.TaskProfile | None,
    day: int | None,
    env: Mapping[str, str] | None,
) -> tuple[int, int | None]:
    """Reserve a controller-owned step atomically under ONE real directory lock.

    Returns `(fact_step_seq, trial_step_seq)` only after all required files (and
    any trial-day watermark update) have durably succeeded.
    """
    number(declared_conditions)
    trial_arm = ledger.trial_arm
    require(profile is None or trial_arm is not None, "invalid_config")
    if profile is not None:
        require(isinstance(profile, _ss.TaskProfile), "invalid_config")

    effective_day = ledger._preflight_begin(day=day, env=env)
    if trial_arm is None:
        return _reserve_standalone(
            ledger,
            declared_conditions=declared_conditions,
            effective_day=effective_day,
            env=env,
        )

    root = ledger.root
    sample = ledger.sample
    arm = ledger.arm
    fact_max = min(_ss.MAX_LEDGER_BYTES, _fs.MAX_FACT_LEDGER_BYTES)

    with _sl._locked_dir(root) as directory:
        trial_before = _sl._read_private_json(root / _ss.ARM_FILE)
        _ss.validate_arm_state(trial_before, sample, arm)
        fact_existed, fact_before = _read_existing_fact_locked(root, sample, arm)

        snap = classify_reservation(trial_before, fact_before)
        if snap.status in (
            ReservationStatus.PAIRED_ACTIVE,
            ReservationStatus.FOREIGN_TRIAL_ACTIVE,
            ReservationStatus.FOREIGN_FACT_ACTIVE,
        ):
            raise Refusal("step_already_active")

        resuming_pending = snap.status is ReservationStatus.PENDING_TRIAL_COMMIT

        if resuming_pending:
            assert fact_before is not None
            f_active = fact_before["active_step"]
            assert f_active is not None
            require(
                fact_before["last"] <= effective_day < fact_before["start"] + 30,
                "outside_window",
            )
            require(
                f_active["declared_conditions"] == declared_conditions,
                "inconsistent_begin_retry",
            )
            trial_next = copy.deepcopy(trial_before)
            _ss.apply_begin_step(trial_next, effective_day, owner="controller", profile=profile)
            _ss.validate_arm_state(trial_next, sample, arm)
            _check_payload_bounds(trial_next, max_bytes=_ss.MAX_LEDGER_BYTES)
            fact_seq: int = f_active["step_seq"]
            trial_seq: int = trial_next["steps"]["started"]
            require(trial_seq == f_active["trial_step_seq"], "invalid_data")
            fact_next: dict[str, Any] | None = None
        else:
            if fact_before is None:
                start_day = number(trial_before["start"])
                require(start_day <= effective_day, "outside_window")
                base_fact = _fs.fresh_fact_state(sample, arm, start_day)
                _fs.validate_fact_state(base_fact, sample, arm)
            else:
                base_fact = fact_before

            trial_next = copy.deepcopy(trial_before)
            _ss.apply_begin_step(trial_next, effective_day, owner="controller", profile=profile)
            _ss.validate_arm_state(trial_next, sample, arm)
            _check_payload_bounds(trial_next, max_bytes=_ss.MAX_LEDGER_BYTES)
            trial_seq = trial_next["steps"]["started"]

            fact_next = copy.deepcopy(base_fact)
            _fs.apply_fact_begin(
                fact_next,
                effective_day,
                owner="controller",
                trial_step_seq=trial_seq,
                declared_conditions=declared_conditions,
            )
            _fs.validate_fact_state(fact_next, sample, arm)
            _check_payload_bounds(fact_next, max_bytes=fact_max)
            fact_seq = fact_next["steps"]["started"]

        # Final consent gate strictly BEFORE any disk write.
        ledger._require_consent(env)

        if not resuming_pending:
            assert fact_next is not None
            try:
                _sl._write_private_json(root, directory, _fs.FACT_FILE, fact_next)
            except BaseException as exc:
                committed = _probe_fact_committed_locked(root, sample, arm, fact_seq)
                if committed is False:
                    raise
                if committed is True:
                    if _is_flags_off(exc):
                        if not fact_existed:
                            _rollback_fact_locked(
                                root, directory, fact_existed=False, fact_before=None
                            )
                        raise
                    rb_fact = _rollback_fact_locked(
                        root, directory, fact_existed=fact_existed, fact_before=fact_before
                    )
                    if rb_fact is None:
                        raise
                    _raise_fact_rollback_failure(
                        root,
                        exc,
                        rb_fact,
                        fact_existed=fact_existed,
                        fact_seq=fact_seq,
                        trial_seq=trial_seq,
                        declared_conditions=declared_conditions,
                        effective_day=effective_day,
                    )
                if not isinstance(exc, Exception) or _is_flags_off(exc):
                    raise
                raise AmbiguousReservation(
                    fact_step_seq=fact_seq,
                    trial_step_seq=trial_seq,
                    day=effective_day,
                ) from exc

            # Re-verify consent strictly BEFORE writing the second file.
            if not ledger.has_consent(env):
                if not fact_existed:
                    _rollback_fact_locked(
                        root, directory, fact_existed=False, fact_before=None
                    )
                raise Refusal("flags_off")

        try:
            _sl._write_private_json(root, directory, _ss.ARM_FILE, trial_next)
        except BaseException as exc:
            _handle_trial_write_failure_locked(
                ledger,
                directory,
                exc,
                resuming_pending=resuming_pending,
                fact_existed=fact_existed,
                fact_before=fact_before,
                trial_before=trial_before,
                fact_seq=fact_seq,
                trial_seq=trial_seq,
                declared_conditions=declared_conditions,
                effective_day=effective_day,
            )

        if trial_arm._advance_trial_day is not None:
            ledger._require_consent(env)
            try:
                trial_arm._advance_trial_day(effective_day)
            except BaseException as exc:
                _handle_advance_day_failure_locked(
                    ledger,
                    directory,
                    exc,
                    resuming_pending=resuming_pending,
                    fact_existed=fact_existed,
                    fact_before=fact_before,
                    trial_before=trial_before,
                    fact_seq=fact_seq,
                    trial_seq=trial_seq,
                    declared_conditions=declared_conditions,
                    effective_day=effective_day,
                )

        return fact_seq, trial_seq
