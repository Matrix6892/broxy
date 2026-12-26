"""Durable private storage and controller-ready whole-step ledger for Broxy trials.

Every arm holds at most one durable active step slot (`active_step`, fenced by
`step_seq == steps.started`). Every step is durably reserved in
`pilot-steps-v1.json` BEFORE the first Broxy call (via `ArmLedger.begin_step()`
or CLI `trial begin`), each Broxy or external call is durably tracked in
`active_step`, and no measurement-writing transition executes unless explicit
double opt-in (`BROXY_FEEDBACK=1` and `BROXY_EFFICIENCY=1`) is enabled.
No IDs, commands, paths, handles, free text, or exact timestamps ever touch disk.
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
import sys
import tempfile
import threading
import time
from types import MappingProxyType
from typing import Any, Callable, Iterator, Mapping

_TOOLS_DIR = Path(__file__).resolve().parent.parent
if str(_TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(_TOOLS_DIR))

from agent_actions import (  # noqa: E402
    ActionSpec,
    BroxyGroup,
    CallDeliveryOutcome,
    ExternalCallScope,
    RecoveredCause,
    StepDelivery,
    StepOutcome,
    StepSummarySnapshot,
    Switch,
    VerificationVerdict,
    is_collection_enabled,
    parse_recovered_cause,
    parse_verification,
)
from agent_actions.accounting import consent_flags_env  # noqa: E402

if __package__:
    from . import pilot as _pilot
    from .step_schema import (
        ARMS,
        ARM_FILE,
        MAX_LEDGER_BYTES,
        TRIAL_FILE,
        Busy,
        Refusal,
        TaskProfile,
        apply_begin_step,
        apply_call_after,
        apply_call_before,
        apply_expire_step,
        apply_external_call_after,
        apply_external_call_before,
        apply_finish_step,
        apply_mark_step_incomplete,
        apply_record_side_effect_repeat,
        fresh_arm_state,
        fresh_trial_meta,
        is_legacy_arm_state,
        is_legacy_trial_meta,
        number,
        require,
        validate_arm_state,
        validate_trial_meta,
    )
else:
    import pilot as _pilot  # type: ignore[no-redef]
    from step_schema import (  # type: ignore[no-redef]
        ARMS,
        ARM_FILE,
        MAX_LEDGER_BYTES,
        TRIAL_FILE,
        Busy,
        Refusal,
        TaskProfile,
        apply_begin_step,
        apply_call_after,
        apply_call_before,
        apply_expire_step,
        apply_external_call_after,
        apply_external_call_before,
        apply_finish_step,
        apply_mark_step_incomplete,
        apply_record_side_effect_repeat,
        fresh_arm_state,
        fresh_trial_meta,
        is_legacy_arm_state,
        is_legacy_trial_meta,
        number,
        require,
        validate_arm_state,
        validate_trial_meta,
    )


def _utc_day() -> int:
    return int(time.time()) // 86400


def is_consent_enabled(env: Mapping[str, str]) -> bool:
    """Return True strictly when explicit double opt-in holds."""
    return is_collection_enabled(env)


def _freeze_env_mapping(env: Mapping[str, str]) -> Mapping[str, str]:
    require(isinstance(env, Mapping), "invalid_config")
    copied: dict[str, str] = {}
    for key, value in env.items():
        require(isinstance(key, str) and isinstance(value, str), "invalid_config")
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
    """Combine two consent providers conjunctively: opt-out in either vetoes collection."""
    def _combined() -> Mapping[str, str]:
        env1 = first()
        require(isinstance(env1, Mapping), "invalid_config")
        # Never express an observed denial through the live source again.
        # Its next read may already return an enabled value.
        if not is_consent_enabled(env1):
            return consent_flags_env(False)
        env2 = second()
        require(isinstance(env2, Mapping), "invalid_config")
        if is_consent_enabled(env1) and is_consent_enabled(env2):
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
                # Explicit LOCK_UN releases the kernel OFD lock immediately even
                # if a concurrent thread's fork() briefly duplicated this O_CLOEXEC fd.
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
        require(info.st_size <= MAX_LEDGER_BYTES, "invalid_data")
        raw = source.read(MAX_LEDGER_BYTES + 1)
        require(len(raw) <= MAX_LEDGER_BYTES, "invalid_data")
        return json.loads(raw, object_pairs_hook=_pilot.unique)


def _write_private_json(root: Path, directory: int, name: str, data: dict[str, Any]) -> None:
    payload = json.dumps(data, sort_keys=True).encode("ascii")
    require(len(payload) <= MAX_LEDGER_BYTES, "invalid_data")
    with tempfile.NamedTemporaryFile(dir=root, prefix=".pilot-step-", delete=False) as tmp:
        try:
            os.fchmod(tmp.fileno(), 0o600)
            tmp.write(payload)
            tmp.flush()
            os.fsync(tmp.fileno())
            os.replace(tmp.name, root / name)
            os.fsync(directory)
        finally:
            Path(tmp.name).unlink(missing_ok=True)


def _check_empty_efficiency_baseline(arm_root: Path, env: Mapping[str, str], day: int) -> None:
    window, storage = _pilot.efficiency(arm_root, env, day)
    rows, _byte_rows = _pilot.read_counts(window)
    _pilot.read_rework(window, rows)
    require(all(rows[g]["calls"] == 0 for g in _pilot.GROUPS), "nonempty_baseline")
    require(all(v == 0 for v in rows["steps"].values()), "nonempty_baseline")
    require(storage is None or storage["status"] != "degraded", "nonempty_baseline")


class _LeaseState(str, Enum):
    ACTIVE = "active"
    UNCERTAIN = "uncertain"
    SETTLED = "settled"


@dataclass
class _ActiveCall:
    call_seq: int
    channel: str
    purpose: str
    failed_after: bool = False


class StepLease:
    """Linear, fenced one-shot whole-step lease implementing `agent_actions.StepObserver`.

    Bound to a single durable `controller`-owned `active_step` slot
    (`step_seq == steps.started`). Any write that crosses `on_before_write`
    and fails (including post-write `Busy` on `_advance_trial_day`) permanently
    transitions the lease to `UNCERTAIN` so stale handles can never alias onto
    a later step.
    """

    def __init__(
        self,
        ledger: ArmLedger,
        *,
        step_seq: int,
        auto_finish: bool = True,
    ) -> None:
        require(number(step_seq) >= 1, "invalid_data")
        self._ledger = ledger
        self._auto_finish = auto_finish
        self._lock = threading.RLock()
        self._state = _LeaseState.ACTIVE
        self._step_seq: int = step_seq
        self._started_ns = time.monotonic_ns()
        self._wall_duration_ns: int | None = None
        self._accounting_incomplete = False
        self._disk_incomplete = False
        self._opted_out = False
        self._step_env_source: Callable[[], Mapping[str, str]] | None = None
        self._step_attached = False
        self._step_snapshot: StepSummarySnapshot | None = None
        self._step_closed = False
        self._verification_invalidated = False
        self._verification_conflict = False
        self._side_effect_invalidated = False
        self._committed_repeated_effects = 0

        # Counters updated strictly AFTER durable commits on disk.
        self._committed_broxy_calls = 0
        self._committed_collected_calls = 0
        self._committed_eff_calls = 0
        self._committed_log_reads = 0
        self._committed_raw_calls = 0
        self._committed_raw_switch_calls = 0
        self._committed_other_broxy_calls = 0
        self._committed_broxy_output_bytes = 0
        self._committed_broxy_unmeasured_output_calls = 0
        self._committed_broxy_duration_ms = 0
        self._committed_broxy_duration_missing_calls = 0
        self._committed_external_calls = 0
        self._committed_external_output_bytes = 0
        self._committed_external_unmeasured_output_calls = 0
        self._committed_max_call_duration_ms = 0
        self._reserved_broxy_in_flight = 0
        self._reserved_external_in_flight = 0
        self._active_calls: dict[int, _ActiveCall] = {}
        self._max_seen_call_seq = 0
        self._unreserved_opt_out_calls = 0
        self._unreserved_opt_out_external_calls = 0
        self._post_close_external_calls = 0
        self._post_close_external_bytes = 0
        self._post_close_external_unmeasured = 0
        self._post_close_max_call_duration_ms = 0
        self._pre_verification_floor_ms = 0
        self._verification_floor_ms = 0

    @property
    def step_seq(self) -> int:
        return self._step_seq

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
    def verification_conflict(self) -> bool:
        return self._verification_conflict

    @property
    def wall_duration_ns(self) -> int | None:
        return self._wall_duration_ns

    @property
    def step_snapshot(self) -> StepSummarySnapshot | None:
        return self._step_snapshot

    @property
    def verification(self) -> VerificationVerdict:
        if self._verification_invalidated:
            return VerificationVerdict.UNVERIFIED
        if self._step_snapshot is not None:
            return self._step_snapshot.verification
        return VerificationVerdict.UNVERIFIED

    def _require_usable(self) -> None:
        if self._state is _LeaseState.SETTLED:
            raise Refusal("already_finished")
        if self._state is _LeaseState.UNCERTAIN:
            raise Refusal("ambiguous_step_lease")

    def _mark_uncertain(self) -> None:
        with self._lock:
            self._state = _LeaseState.UNCERTAIN

    def owns_step_lock(self) -> bool:
        """Never wait here. A signal handler closing a step may own this lock."""
        return self._lock._is_owned()

    def bind_consent_source(self, source: Callable[[], Mapping[str, str]]) -> None:
        """Bind the attached Step's actually applied environment source."""
        require(callable(source), "invalid_config")
        with self._lock:
            if self._step_env_source is None:
                self._step_env_source = source
            self._has_consent_locked()

    def on_collection_disabled(self) -> None:
        """Monotonically latch opt-out in memory without writing to disk."""
        with self._lock:
            self._opted_out = True
            self._accounting_incomplete = True

    def is_collection_allowed(self) -> bool:
        """Return True strictly when neither latched off nor denied by any bound source."""
        with self._lock:
            return self._has_consent_locked()

    def _extra_step_consent(self) -> bool:
        source = self._step_env_source
        if source is None:
            return True
        env = source()
        require(isinstance(env, Mapping), "invalid_config")
        return is_consent_enabled(env)

    def _latch_opt_out_locked(self) -> None:
        self._opted_out = True
        self._accounting_incomplete = True

    def _has_consent_locked(self, env: Mapping[str, str] | None = None) -> bool:
        if self._opted_out:
            return False
        try:
            with self._ledger._scoped_consent(
                self._extra_step_consent,
                on_denied=self._latch_opt_out_locked,
            ):
                allowed = self._ledger.has_consent(env)
        except BaseException:
            self._latch_opt_out_locked()
            raise
        if not allowed:
            self._latch_opt_out_locked()
            return False
        return True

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
            with self._ledger._scoped_consent(
                self._extra_step_consent,
                on_denied=self._latch_opt_out_locked,
            ):
                self._ledger.record_step_incomplete(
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

    def on_step_started(self) -> None:
        with self._lock:
            self._require_usable()
            require(not self._step_attached, "step_already_attached")
            self._step_attached = True
            self._has_consent_locked()

    def on_lifecycle_incomplete(self) -> None:
        with self._lock:
            self._require_usable()
            self._accounting_incomplete = True
            self._persist_incomplete_locked()

    def _resolve_active_call_locked(
        self,
        *,
        channel: str,
        purpose: str | None,
        call_seq: int,
    ) -> _ActiveCall:
        missing_code = (
            "no_external_call_in_flight" if channel == "external" else "no_call_in_flight"
        )
        seq = number(call_seq)
        require(seq >= 1, "invalid_number")
        entry = self._active_calls.get(seq)
        if entry is None:
            # Reservations are consecutive under the lease lock. Only pending
            # calls need a slot, even when completions arrive out of order.
            if seq <= self._max_seen_call_seq:
                raise Refusal("stale_call_lease")
            raise Refusal(missing_code)
        require(entry.channel == channel, "call_group_mismatch")
        if entry.failed_after:
            raise Refusal("stale_call_lease")
        if channel not in ("other", "external") and purpose is not None:
            require(purpose == entry.purpose, "invalid_labels")
        return entry

    def on_call_before(
        self,
        group: BroxyGroup,
        action: ActionSpec,
        *,
        collected: bool,
    ) -> int | None:
        with self._lock:
            self._require_usable()
            if self._step_closed:
                raise Refusal("already_finished")
            if not collected or not self._has_consent_locked():
                # Real opt-out: never write new call measurements when flags are off.
                self._opted_out = True
                self._accounting_incomplete = True
                self._unreserved_opt_out_calls += 1
                return None
            switch_val = action.switch.value if action.switch is not None else Switch.UNKNOWN.value
            try:
                with self._ledger._scoped_consent(
                    self._extra_step_consent,
                    on_denied=self._latch_opt_out_locked,
                ):
                    state = self._ledger.record_call_before(
                        group=group.value,
                        purpose=action.purpose.value,
                        reason=action.reason.value,
                        switch=switch_val,
                        collected=True,
                        expected_step_seq=self._step_seq,
                        expected_owner="controller",
                        on_before_write=self._mark_uncertain,
                    )
            except Refusal as exc:
                if str(exc) == "flags_off":
                    self._opted_out = True
                    self._accounting_incomplete = True
                    if self._state is _LeaseState.ACTIVE:
                        self._unreserved_opt_out_calls += 1
                        return None
                raise
            call_seq: int = state["active_step"]["call_seq"]
            self._state = _LeaseState.ACTIVE
            self._max_seen_call_seq = call_seq
            self._active_calls[call_seq] = _ActiveCall(
                call_seq=call_seq,
                channel=group.value,
                purpose="none" if group is BroxyGroup.OTHER else action.purpose.value,
            )
            self._committed_broxy_calls += 1
            self._committed_collected_calls += 1
            self._reserved_broxy_in_flight += 1
            if group is BroxyGroup.OTHER:
                self._committed_other_broxy_calls += 1
            else:
                self._committed_eff_calls += 1
                if group is BroxyGroup.LOGS:
                    self._committed_log_reads += 1
                elif group is BroxyGroup.RAW:
                    self._committed_raw_calls += 1
                if action.switch is Switch.TO_RAW:
                    self._committed_raw_switch_calls += 1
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
        with self._lock, self._ledger._scoped_consent(
            self._extra_step_consent,
            on_denied=self._latch_opt_out_locked,
        ):
            self._require_usable()
            if call_seq is None:
                if self._opted_out and self._unreserved_opt_out_calls > 0:
                    self._unreserved_opt_out_calls -= 1
                    return
                raise Refusal("missing_call_seq")
            if not collected or not self._has_consent_locked():
                self._latch_opt_out_locked()
                raise Refusal("flags_off")
            entry = self._resolve_active_call_locked(
                channel=group.value,
                purpose=action.purpose.value,
                call_seq=call_seq,
            )
            try:
                self._ledger.record_call_after(
                    group=group.value,
                    outcome=outcome.value,
                    purpose=action.purpose.value,
                    output_bytes=output_bytes,
                    duration_ms=duration_ms,
                    expected_step_seq=self._step_seq,
                    expected_call_seq=entry.call_seq,
                    expected_owner="controller",
                    on_before_write=self._mark_uncertain,
                )
            except BaseException:
                entry.failed_after = True
                self._accounting_incomplete = True
                raise
            self._state = _LeaseState.ACTIVE
            del self._active_calls[entry.call_seq]
            self._reserved_broxy_in_flight -= 1
            if output_bytes is None:
                self._committed_broxy_unmeasured_output_calls += 1
            else:
                self._committed_broxy_output_bytes += output_bytes
            if duration_ms is None:
                self._committed_broxy_duration_missing_calls += 1
            else:
                self._committed_broxy_duration_ms += duration_ms
                if duration_ms > self._committed_max_call_duration_ms:
                    self._committed_max_call_duration_ms = duration_ms

    def on_external_call_before(
        self,
        *,
        env: Mapping[str, str] | None = None,
    ) -> int | None:
        """Reserve an external call durably on disk BEFORE the external effect runs."""
        with self._lock:
            self._require_usable()
            if not self._has_consent_locked(env):
                self._opted_out = True
                self._accounting_incomplete = True
                self._unreserved_opt_out_external_calls += 1
                if self._step_closed:
                    self._verification_invalidated = True
                    self._side_effect_invalidated = True
                return None
            try:
                with self._ledger._scoped_consent(
                    self._extra_step_consent,
                    on_denied=self._latch_opt_out_locked,
                ):
                    state = self._ledger.record_external_call_before(
                        expected_step_seq=self._step_seq,
                        expected_owner="controller",
                        env=env,
                        on_before_write=self._mark_uncertain,
                    )
            except Refusal as exc:
                if str(exc) == "flags_off":
                    self._opted_out = True
                    self._accounting_incomplete = True
                    if self._state is _LeaseState.ACTIVE:
                        self._unreserved_opt_out_external_calls += 1
                        if self._step_closed:
                            self._verification_invalidated = True
                            self._side_effect_invalidated = True
                        return None
                raise
            call_seq: int = state["active_step"]["call_seq"]
            self._state = _LeaseState.ACTIVE
            self._max_seen_call_seq = call_seq
            self._active_calls[call_seq] = _ActiveCall(
                call_seq=call_seq,
                channel="external",
                purpose="none",
            )
            self._committed_external_calls += 1
            self._committed_external_unmeasured_output_calls += 1
            self._reserved_external_in_flight += 1
            if self._step_closed:
                self._verification_invalidated = True
                self._side_effect_invalidated = True
                if self._post_close_external_calls == 0:
                    self._pre_verification_floor_ms = state["active_step"]["min_wall_duration_ms"]
                self._post_close_external_calls += 1
                self._post_close_external_unmeasured += 1
            return call_seq

    def on_external_call_after(
        self,
        *,
        output_bytes: int | None,
        duration_ms: int | None,
        env: Mapping[str, str] | None = None,
        call_seq: int | None = None,
    ) -> None:
        """Settle a previously reserved external call AFTER the external effect finishes."""
        with self._lock, self._ledger._scoped_consent(
            self._extra_step_consent,
            on_denied=self._latch_opt_out_locked,
        ):
            self._require_usable()
            if call_seq is None:
                if self._opted_out and self._unreserved_opt_out_external_calls > 0:
                    self._unreserved_opt_out_external_calls -= 1
                    return
                raise Refusal("missing_call_seq")
            if not self._has_consent_locked(env):
                self._latch_opt_out_locked()
                raise Refusal("flags_off")
            entry = self._resolve_active_call_locked(
                channel="external",
                purpose=None,
                call_seq=call_seq,
            )
            try:
                state = self._ledger.record_external_call_after(
                    output_bytes=output_bytes,
                    duration_ms=duration_ms,
                    expected_step_seq=self._step_seq,
                    expected_call_seq=entry.call_seq,
                    expected_owner="controller",
                    env=env,
                    on_before_write=self._mark_uncertain,
                )
            except BaseException:
                entry.failed_after = True
                self._accounting_incomplete = True
                raise
            self._state = _LeaseState.ACTIVE
            del self._active_calls[entry.call_seq]
            self._reserved_external_in_flight -= 1
            if self._step_closed:
                # The ledger already accounts for parallel calls. Only the
                # increase after close is additional to the controller's clock.
                self._verification_floor_ms = (
                    state["active_step"]["min_wall_duration_ms"] - self._pre_verification_floor_ms
                )
            if output_bytes is not None:
                self._committed_external_unmeasured_output_calls -= 1
                self._committed_external_output_bytes += output_bytes
                if self._step_closed:
                    self._post_close_external_unmeasured -= 1
                    self._post_close_external_bytes += output_bytes
            if duration_ms is not None:
                if duration_ms > self._committed_max_call_duration_ms:
                    self._committed_max_call_duration_ms = duration_ms
                if self._step_closed and duration_ms > self._post_close_max_call_duration_ms:
                    self._post_close_max_call_duration_ms = duration_ms

    @contextmanager
    def external_call(
        self,
        *,
        env: Mapping[str, str] | None = None,
    ) -> Iterator[ExternalCallScope]:
        """Reserve an external call directly on this lease strictly BEFORE running its effect."""
        call_seq = self.on_external_call_before(env=env)
        started_ns = time.monotonic_ns()
        scope = ExternalCallScope()
        try:
            yield scope
        finally:
            scope._close()
            elapsed_ms = max(0, (time.monotonic_ns() - started_ns) // 1_000_000)
            obs_bytes = scope._output_bytes if scope._recorded else None
            obs_ms = (
                scope._duration_ms
                if (scope._recorded and scope._duration_explicit)
                else elapsed_ms
            )
            try:
                self.on_external_call_after(
                    output_bytes=obs_bytes,
                    duration_ms=obs_ms,
                    env=env,
                    call_seq=call_seq,
                )
            except Exception:
                with self._lock:
                    self._accounting_incomplete = True

    def on_step_closed(self, snapshot: StepSummarySnapshot) -> None:
        with self._lock:
            self._require_usable()
            if self._step_closed:
                raise Refusal("already_finished")
            self._step_snapshot = snapshot
            self._step_closed = True
            if (
                self._opted_out
                or snapshot.collection_disabled
                or snapshot.delivery is StepDelivery.SKIPPED_DISABLED
                or not self._has_consent_locked()
            ):
                self._opted_out = True
                self._accounting_incomplete = True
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

    def _build_expected_snapshot(self) -> dict[str, int | None]:
        snap = self._step_snapshot
        if snap is not None:
            require(
                snap.lifecycle_complete
                and not snap.observer_failed
                and snap.external_in_flight == 0,
                "incomplete_step_accounting",
            )
            return {
                "broxy_calls": snap.calls,
                "collected_calls": snap.collected_calls,
                "eff_calls": snap.efficiency_calls,
                "log_reads": snap.log_reads,
                "raw_calls": snap.raw_calls,
                "raw_switch_calls": snap.raw_switch_calls,
                "other_broxy_calls": snap.other_broxy_calls,
                "external_calls": snap.external_calls + self._post_close_external_calls,
                "observed_output_bytes": snap.observed_output_bytes + self._post_close_external_bytes,
                "unmeasured_output_calls": (
                    snap.unmeasured_output_calls + self._post_close_external_unmeasured
                ),
                "broxy_duration_ms": (
                    None if snap.broxy_duration_missing_calls > 0 else snap.broxy_duration_ms
                ),
                "broxy_duration_missing_calls": snap.broxy_duration_missing_calls,
                "max_call_duration_ms": max(
                    snap.max_call_duration_ms, self._post_close_max_call_duration_ms
                ),
            }
        return {
            "broxy_calls": self._committed_broxy_calls,
            "collected_calls": self._committed_collected_calls,
            "eff_calls": self._committed_eff_calls,
            "log_reads": self._committed_log_reads,
            "raw_calls": self._committed_raw_calls,
            "raw_switch_calls": self._committed_raw_switch_calls,
            "other_broxy_calls": self._committed_other_broxy_calls,
            "external_calls": self._committed_external_calls,
            "observed_output_bytes": (
                self._committed_broxy_output_bytes + self._committed_external_output_bytes
            ),
            "unmeasured_output_calls": (
                self._committed_broxy_unmeasured_output_calls
                + self._committed_external_unmeasured_output_calls
            ),
            "broxy_duration_ms": (
                None
                if self._committed_broxy_duration_missing_calls > 0
                else self._committed_broxy_duration_ms
            ),
            "broxy_duration_missing_calls": self._committed_broxy_duration_missing_calls,
            "max_call_duration_ms": self._committed_max_call_duration_ms,
        }

    def record_repeated_side_effect(
        self,
        count: int = 1,
        *,
        day: int | None = None,
        env: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        """Durably latch one or more observed repeated side effects on this active step."""
        with self._lock, self._ledger._scoped_consent(
            self._extra_step_consent,
            on_denied=self._latch_opt_out_locked,
        ):
            self._require_usable()
            if self._opted_out or not self._has_consent_locked(env):
                self._latch_opt_out_locked()
                raise Refusal("flags_off")
            state = self._ledger.record_side_effect_repeat(
                count=count,
                expected_step_seq=self._step_seq,
                expected_owner="controller",
                day=day,
                env=env,
                on_before_write=self._mark_uncertain,
            )
            self._state = _LeaseState.ACTIVE
            self._committed_repeated_effects += count
            return state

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
        assessment: Any = None,
        day: int | None = None,
        env: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        """Atomically settle this started step exactly once on disk after reconciling accounting."""
        if assessment is not None:
            require(
                outcome is None
                and verification is None
                and recovered_cause is None
                and side_effect is None
                and repeated_effect_count == 0
                and wall_duration_ms is None
                and tokens is None,
                "invalid_config",
            )
            outcome = getattr(assessment, "outcome", None)
            verification = getattr(assessment, "verification", None)
            recovered_cause = getattr(assessment, "recovered_cause", None)
            side_effect = getattr(assessment, "side_effect", None)
            repeated_effect_count = getattr(assessment, "repeated_effect_count", 0)
            wall_duration_ms = getattr(assessment, "wall_duration_ms", None)
            tokens = getattr(assessment, "tokens", None)
        with self._lock, self._ledger._scoped_consent(
            self._extra_step_consent,
            on_denied=self._latch_opt_out_locked,
        ):
            self._require_usable()
            if self._step_attached and not self._step_closed:
                raise Refusal("step_not_closed")
            if self._opted_out or not self._has_consent_locked(env):
                raise Refusal("flags_off")
            if self._accounting_incomplete:
                raise Refusal("incomplete_step_accounting")
            if self._reserved_broxy_in_flight > 0 or self._reserved_external_in_flight > 0:
                raise Refusal("call_in_flight")

            expected_snapshot = self._build_expected_snapshot()
            snap = self._step_snapshot

            if outcome is not None:
                resolved_outcome = outcome.value if isinstance(outcome, StepOutcome) else str(outcome)
                if snap is not None and resolved_outcome != snap.effective_outcome.value:
                    raise Refusal("inconsistent_step_outcome")
            elif snap is not None:
                resolved_outcome = snap.effective_outcome.value
            else:
                resolved_outcome = StepOutcome.UNKNOWN.value

            if verification is not None:
                parsed_ver = parse_verification(verification)
                if snap is not None:
                    # A recorded verification failure can never be silently replaced by a pass.
                    if (
                        snap.verification is VerificationVerdict.VERIFIED_WRONG
                        and parsed_ver is not VerificationVerdict.VERIFIED_WRONG
                    ):
                        self._verification_conflict = True
                        raise Refusal("conflicting_verification")
                    if (
                        not self._verification_invalidated
                        and snap.verification is VerificationVerdict.VERIFICATION_ERROR
                        and parsed_ver is VerificationVerdict.VERIFIED_CORRECT
                    ):
                        self._verification_conflict = True
                        raise Refusal("conflicting_verification")
                    if (
                        not self._verification_invalidated
                        and snap.verification is VerificationVerdict.VERIFIED_CORRECT
                        and parsed_ver is not VerificationVerdict.VERIFIED_CORRECT
                    ):
                        self._verification_conflict = True
                resolved_ver = parsed_ver.value
            elif snap is not None and not self._verification_invalidated:
                resolved_ver = snap.verification.value
            else:
                resolved_ver = VerificationVerdict.UNVERIFIED.value

            if ack is not None:
                resolved_ack = ack.value if isinstance(ack, StepDelivery) else str(ack)
                if snap is not None and resolved_ack != snap.delivery.value:
                    raise Refusal("inconsistent_step_ack")
            elif snap is not None:
                resolved_ack = snap.delivery.value
            else:
                resolved_ack = "not_sent"

            if recovered_cause is not None:
                parsed_cause = parse_recovered_cause(recovered_cause)
                if resolved_outcome == StepOutcome.RECOVERED.value and snap is not None:
                    snap_cause = snap.recovered_cause
                    if snap_cause is RecoveredCause.BROXY_FORCED:
                        require(
                            parsed_cause in (RecoveredCause.BROXY_FORCED, RecoveredCause.MIXED),
                            "inconsistent_recovered_cause",
                        )
                    elif snap_cause is RecoveredCause.TASK_FIX:
                        require(
                            parsed_cause in (RecoveredCause.TASK_FIX, RecoveredCause.MIXED),
                            "inconsistent_recovered_cause",
                        )
                    elif snap_cause is RecoveredCause.MIXED:
                        require(
                            parsed_cause is RecoveredCause.MIXED,
                            "inconsistent_recovered_cause",
                        )
                resolved_cause = parsed_cause.value
            elif resolved_outcome == StepOutcome.RECOVERED.value:
                if snap is not None and snap.recovered_cause is not RecoveredCause.NONE:
                    resolved_cause = snap.recovered_cause.value
                else:
                    resolved_cause = RecoveredCause.UNKNOWN_CAUSE.value
            else:
                resolved_cause = RecoveredCause.NONE.value

            measured_wall_ns: int | None = None
            if wall_duration_ms is not None:
                resolved_wall_ms: int | None = wall_duration_ms
            else:
                # The controller can verify the result after closing the Broxy step.
                # The lease covers both invocation and external verification; keep exact
                # nanoseconds in memory for sub-millisecond sound comparisons.
                measured_wall_ns = max(0, time.monotonic_ns() - self._started_ns)
                resolved_wall_ms = measured_wall_ns // 1_000_000

            if snap is not None and snap.wall_duration_ms is not None:
                require(
                    number(resolved_wall_ms) >= snap.wall_duration_ms + self._verification_floor_ms,
                    "inconsistent_step_duration",
                )
            state = self._ledger.record_finish_step(
                outcome=resolved_outcome,
                verification=resolved_ver,
                ack=resolved_ack,
                recovered_cause=resolved_cause,
                side_effect=side_effect,
                repeated_effect_count=repeated_effect_count,
                wall_duration_ms=resolved_wall_ms,
                tokens=tokens,
                expected_step_seq=self._step_seq,
                expected_owner="controller",
                expected_snapshot=expected_snapshot,
                day=day,
                env=env,
                on_before_write=self._mark_uncertain,
            )
            self._wall_duration_ns = measured_wall_ns
            self._state = _LeaseState.SETTLED
            return state

    def expire(self, *, day: int | None = None) -> dict[str, Any]:
        with self._lock:
            self._require_usable()
            state = self._ledger.record_expire_step(
                day=day,
                expected_step_seq=self._step_seq,
                on_before_write=self._mark_uncertain,
            )
            self._state = _LeaseState.SETTLED
            return state


class _ArmObserverFactory:
    """Consent-aware observer factory for `BroxyActions(..., observer_factory=...)`."""

    def __init__(
        self,
        ledger: ArmLedger,
        *,
        auto_finish: bool = True,
        env: Mapping[str, str] | None = None,
        profile_provider: Callable[[], TaskProfile | None] | None = None,
    ) -> None:
        if profile_provider is not None:
            require(callable(profile_provider), "invalid_config")
        self._ledger = ledger
        self._auto_finish = auto_finish
        self._env = _freeze_env_mapping(env) if env is not None else None
        self._profile_provider = profile_provider

    def _next_profile(self) -> TaskProfile | None:
        if self._profile_provider is None:
            return None
        profile = self._profile_provider()
        if profile is not None:
            require(isinstance(profile, TaskProfile), "invalid_config")
        return profile

    def is_collection_allowed(self) -> bool:
        return self._ledger.has_consent(self._env)

    def try_begin_step(
        self,
        *,
        step_env_source: Callable[[], Mapping[str, str]] | None = None,
    ) -> StepLease | None:
        def _step_ok() -> bool:
            if step_env_source is None:
                return True
            src = step_env_source()
            require(isinstance(src, Mapping), "invalid_config")
            return is_consent_enabled(src)

        with self._ledger._scoped_consent(_step_ok):
            if not self._ledger.has_consent(self._env):
                return None
            try:
                return self._ledger.begin_step(
                    auto_finish=self._auto_finish,
                    env=self._env,
                    profile=self._next_profile(),
                )
            except Refusal as exc:
                if str(exc) == "flags_off":
                    return None
                raise

    def __call__(self) -> StepLease:
        return self._ledger.begin_step(
            auto_finish=self._auto_finish,
            env=self._env,
            profile=self._next_profile(),
        )


class ArmLedger:
    """Durable, locked independent whole-step ledger for one arm (`control` or `variant`)."""

    def __init__(
        self,
        arm_root: str | os.PathLike[str],
        *,
        sample: str,
        arm: str,
        env: Mapping[str, str] | None = None,
        env_provider: Callable[[], Mapping[str, str]] | None = None,
        day_provider: Callable[[], int] = _utc_day,
        check_trial_day: Callable[[int], None] | None = None,
        advance_trial_day: Callable[[int], None] | None = None,
    ) -> None:
        self._root = Path(os.fspath(arm_root))
        require(sample in ("lab", "live"), "wrong_sample")
        require(arm in ARMS, "invalid_arm")
        self._sample = sample
        self._arm = arm
        self._env_provider = _resolve_env_provider(env, env_provider)
        self._local_consent = threading.local()
        self._day_provider = day_provider
        self._check_trial_day = check_trial_day
        self._advance_trial_day = advance_trial_day

    @property
    def root(self) -> Path:
        return self._root

    @property
    def sample(self) -> str:
        return self._sample

    @property
    def arm(self) -> str:
        return self._arm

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
            if not is_consent_enabled(env):
                return False
        checks = getattr(self._local_consent, "checks", ())
        return all(check() is True for check, _ in tuple(checks))

    def has_consent(self, env: Mapping[str, str] | None = None) -> bool:
        try:
            # The provider may mutate either a direct override or the active
            # step's bound environment. Check both sides of that callback.
            if self._sources_enabled(env):
                provider_env = self._env_provider()
                require(isinstance(provider_env, Mapping), "invalid_config")
                if is_consent_enabled(provider_env) and self._sources_enabled(env):
                    return True
        except BaseException:
            self._notify_scoped_denied()
            raise
        self._notify_scoped_denied()
        return False

    def _require_consent(self, env: Mapping[str, str] | None = None) -> None:
        require(self.has_consent(env), "flags_off")

    def load(self) -> dict[str, Any]:
        with _locked_dir(self._root):
            state = _read_private_json(self._root / ARM_FILE)
            validate_arm_state(state, self._sample, self._arm)
            return state

    def _mutate(
        self,
        fn: Callable[[dict[str, Any], int], None],
        *,
        day: int | None = None,
        require_consent: bool = True,
        env: Mapping[str, str] | None = None,
        on_before_write: Callable[[], None] | None = None,
    ) -> dict[str, Any]:
        if require_consent:
            self._require_consent(env)
        effective_day = self._day_provider() if day is None else day
        if self._check_trial_day is not None:
            self._check_trial_day(effective_day)
        with _locked_dir(self._root) as directory:
            state = _read_private_json(self._root / ARM_FILE)
            validate_arm_state(state, self._sample, self._arm)
            fn(state, effective_day)
            validate_arm_state(state, self._sample, self._arm)
            if require_consent:
                self._require_consent(env)
            if on_before_write is not None:
                on_before_write()
            _write_private_json(self._root, directory, ARM_FILE, state)
        if self._advance_trial_day is not None:
            if require_consent:
                self._require_consent(env)
            self._advance_trial_day(effective_day)
        return state

    def _record_begin_step(
        self,
        *,
        owner: str = "controller",
        difficulty: str | None = None,
        work_units: int | None = None,
        input_scope_bytes: int | None = None,
        task_kind: str | None = None,
        profile: TaskProfile | None = None,
        day: int | None = None,
        env: Mapping[str, str] | None = None,
        on_before_write: Callable[[], None] | None = None,
    ) -> dict[str, Any]:
        return self._mutate(
            lambda st, d: apply_begin_step(
                st,
                d,
                owner=owner,
                difficulty=difficulty,
                work_units=work_units,
                input_scope_bytes=input_scope_bytes,
                task_kind=task_kind,
                profile=profile,
            ),
            day=day,
            require_consent=True,
            env=env,
            on_before_write=on_before_write,
        )

    def record_begin_manual_step(
        self,
        *,
        difficulty: str | None = None,
        work_units: int | None = None,
        input_scope_bytes: int | None = None,
        task_kind: str | None = None,
        profile: TaskProfile | None = None,
        day: int | None = None,
        env: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        """Durably reserve a manual CLI active step slot on this arm."""
        return self._record_begin_step(
            owner="manual",
            difficulty=difficulty,
            work_units=work_units,
            input_scope_bytes=input_scope_bytes,
            task_kind=task_kind,
            profile=profile,
            day=day,
            env=env,
        )

    def begin_step(
        self,
        *,
        auto_finish: bool = True,
        difficulty: str | None = None,
        work_units: int | None = None,
        input_scope_bytes: int | None = None,
        task_kind: str | None = None,
        profile: TaskProfile | None = None,
        day: int | None = None,
        env: Mapping[str, str] | None = None,
    ) -> StepLease:
        """Durably reserve the sole controller-owned active step on this arm BEFORE the first call."""
        state = self._record_begin_step(
            owner="controller",
            difficulty=difficulty,
            work_units=work_units,
            input_scope_bytes=input_scope_bytes,
            task_kind=task_kind,
            profile=profile,
            day=day,
            env=env,
        )
        return StepLease(
            self,
            step_seq=state["steps"]["started"],
            auto_finish=auto_finish,
        )

    def observer_factory(
        self,
        *,
        auto_finish: bool = True,
        env: Mapping[str, str] | None = None,
        profile_provider: Callable[[], TaskProfile | None] | None = None,
    ) -> Callable[[], StepLease]:
        """Return a consent-aware factory suitable for `BroxyActions(..., observer_factory=...)`."""
        return _ArmObserverFactory(
            self,
            auto_finish=auto_finish,
            env=env,
            profile_provider=profile_provider,
        )

    def record_call_before(
        self,
        *,
        group: str,
        purpose: str,
        reason: str,
        switch: str,
        collected: bool = True,
        expected_step_seq: int,
        expected_owner: str = "manual",
        day: int | None = None,
        env: Mapping[str, str] | None = None,
        on_before_write: Callable[[], None] | None = None,
    ) -> dict[str, Any]:
        require(collected, "flags_off")
        return self._mutate(
            lambda st, d: apply_call_before(
                st,
                group,
                purpose,
                reason,
                switch,
                collected=collected,
                expected_step_seq=expected_step_seq,
                expected_owner=expected_owner,
                day=d,
            ),
            day=day,
            require_consent=True,
            env=env,
            on_before_write=on_before_write,
        )

    def record_call_after(
        self,
        *,
        group: str,
        outcome: str,
        purpose: str | None = None,
        output_bytes: int | None = None,
        duration_ms: int | None = None,
        expected_step_seq: int,
        expected_call_seq: int,
        expected_owner: str = "manual",
        day: int | None = None,
        env: Mapping[str, str] | None = None,
        on_before_write: Callable[[], None] | None = None,
    ) -> dict[str, Any]:
        return self._mutate(
            lambda st, d: apply_call_after(
                st,
                group,
                outcome,
                purpose=purpose,
                output_bytes=output_bytes,
                duration_ms=duration_ms,
                expected_step_seq=expected_step_seq,
                expected_call_seq=expected_call_seq,
                expected_owner=expected_owner,
                day=d,
            ),
            day=day,
            require_consent=True,
            env=env,
            on_before_write=on_before_write,
        )

    def record_external_call_before(
        self,
        *,
        expected_step_seq: int,
        expected_owner: str = "manual",
        day: int | None = None,
        env: Mapping[str, str] | None = None,
        on_before_write: Callable[[], None] | None = None,
    ) -> dict[str, Any]:
        return self._mutate(
            lambda st, d: apply_external_call_before(
                st,
                expected_step_seq=expected_step_seq,
                expected_owner=expected_owner,
                day=d,
            ),
            day=day,
            require_consent=True,
            env=env,
            on_before_write=on_before_write,
        )

    def record_external_call_after(
        self,
        *,
        output_bytes: int | None = None,
        duration_ms: int | None = None,
        expected_step_seq: int,
        expected_call_seq: int,
        expected_owner: str = "manual",
        day: int | None = None,
        env: Mapping[str, str] | None = None,
        on_before_write: Callable[[], None] | None = None,
    ) -> dict[str, Any]:
        return self._mutate(
            lambda st, d: apply_external_call_after(
                st,
                output_bytes=output_bytes,
                duration_ms=duration_ms,
                expected_step_seq=expected_step_seq,
                expected_call_seq=expected_call_seq,
                expected_owner=expected_owner,
                day=d,
            ),
            day=day,
            require_consent=True,
            env=env,
            on_before_write=on_before_write,
        )

    def record_step_incomplete(
        self,
        *,
        expected_step_seq: int,
        expected_owner: str = "controller",
        day: int | None = None,
        env: Mapping[str, str] | None = None,
        on_before_write: Callable[[], None] | None = None,
    ) -> dict[str, Any]:
        return self._mutate(
            lambda st, d: apply_mark_step_incomplete(
                st,
                expected_step_seq=expected_step_seq,
                expected_owner=expected_owner,
                day=d,
            ),
            day=day,
            require_consent=True,
            env=env,
            on_before_write=on_before_write,
        )

    def record_side_effect_repeat(
        self,
        *,
        count: int = 1,
        expected_step_seq: int,
        expected_owner: str = "manual",
        day: int | None = None,
        env: Mapping[str, str] | None = None,
        on_before_write: Callable[[], None] | None = None,
    ) -> dict[str, Any]:
        return self._mutate(
            lambda st, d: apply_record_side_effect_repeat(
                st,
                count=count,
                expected_step_seq=expected_step_seq,
                expected_owner=expected_owner,
                day=d,
            ),
            day=day,
            require_consent=True,
            env=env,
            on_before_write=on_before_write,
        )

    def record_finish_step(
        self,
        *,
        outcome: str,
        verification: str,
        ack: str,
        recovered_cause: str = "none",
        side_effect: str | None = None,
        repeated_effect_count: int = 0,
        zero_read: bool | None = None,
        zero_broxy_call: bool | None = None,
        had_raw_fallback: bool | None = None,
        had_external_calls: bool | None = None,
        wall_duration_ms: int | None = None,
        tokens: tuple[int, int, int] | None = None,
        expected_step_seq: int,
        expected_owner: str = "manual",
        expected_snapshot: Mapping[str, Any] | None = None,
        day: int | None = None,
        env: Mapping[str, str] | None = None,
        on_before_write: Callable[[], None] | None = None,
    ) -> dict[str, Any]:
        return self._mutate(
            lambda st, d: apply_finish_step(
                st,
                outcome=outcome,
                verification=verification,
                ack=ack,
                recovered_cause=recovered_cause,
                side_effect=side_effect,
                repeated_effect_count=repeated_effect_count,
                zero_read=zero_read,
                zero_broxy_call=zero_broxy_call,
                had_raw_fallback=had_raw_fallback,
                had_external_calls=had_external_calls,
                wall_duration_ms=wall_duration_ms,
                tokens=tokens,
                expected_step_seq=expected_step_seq,
                expected_owner=expected_owner,
                expected_snapshot=expected_snapshot,
                day=d,
            ),
            day=day,
            require_consent=True,
            env=env,
            on_before_write=on_before_write,
        )

    def record_expire_step(
        self,
        *,
        expected_step_seq: int,
        day: int | None = None,
        on_before_write: Callable[[], None] | None = None,
    ) -> dict[str, Any]:
        return self._mutate(
            lambda st, d: apply_expire_step(
                st, d, expected_step_seq=expected_step_seq
            ),
            day=day,
            require_consent=False,
            on_before_write=on_before_write,
        )


class TrialStore:
    """Two-arm (`control` + `variant`) isolated trial container with separate XDG_STATE_HOME roots."""

    def __init__(
        self,
        root: str | os.PathLike[str],
        *,
        sample: str,
        env: Mapping[str, str] | None = None,
        env_provider: Callable[[], Mapping[str, str]] | None = None,
        day_provider: Callable[[], int] = _utc_day,
    ) -> None:
        self._root = Path(os.fspath(root))
        require(sample in ("lab", "live"), "wrong_sample")
        self._sample = sample
        self._env_provider = _resolve_env_provider(env, env_provider)
        self._day_provider = day_provider

    @property
    def root(self) -> Path:
        return self._root

    @property
    def sample(self) -> str:
        return self._sample

    @classmethod
    def init(
        cls,
        root: str | os.PathLike[str],
        *,
        sample: str,
        env: Mapping[str, str],
        bypass_observability: str = "unobserved",
        token_truth: str = "unmeasured",
        side_effect_observability: str = "unobserved",
        extended: bool | None = None,
        day: int | None = None,
        day_provider: Callable[[], int] = _utc_day,
        env_provider: Callable[[], Mapping[str, str]] | None = None,
    ) -> TrialStore:
        """Initialize an empty private trial directory with isolated control & variant arms."""
        if env_provider is not None:
            require(callable(env_provider), "invalid_config")
        frozen_env = _freeze_env_mapping(env)

        def _require_init_consent() -> None:
            require(is_consent_enabled(frozen_env) and is_consent_enabled(env), "flags_off")
            if env_provider is not None:
                prov = env_provider()
                require(isinstance(prov, Mapping), "invalid_config")
                require(is_consent_enabled(prov) and is_consent_enabled(env), "flags_off")

        _require_init_consent()
        trial_root = Path(os.fspath(root))
        effective_day = day_provider() if day is None else day
        meta = fresh_trial_meta(
            sample,
            effective_day,
            bypass_observability=bypass_observability,
            token_truth=token_truth,
            side_effect_observability=side_effect_observability,
            extended=extended,
        )
        validate_trial_meta(meta, sample)

        with _locked_dir(trial_root) as directory:
            require(not os.listdir(directory), "root_not_empty")
            _require_init_consent()
            created_arms: list[Path] = []
            try:
                for arm in ARMS:
                    _require_init_consent()
                    arm_dir = trial_root / arm
                    os.mkdir(arm_dir, mode=0o700)
                    os.chmod(arm_dir, 0o700)
                    created_arms.append(arm_dir)
                    _check_empty_efficiency_baseline(arm_dir, frozen_env, effective_day)
                    require(not os.listdir(arm_dir), "nonempty_baseline")
                    arm_state = fresh_arm_state(
                        sample,
                        arm,
                        effective_day,
                        bypass_observability=bypass_observability,
                        token_truth=token_truth,
                        side_effect_observability=side_effect_observability,
                        extended=extended,
                    )
                    validate_arm_state(arm_state, sample, arm)
                    _require_init_consent()
                    with _locked_dir(arm_dir) as arm_fd:
                        _write_private_json(arm_dir, arm_fd, ARM_FILE, arm_state)
                _require_init_consent()
                _write_private_json(trial_root, directory, TRIAL_FILE, meta)
            except BaseException:
                for arm_dir in reversed(created_arms):
                    (arm_dir / ARM_FILE).unlink(missing_ok=True)
                    try:
                        arm_dir.rmdir()
                    except OSError:
                        pass
                raise
        return cls(
            trial_root,
            sample=sample,
            env=None if env_provider is not None else frozen_env,
            env_provider=env_provider,
            day_provider=day_provider,
        )

    def load_meta(self) -> dict[str, Any]:
        with _locked_dir(self._root):
            meta = _read_private_json(self._root / TRIAL_FILE)
            validate_trial_meta(meta, self._sample)
            return meta

    def _check_trial_day(self, day: int) -> None:
        meta = self.load_meta()
        require(day >= meta["last_day"], "outside_window")

    def _advance_trial_day(self, day: int) -> None:
        with _locked_dir(self._root) as directory:
            meta = _read_private_json(self._root / TRIAL_FILE)
            validate_trial_meta(meta, self._sample)
            if day > meta["last_day"]:
                meta["last_day"] = day
                validate_trial_meta(meta, self._sample)
                _write_private_json(self._root, directory, TRIAL_FILE, meta)

    def arm(
        self,
        arm_name: str,
        *,
        env: Mapping[str, str] | None = None,
        env_provider: Callable[[], Mapping[str, str]] | None = None,
    ) -> ArmLedger:
        require(arm_name in ARMS, "invalid_arm")
        meta = self.load_meta()
        chosen_provider = (
            _compose_env_providers(
                self._env_provider,
                _resolve_env_provider(env, env_provider),
            )
            if (env is not None or env_provider is not None)
            else self._env_provider
        )
        arm_ledger = ArmLedger(
            self._root / arm_name,
            sample=self._sample,
            arm=arm_name,
            env_provider=chosen_provider,
            day_provider=self._day_provider,
            check_trial_day=self._check_trial_day,
            advance_trial_day=self._advance_trial_day,
        )
        state = arm_ledger.load()
        meta_se = "unobserved" if is_legacy_trial_meta(meta) else meta["side_effect_observability"]
        state_se = "unobserved" if is_legacy_arm_state(state) else state["side_effect_observability"]
        require(
            state["version"] == meta["version"]
            and state["bypass_observability"] == meta["bypass_observability"]
            and state["token_truth"] == meta["token_truth"]
            and state_se == meta_se
            and state["start"] == meta["start_day"],
            "inconsistent_trial_state",
        )
        return arm_ledger
