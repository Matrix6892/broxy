"""Durable private storage and controller-ready whole-step ledger for Broxy trials.

Every step is durably reserved in `pilot-steps-v1.json` BEFORE the first Broxy
call (via `ArmLedger.begin_step()` or CLI `trial begin`). Each Broxy invocation
is durably reserved before spawn and updated on completion. No IDs, commands,
paths, handles, free text, or exact timestamps ever touch disk.
"""

from __future__ import annotations

from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Iterator, Mapping

_TOOLS_DIR = Path(__file__).resolve().parent.parent
if str(_TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(_TOOLS_DIR))

from agent_actions import (  # noqa: E402
    ActionSpec,
    BroxyGroup,
    CallDeliveryOutcome,
    RecoveredCause,
    StepDelivery,
    StepOutcome,
    StepSummarySnapshot,
    Switch,
    VerificationVerdict,
    parse_recovered_cause,
    parse_verification,
)

if __package__:
    from . import pilot as _pilot
    from .step_schema import (
        ARMS,
        ARM_FILE,
        MAX_LEDGER_BYTES,
        TRIAL_FILE,
        Busy,
        Refusal,
        apply_begin_step,
        apply_call_after,
        apply_call_before,
        apply_expire_step,
        apply_external_call,
        apply_finish_step,
        fresh_arm_state,
        fresh_trial_meta,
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
        apply_begin_step,
        apply_call_after,
        apply_call_before,
        apply_expire_step,
        apply_external_call,
        apply_finish_step,
        fresh_arm_state,
        fresh_trial_meta,
        require,
        validate_arm_state,
        validate_trial_meta,
    )


def _utc_day() -> int:
    return int(time.time()) // 86400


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
    try:
        try:
            fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise Busy from exc
        yield directory
    finally:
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


class StepLease:
    """Linear one-shot whole-step lease implementing `agent_actions.StepObserver`.

    Created by `ArmLedger.begin_step()` after durably recording `started += 1`
    and `in_flight += 1` on disk (BEFORE the first Broxy call). Holds only closed
    in-memory counters and a monotonic start clock — never commands, paths, or IDs.
    """

    def __init__(
        self,
        ledger: ArmLedger,
        *,
        auto_finish: bool = True,
        started_on_disk: bool = True,
    ) -> None:
        self._ledger = ledger
        self._auto_finish = auto_finish
        self._lock = threading.RLock()
        self._started_on_disk = started_on_disk
        self._settled = False
        self._started_ns = time.monotonic_ns()
        self._broxy_calls = 0
        self._log_reads = 0
        self._raw_fallback = False
        self._external_calls = 0
        self._step_snapshot: StepSummarySnapshot | None = None

    @property
    def is_settled(self) -> bool:
        return self._settled

    @property
    def step_snapshot(self) -> StepSummarySnapshot | None:
        return self._step_snapshot

    def on_step_started(self) -> None:
        with self._lock:
            if self._settled:
                raise Refusal("already_finished")
            if not self._started_on_disk:
                self._ledger._record_begin_step()
                self._started_on_disk = True
                self._started_ns = time.monotonic_ns()

    def on_call_before(
        self,
        group: BroxyGroup,
        action: ActionSpec,
        *,
        collected: bool,
    ) -> None:
        with self._lock:
            if self._settled:
                raise Refusal("already_finished")
            if not self._started_on_disk:
                self._ledger._record_begin_step()
                self._started_on_disk = True
            self._broxy_calls += 1
            if group is BroxyGroup.LOGS:
                self._log_reads += 1
            if group is BroxyGroup.RAW or action.switch is Switch.TO_RAW:
                self._raw_fallback = True
        switch_val = action.switch.value if action.switch is not None else Switch.UNKNOWN.value
        self._ledger.record_call_before(
            group=group.value,
            purpose=action.purpose.value,
            reason=action.reason.value,
            switch=switch_val,
            collected=collected,
        )

    def on_call_after(
        self,
        group: BroxyGroup,
        action: ActionSpec,
        outcome: CallDeliveryOutcome,
        *,
        output_bytes: int | None,
        duration_ms: int | None,
        collected: bool,
    ) -> None:
        del collected
        self._ledger.record_call_after(
            group=group.value,
            outcome=outcome.value,
            purpose=action.purpose.value,
            output_bytes=output_bytes,
            duration_ms=duration_ms,
        )

    def on_external_call(
        self,
        *,
        output_bytes: int | None,
        duration_ms: int | None,
    ) -> None:
        with self._lock:
            if self._settled:
                raise Refusal("already_finished")
            if not self._started_on_disk:
                self._ledger._record_begin_step()
                self._started_on_disk = True
            self._external_calls += 1
        self._ledger.record_external_call(
            output_bytes=output_bytes,
            duration_ms=duration_ms,
        )

    def on_step_closed(self, snapshot: StepSummarySnapshot) -> None:
        with self._lock:
            self._step_snapshot = snapshot
            should_finish = self._auto_finish and not self._settled
        if should_finish:
            self.finish()

    def finish(
        self,
        *,
        outcome: StepOutcome | str | None = None,
        verification: VerificationVerdict | str | None = None,
        ack: StepDelivery | str | None = None,
        recovered_cause: RecoveredCause | str | None = None,
        wall_duration_ms: int | None = None,
        tokens: tuple[int, int, int] | None = None,
        day: int | None = None,
    ) -> dict[str, Any]:
        """Atomically settle this started step exactly once on disk."""
        with self._lock:
            if self._settled:
                raise Refusal("already_finished")
            if not self._started_on_disk:
                raise Refusal("step_not_started")
            snap = self._step_snapshot

            if outcome is not None:
                resolved_outcome = outcome.value if isinstance(outcome, StepOutcome) else str(outcome)
            elif snap is not None:
                resolved_outcome = snap.effective_outcome.value
            else:
                resolved_outcome = StepOutcome.UNKNOWN.value

            if verification is not None:
                resolved_ver = parse_verification(verification).value
            elif snap is not None:
                resolved_ver = snap.verification.value
            else:
                resolved_ver = VerificationVerdict.UNVERIFIED.value

            if ack is not None:
                resolved_ack = ack.value if isinstance(ack, StepDelivery) else str(ack)
            elif snap is not None:
                resolved_ack = snap.delivery.value
            else:
                resolved_ack = "not_sent"

            if recovered_cause is not None:
                resolved_cause = parse_recovered_cause(recovered_cause).value
            elif resolved_outcome == StepOutcome.RECOVERED.value:
                if snap is not None and snap.recovered_cause is not RecoveredCause.NONE:
                    resolved_cause = snap.recovered_cause.value
                else:
                    resolved_cause = RecoveredCause.UNKNOWN_CAUSE.value
            else:
                resolved_cause = RecoveredCause.NONE.value

            if wall_duration_ms is not None:
                resolved_wall_ms: int | None = wall_duration_ms
            else:
                # The controller can verify the result after closing the Broxy step.
                # The lease covers both invocation and external verification.
                resolved_wall_ms = max(0, (time.monotonic_ns() - self._started_ns) // 1_000_000)

            zero_broxy = self._broxy_calls == 0
            zero_read = self._log_reads == 0
            raw_fb = self._raw_fallback
            ext_used = self._external_calls > 0
            self._settled = True

        try:
            return self._ledger.record_finish_step(
                outcome=resolved_outcome,
                verification=resolved_ver,
                ack=resolved_ack,
                recovered_cause=resolved_cause,
                zero_read=zero_read,
                zero_broxy_call=zero_broxy,
                had_raw_fallback=raw_fb,
                had_external_calls=ext_used,
                wall_duration_ms=resolved_wall_ms,
                tokens=tokens,
                day=day,
            )
        except BaseException:
            with self._lock:
                self._settled = False
            raise

    def expire(self, *, day: int | None = None) -> dict[str, Any]:
        with self._lock:
            if self._settled:
                raise Refusal("already_finished")
            if not self._started_on_disk:
                raise Refusal("step_not_started")
            self._settled = True
        try:
            return self._ledger.record_expire_step(day=day)
        except BaseException:
            with self._lock:
                self._settled = False
            raise


class ArmLedger:
    """Durable, locked independent whole-step ledger for one arm (`control` or `variant`)."""

    def __init__(
        self,
        arm_root: str | os.PathLike[str],
        *,
        sample: str,
        arm: str,
        day_provider: Callable[[], int] = _utc_day,
        check_trial_day: Callable[[int], None] | None = None,
        advance_trial_day: Callable[[int], None] | None = None,
    ) -> None:
        self._root = Path(os.fspath(arm_root))
        require(sample in ("lab", "live"), "wrong_sample")
        require(arm in ARMS, "invalid_arm")
        self._sample = sample
        self._arm = arm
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

    def load(self) -> dict[str, Any]:
        with _locked_dir(self._root):
            state = _read_private_json(self._root / ARM_FILE)
            validate_arm_state(state, self._sample, self._arm)
            return state

    def _mutate(self, fn: Callable[[dict[str, Any], int], None], *, day: int | None = None) -> dict[str, Any]:
        effective_day = self._day_provider() if day is None else day
        if self._check_trial_day is not None:
            self._check_trial_day(effective_day)
        with _locked_dir(self._root) as directory:
            state = _read_private_json(self._root / ARM_FILE)
            validate_arm_state(state, self._sample, self._arm)
            fn(state, effective_day)
            validate_arm_state(state, self._sample, self._arm)
            _write_private_json(self._root, directory, ARM_FILE, state)
        if self._advance_trial_day is not None:
            self._advance_trial_day(effective_day)
        return state

    def _record_begin_step(self, *, day: int | None = None) -> dict[str, Any]:
        return self._mutate(apply_begin_step, day=day)

    def begin_step(self, *, auto_finish: bool = True, day: int | None = None) -> StepLease:
        """Durably reserve a new whole step BEFORE the first Broxy call."""
        self._record_begin_step(day=day)
        return StepLease(self, auto_finish=auto_finish, started_on_disk=True)

    def observer_factory(self, *, auto_finish: bool = True) -> Callable[[], StepLease]:
        """Return a factory suitable for `BroxyActions(..., observer_factory=...)`."""
        return lambda: self.begin_step(auto_finish=auto_finish)

    def record_call_before(
        self,
        *,
        group: str,
        purpose: str,
        reason: str,
        switch: str,
        collected: bool = True,
        day: int | None = None,
    ) -> dict[str, Any]:
        return self._mutate(
            lambda st, d: apply_call_before(
                st, group, purpose, reason, switch, collected=collected, day=d
            ),
            day=day,
        )

    def record_call_after(
        self,
        *,
        group: str,
        outcome: str,
        purpose: str | None = None,
        output_bytes: int | None = None,
        duration_ms: int | None = None,
        day: int | None = None,
    ) -> dict[str, Any]:
        return self._mutate(
            lambda st, d: apply_call_after(
                st,
                group,
                outcome,
                purpose=purpose,
                output_bytes=output_bytes,
                duration_ms=duration_ms,
                day=d,
            ),
            day=day,
        )

    def record_external_call(
        self,
        *,
        output_bytes: int | None = None,
        duration_ms: int | None = None,
        day: int | None = None,
    ) -> dict[str, Any]:
        return self._mutate(
            lambda st, d: apply_external_call(
                st, output_bytes=output_bytes, duration_ms=duration_ms, day=d
            ),
            day=day,
        )

    def record_finish_step(
        self,
        *,
        outcome: str,
        verification: str,
        ack: str,
        recovered_cause: str = "none",
        zero_read: bool = False,
        zero_broxy_call: bool = False,
        had_raw_fallback: bool = False,
        had_external_calls: bool = False,
        wall_duration_ms: int | None = None,
        tokens: tuple[int, int, int] | None = None,
        day: int | None = None,
    ) -> dict[str, Any]:
        return self._mutate(
            lambda st, d: apply_finish_step(
                st,
                outcome=outcome,
                verification=verification,
                ack=ack,
                recovered_cause=recovered_cause,
                zero_read=zero_read,
                zero_broxy_call=zero_broxy_call,
                had_raw_fallback=had_raw_fallback,
                had_external_calls=had_external_calls,
                wall_duration_ms=wall_duration_ms,
                tokens=tokens,
                day=d,
            ),
            day=day,
        )

    def record_expire_step(self, *, day: int | None = None) -> dict[str, Any]:
        return self._mutate(apply_expire_step, day=day)


class TrialStore:
    """Two-arm (`control` + `variant`) isolated trial container with separate XDG_STATE_HOME roots."""

    def __init__(
        self,
        root: str | os.PathLike[str],
        *,
        sample: str,
        day_provider: Callable[[], int] = _utc_day,
    ) -> None:
        self._root = Path(os.fspath(root))
        require(sample in ("lab", "live"), "wrong_sample")
        self._sample = sample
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
        day: int | None = None,
        day_provider: Callable[[], int] = _utc_day,
    ) -> TrialStore:
        """Initialize an empty private trial directory with isolated control & variant arms."""
        require(env.get("BROXY_FEEDBACK") == env.get("BROXY_EFFICIENCY") == "1", "flags_off")
        trial_root = Path(os.fspath(root))
        effective_day = day_provider() if day is None else day
        meta = fresh_trial_meta(
            sample,
            effective_day,
            bypass_observability=bypass_observability,
            token_truth=token_truth,
        )
        validate_trial_meta(meta, sample)

        with _locked_dir(trial_root) as directory:
            require(not os.listdir(directory), "root_not_empty")
            created_arms: list[Path] = []
            try:
                for arm in ARMS:
                    arm_dir = trial_root / arm
                    os.mkdir(arm_dir, mode=0o700)
                    os.chmod(arm_dir, 0o700)
                    created_arms.append(arm_dir)
                    _check_empty_efficiency_baseline(arm_dir, env, effective_day)
                    require(not os.listdir(arm_dir), "nonempty_baseline")
                    arm_state = fresh_arm_state(
                        sample,
                        arm,
                        effective_day,
                        bypass_observability=bypass_observability,
                        token_truth=token_truth,
                    )
                    validate_arm_state(arm_state, sample, arm)
                    with _locked_dir(arm_dir) as arm_fd:
                        _write_private_json(arm_dir, arm_fd, ARM_FILE, arm_state)
                _write_private_json(trial_root, directory, TRIAL_FILE, meta)
            except BaseException:
                for arm_dir in reversed(created_arms):
                    (arm_dir / ARM_FILE).unlink(missing_ok=True)
                    try:
                        arm_dir.rmdir()
                    except OSError:
                        pass
                raise
        return cls(trial_root, sample=sample, day_provider=day_provider)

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

    def arm(self, arm_name: str) -> ArmLedger:
        require(arm_name in ARMS, "invalid_arm")
        meta = self.load_meta()
        arm_ledger = ArmLedger(
            self._root / arm_name,
            sample=self._sample,
            arm=arm_name,
            day_provider=self._day_provider,
            check_trial_day=self._check_trial_day,
            advance_trial_day=self._advance_trial_day,
        )
        state = arm_ledger.load()
        require(
            state["bypass_observability"] == meta["bypass_observability"]
            and state["token_truth"] == meta["token_truth"]
            and state["start"] == meta["start_day"],
            "inconsistent_trial_state",
        )
        return arm_ledger
