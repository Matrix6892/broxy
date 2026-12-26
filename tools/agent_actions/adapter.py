"""In-memory step-owner adapter for trusted Broxy CLI invocations (no shell)."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, replace
import errno
import inspect
import math
import os
from pathlib import Path
import stat
import subprocess
import threading
import time
from types import MappingProxyType
from typing import Any, Callable, Iterator, Mapping, Sequence

if __package__:
    from .accounting import (
        BroxyGroup,
        CallDeliveryOutcome,
        RecoveredCause,
        StepObserver,
        StepSummarySnapshot,
        VerificationVerdict,
        bind_observer_consent_source,
        classify_broxy_group,
        consent_flags_env,
        disable_collection_in_env,
        notify_collection_disabled,
        parse_verification,
        query_consent_gate,
        resolve_recovered_cause,
    )
    from .observed import kill_process_group as _kill_process_group, release_process
    from .observed import run_observed as _run_process
    from .model import (
        ActionSpec,
        EmissionTicket,
        FeedbackClassification,
        FeedbackLossReason as Loss,
        LabelProtocol,
        Reason,
        StepClosedError,
        StepDelivery,
        StepMachine,
        StepOutcome,
        StepPhase,
        StepReceipt,
        StepStateError,
        Switch,
        classify_feedback_reply,
        is_collection_enabled,
        parse_protocol,
        prepare_call_env,
        prepare_feedback_env,
    )
else:
    from accounting import (  # type: ignore[no-redef]
        BroxyGroup,
        CallDeliveryOutcome,
        RecoveredCause,
        StepObserver,
        StepSummarySnapshot,
        VerificationVerdict,
        bind_observer_consent_source,
        classify_broxy_group,
        consent_flags_env,
        disable_collection_in_env,
        notify_collection_disabled,
        parse_verification,
        query_consent_gate,
        resolve_recovered_cause,
    )
    from observed import kill_process_group as _kill_process_group, release_process
    from observed import run_observed as _run_process
    from model import (  # type: ignore[no-redef]
        ActionSpec,
        EmissionTicket,
        FeedbackClassification,
        FeedbackLossReason as Loss,
        LabelProtocol,
        Reason,
        StepClosedError,
        StepDelivery,
        StepMachine,
        StepOutcome,
        StepPhase,
        StepReceipt,
        StepStateError,
        Switch,
        classify_feedback_reply,
        is_collection_enabled,
        parse_protocol,
        prepare_call_env,
        prepare_feedback_env,
    )


DEFAULT_FEEDBACK_TIMEOUT = 5.0
_UNSET = object()


class ExternalCallScope:
    """One-shot recording handle yielded by `Step.external_call()` and `StepLease.external_call()`."""

    def __init__(self) -> None:
        self._output_bytes: int | None = None
        self._duration_ms: int | None = None
        self._duration_explicit: bool = False
        self._recorded: bool = False
        self._closed: bool = False

    def record(
        self,
        *,
        output_bytes: int | None = None,
        duration_ms: int | None | object = _UNSET,
    ) -> None:
        if self._closed:
            raise StepStateError("external call scope is closed")
        if self._recorded:
            raise StepStateError("external call already recorded")
        obs_bytes = _validate_optional_nonneg_int(output_bytes, "output_bytes")
        if duration_ms is _UNSET:
            self._duration_explicit = False
            self._duration_ms = None
        else:
            self._duration_explicit = True
            self._duration_ms = _validate_optional_nonneg_int(duration_ms, "duration_ms")  # type: ignore[arg-type]
        self._output_bytes = obs_bytes
        self._recorded = True

    def _close(self) -> None:
        self._closed = True


@dataclass(frozen=True)
class _StepAccounting:
    """Immutable per-step closed-counter snapshot swapped atomically."""

    efficiency_calls: int = 0
    log_reads: int = 0
    raw_calls: int = 0
    raw_switch_calls: int = 0
    other_broxy_calls: int = 0
    external_calls: int = 0
    external_in_flight: int = 0
    observed_output_bytes: int = 0
    unmeasured_output_calls: int = 0
    broxy_duration_ms: int = 0
    broxy_duration_missing_calls: int = 0
    max_call_duration_ms: int = 0


def _measure_output_bytes(stdout: Any, stderr: Any, *, capture_output: bool, text: bool) -> int | None:
    if not capture_output:
        return None
    if stdout is None or stderr is None:
        return None
    if text:
        if not isinstance(stdout, str) or not isinstance(stderr, str):
            return None
        return len(stdout.encode("utf-8")) + len(stderr.encode("utf-8"))
    if not isinstance(stdout, (bytes, bytearray)) or not isinstance(stderr, (bytes, bytearray)):
        return None
    return len(stdout) + len(stderr)


def _classify_completed_delivery(
    returncode: int, stdout: Any, stderr: Any, *, capture_output: bool, text: bool,
    group: BroxyGroup,
) -> CallDeliveryOutcome:
    if not capture_output:
        return CallDeliveryOutcome.UNKNOWN
    err_bytes = stderr.encode("utf-8") if text and isinstance(stderr, str) else stderr
    if not isinstance(err_bytes, (bytes, bytearray)):
        return CallDeliveryOutcome.UNKNOWN
    if b"broxy: " not in err_bytes:
        return CallDeliveryOutcome.COMPLETE
    lines = iter(err_bytes.splitlines())
    for line in lines:
        if not line.startswith(b"broxy: "):
            continue
        # Reader closure preserves the business status, even when it is zero.
        closed = (line.startswith(b"broxy: stdout reader closed (child=")
                  and b", output=reader_closed," in line)
        write_failed = (returncode == 2 and b" output failed:" in line
                        and b"(child=" in line and b", output=write_fault," in line)
        # Older binaries end the diagnostic at safe_summary=none. Current
        # versions also report what the caller can recover without a rerun.
        # No final exit code exists when the stop deadline expires.
        child_reported = (b"child status " in line
                          or b"(child=still_running, stop_requested=" in line)
        refusal = (returncode == 2 and child_reported and
                   (b"safe_summary=none)" in line or
                    (b"protection=refused, output=" in line and b", safe_summary=" in line)))
        if not (closed or write_failed or refusal):
            continue
        if group is BroxyGroup.RAW:
            return CallDeliveryOutcome.UNKNOWN  # The child could have printed this.
        if b"safe_summary=triage_prefix," in line or b"safe_summary=triage_fallback," in line:
            if not next(lines, b"").startswith(b"broxy: safe_summary={"):
                return CallDeliveryOutcome.UNKNOWN
            return CallDeliveryOutcome.PARTIAL
        return CallDeliveryOutcome.PARTIAL if stdout else CallDeliveryOutcome.FAILED
    return CallDeliveryOutcome.COMPLETE


def _call_seq_kwargs(fn: Callable[..., Any], call_seq: Any) -> dict[str, Any]:
    """Forward `call_seq` to call-fenced observers while preserving legacy observers."""
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return {"call_seq": call_seq} if call_seq is not None else {}
    param = params.get("call_seq")
    if param is not None and param.kind in (
        inspect.Parameter.POSITIONAL_OR_KEYWORD,
        inspect.Parameter.KEYWORD_ONLY,
    ):
        return {"call_seq": call_seq}
    if call_seq is not None and any(
        p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()
    ):
        return {"call_seq": call_seq}
    return {}


def _validate_optional_nonneg_int(value: int | None, name: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a non-negative int or None")
    return value


def _validate_cli(cli: str | os.PathLike[str]) -> str:
    if isinstance(cli, (bytes, bytearray)):
        raise ValueError("trusted cli path must be str or PathLike[str]")
    try:
        raw = os.fspath(cli)
    except TypeError as exc:
        raise ValueError("trusted cli path must be str or PathLike[str]") from exc
    if not isinstance(raw, str) or not raw or "\x00" in raw:
        raise ValueError("trusted cli path must be a non-empty string without NUL")
    os.fsencode(raw)
    if not os.path.isabs(raw):
        raise ValueError("trusted cli path must be absolute")
    path = Path(raw)
    if not path.is_file() or not os.access(raw, os.X_OK):
        raise ValueError("trusted cli path must point to an executable file")
    return raw


def _validate_cwd(cwd: str | os.PathLike[str] | None) -> str | None:
    if cwd is None:
        return None
    if isinstance(cwd, (bytes, bytearray)):
        raise ValueError("cwd must be str or PathLike[str]")
    try:
        raw = os.fspath(cwd)
    except TypeError as exc:
        raise ValueError("cwd must be str or PathLike[str]") from exc
    if not isinstance(raw, str) or not raw or "\x00" in raw:
        raise ValueError("cwd must be a non-empty string without NUL")
    os.fsencode(raw)
    return raw


def _validate_positive_timeout(value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("timeout must be a positive finite number")
    number = float(value)
    if not math.isfinite(number) or number <= 0.0:
        raise ValueError("timeout must be a positive finite number")
    return number


def _validate_optional_timeout(value: float | None) -> float | None:
    if value is None:
        return None
    return _validate_positive_timeout(value)


def _validate_io_options(
    *,
    input_data: bytes | str | None,
    capture_output: bool,
    text: bool,
) -> None:
    if not isinstance(capture_output, bool) or not isinstance(text, bool):
        raise TypeError("capture_output and text must be bool")
    if input_data is None:
        return
    if text:
        if not isinstance(input_data, str):
            raise TypeError("input must be str when text=True")
    elif not isinstance(input_data, (bytes, bytearray, memoryview)):
        raise TypeError("input must be bytes-like when text=False")


def _validate_args(args: Sequence[str]) -> tuple[str, ...]:
    if isinstance(args, (str, bytes, bytearray)):
        raise TypeError("args must be a sequence of strings, not a bare string or bytes")
    if not isinstance(args, Sequence) or len(args) == 0:
        raise ValueError("args must be a non-empty sequence of strings")
    validated: list[str] = []
    for item in args:
        if not isinstance(item, str) or "\x00" in item:
            raise ValueError("each argument must be a str without NUL bytes")
        os.fsencode(item)
        validated.append(item)
    if validated[0] == "act":
        raise ValueError("the adapter owns action labeling")
    if validated[0] == "feedback" and "step" in validated[1:]:
        raise ValueError("the adapter owns step submission")
    return tuple(validated)


def _freeze_env(env: Mapping[str, str]) -> Mapping[str, str]:
    copied: dict[str, str] = {}
    for key, value in env.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise ValueError("env keys and values must be strings")
        if "\x00" in key or "\x00" in value or "=" in key or not key:
            raise ValueError("invalid env entry")
        os.fsencode(key)
        os.fsencode(value)
        copied[key] = value
    return MappingProxyType(copied)


def _freeze_optional_env(env: Mapping[str, str] | None) -> Mapping[str, str] | None:
    if env is None:
        return None
    return _freeze_env(env)


def _state_root(env: Mapping[str, str]) -> str | None:
    """Match feedback::directory's absolute XDG path and HOME fallback."""
    state = env.get("XDG_STATE_HOME", "")
    if os.path.isabs(state):
        return os.path.realpath(state)
    home = env.get("HOME", "")
    return os.path.realpath(os.path.join(home, ".local/state")) if os.path.isabs(home) else None


def _spawn_process(
    argv: list[str],
    *,
    env: Mapping[str, str],
    cwd: str | None = None,
    input_data: bytes | str | None = None,
    capture_output: bool = True,
    text: bool = False,
) -> subprocess.Popen[Any]:
    # Own the CLI's process group. Killing only its leader leaves grandchildren running.
    pipe = subprocess.PIPE if capture_output else None
    return subprocess.Popen(
        argv,
        cwd=cwd,
        env=env,
        start_new_session=True,
        text=text,
        stdin=subprocess.DEVNULL if input_data is None else subprocess.PIPE,
        stdout=pipe,
        stderr=pipe,
    )


class Step:
    """Context manager representing one logical agent step with a single owner.

    Automatically labels each Broxy CLI call in memory and emits at most one
    `feedback step --case <outcome>` on close when double opt-in is enabled.
    Concurrent `close()` calls on the same object serialize into a single
    in-flight emission and return the same immutable `StepReceipt`.
    """

    def __init__(
        self,
        *,
        cli: str | os.PathLike[str],
        protocol: LabelProtocol | str = LabelProtocol.ACTION,
        cwd: str | os.PathLike[str] | None = None,
        env: Mapping[str, str] | None = None,
        timeout: float | None = None,
        feedback_timeout: float = DEFAULT_FEEDBACK_TIMEOUT,
        complete_lifecycle: bool = True,
        observer: StepObserver | None = None,
        _collection_disabled: bool = False,
    ) -> None:
        self._cli = _validate_cli(cli)
        self._protocol = parse_protocol(protocol)
        self._cwd = _validate_cwd(cwd)
        self._env = _freeze_optional_env(env)
        self._timeout = _validate_optional_timeout(timeout)
        self._feedback_timeout = _validate_positive_timeout(feedback_timeout)
        self._observer = observer
        self._observer_closed = False
        self._observer_failed = False
        self._consent_revoked = False
        self._active_call_envs: list[tuple[object, Mapping[str, str]]] = []
        self._started_ns = time.monotonic_ns()
        self._closed_wall_ms: int | None = None
        self._aborted_by_exception = False
        self._accounting = _StepAccounting()
        # Only a closer takes both locks, always close -> state. Never hold
        # the state lock across feedback I/O. Reject signal re-entry before
        # waiting, including while a different thread is already closing.
        self._state_rlock = threading.RLock()
        self._close_lock = threading.RLock()
        # An opted-out observer still handles on_collection_disabled. Obtain
        # its nonblocking re-entry check independently of consent binding.
        lock_probe = getattr(observer, "owns_step_lock", None)
        self._owns_observer_lock = lock_probe if callable(lock_probe) else None
        self._active_closers: set[int] = set()
        self._entered = False
        self._machine = StepMachine(complete_lifecycle=complete_lifecycle)
        init_env = self._base_env()
        self._state_root = _state_root(init_env)
        if _collection_disabled or not is_collection_enabled(init_env):
            self._consent_revoked = True
            self._machine.record_collection_disabled()
        if self._observer is not None:
            if self._is_collection_disabled() or not self._query_observer_consent():
                self._consent_revoked = True
                self._machine.record_collection_disabled()
                self._notify_collection_disabled()
            else:
                self._observer.on_step_started()
                bound_probe = bind_observer_consent_source(self._observer, self._applied_env_source)
                if self._owns_observer_lock is None:
                    self._owns_observer_lock = bound_probe
                if not self._is_step_env_consent_enabled() or not self._query_observer_consent():
                    self._consent_revoked = True
                    self._machine.record_collection_disabled()
                    self._notify_collection_disabled()
                elif not self._machine.lifecycle_complete:
                    self._notify_lifecycle_incomplete()

    def _run_state_transition(
        self,
        fn: Callable[[], Any],
        *,
        reentry_message: str = "re-entrant step transition while another transition is in progress",
    ) -> Any:
        if self._state_rlock._is_owned():
            raise StepStateError(reentry_message)
        try:
            with self._state_rlock:
                return fn()
        except BaseException:
            # Recover from CPython with-exit interruption before __exit__ executes.
            if self._state_rlock._is_owned():
                self._state_rlock.release()
            raise

    @staticmethod
    def _preflight_launch(cli: str, cwd: str | None) -> None:
        """Prove missing cwd or missing CLI before crossing the spawn boundary."""
        if cwd is not None:
            st_cwd = os.stat(cwd)
            if not stat.S_ISDIR(st_cwd.st_mode):
                raise NotADirectoryError(errno.ENOTDIR, os.strerror(errno.ENOTDIR), cwd)
        st_cli = os.stat(cli)
        if stat.S_ISDIR(st_cli.st_mode):
            raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), cli)

    @property
    def phase(self) -> StepPhase:
        return self._machine.phase

    @property
    def is_closed(self) -> bool:
        return self._machine.is_closed

    @property
    def receipt(self) -> StepReceipt | None:
        return self._machine.receipt

    @property
    def calls(self) -> int:
        return self._machine.calls

    @property
    def recovered_cause(self) -> RecoveredCause:
        return resolve_recovered_cause(
            had_recovery=self._machine.had_recovery,
            had_broxy_forced=self._machine.had_broxy_forced_recovery,
            had_task_fix=self._machine.had_task_fix_recovery,
            had_unknown=self._machine.had_unknown_recovery,
        )

    @property
    def observer_failed(self) -> bool:
        """A post-action accounting write failed. Do not replay the action."""
        return self._observer_failed

    def _notify_after_effect(self, notify: Callable[..., None], *args: Any, **kwargs: Any) -> None:
        # Pre-launch reservations may refuse work. Once an action could have
        # run, preserve its result (or original exception) even on a busy disk.
        try:
            notify(*args, **kwargs)
        except BaseException as exc:
            self._observer_failed = True
            if notify is not notify_collection_disabled:
                try:
                    self._query_observer_consent_post_effect()
                except Exception:
                    pass
            if not isinstance(exc, Exception):
                raise

    def _notify_fenced_after(
        self,
        notify: Callable[..., None],
        *args: Any,
        call_seq: Any,
        **kwargs: Any,
    ) -> None:
        try:
            seq_kwargs = _call_seq_kwargs(notify, call_seq)
        except Exception:
            self._observer_failed = True
            return
        self._notify_after_effect(notify, *args, **kwargs, **seq_kwargs)

    def _notify_lifecycle_incomplete(self) -> None:
        if self._observer is not None:
            hook = getattr(self._observer, "on_lifecycle_incomplete", None)
            if callable(hook):
                self._notify_after_effect(hook)

    def _is_collection_disabled(self) -> bool:
        return self._consent_revoked or self._machine.collection_disabled

    def _record_consent_revoked(self) -> None:
        self._consent_revoked = True
        if not self._state_rlock._is_owned():
            def _latch() -> None:
                if self._machine.phase is StepPhase.OPEN:
                    self._machine.record_collection_disabled()

            self._run_state_transition(_latch)

    @contextmanager
    def _scoped_call_env(self, env: Mapping[str, str] | None) -> Iterator[None]:
        if env is None:
            yield
            return
        entry = (object(), env)
        self._active_call_envs.append(entry)
        try:
            yield
        finally:
            try:
                self._active_call_envs.remove(entry)
            except ValueError:
                pass

    def _is_step_env_consent_enabled(self) -> bool:
        if self._is_collection_disabled():
            return False
        try:
            base_env = self._env if self._env is not None else os.environ
            if not is_collection_enabled(base_env):
                self._record_consent_revoked()
                return False
            for _, call_env in tuple(self._active_call_envs):
                if not is_collection_enabled(call_env):
                    self._record_consent_revoked()
                    return False
            return True
        except BaseException:
            self._record_consent_revoked()
            raise

    def _applied_env_source(self) -> Mapping[str, str]:
        """Return only a minimal 2-flag consent mapping for this step and active calls."""
        return consent_flags_env(self._is_step_env_consent_enabled())

    def _notify_collection_disabled(self) -> None:
        if self._observer is not None:
            self._notify_after_effect(notify_collection_disabled, self._observer)

    def _latch_collection_disabled(self) -> None:
        self._record_consent_revoked()
        self._notify_collection_disabled()

    def _check_consent_sources(self) -> bool:
        # A synchronous provider may change a live override in either direction.
        # Denial before OR after the callback is final for this step.
        return (
            self._is_step_env_consent_enabled()
            and query_consent_gate(self._observer)
            and self._is_step_env_consent_enabled()
        )

    def _query_observer_consent(self) -> bool:
        if self._observer is None:
            return True
        if self._is_collection_disabled():
            self._notify_collection_disabled()
            return False
        try:
            allowed = self._check_consent_sources()
        except BaseException:
            self._latch_collection_disabled()
            raise
        if not allowed:
            self._latch_collection_disabled()
        return allowed

    def _query_observer_consent_post_effect(self) -> bool:
        """Post-effect consent check: never replaces a completed result or in-flight exception."""
        if self._observer is None:
            return True
        if self._is_collection_disabled():
            self._notify_collection_disabled()
            return False
        try:
            allowed = self._check_consent_sources()
        except BaseException as exc:
            self._observer_failed = True
            try:
                self._latch_collection_disabled()
            except Exception:
                pass
            if not isinstance(exc, Exception):
                raise
            return False
        if not allowed:
            try:
                self._latch_collection_disabled()
            except Exception:
                self._observer_failed = True
        return allowed

    @property
    def verification(self) -> VerificationVerdict:
        return VerificationVerdict(self._machine.verification_code)

    @property
    def accounting(self) -> StepSummarySnapshot:
        """Return a non-sensitive whole-step snapshot of closed categories, counts, bytes, and ms."""
        receipt = self._machine.receipt
        acc = self._accounting
        if receipt is not None:
            outcome = receipt.outcome
            if outcome is not None:
                effective = outcome
            else:
                effective = StepOutcome.ABANDONED if self._aborted_by_exception else StepOutcome.UNKNOWN
            delivery = receipt.delivery
            calls = receipt.calls
            collected_calls = receipt.collected_calls
            lifecycle_complete = receipt.lifecycle_complete
            wall_ms = self._closed_wall_ms
        else:
            outcome = self._machine.resolve_outcome(aborted_by_exception=self._aborted_by_exception)
            effective = outcome if outcome is not None else StepOutcome.UNKNOWN
            delivery = StepDelivery.SKIPPED_EMPTY
            calls = self._machine.calls
            collected_calls = self._machine.collected_calls
            lifecycle_complete = self._machine.lifecycle_complete
            wall_ms = max(0, (time.monotonic_ns() - self._started_ns) // 1_000_000)
        return StepSummarySnapshot(
            outcome=outcome,
            effective_outcome=effective,
            delivery=delivery,
            verification=self.verification,
            recovered_cause=self.recovered_cause,
            calls=calls,
            collected_calls=collected_calls,
            efficiency_calls=acc.efficiency_calls,
            log_reads=acc.log_reads,
            raw_calls=acc.raw_calls,
            raw_switch_calls=acc.raw_switch_calls,
            other_broxy_calls=acc.other_broxy_calls,
            external_calls=acc.external_calls,
            observed_output_bytes=acc.observed_output_bytes,
            unmeasured_output_calls=acc.unmeasured_output_calls,
            wall_duration_ms=wall_ms,
            broxy_duration_ms=(
                None if acc.broxy_duration_missing_calls > 0 else acc.broxy_duration_ms
            ),
            broxy_duration_missing_calls=acc.broxy_duration_missing_calls,
            lifecycle_complete=lifecycle_complete,
            observer_failed=self._observer_failed,
            collection_disabled=self._is_collection_disabled(),
            external_in_flight=acc.external_in_flight,
            max_call_duration_ms=acc.max_call_duration_ms,
        )

    def __enter__(self) -> Step:
        def _enter() -> Step:
            if self._machine.phase is not StepPhase.OPEN:
                raise StepClosedError("cannot re-enter a closed step")
            if self._entered:
                raise StepStateError("step context is already active")
            self._entered = True
            return self

        return self._run_state_transition(_enter)

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: Any,
    ) -> bool:
        def _leave() -> None:
            self._entered = False

        self._run_state_transition(_leave)
        try:
            self.close(aborted_by_exception=exc_type is not None)
        except BaseException:
            if exc_type is None:
                raise
            # An error already in flight belongs to the controller. Return False to propagate it.
        return False

    def _base_env(self, override: Mapping[str, str] | None = None) -> Mapping[str, str]:
        if override is not None:
            return _freeze_env(override)
        if self._env is not None:
            return self._env
        return dict(os.environ)

    def _observe_env(
        self, override: Mapping[str, str] | None = None, *, closing: bool = False,
    ) -> Mapping[str, str]:
        """Latch opt-out under the state lock before issuing any action or ticket."""
        # Only the constructor snapshot is already frozen. A signal handler
        # may change the source mapping during a copy, even inside __exit__.
        env = self._env if override is None else None
        # A signal can interrupt close before _base_env returns. When the
        # constructor snapshot is the sole source, its flags are already
        # available. A mutable override still requires a complete check.
        active_envs_ok = env is not None and not self._active_call_envs
        try:
            if self._consent_revoked:
                self._machine.record_collection_disabled()
            env = self._base_env(override)
            if not is_collection_enabled(env):
                self._consent_revoked = True
                self._machine.record_collection_disabled()
            elif override is not None and self._env is None and not is_collection_enabled(os.environ):
                self._consent_revoked = True
                self._machine.record_collection_disabled()
            elif any(not is_collection_enabled(active) for _, active in tuple(self._active_call_envs)):
                self._consent_revoked = True
                self._machine.record_collection_disabled()
            active_envs_ok = True
            if closing:
                self._observe_scope(env)
            return env
        except BaseException:
            # A partial copy cannot grant permission. Never reread mutable input.
            if (
                env is None
                or not active_envs_ok
                or self._consent_revoked
                or not is_collection_enabled(env)
            ):
                self._consent_revoked = True
                self._machine.record_collection_disabled()
            elif override is not None and self._env is None and not is_collection_enabled(os.environ):
                self._consent_revoked = True
                self._machine.record_collection_disabled()
            elif closing:
                # Cover interruptions between capturing the snapshot and
                # checking its scope, before any scrubbing or ticket creation.
                self._observe_scope(env)
            raise

    def _observe_scope(self, env: Mapping[str, str]) -> bool:
        """A rejected preflight has no effect on scope. A possible launch does."""
        try:
            same = _state_root(env) == self._state_root
            if not same:
                self._machine.record_scope_mismatch()
            return same
        except BaseException:
            self._machine.record_scope_mismatch()
            raise

    def _run_action(
        self,
        plan_fn: Callable[[], ActionSpec],
        args: Sequence[str],
        *,
        cwd: str | os.PathLike[str] | None,
        input: bytes | str | None,
        timeout: float | None,
        env: Mapping[str, str] | None,
        capture_output: bool,
        text: bool,
    ) -> subprocess.CompletedProcess[Any]:
        # Validate open state and action spec before validating CLI arguments.
        self._run_state_transition(plan_fn)
        argv = _validate_args(args)
        _validate_io_options(input_data=input, capture_output=capture_output, text=text)
        run_timeout = self._timeout if timeout is None else _validate_optional_timeout(timeout)
        run_cwd = self._cwd if cwd is None else _validate_cwd(cwd)
        cmd_argv = [self._cli, *argv]
        group = classify_broxy_group(argv)
        observer = self._observer

        proc: subprocess.Popen[Any] | None = None
        launched_action: ActionSpec | None = None
        launched_collected = False
        observer_collected = False
        reserved_env: Mapping[str, str] | None = None
        reserved_in_observer = False
        call_started_ns: int | None = None

        def _record_local_call(
            action: ActionSpec,
            output_bytes: int | None,
            duration_ms: int | None,
        ) -> None:
            acc = self._accounting
            self._accounting = replace(
                acc,
                efficiency_calls=acc.efficiency_calls + (0 if group is BroxyGroup.OTHER else 1),
                log_reads=acc.log_reads + (1 if group is BroxyGroup.LOGS else 0),
                raw_calls=acc.raw_calls + (1 if group is BroxyGroup.RAW else 0),
                raw_switch_calls=acc.raw_switch_calls + (1 if action.switch is Switch.TO_RAW else 0),
                other_broxy_calls=acc.other_broxy_calls + (1 if group is BroxyGroup.OTHER else 0),
                observed_output_bytes=acc.observed_output_bytes + (output_bytes or 0),
                unmeasured_output_calls=acc.unmeasured_output_calls + (1 if output_bytes is None else 0),
                broxy_duration_ms=acc.broxy_duration_ms + (duration_ms or 0),
                broxy_duration_missing_calls=acc.broxy_duration_missing_calls + (1 if duration_ms is None else 0),
                max_call_duration_ms=max(acc.max_call_duration_ms, duration_ms or 0),
            )

        def _check_after_consent() -> bool:
            if not observer_collected:
                return True
            try:
                env_disabled = not self._is_step_env_consent_enabled()
            except BaseException as exc:
                self._observer_failed = True
                try:
                    self._latch_collection_disabled()
                except Exception:
                    pass
                if not isinstance(exc, Exception):
                    raise
                return False
            if env_disabled or not self._query_observer_consent_post_effect():
                try:
                    self._latch_collection_disabled()
                except Exception:
                    pass
                self._observer_failed = True
                return False
            return True

        call_seq: Any = None
        with self._scoped_call_env(env):
            if observer is not None:
                self._query_observer_consent()

                def _prepare_reserve() -> tuple[ActionSpec, bool, Mapping[str, str], bool]:
                    action = plan_fn()
                    base_env = self._observe_env(env)
                    for key, value in base_env.items():
                        os.fsencode(key)
                        os.fsencode(value)
                    effective_env = (
                        disable_collection_in_env(base_env)
                        if self._is_collection_disabled()
                        else base_env
                    )
                    _, collected = prepare_call_env(effective_env, action, self._protocol)
                    self._preflight_launch(self._cli, run_cwd)
                    return action, collected, effective_env, (collected and not self._is_collection_disabled())

                try:
                    launched_action, launched_collected, reserved_env, observer_collected = self._run_state_transition(
                        _prepare_reserve,
                        reentry_message="re-entrant step action while another transition is in progress",
                    )
                finally:
                    if self._is_collection_disabled():
                        self._notify_collection_disabled()
                call_seq = observer.on_call_before(group, launched_action, collected=observer_collected)
                reserved_in_observer = True
                if observer_collected:
                    try:
                        self._query_observer_consent()
                    except BaseException:
                        self._observer_failed = True
                        raise

            def _launch() -> subprocess.Popen[Any]:
                nonlocal proc, launched_action, launched_collected, call_started_ns
                action = plan_fn()
                if reserved_in_observer and action != launched_action:
                    raise StepStateError("step plan changed during reservation")
                # A caller may supply a mutable mapping. Use the same snapshot for
                # the durable reservation and the command it describes.
                base_env = reserved_env if reserved_env is not None else self._observe_env(env)
                if reserved_env is not None and not self._is_collection_disabled():
                    if (
                        (self._env is None and not is_collection_enabled(os.environ))
                        or (env is not None and not is_collection_enabled(env))
                        or any(not is_collection_enabled(active) for _, active in tuple(self._active_call_envs))
                    ):
                        self._consent_revoked = True
                        self._machine.record_collection_disabled()
                effective_env = (
                    disable_collection_in_env(base_env)
                    if self._is_collection_disabled()
                    else base_env
                )
                for key, value in effective_env.items():
                    os.fsencode(key)
                    os.fsencode(value)
                call_env, collected = prepare_call_env(effective_env, action, self._protocol)
                self._preflight_launch(self._cli, run_cwd)
                launched_action = action
                launched_collected = collected
                self._machine.begin_call_launch(
                    collected=collected,
                    scope_consistent=self._observe_scope(effective_env),
                )
                call_started_ns = time.monotonic_ns()
                proc = _spawn_process(
                    cmd_argv,
                    cwd=run_cwd,
                    env=call_env,
                    input_data=input,
                    capture_output=capture_output,
                    text=text,
                )
                self._machine.record_call_started(action, collected=collected)
                return proc

            released = False
            local_recorded = False
            after_reported = False
            try:
                try:
                    # Hold the state lock through spawn and accounting, never I/O.
                    try:
                        proc = self._run_state_transition(
                            _launch,
                            reentry_message="re-entrant step action while another transition is in progress",
                        )
                    finally:
                        if self._observer is not None and self._is_collection_disabled():
                            self._notify_collection_disabled()
                    stdout, stderr = proc.communicate(input, timeout=run_timeout)
                    elapsed_ms = (
                        max(0, (time.monotonic_ns() - call_started_ns) // 1_000_000)
                        if call_started_ns is not None
                        else None
                    )
                    output_bytes = _measure_output_bytes(
                        stdout, stderr, capture_output=capture_output, text=text
                    )
                    delivery_outcome = _classify_completed_delivery(
                        proc.returncode, stdout, stderr, capture_output=capture_output, text=text,
                        group=group,
                    )
                    assert launched_action is not None
                    local_recorded = True
                    self._run_state_transition(
                        lambda: _record_local_call(launched_action, output_bytes, elapsed_ms)
                    )
                    if observer is not None and reserved_in_observer:
                        after_reported = True
                        if _check_after_consent():
                            self._notify_fenced_after(
                                observer.on_call_after,
                                group,
                                launched_action,
                                delivery_outcome,
                                call_seq=call_seq,
                                output_bytes=output_bytes,
                                duration_ms=elapsed_ms,
                                collected=observer_collected,
                            )
                    return subprocess.CompletedProcess(cmd_argv, proc.returncode, stdout, stderr)
                finally:
                    if proc is not None:
                        release_process(proc, _kill_process_group)
                        released = True
            except subprocess.TimeoutExpired:
                elapsed_ms = (
                    max(0, (time.monotonic_ns() - call_started_ns) // 1_000_000)
                    if call_started_ns is not None
                    else None
                )
                if launched_action is not None and not local_recorded:
                    local_recorded = True
                    self._run_state_transition(
                        lambda: _record_local_call(launched_action, None, elapsed_ms)
                    )
                if observer is not None and reserved_in_observer and not after_reported and launched_action is not None:
                    after_reported = True
                    if _check_after_consent():
                        self._notify_fenced_after(
                            observer.on_call_after,
                            group,
                            launched_action,
                            CallDeliveryOutcome.PARTIAL,
                            call_seq=call_seq,
                            output_bytes=None,
                            duration_ms=elapsed_ms,
                            collected=observer_collected,
                        )
                raise
            except BaseException as exc:
                # A signal during timeout cleanup must not enter Popen.__exit__
                # before the group is stopped. Only retry releasing this handle.
                if proc is not None and not released:
                    release_process(proc, _kill_process_group)
                if launched_action is not None:
                    failed_before_spawn = proc is None and isinstance(exc, OSError)
                    outcome = CallDeliveryOutcome.FAILED if failed_before_spawn else CallDeliveryOutcome.UNKNOWN
                    bytes_val = 0 if failed_before_spawn else None
                    dur_val = 0 if failed_before_spawn else None
                    if proc is not None and not local_recorded:
                        local_recorded = True
                        self._run_state_transition(
                            lambda: _record_local_call(launched_action, bytes_val, dur_val)
                        )
                    elif proc is None and reserved_in_observer:
                        self._observer_failed = True
                    if observer is not None and reserved_in_observer and not after_reported:
                        after_reported = True
                        if _check_after_consent():
                            self._notify_fenced_after(
                                observer.on_call_after,
                                group,
                                launched_action,
                                outcome,
                                call_seq=call_seq,
                                output_bytes=bytes_val,
                                duration_ms=dur_val,
                                collected=observer_collected,
                            )
                raise

    def call(
        self,
        args: Sequence[str],
        *,
        known: bool = True,
        switch: Switch | str | None = None,
        cwd: str | os.PathLike[str] | None = None,
        input: bytes | str | None = None,
        timeout: float | None = None,
        env: Mapping[str, str] | None = None,
        capture_output: bool = True,
        text: bool = False,
    ) -> subprocess.CompletedProcess[Any]:
        """Run an ordinary Broxy command (`initial`, or `retry` inside `retry_attempt`)."""
        return self._run_action(
            lambda: self._machine.plan_call(switch=switch, known=known),
            args,
            cwd=cwd,
            input=input,
            timeout=timeout,
            env=env,
            capture_output=capture_output,
            text=text,
        )

    def check(
        self,
        args: Sequence[str],
        *,
        switch: Switch | str | None = None,
        cwd: str | os.PathLike[str] | None = None,
        input: bytes | str | None = None,
        timeout: float | None = None,
        env: Mapping[str, str] | None = None,
        capture_output: bool = True,
        text: bool = False,
    ) -> subprocess.CompletedProcess[Any]:
        """Run a planned verification check (`verify` with `planned`)."""
        return self._run_action(
            lambda: self._machine.plan_check(switch=switch),
            args,
            cwd=cwd,
            input=input,
            timeout=timeout,
            env=env,
            capture_output=capture_output,
            text=text,
        )

    def read(
        self,
        args: Sequence[str],
        *,
        reason: Reason | str = Reason.UNKNOWN,
        switch: Switch | str | None = None,
        cwd: str | os.PathLike[str] | None = None,
        input: bytes | str | None = None,
        timeout: float | None = None,
        env: Mapping[str, str] | None = None,
        capture_output: bool = True,
        text: bool = False,
    ) -> subprocess.CompletedProcess[Any]:
        """Run a detail read (`drill` with explicit reason)."""
        return self._run_action(
            lambda: self._machine.plan_read(reason=reason, switch=switch),
            args,
            cwd=cwd,
            input=input,
            timeout=timeout,
            env=env,
            capture_output=capture_output,
            text=text,
        )

    def repeat(
        self,
        args: Sequence[str],
        *,
        reason: Reason | str | None = None,
        switch: Switch | str | None = None,
        cwd: str | os.PathLike[str] | None = None,
        input: bytes | str | None = None,
        timeout: float | None = None,
        env: Mapping[str, str] | None = None,
        capture_output: bool = True,
        text: bool = False,
    ) -> subprocess.CompletedProcess[Any]:
        """Run an explicitly declared retry call (`retry` with explicit reason)."""
        return self._run_action(
            lambda: self._machine.plan_repeat(reason=reason, switch=switch),
            args,
            cwd=cwd,
            input=input,
            timeout=timeout,
            env=env,
            capture_output=capture_output,
            text=text,
        )

    @contextmanager
    def retry_attempt(self, *, reason: Reason | str = Reason.UNKNOWN) -> Iterator[Step]:
        """Explicitly declare a retry attempt scope so inner `call()` runs as `retry`."""
        self._run_state_transition(lambda: self._machine.begin_retry_attempt(reason=reason))
        try:
            yield self
        finally:
            self._run_state_transition(self._machine.end_retry_attempt)

    def confirm_solved(self) -> None:
        """Record owner confirmation that the step goal is solved."""
        self._run_state_transition(self._machine.confirm_solved)

    def mark_unresolved(self) -> None:
        """Record owner confirmation that the step ended unresolved."""
        self._run_state_transition(self._machine.mark_unresolved)

    def abandon(self) -> None:
        """Record explicit owner abandonment/refusal of the step."""
        self._run_state_transition(self._machine.abandon)

    def mark_unknown(self) -> None:
        """Record that the step outcome is unknown."""
        self._run_state_transition(self._machine.mark_unknown)

    def mark_confirmation_lost(self) -> None:
        """Record that confirmation of the step outcome was lost (`unknown`)."""
        self._run_state_transition(self._machine.mark_confirmation_lost)

    def mark_lifecycle_incomplete(self) -> None:
        """Mark that attempt history is incomplete so `first_pass`/`recovered` cannot be claimed."""
        def _mark() -> bool:
            self._machine.mark_lifecycle_incomplete()
            self._observe_env()
            return not self._is_collection_disabled()

        notify_enabled = self._run_state_transition(_mark)
        if self._observer is not None:
            if not notify_enabled or not self._query_observer_consent_post_effect():
                self._notify_collection_disabled()
                return
            self._notify_lifecycle_incomplete()

    def record_verification(self, verdict: VerificationVerdict | str) -> None:
        """Record an independent verification verdict for this step."""
        parsed = parse_verification(verdict)
        self._run_state_transition(lambda: self._machine.record_verification(parsed.value))

    def verify_correct(self) -> None:
        """Record that an independent verifier confirmed the step result is correct."""
        self.record_verification(VerificationVerdict.VERIFIED_CORRECT)

    def verify_wrong(self) -> None:
        """Record that an independent verifier proved the step result is wrong."""
        self.record_verification(VerificationVerdict.VERIFIED_WRONG)

    def mark_unverified(self) -> None:
        """Explicitly record that no independent verification was performed."""
        self.record_verification(VerificationVerdict.UNVERIFIED)

    def mark_verification_error(self) -> None:
        """Record that the independent verifier failed/errored (treated as unverified)."""
        self.record_verification(VerificationVerdict.VERIFICATION_ERROR)

    @contextmanager
    def external_call(
        self,
        *,
        env: Mapping[str, str] | None = None,
    ) -> Iterator[ExternalCallScope]:
        """Reserve a controller-observed non-Broxy tool call strictly BEFORE its effect.

        Reservation runs before yielding and may refuse (`Busy` / `Refusal`)
        before any external effect executes. After the block exits (normally or
        by exception), completion is reported via `_notify_after_effect` so
        observer errors never hide the completed action's result or error.
        """
        with self._scoped_call_env(env):
            def _preflight() -> bool:
                if self._machine.phase is not StepPhase.OPEN:
                    raise StepClosedError("step is already closed")
                self._observe_env(env)
                return not self._is_collection_disabled()

            try:
                notify_enabled = self._run_state_transition(_preflight)
            finally:
                if self._observer is not None and self._is_collection_disabled():
                    self._notify_collection_disabled()
            observer = self._observer
            if observer is not None:
                if not notify_enabled or not self._query_observer_consent():
                    self._notify_collection_disabled()
                    notify_enabled = False
            reserved_before = False
            ext_call_seq: Any = None
            if observer is not None and notify_enabled:
                ext_call_seq = observer.on_external_call_before()
                reserved_before = True
                try:
                    self._query_observer_consent()
                except BaseException:
                    self._observer_failed = True
                    raise

            def _enter_external() -> None:
                if self._machine.phase is not StepPhase.OPEN:
                    raise StepClosedError("step is already closed")
                self._machine.record_external_start()
                acc = self._accounting
                self._accounting = replace(
                    acc,
                    external_calls=acc.external_calls + 1,
                    external_in_flight=acc.external_in_flight + 1,
                )

            try:
                self._run_state_transition(_enter_external)
            except BaseException:
                if observer is not None and reserved_before:
                    try:
                        env_ok = self._is_step_env_consent_enabled()
                    except BaseException as exc:
                        env_ok = False
                        self._observer_failed = True
                        try:
                            self._latch_collection_disabled()
                        except Exception:
                            pass
                        if not isinstance(exc, Exception):
                            raise
                    if env_ok and self._query_observer_consent_post_effect():
                        self._notify_fenced_after(
                            observer.on_external_call_after,
                            call_seq=ext_call_seq,
                            output_bytes=None,
                            duration_ms=None,
                        )
                    else:
                        try:
                            self._latch_collection_disabled()
                        except Exception:
                            pass
                        self._observer_failed = True
                raise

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

                def _leave_external() -> bool:
                    disabled_now = self._is_collection_disabled()
                    if not disabled_now:
                        try:
                            env_disabled = not self._is_step_env_consent_enabled()
                        except Exception:
                            env_disabled = True
                            self._observer_failed = True
                        if env_disabled:
                            disabled_now = True
                            self._consent_revoked = True
                            if self._machine.phase is StepPhase.OPEN:
                                self._machine.record_collection_disabled()
                    acc = self._accounting
                    self._accounting = replace(
                        acc,
                        external_in_flight=max(0, acc.external_in_flight - 1),
                        observed_output_bytes=acc.observed_output_bytes + (obs_bytes or 0),
                        unmeasured_output_calls=(
                            acc.unmeasured_output_calls + (1 if obs_bytes is None else 0)
                        ),
                        max_call_duration_ms=max(acc.max_call_duration_ms, obs_ms or 0),
                    )
                    return not disabled_now

                after_allowed = self._run_state_transition(_leave_external)
                if observer is not None:
                    if reserved_before:
                        if after_allowed and self._query_observer_consent_post_effect():
                            self._notify_fenced_after(
                                observer.on_external_call_after,
                                call_seq=ext_call_seq,
                                output_bytes=obs_bytes,
                                duration_ms=obs_ms,
                            )
                        else:
                            try:
                                self._latch_collection_disabled()
                            except Exception:
                                pass
                            self._observer_failed = True
                    elif not after_allowed:
                        self._notify_collection_disabled()

    def close(self, *, aborted_by_exception: bool = False) -> StepReceipt:
        """Finalize the step idempotently and submit `feedback step` at most once.

        Never retries the owner's command, never retries `feedback step`, and never
        raises telemetry exceptions that could hide the owner's result or error.
        Concurrent callers from other threads wait for
        the sole in-flight emission and receive the same immutable receipt;
        same-thread re-entrancy at any transition (including before `CLOSING` and
        from signal handlers) raises `StepStateError` instead of deadlocking.
        """
        if not isinstance(aborted_by_exception, bool):
            raise ValueError("aborted_by_exception must be a bool")
        tid = threading.get_ident()
        message = "re-entrant close while step finalization is in progress"
        # Another closer may already hold close -> observer. A signal handler
        # interrupting that observer must never wait in the opposite order.
        if (tid in self._active_closers or self._state_rlock._is_owned()
                or self._close_lock._is_owned()
                or (self._owns_observer_lock is not None and self._owns_observer_lock() is True)):
            raise StepStateError(message)

        def _begin() -> StepReceipt | tuple[EmissionTicket, dict[str, str]]:
            if self._machine.phase is StepPhase.CLOSED:
                receipt = self._machine.receipt
                if receipt is None:
                    raise StepStateError("closed step is missing its receipt")
                return receipt
            fb_env, enabled = prepare_feedback_env(self._observe_env(closing=True))
            decision = self._machine.plan_close(
                aborted_by_exception=aborted_by_exception,
                feedback_enabled=enabled,
                scope_consistent=not self._machine.scope_inconsistent,
            )
            if decision.receipt is not None:
                self._aborted_by_exception = aborted_by_exception
                self._closed_wall_ms = max(0, (time.monotonic_ns() - self._started_ns) // 1_000_000)
                return decision.receipt
            self._aborted_by_exception = aborted_by_exception
            assert decision.ticket is not None
            return decision.ticket, fb_env

        def _abort() -> None:
            if self._machine.phase is StepPhase.CLOSING:
                self._closed_wall_ms = max(0, (time.monotonic_ns() - self._started_ns) // 1_000_000)
                self._machine.abort_closing(FeedbackClassification.lost(Loss.INTERRUPTED))

        notify_snapshot: StepSummarySnapshot | None = None
        try:
            self._active_closers.add(tid)
            self._close_lock.acquire()
            if self._observer is not None and self._machine.phase is StepPhase.OPEN:
                self._query_observer_consent_post_effect()
            decision = self._run_state_transition(_begin)
            if isinstance(decision, StepReceipt):
                receipt = decision
            else:
                ticket, fb_env = decision
                result = self._emit_step_ticket(ticket, fb_env)

                def _complete() -> StepReceipt:
                    self._closed_wall_ms = max(
                        0, (time.monotonic_ns() - self._started_ns) // 1_000_000
                    )
                    return self._machine.complete_close(ticket, result)

                receipt = self._run_state_transition(_complete)
            if self._observer is not None and not self._observer_closed:
                self._observer_closed = True
                notify_snapshot = self.accounting
            self._close_lock.release()
            self._active_closers.discard(tid)
            if notify_snapshot is not None and self._observer is not None:
                if (
                    notify_snapshot.collection_disabled
                    or self._is_collection_disabled()
                    or not self._query_observer_consent_post_effect()
                ):
                    self._notify_collection_disabled()
                    if (
                        not notify_snapshot.collection_disabled
                        or notify_snapshot.observer_failed != self._observer_failed
                    ):
                        notify_snapshot = replace(
                            notify_snapshot,
                            collection_disabled=True,
                            observer_failed=self._observer_failed,
                        )
                self._notify_after_effect(self._observer.on_step_closed, notify_snapshot)
            return receipt
        except BaseException:
            # Check actual ownership, including interruptions immediately
            # after acquire or release. A waiter cannot abort another ticket.
            try:
                if self._close_lock._is_owned():
                    try:
                        self._run_state_transition(_abort)
                    finally:
                        self._close_lock.release()
            finally:
                self._active_closers.discard(tid)
            raise

    def _emit_step_ticket(
        self,
        ticket: EmissionTicket,
        fb_env: dict[str, str],
    ) -> FeedbackClassification:
        outcome = ticket.claim_outcome()
        return self._emit_step_once(outcome, fb_env)

    def _emit_step_once(
        self,
        outcome: StepOutcome,
        fb_env: dict[str, str],
    ) -> FeedbackClassification:
        spawned = False

        def mark_spawned() -> None:
            nonlocal spawned
            spawned = True

        try:
            proc = _run_process(
                [self._cli, "feedback", "step", "--case", outcome.value],
                env=fb_env,
                cwd=self._cwd,
                timeout=self._feedback_timeout,
                started=mark_spawned,
            )
        except subprocess.TimeoutExpired:
            return FeedbackClassification.lost(Loss.TIMEOUT)
        except Exception:
            return FeedbackClassification.lost(
                Loss.POST_SPAWN_ERROR if spawned else Loss.LAUNCH
            )

        if not isinstance(proc.stdout, bytes) or not isinstance(proc.stderr, bytes):
            return FeedbackClassification.lost(Loss.POST_SPAWN_ERROR)
        return classify_feedback_reply(proc.returncode, proc.stdout, proc.stderr)


class BroxyActions:
    """Reusable immutable configuration factory for owner-managed Broxy steps."""

    def __init__(
        self,
        cli: str | os.PathLike[str],
        *,
        protocol: LabelProtocol | str = LabelProtocol.ACTION,
        cwd: str | os.PathLike[str] | None = None,
        env: Mapping[str, str] | None = None,
        timeout: float | None = None,
        feedback_timeout: float = DEFAULT_FEEDBACK_TIMEOUT,
        observer_factory: Callable[[], StepObserver] | None = None,
    ) -> None:
        self._cli = _validate_cli(cli)
        self._protocol = parse_protocol(protocol)
        self._cwd = _validate_cwd(cwd)
        self._env = _freeze_optional_env(env)
        self._timeout = _validate_optional_timeout(timeout)
        self._feedback_timeout = _validate_positive_timeout(feedback_timeout)
        if observer_factory is not None and not callable(observer_factory):
            raise TypeError("observer_factory must be callable or None")
        self._observer_factory = observer_factory

    @property
    def cli(self) -> str:
        return self._cli

    @property
    def protocol(self) -> LabelProtocol:
        return self._protocol

    def step(
        self,
        *,
        complete_lifecycle: bool = True,
        cwd: str | os.PathLike[str] | None = None,
        env: Mapping[str, str] | None = None,
        timeout: float | None = None,
        feedback_timeout: float | None = None,
        observer: StepObserver | None = None,
    ) -> Step:
        """Open a new single-owner logical step context manager."""
        step_env = _freeze_env(env) if env is not None else self._env
        base_disabled = self._env is not None and not is_collection_enabled(self._env)
        check_env = step_env if step_env is not None else os.environ
        step_enabled = (not base_disabled) and is_collection_enabled(check_env)
        force_disabled = base_disabled
        if observer is not None:
            resolved_observer: StepObserver | None = observer
        elif self._observer_factory is not None and step_enabled:
            try_begin = getattr(self._observer_factory, "try_begin_step", None)
            if callable(try_begin):
                env_source = (
                    (lambda: consent_flags_env(is_collection_enabled(step_env)))
                    if step_env is not None
                    else (lambda: consent_flags_env(is_collection_enabled(os.environ)))
                )
                resolved_observer = try_begin(step_env_source=env_source)
                if resolved_observer is None:
                    force_disabled = True
            elif query_consent_gate(self._observer_factory):
                resolved_observer = self._observer_factory()
            else:
                resolved_observer = None
                force_disabled = True
        else:
            resolved_observer = None
        return Step(
            cli=self._cli,
            protocol=self._protocol,
            cwd=self._cwd if cwd is None else cwd,
            env=step_env,
            timeout=self._timeout if timeout is None else timeout,
            feedback_timeout=(
                self._feedback_timeout if feedback_timeout is None else feedback_timeout
            ),
            complete_lifecycle=complete_lifecycle,
            observer=resolved_observer,
            _collection_disabled=force_disabled,
        )
