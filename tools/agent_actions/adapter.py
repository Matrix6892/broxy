"""In-memory step-owner adapter for trusted Broxy CLI invocations (no shell)."""

from __future__ import annotations

from contextlib import contextmanager
import math
import os
from pathlib import Path
import selectors
import signal
import subprocess
import threading
import time
from types import MappingProxyType
from typing import Any, Callable, Iterator, Mapping, Sequence

if __package__:
    from .model import (
        ActionSpec,
        EmissionTicket,
        FeedbackClassification,
        FeedbackLossReason as Loss,
        LabelProtocol,
        Reason,
        StepClosedError,
        StepMachine,
        StepOutcome,
        StepPhase,
        StepReceipt,
        StepStateError,
        Switch,
        classify_feedback_reply,
        parse_protocol,
        prepare_call_env,
        prepare_feedback_env,
    )
else:
    from model import (  # type: ignore[no-redef]
        ActionSpec,
        EmissionTicket,
        FeedbackClassification,
        FeedbackLossReason as Loss,
        LabelProtocol,
        Reason,
        StepClosedError,
        StepMachine,
        StepOutcome,
        StepPhase,
        StepReceipt,
        StepStateError,
        Switch,
        classify_feedback_reply,
        parse_protocol,
        prepare_call_env,
        prepare_feedback_env,
    )


DEFAULT_FEEDBACK_TIMEOUT = 5.0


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


def _kill_process_group(proc: subprocess.Popen[Any]) -> None:
    # Until the leader is reaped, its process group ID cannot be recycled.
    if proc.returncode is None:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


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


def _finish_process(
    proc: subprocess.Popen[Any],
    argv: list[str],
    *,
    input_data: bytes | str | None = None,
    timeout: float | None = None,
) -> subprocess.CompletedProcess[Any]:
    with proc:
        try:
            stdout, stderr = proc.communicate(input_data, timeout=timeout)
        except BaseException:
            _kill_process_group(proc)
            raise
        return subprocess.CompletedProcess(argv, proc.returncode, stdout, stderr)


def _read_reply(
    proc: subprocess.Popen[bytes], remaining: Callable[[], float],
) -> tuple[bytes, bytes]:
    # Both receipt lines are < 128 bytes. Drain both pipes to EOF, retaining
    # enough to disqualify even a correct prefix followed by a long suffix.
    stdout, stderr = bytearray(), bytearray()
    with selectors.DefaultSelector() as pipes:
        for stream, data in ((proc.stdout, stdout), (proc.stderr, stderr)):
            if stream is None:
                raise OSError("missing receipt pipe")
            pipes.register(stream, selectors.EVENT_READ, data)
        while pipes.get_map():
            for key, _ in pipes.select(remaining()):
                chunk = os.read(key.fd, 8192)
                if not chunk:
                    pipes.unregister(key.fd)
                else:
                    key.data.extend(chunk[:256 - len(key.data)])
    return bytes(stdout), bytes(stderr)


def _run_process(
    argv: list[str], *, env: Mapping[str, str], timeout: float,
    cwd: str | None, started: Callable[[], None],
) -> subprocess.CompletedProcess[bytes]:
    """Only for feedback. A receipt needs the kernel status of this child."""
    proc = _spawn_process(argv, cwd=cwd, env=env)
    deadline = time.monotonic() + timeout

    def remaining() -> float:
        seconds = deadline - time.monotonic()
        if seconds <= 0:
            raise subprocess.TimeoutExpired(argv, timeout)
        return seconds

    with proc:
        try:
            started()
            stdout, stderr = _read_reply(proc, remaining)
            # Popen.wait()/communicate() can synthesize exit 0 on ECHILD
            # (SIGCHLD ignored, or another waiter consumed the status).
            # Only an exit observed here can confirm a command or a refusal.
            while True:
                pid, status = os.waitpid(proc.pid, os.WNOHANG)
                if pid == proc.pid:
                    proc.returncode = os.waitstatus_to_exitcode(status)
                    break
                time.sleep(min(0.001, remaining()))
        except ChildProcessError:
            # No longer our child. Never signal a possibly recycled group.
            raise
        except BaseException:
            _kill_process_group(proc)
            raise
        return subprocess.CompletedProcess(argv, proc.returncode, stdout, stderr)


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
    ) -> None:
        self._cli = _validate_cli(cli)
        self._protocol = parse_protocol(protocol)
        self._cwd = _validate_cwd(cwd)
        self._env = _freeze_optional_env(env)
        self._timeout = _validate_optional_timeout(timeout)
        self._feedback_timeout = _validate_positive_timeout(feedback_timeout)
        self._lock = threading.Lock()
        self._close_lock = threading.RLock()
        self._entered = False
        self._machine = StepMachine(complete_lifecycle=complete_lifecycle)
        self._state_root = _state_root(self._base_env())
        self._scope_changed = False

    @property
    def phase(self) -> StepPhase:
        with self._lock:
            return self._machine.phase

    @property
    def is_closed(self) -> bool:
        with self._lock:
            return self._machine.is_closed

    @property
    def receipt(self) -> StepReceipt | None:
        with self._lock:
            return self._machine.receipt

    @property
    def calls(self) -> int:
        with self._lock:
            return self._machine.calls

    def __enter__(self) -> Step:
        with self._lock:
            if self._machine.phase is not StepPhase.OPEN:
                raise StepClosedError("cannot re-enter a closed step")
            if self._entered:
                raise StepStateError("step context is already active")
            self._entered = True
            return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: Any,
    ) -> bool:
        with self._lock:
            self._entered = False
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
        with self._lock:
            plan_fn()
        argv = _validate_args(args)
        _validate_io_options(input_data=input, capture_output=capture_output, text=text)
        run_timeout = self._timeout if timeout is None else _validate_optional_timeout(timeout)
        run_cwd = self._cwd if cwd is None else _validate_cwd(cwd)
        base_env = self._base_env(env)
        for key, value in base_env.items():
            os.fsencode(key)
            os.fsencode(value)
        call_root = _state_root(base_env)
        cmd_argv = [self._cli, *argv]

        proc: subprocess.Popen[Any] | None = None
        entered_finish = False
        try:
            # Hold the lock strictly across OPEN check -> Popen -> record_call_started so
            # close() can neither race a spawn nor wait on a long-running communicate().
            with self._lock:
                action = plan_fn()
                call_env, collected = prepare_call_env(base_env, action, self._protocol)
                try:
                    proc = _spawn_process(
                        cmd_argv,
                        cwd=run_cwd,
                        env=call_env,
                        input_data=input,
                        capture_output=capture_output,
                        text=text,
                    )
                    if call_root != self._state_root:
                        self._scope_changed = True
                    self._machine.record_call_started(action, collected=collected)
                except BaseException as exc:
                    # Popen can raise after the child was launched. A planned
                    # retry must never inherit an earlier declaration of success.
                    if proc is not None or not (
                        isinstance(exc, FileNotFoundError)
                        and exc.filename is not None and exc.filename in (self._cli, run_cwd)
                    ):
                        self._machine.mark_lifecycle_incomplete()
                        self._machine.mark_unknown()
                        if call_root != self._state_root:
                            self._scope_changed = True
                    raise
            entered_finish = True
            return _finish_process(proc, cmd_argv, input_data=input, timeout=run_timeout)
        except BaseException:
            if proc is not None and not entered_finish:
                with proc:
                    _kill_process_group(proc)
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
        with self._lock:
            self._machine.begin_retry_attempt(reason=reason)
        try:
            yield self
        finally:
            with self._lock:
                self._machine.end_retry_attempt()

    def confirm_solved(self) -> None:
        """Record owner confirmation that the step goal is solved."""
        with self._lock:
            self._machine.confirm_solved()

    def mark_unresolved(self) -> None:
        """Record owner confirmation that the step ended unresolved."""
        with self._lock:
            self._machine.mark_unresolved()

    def abandon(self) -> None:
        """Record explicit owner abandonment/refusal of the step."""
        with self._lock:
            self._machine.abandon()

    def mark_unknown(self) -> None:
        """Record that the step outcome is unknown."""
        with self._lock:
            self._machine.mark_unknown()

    def mark_confirmation_lost(self) -> None:
        """Record that confirmation of the step outcome was lost (`unknown`)."""
        with self._lock:
            self._machine.mark_confirmation_lost()

    def mark_lifecycle_incomplete(self) -> None:
        """Mark that attempt history is incomplete so `first_pass`/`recovered` cannot be claimed."""
        with self._lock:
            self._machine.mark_lifecycle_incomplete()

    def close(self, *, aborted_by_exception: bool = False) -> StepReceipt:
        """Finalize the step idempotently and submit `feedback step` at most once.

        Never retries the owner's command, never retries `feedback step`, and never
        raises telemetry exceptions that could hide the owner's result or error.
        Concurrent callers from other threads wait for the single in-flight emission
        and receive the same immutable receipt; same-thread re-entrancy raises
        `StepStateError` instead of deadlocking or re-sending.
        """
        if not isinstance(aborted_by_exception, bool):
            raise ValueError("aborted_by_exception must be a bool")
        # A separate gate serializes only closers. Exiting the context releases
        # waiters even if publishing the receipt itself is interrupted.
        with self._close_lock:
            with self._lock:
                if self._machine.phase is StepPhase.CLOSED:
                    receipt = self._machine.receipt
                    if receipt is None:
                        raise StepStateError("closed step is missing its receipt")
                    return receipt
                if self._machine.phase is StepPhase.CLOSING:
                    raise StepStateError("re-entrant close while step finalization is in progress")

            try:
                with self._lock:
                    fb_env, enabled = prepare_feedback_env(self._base_env())
                    decision = self._machine.plan_close(
                        aborted_by_exception=aborted_by_exception,
                        feedback_enabled=enabled,
                        scope_consistent=(
                            not self._scope_changed and _state_root(fb_env) == self._state_root
                        ),
                    )
                    if decision.receipt is not None:
                        return decision.receipt
                    ticket = decision.ticket
                assert ticket is not None
                classification = self._emit_step_ticket(ticket, fb_env)
                with self._lock:
                    return self._machine.complete_close(ticket, classification)
            except BaseException:
                with self._lock:
                    if self._machine.phase is StepPhase.CLOSING:
                        self._machine.abort_closing(
                            FeedbackClassification.lost(Loss.INTERRUPTED)
                        )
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
    ) -> None:
        self._cli = _validate_cli(cli)
        self._protocol = parse_protocol(protocol)
        self._cwd = _validate_cwd(cwd)
        self._env = _freeze_optional_env(env)
        self._timeout = _validate_optional_timeout(timeout)
        self._feedback_timeout = _validate_positive_timeout(feedback_timeout)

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
    ) -> Step:
        """Open a new single-owner logical step context manager."""
        return Step(
            cli=self._cli,
            protocol=self._protocol,
            cwd=self._cwd if cwd is None else cwd,
            env=self._env if env is None else env,
            timeout=self._timeout if timeout is None else timeout,
            feedback_timeout=(
                self._feedback_timeout if feedback_timeout is None else feedback_timeout
            ),
            complete_lifecycle=complete_lifecycle,
        )
