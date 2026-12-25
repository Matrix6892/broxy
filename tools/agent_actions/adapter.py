"""In-memory step-owner adapter for trusted Broxy CLI invocations (no shell)."""

from __future__ import annotations

from contextlib import contextmanager
import math
import os
from pathlib import Path
import signal
import subprocess
from types import MappingProxyType
from typing import Any, Callable, Iterator, Mapping, Sequence

if __package__:
    from .model import (
        ActionSpec,
        LabelProtocol,
        Reason,
        StepClosedError,
        StepDelivery,
        StepMachine,
        StepOutcome,
        StepReceipt,
        StepStateError,
        Switch,
        classify_feedback_result,
        parse_protocol,
        prepare_call_env,
        prepare_feedback_env,
    )
else:
    from model import (  # type: ignore[no-redef]
        ActionSpec,
        LabelProtocol,
        Reason,
        StepClosedError,
        StepDelivery,
        StepMachine,
        StepOutcome,
        StepReceipt,
        StepStateError,
        Switch,
        classify_feedback_result,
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


def _run_process(
    argv: list[str],
    *,
    env: Mapping[str, str],
    timeout: float | None,
    cwd: str | None = None,
    input_data: bytes | str | None = None,
    capture_output: bool = True,
    text: bool = False,
    started: Callable[[], None] | None = None,
) -> subprocess.CompletedProcess[Any]:
    # Own the CLI's process group. Killing only its leader leaves the command running.
    pipe = subprocess.PIPE if capture_output else None
    with subprocess.Popen(
        argv, cwd=cwd, env=env, start_new_session=True, text=text,
        stdin=subprocess.DEVNULL if input_data is None else subprocess.PIPE,
        stdout=pipe, stderr=pipe,
    ) as proc:
        try:
            if started is not None:
                started()
            stdout, stderr = proc.communicate(input_data, timeout=timeout)
        except BaseException:
            # Until the leader is reaped, its group ID cannot be recycled.
            if proc.returncode is None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            raise
        return subprocess.CompletedProcess(argv, proc.returncode, stdout, stderr)


class Step:
    """Context manager representing one logical agent step with a single owner.

    Automatically labels each Broxy CLI call in memory and emits at most one
    `feedback step --case <outcome>` on close when double opt-in is enabled.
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
        self._entered = False
        self._machine = StepMachine(complete_lifecycle=complete_lifecycle)
        self._state_root = _state_root(self._base_env())
        self._scope_changed = False

    @property
    def is_closed(self) -> bool:
        return self._machine.is_closed

    @property
    def receipt(self) -> StepReceipt | None:
        return self._machine.receipt

    @property
    def calls(self) -> int:
        return self._machine.calls

    def __enter__(self) -> Step:
        if self._machine.is_closed:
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
        return os.environ

    def _run_action(
        self,
        action: ActionSpec,
        args: Sequence[str],
        *,
        cwd: str | os.PathLike[str] | None,
        input: bytes | str | None,
        timeout: float | None,
        env: Mapping[str, str] | None,
        capture_output: bool,
        text: bool,
    ) -> subprocess.CompletedProcess[Any]:
        argv = _validate_args(args)
        _validate_io_options(input_data=input, capture_output=capture_output, text=text)
        run_timeout = self._timeout if timeout is None else _validate_optional_timeout(timeout)
        run_cwd = self._cwd if cwd is None else _validate_cwd(cwd)
        call_env, collected = prepare_call_env(self._base_env(env), action, self._protocol)
        if run_cwd is not None:
            os.fsencode(run_cwd)
        for key, value in call_env.items():
            os.fsencode(key)
            os.fsencode(value)

        call_root = _state_root(call_env)

        def record_started() -> None:
            if call_root != self._state_root:
                self._scope_changed = True
            self._machine.record_call_started(action, collected=collected)

        return _run_process(
            [self._cli, *argv], cwd=run_cwd, env=call_env, timeout=run_timeout,
            input_data=input, capture_output=capture_output, text=text, started=record_started,
        )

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
        action = self._machine.plan_call(switch=switch, known=known)
        return self._run_action(
            action,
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
        action = self._machine.plan_check(switch=switch)
        return self._run_action(
            action,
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
        action = self._machine.plan_read(reason=reason, switch=switch)
        return self._run_action(
            action,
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
        action = self._machine.plan_repeat(reason=reason, switch=switch)
        return self._run_action(
            action,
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
        self._machine.begin_retry_attempt(reason=reason)
        try:
            yield self
        finally:
            self._machine.end_retry_attempt()

    def confirm_solved(self) -> None:
        """Record owner confirmation that the step goal is solved."""
        self._machine.confirm_solved()

    def mark_unresolved(self) -> None:
        """Record owner confirmation that the step ended unresolved."""
        self._machine.mark_unresolved()

    def abandon(self) -> None:
        """Record explicit owner abandonment/refusal of the step."""
        self._machine.abandon()

    def mark_unknown(self) -> None:
        """Record that the step outcome is unknown."""
        self._machine.mark_unknown()

    def mark_confirmation_lost(self) -> None:
        """Record that confirmation of the step outcome was lost (`unknown`)."""
        self._machine.mark_confirmation_lost()

    def mark_lifecycle_incomplete(self) -> None:
        """Mark that attempt history is incomplete so `first_pass`/`recovered` cannot be claimed."""
        self._machine.mark_lifecycle_incomplete()

    def close(self, *, aborted_by_exception: bool = False) -> StepReceipt:
        """Finalize the step idempotently and submit `feedback step` at most once.

        Never retries the owner's command, never retries `feedback step`, and never
        raises telemetry exceptions that could hide the owner's result or error.
        """
        if self._machine.is_closed:
            receipt = self._machine.receipt
            if receipt is None:
                raise StepStateError("closed step is missing its receipt")
            return receipt

        outcome = self._machine.begin_close(aborted_by_exception=aborted_by_exception)
        if outcome is None:
            return self._machine.finish_close(None, StepDelivery.SKIPPED_EMPTY)

        if self._machine.collected_calls != self._machine.calls:
            return self._machine.finish_close(outcome, StepDelivery.SKIPPED_DISABLED)

        fb_env, enabled = prepare_feedback_env(self._base_env())
        if not enabled:
            return self._machine.finish_close(outcome, StepDelivery.SKIPPED_DISABLED)
        if self._scope_changed or _state_root(fb_env) != self._state_root:
            return self._machine.finish_close(outcome, StepDelivery.SKIPPED_SCOPE)

        try:
            delivery, returncode = self._emit_step_once(outcome, fb_env)
        except BaseException:
            self._machine.finish_close(outcome, StepDelivery.LOST, feedback_returncode=None)
            raise
        return self._machine.finish_close(outcome, delivery, feedback_returncode=returncode)

    def _emit_step_once(
        self,
        outcome: StepOutcome,
        fb_env: dict[str, str],
    ) -> tuple[StepDelivery, int | None]:
        try:
            proc = _run_process(
                [self._cli, "feedback", "step", "--case", outcome.value],
                env=fb_env,
                cwd=self._cwd,
                timeout=self._feedback_timeout,
            )
        except subprocess.TimeoutExpired:
            return StepDelivery.LOST, None
        except OSError:
            return StepDelivery.FAILED, None
        except Exception:
            return StepDelivery.FAILED, None
        return classify_feedback_result(proc.returncode, proc.stdout), proc.returncode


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
