"""Adversarial interruption, opt-out priority, preflight, and signal re-entrancy tests.

Stdlib-only empirical verification for tools/agent_actions:
- Absolute opt-out and scope-mismatch priority across KeyboardInterrupt and OSError
  at every launch point (including exhaustive line/opcode fault injection).
- Elimination of false `first_pass` when synthetic/wrapped Popen raises FileNotFoundError
  after side effects, while preserving proven preflight for genuinely absent CLI/cwd.
- Deadlock-free same-thread signal re-entrancy across every Step transition,
  including pre-CLOSING gaps, active spawns, cross-thread contention, and waiter waits.
"""

from __future__ import annotations

import errno
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time
from types import FrameType
import unittest
from unittest.mock import patch
import warnings

if __package__:
    from . import (
        ActionSpec,
        BroxyActions,
        ENV_EFFICIENCY,
        ENV_FEEDBACK,
        FeedbackClassification,
        FeedbackLossReason,
        Reason,
        Step,
        StepClosedError,
        StepDelivery,
        StepMachine,
        StepOutcome,
        StepPhase,
        StepReceipt,
        StepStateError,
    )
    from . import adapter as adapter_module
    from . import model as model_module
    from .test_agent_actions import FAKE_CLI_SCRIPT, _require_tmpdir
else:
    _TOOLS_DIR = str(Path(__file__).resolve().parent.parent)
    if _TOOLS_DIR not in sys.path:
        sys.path.insert(0, _TOOLS_DIR)
    from agent_actions import (
        ActionSpec,
        BroxyActions,
        ENV_EFFICIENCY,
        ENV_FEEDBACK,
        FeedbackClassification,
        FeedbackLossReason,
        Reason,
        Step,
        StepClosedError,
        StepDelivery,
        StepMachine,
        StepOutcome,
        StepPhase,
        StepReceipt,
        StepStateError,
    )
    from agent_actions import adapter as adapter_module
    from agent_actions import model as model_module
    from agent_actions.test_agent_actions import FAKE_CLI_SCRIPT, _require_tmpdir


class _WatchdogTimeout(RuntimeError):
    """Raised by SIGALRM watchdog if a signal re-entrancy path deadlocks."""


def _make_fake_cli(path: Path) -> Path:
    with os.fdopen(
        os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o700),
        "w",
        encoding="utf-8",
    ) as handle:
        handle.write(FAKE_CLI_SCRIPT)
    return path


def _read_records_tolerant(log_dir: Path) -> list[dict[str, object]]:
    """Read fake-CLI records, tolerating a work child SIGKILLed mid-write."""
    files = sorted(log_dir.glob("*.rec"), key=lambda p: int(p.stem))
    records: list[dict[str, object]] = []
    for path in files:
        raw = path.read_bytes()
        parts = raw.split(b"\x00")
        if raw.endswith(b"\x00") and len(parts) - 1 >= 6:
            body = parts[:-1]

            def _dec(item: bytes) -> str | None:
                if item == b"-":
                    return None
                if item.startswith(b"+"):
                    return item[1:].decode("utf-8")
                return item.decode("utf-8", errors="replace")

            records.append({
                "complete": True,
                "feedback": _dec(body[0]),
                "efficiency": _dec(body[1]),
                "action": _dec(body[2]),
                "purpose": _dec(body[3]),
                "reason": _dec(body[4]),
                "switch": _dec(body[5]),
                "argv": [p.decode("utf-8") for p in body[6:]],
                "raw": raw,
            })
        else:
            # Child was SIGKILLed between creating $rec and flushing its fields.
            records.append({
                "complete": False,
                "argv": [],
                "raw": raw,
            })
    return records


def _feedback_records(log_dir: Path) -> list[dict[str, object]]:
    out: list[dict[str, object]] = []
    for rec in _read_records_tolerant(log_dir):
        if rec["complete"]:
            if rec["argv"][:2] == ["feedback", "step"]:
                out.append(rec)
        elif b"feedback" in rec["raw"]:
            out.append(rec)
    return out


def _work_records(log_dir: Path) -> list[dict[str, object]]:
    out: list[dict[str, object]] = []
    for rec in _read_records_tolerant(log_dir):
        if rec["complete"]:
            if rec["argv"][:2] != ["feedback", "step"]:
                out.append(rec)
        elif b"feedback" not in rec["raw"]:
            out.append(rec)
    return out


def _collect_nested_codes(root_code) -> list[object]:
    """Collect a function's code object plus nested helper code objects (e.g. _begin/_launch)."""
    codes = [root_code]
    for const in root_code.co_consts:
        if hasattr(const, "co_code") and hasattr(const, "co_consts"):
            codes.extend(_collect_nested_codes(const))
    return codes


def _count_instruction_points(codes: list[object], fn) -> int:
    """Count exact bytecode instruction events via sys.monitoring (Python 3.12+)."""
    mon = sys.monitoring
    ev = mon.events.INSTRUCTION
    tool_id = 2
    code_set = set(codes)
    count = 0

    def on_instr(code, offset: int) -> None:
        nonlocal count
        if code in code_set:
            count += 1

    mon.use_tool_id(tool_id, "broxy_interrupt_oracle")
    try:
        mon.register_callback(tool_id, ev, on_instr)
        for c in codes:
            mon.set_local_events(tool_id, c, ev)
        fn()
    finally:
        for c in codes:
            mon.set_local_events(tool_id, c, 0)
        mon.register_callback(tool_id, ev, None)
        mon.free_tool_id(tool_id)
    return count


def _run_with_interrupt_at_instruction(codes: list[object], trigger_index: int, fn) -> bool:
    """Inject KeyboardInterrupt at exact bytecode instruction `trigger_index`."""
    mon = sys.monitoring
    ev = mon.events.INSTRUCTION
    tool_id = 2
    code_set = set(codes)
    seen = 0
    fired = False

    def on_instr(code, offset: int) -> None:
        nonlocal seen, fired
        if code in code_set:
            if not fired and seen == trigger_index:
                fired = True
                for c in codes:
                    mon.set_local_events(tool_id, c, 0)
                raise KeyboardInterrupt(f"injected at instruction {trigger_index}")
            seen += 1

    mon.use_tool_id(tool_id, "broxy_interrupt_oracle")
    try:
        mon.register_callback(tool_id, ev, on_instr)
        for c in codes:
            mon.set_local_events(tool_id, c, ev)
        fn()
    finally:
        for c in codes:
            mon.set_local_events(tool_id, c, 0)
        mon.register_callback(tool_id, ev, None)
        mon.free_tool_id(tool_id)
    return fired


def _run_with_signal_at_instruction(codes: list[object], trigger_index: int, signum: int, fn) -> bool:
    """Deliver a real OS signal at exact bytecode instruction `trigger_index`."""
    mon = sys.monitoring
    ev = mon.events.INSTRUCTION
    tool_id = 2
    code_set = set(codes)
    seen = 0
    fired = False

    def on_instr(code, offset: int) -> None:
        nonlocal seen, fired
        if code in code_set:
            if not fired and seen == trigger_index:
                fired = True
                for c in codes:
                    mon.set_local_events(tool_id, c, 0)
                os.kill(os.getpid(), signum)
                return
            seen += 1

    mon.use_tool_id(tool_id, "broxy_interrupt_oracle")
    try:
        mon.register_callback(tool_id, ev, on_instr)
        for c in codes:
            mon.set_local_events(tool_id, c, ev)
        fn()
    finally:
        for c in codes:
            mon.set_local_events(tool_id, c, 0)
        mon.register_callback(tool_id, ev, None)
        mon.free_tool_id(tool_id)
    return fired


def _count_trace_points(
    target_files: set[str],
    target_funcs: set[str],
    fn,
) -> int:
    count = 0

    def tracer(frame: FrameType, event: str, arg: object):
        nonlocal count
        if (
            frame.f_code.co_filename in target_files
            and frame.f_code.co_name in target_funcs
            and event == "line"
        ):
            count += 1
        return tracer

    sys.settrace(tracer)
    try:
        fn()
    finally:
        sys.settrace(None)
    return count


def _run_with_injected_interrupt(
    target_files: set[str],
    target_funcs: set[str],
    trigger_index: int,
    fn,
) -> bool:
    seen = 0
    fired = False

    def tracer(frame: FrameType, event: str, arg: object):
        nonlocal seen, fired
        if (
            frame.f_code.co_filename in target_files
            and frame.f_code.co_name in target_funcs
            and event == "line"
        ):
            if not fired and seen == trigger_index:
                fired = True
                sys.settrace(None)
                raise KeyboardInterrupt(f"injected at trace point {trigger_index}")
            seen += 1
        return tracer

    sys.settrace(tracer)
    try:
        fn()
    finally:
        sys.settrace(None)
    return fired


def _run_with_signal_at_point(
    target_files: set[str],
    target_funcs: set[str],
    trigger_index: int,
    signum: int,
    fn,
) -> bool:
    seen = 0
    fired = False

    def tracer(frame: FrameType, event: str, arg: object):
        nonlocal seen, fired
        if (
            frame.f_code.co_filename in target_files
            and frame.f_code.co_name in target_funcs
            and event == "line"
        ):
            if not fired and seen == trigger_index:
                fired = True
                sys.settrace(None)
                os.kill(os.getpid(), signum)
                return None
            seen += 1
        return tracer

    sys.settrace(tracer)
    try:
        fn()
    finally:
        sys.settrace(None)
    return fired


class OptOutAndScopePriorityTests(unittest.TestCase):
    """Astra #5: absolute opt-out & scope priority under interruption and OSError."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(dir=_require_tmpdir())
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.cli = _make_fake_cli(self.base / "fake-broxy")
        self.state_a = self.base / "state_a"
        self.state_b = self.base / "state_b"
        self.state_a.mkdir(mode=0o700)
        self.state_b.mkdir(mode=0o700)

    def _new_log_dir(self, name: str) -> Path:
        d = self.base / name
        d.mkdir(mode=0o700, exist_ok=True)
        return d

    def _enabled_env(self, log_dir: Path, **extra: str) -> dict[str, str]:
        return {
            "PATH": "/usr/bin:/bin",
            ENV_FEEDBACK: "1",
            ENV_EFFICIENCY: "1",
            "XDG_STATE_HOME": str(self.state_a),
            "FAKE_LOG_DIR": str(log_dir),
            **extra,
        }

    def test_opt_out_flags_survive_keyboard_interrupt_before_record_call_started(self) -> None:
        """Real call with any opt-out variant + KeyboardInterrupt before accounting never emits."""
        opt_out_cases: list[tuple[str, dict[str, str | None]]] = [
            ("fb_zero", {ENV_FEEDBACK: "0"}),
            ("fb_empty", {ENV_FEEDBACK: ""}),
            ("fb_unset", {ENV_FEEDBACK: None}),
            ("fb_non_one", {ENV_FEEDBACK: "true"}),
            ("eff_zero", {ENV_EFFICIENCY: "0"}),
            ("eff_empty", {ENV_EFFICIENCY: ""}),
            ("eff_unset", {ENV_EFFICIENCY: None}),
            ("eff_non_one", {ENV_EFFICIENCY: "yes"}),
            ("both_zero", {ENV_FEEDBACK: "0", ENV_EFFICIENCY: "0"}),
        ]
        for label, overrides in opt_out_cases:
            for use_ctx in (False, True):
                with self.subTest(case=label, use_ctx=use_ctx):
                    log_dir = self._new_log_dir(f"ki-{label}-{int(use_ctx)}")
                    enabled = self._enabled_env(log_dir)
                    call_env = dict(enabled)
                    for key, val in overrides.items():
                        if val is None:
                            call_env.pop(key, None)
                        else:
                            call_env[key] = val

                    step = BroxyActions(self.cli, env=enabled).step()
                    with patch.object(
                        step._machine, "record_call_started", side_effect=KeyboardInterrupt
                    ):
                        with self.assertRaises(KeyboardInterrupt):
                            if use_ctx:
                                with step:
                                    step.call(["run", "--", "real-work"], env=call_env)
                            else:
                                step.call(["run", "--", "real-work"], env=call_env)
                    receipt = step.close()
                    self.assertIs(receipt.delivery, StepDelivery.SKIPPED_DISABLED)
                    self.assertFalse(receipt.lifecycle_complete)
                    self.assertEqual(receipt.calls, 0)
                    self.assertEqual(_feedback_records(log_dir), [])

    def test_opt_out_flags_survive_popen_oserror_synthetic_and_real_eacces(self) -> None:
        """Both synthetic OSError and real chmod(0o600) PermissionError preserve opt-out."""
        for flag in (ENV_FEEDBACK, ENV_EFFICIENCY):
            with self.subTest(kind="synthetic_oserror", flag=flag):
                log_dir = self._new_log_dir(f"oserr-{flag}")
                enabled = self._enabled_env(log_dir)
                disabled = {**enabled, flag: "0"}
                step = BroxyActions(self.cli, env=enabled).step()
                step.confirm_solved()
                with patch.object(
                    subprocess, "Popen", side_effect=OSError(errno.ENOMEM, "boom")
                ):
                    with self.assertRaises(OSError):
                        step.call(["run", "--", "work"], env=disabled)
                receipt = step.close()
                self.assertIs(receipt.delivery, StepDelivery.SKIPPED_DISABLED)
                self.assertFalse(receipt.lifecycle_complete)
                self.assertIs(receipt.outcome, StepOutcome.UNKNOWN)
                self.assertEqual(_feedback_records(log_dir), [])

            with self.subTest(kind="real_eacces", flag=flag):
                log_dir = self._new_log_dir(f"eacces-{flag}")
                enabled = self._enabled_env(log_dir)
                disabled = {**enabled, flag: "0"}
                ephemeral = _make_fake_cli(self.base / f"noexec-{flag}")
                step = BroxyActions(ephemeral, env=enabled).step()
                ephemeral.chmod(0o600)
                with self.assertRaises(PermissionError):
                    step.call(["run", "--", "work"], env=disabled)
                receipt = step.close()
                self.assertIs(receipt.delivery, StepDelivery.SKIPPED_DISABLED)
                self.assertFalse(receipt.lifecycle_complete)
                self.assertEqual(_feedback_records(log_dir), [])

    def test_scope_mismatch_variants_survive_interrupt_and_oserror(self) -> None:
        """Different XDG_STATE_HOME / HOME scopes never emit after interrupt or OSError."""
        home_a = self.base / "home_a"
        home_b = self.base / "home_b"
        home_a.mkdir(mode=0o700)
        home_b.mkdir(mode=0o700)

        scenarios: list[tuple[str, dict[str, str], dict[str, str]]] = [
            (
                "xdg_changed",
                {"XDG_STATE_HOME": str(self.state_a)},
                {"XDG_STATE_HOME": str(self.state_b)},
            ),
            (
                "xdg_removed_to_home",
                {"XDG_STATE_HOME": str(self.state_a), "HOME": str(home_a)},
                {"HOME": str(home_a)},
            ),
            (
                "home_changed_without_xdg",
                {"HOME": str(home_a)},
                {"HOME": str(home_b)},
            ),
            (
                "xdg_added_from_none",
                {},
                {"XDG_STATE_HOME": str(self.state_b)},
            ),
        ]
        for label, step_scope, call_scope in scenarios:
            for mode in ("interrupt", "oserror"):
                with self.subTest(scope=label, mode=mode):
                    log_dir = self._new_log_dir(f"scope-{label}-{mode}")
                    base = {
                        "PATH": "/usr/bin:/bin",
                        ENV_FEEDBACK: "1",
                        ENV_EFFICIENCY: "1",
                        "FAKE_LOG_DIR": str(log_dir),
                    }
                    step_env = {**base, **step_scope}
                    call_env = {**base, **call_scope}
                    step = BroxyActions(self.cli, env=step_env).step()
                    step.confirm_solved()
                    if mode == "interrupt":
                        with patch.object(
                            step._machine,
                            "record_call_started",
                            side_effect=KeyboardInterrupt,
                        ):
                            with self.assertRaises(KeyboardInterrupt):
                                step.call(["run", "--", "work"], env=call_env)
                    else:
                        with patch.object(
                            subprocess, "Popen", side_effect=OSError(errno.EAGAIN, "busy")
                        ):
                            with self.assertRaises(OSError):
                                step.call(["run", "--", "work"], env=call_env)
                    receipt = step.close()
                    self.assertIs(receipt.delivery, StepDelivery.SKIPPED_SCOPE)
                    self.assertFalse(receipt.lifecycle_complete)
                    self.assertIs(receipt.outcome, StepOutcome.UNKNOWN)
                    self.assertEqual(_feedback_records(log_dir), [])

    def test_opt_out_beats_scope_mismatch_and_dynamic_env_reenable(self) -> None:
        """Opt-out takes priority over scope mismatch and over later os.environ re-enable."""
        log_dir = self._new_log_dir("prio-scope")
        enabled = self._enabled_env(log_dir)
        both_bad = {**enabled, ENV_EFFICIENCY: "0", "XDG_STATE_HOME": str(self.state_b)}
        step = BroxyActions(self.cli, env=enabled).step()
        with patch.object(step._machine, "record_call_started", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                step.call(["run", "--", "work"], env=both_bad)
        receipt = step.close()
        self.assertIs(receipt.delivery, StepDelivery.SKIPPED_DISABLED)
        self.assertEqual(_feedback_records(log_dir), [])

        # Dynamic os.environ: born disabled, flipped to enabled before close -> still disabled.
        log_dir2 = self._new_log_dir("prio-init-dyn")
        dyn_env = self._enabled_env(log_dir2)
        with patch.dict(os.environ, {**dyn_env, ENV_FEEDBACK: "0"}, clear=True):
            dyn_step = BroxyActions(self.cli).step()
            os.environ[ENV_FEEDBACK] = "1"
            dyn_step.call(["run", "--", "work"])
            dyn_step.confirm_solved()
            dyn_receipt = dyn_step.close()
        self.assertIs(dyn_receipt.delivery, StepDelivery.SKIPPED_DISABLED)
        self.assertEqual(_feedback_records(log_dir2), [])

        # Dynamic os.environ: disabled during interrupted call, restored before close -> disabled.
        log_dir3 = self._new_log_dir("prio-mid-dyn")
        dyn_env3 = self._enabled_env(log_dir3)
        with patch.dict(os.environ, dyn_env3, clear=True):
            mid_step = BroxyActions(self.cli).step()
            os.environ[ENV_EFFICIENCY] = "0"
            with patch.object(
                mid_step._machine, "record_call_started", side_effect=KeyboardInterrupt
            ):
                with self.assertRaises(KeyboardInterrupt):
                    mid_step.call(["run", "--", "work"])
            os.environ[ENV_EFFICIENCY] = "1"
            mid_receipt = mid_step.close()
        self.assertIs(mid_receipt.delivery, StepDelivery.SKIPPED_DISABLED)
        self.assertEqual(_feedback_records(log_dir3), [])

    def test_restore_during_interrupted_env_copy_cannot_grant_permission(self) -> None:
        for flag in (ENV_FEEDBACK, ENV_EFFICIENCY):
            with self.subTest(flag=flag):
                root = self._new_log_dir("copy-" + flag)
                enabled = self._enabled_env(root)

                class InterruptingEnv(dict):
                    def items(self):
                        yield flag, self[flag]
                        signal.raise_signal(signal.SIGINT)
                        raise AssertionError("interrupt did not fire")

                mutable = InterruptingEnv({**enabled, flag: "0"})

                def restore(*args):
                    mutable[flag] = "1"
                    raise KeyboardInterrupt

                with BroxyActions(self.cli, env=enabled).step() as step:
                    step.call(["run", "--", "work"])
                    step.confirm_solved()
                    previous = signal.signal(signal.SIGINT, restore)
                    try:
                        with self.assertRaises(KeyboardInterrupt):
                            step.call(["run", "--", "second"], env=mutable)
                    finally:
                        signal.signal(signal.SIGINT, previous)
                self.assertEqual(mutable[flag], "1")
                self.assertEqual(step.close().delivery.value, "skipped_disabled")
                self.assertEqual(_feedback_records(root), [])

    def test_closing_scope_is_durable_before_feedback_env_preparation(self) -> None:
        root = self._new_log_dir("scope-before-prepare")
        prepare = adapter_module.prepare_feedback_env
        old = signal.signal(signal.SIGINT, signal.default_int_handler)
        self.addCleanup(signal.signal, signal.SIGINT, old)

        def interrupt_before_return(env):
            result = prepare(env)
            self.assertEqual(result[0]["XDG_STATE_HOME"], str(self.state_b))
            signal.raise_signal(signal.SIGINT)
            return result

        with patch.dict(os.environ, self._enabled_env(root), clear=True):
            with BroxyActions(self.cli).step() as step:
                step.call(["run", "--", "work"])
                step.confirm_solved()
                with patch.dict(os.environ, {"XDG_STATE_HOME": str(self.state_b)}):
                    with patch.object(adapter_module, "prepare_feedback_env", interrupt_before_return):
                        with self.assertRaises(KeyboardInterrupt):
                            step.close()
        self.assertIs(step.close().delivery, StepDelivery.SKIPPED_SCOPE)
        self.assertEqual(_feedback_records(root), [])

    def test_interrupted_scope_skip_survives_restored_environment(self) -> None:
        root = self._new_log_dir("close-scope")
        with patch.dict(os.environ, self._enabled_env(root), clear=True):
            with BroxyActions(self.cli).step() as step:
                step.call(["run", "--", "work"])
                step.confirm_solved()
                with patch.dict(os.environ, {"XDG_STATE_HOME": str(self.state_b)}):
                    with patch.object(step._machine, "_finalize_skipped", side_effect=KeyboardInterrupt):
                        with self.assertRaises(KeyboardInterrupt):
                            step.close()
        self.assertIs(step.close().delivery, StepDelivery.SKIPPED_SCOPE)
        self.assertEqual(_feedback_records(root), [])

    def test_sigint_before_opt_out_publication_never_revives_prior_success(self) -> None:
        from dataclasses import replace
        from signal import SIGINT, default_int_handler

        old = signal.signal(SIGINT, default_int_handler)
        self.addCleanup(signal.signal, SIGINT, old)
        delivery = StepDelivery
        disabled = delivery.SKIPPED_DISABLED
        for flag in (ENV_FEEDBACK, ENV_EFFICIENCY):
            for point in ("action", "close", "receipt"):
                with self.subTest(flag=flag, point=point):
                    root = self._new_log_dir(f"latch-{flag}-{point}")
                    enabled = self._enabled_env(root)
                    interrupted = False

                    def interrupt_once(state, **kwargs):
                        nonlocal interrupted
                        target = ("closing" if point == "receipt" else "collection_disabled")
                        if not interrupted and kwargs.get(target):
                            interrupted = True
                            signal.raise_signal(SIGINT)
                        return replace(state, **kwargs)

                    with patch.dict(os.environ, enabled, clear=True):
                        with BroxyActions(self.cli).step() as step:
                            step.call(["run", "--", "work"])
                            step.confirm_solved()
                            with patch.object(model_module, "replace", side_effect=interrupt_once):
                                with self.assertRaises(KeyboardInterrupt):
                                    if point == "action":
                                        step.call(["run", "--", "second"], env={**enabled, flag: "0"})
                                    else:
                                        with patch.dict(os.environ, {flag: "0"}):
                                            step.close()
                    self.assertTrue(interrupted)
                    self.assertIs(step.close().delivery, disabled)
                    self.assertEqual(_feedback_records(root), [])

    def test_exhaustive_line_interrupt_oracle_preserves_opt_out_and_scope(self) -> None:
        """Inject KeyboardInterrupt at EVERY line of _run_action & launch model transitions."""
        target_files = {
            os.path.abspath(adapter_module.__file__),
            os.path.abspath(model_module.__file__),
        }
        target_funcs = {
            "_run_action",
            "_launch",
            "_run_state_transition",
            "_preflight_launch",
            "record_collection_disabled",
            "begin_call_launch",
            "record_call_started",
        }
        scenarios = [
            ("fb_zero", {ENV_FEEDBACK: "0"}, StepDelivery.SKIPPED_DISABLED),
            ("eff_zero", {ENV_EFFICIENCY: "0"}, StepDelivery.SKIPPED_DISABLED),
            ("other_scope", {"XDG_STATE_HOME": str(self.state_b)}, StepDelivery.SKIPPED_SCOPE),
        ]
        for label, overrides, expected_skip in scenarios:
            probe_dir = self._new_log_dir(f"trace-probe-{label}")
            enabled = self._enabled_env(probe_dir)
            call_env = {**enabled, **overrides}

            probe_step = BroxyActions(self.cli, env=enabled).step()

            def _probe() -> None:
                probe_step.call(["run", "--", "probe"], env=call_env)

            total_points = _count_trace_points(target_files, target_funcs, _probe)
            probe_step.close()
            self.assertGreater(total_points, 25, f"expected rich trace coverage for {label}")

            for idx in range(total_points):
                run_dir = self._new_log_dir(f"trace-{label}-{idx}")
                run_enabled = self._enabled_env(run_dir)
                run_call_env = {**run_enabled, **overrides}
                step = BroxyActions(self.cli, env=run_enabled).step()

                def _invoke() -> None:
                    step.call(["run", "--", f"pt-{idx}"], env=run_call_env)

                with warnings.catch_warnings(record=True) as caught_warnings:
                    warnings.simplefilter("always", ResourceWarning)
                    with self.assertRaises(KeyboardInterrupt):
                        fired = _run_with_injected_interrupt(
                            target_files, target_funcs, idx, _invoke
                        )
                        self.assertTrue(fired)

                resource_warnings = [
                    w for w in caught_warnings if issubclass(w.category, ResourceWarning)
                ]
                self.assertEqual(
                    resource_warnings,
                    [],
                    f"leaked subprocess/pipe for {label} at trace point {idx}: {resource_warnings}",
                )

                receipt = step.close()
                self.assertEqual(
                    _feedback_records(run_dir),
                    [],
                    f"feedback emitted for {label} at trace point {idx}: {receipt}",
                )
                self.assertIn(
                    receipt.delivery,
                    (StepDelivery.SKIPPED_EMPTY, expected_skip),
                    f"unexpected delivery for {label} at trace point {idx}: {receipt}",
                )
                if _work_records(run_dir):
                    self.assertIs(receipt.delivery, expected_skip)

    def test_exhaustive_opcode_interrupt_oracle_in_launch_critical_section(self) -> None:
        """Inject KeyboardInterrupt at EVERY bytecode instruction of launch critical section."""
        if not hasattr(sys, "monitoring"):
            self.skipTest("sys.monitoring requires Python 3.12+")
        launch_codes = (
            [c for c in _collect_nested_codes(Step._run_action.__code__) if c.co_name == "_launch"]
            + [
                Step._run_state_transition.__code__,
                StepMachine.record_collection_disabled.__code__,
                StepMachine.begin_call_launch.__code__,
                StepMachine.record_call_started.__code__,
            ]
        )
        scenarios = [
            ("fb_zero", {ENV_FEEDBACK: "0"}, StepDelivery.SKIPPED_DISABLED),
            ("eff_zero", {ENV_EFFICIENCY: "0"}, StepDelivery.SKIPPED_DISABLED),
            ("other_scope", {"XDG_STATE_HOME": str(self.state_b)}, StepDelivery.SKIPPED_SCOPE),
        ]
        for label, overrides, expected_skip in scenarios:
            probe_dir = self._new_log_dir(f"op-probe-{label}")
            enabled = self._enabled_env(probe_dir)
            call_env = {**enabled, **overrides}
            probe_step = BroxyActions(self.cli, env=enabled).step()
            total_ops = _count_instruction_points(
                launch_codes, lambda: probe_step.call(["run", "--", "probe"], env=call_env)
            )
            probe_step.close()
            self.assertGreater(total_ops, 80, f"expected rich opcode coverage for {label}")

            real_spawn = adapter_module._spawn_process
            for idx in range(total_ops):
                run_dir = self._new_log_dir(f"op-{label}-{idx}")
                run_enabled = self._enabled_env(run_dir)
                run_call_env = {**run_enabled, **overrides}
                step = BroxyActions(self.cli, env=run_enabled).step()
                spawned_procs: list[subprocess.Popen[object]] = []

                def track_spawn(*args, **kwargs):
                    p = real_spawn(*args, **kwargs)
                    spawned_procs.append(p)
                    return p

                try:
                    with patch.object(adapter_module, "_spawn_process", side_effect=track_spawn):
                        with self.assertRaises(KeyboardInterrupt):
                            fired = _run_with_interrupt_at_instruction(
                                launch_codes,
                                idx,
                                lambda: step.call(["run", "--", f"op-{idx}"], env=run_call_env),
                            )
                            self.assertTrue(fired)
                finally:
                    # If KeyboardInterrupt hit the single STORE_DEREF opcode between
                    # _spawn_process returning and binding `proc`, reap the child cleanly.
                    for p in spawned_procs:
                        with p:
                            adapter_module._kill_process_group(p)

                receipt = step.close()
                self.assertEqual(
                    _feedback_records(run_dir),
                    [],
                    f"feedback emitted for {label} at opcode {idx}: {receipt}",
                )
                self.assertIn(
                    receipt.delivery,
                    (StepDelivery.SKIPPED_EMPTY, expected_skip),
                    f"unexpected delivery for {label} at opcode {idx}: {receipt}",
                )
                if _work_records(run_dir):
                    self.assertIs(receipt.delivery, expected_skip)

    def test_step_machine_sans_io_monotonic_taint_and_launch_accounting(self) -> None:
        """Direct StepMachine tests for monotonic opt-out, scope taint, and unaccounted launches."""
        m1 = StepMachine()
        m1.confirm_solved()
        m1.begin_call_launch(collected=False, scope_consistent=True)
        self.assertTrue(m1.collection_disabled)
        self.assertFalse(m1.lifecycle_complete)
        # Even if a later call succeeds with collected=True, opt-out and incomplete lifecycle hold.
        m1.begin_call_launch(collected=True, scope_consistent=True)
        m1.record_call_started(ActionSpec.start(), collected=True)
        m1.confirm_solved()
        self.assertTrue(m1.collection_disabled)
        self.assertFalse(m1.lifecycle_complete)
        dec1 = m1.plan_close(feedback_enabled=True, scope_consistent=True)
        assert dec1.receipt is not None
        self.assertIs(dec1.receipt.delivery, StepDelivery.SKIPPED_DISABLED)
        self.assertIs(dec1.receipt.outcome, StepOutcome.UNKNOWN)
        self.assertFalse(dec1.receipt.lifecycle_complete)

        m2 = StepMachine()
        m2.begin_call_launch(collected=True, scope_consistent=False)
        self.assertTrue(m2.scope_inconsistent)
        self.assertFalse(m2.lifecycle_complete)
        dec2 = m2.plan_close(feedback_enabled=True, scope_consistent=True)
        assert dec2.receipt is not None
        self.assertIs(dec2.receipt.delivery, StepDelivery.SKIPPED_SCOPE)
        self.assertIs(dec2.receipt.outcome, StepOutcome.UNKNOWN)
        self.assertFalse(dec2.receipt.lifecycle_complete)

        m3 = StepMachine()
        with self.assertRaises(ValueError):
            m3.begin_call_launch(collected="yes", scope_consistent=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            m3.begin_call_launch(collected=True, scope_consistent=1)  # type: ignore[arg-type]
        m3.record_collection_disabled()
        self.assertTrue(m3.collection_disabled)
        # Empty step with zero calls/launches/declarations still skips as SKIPPED_EMPTY.
        dec3 = m3.plan_close(feedback_enabled=True, scope_consistent=True)
        assert dec3.receipt is not None
        self.assertIs(dec3.receipt.delivery, StepDelivery.SKIPPED_EMPTY)


class SyntheticPopenAndPreflightTests(unittest.TestCase):
    """Astra #5/#6: eliminate false first_pass while keeping proven absent-CLI preflight."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(dir=_require_tmpdir())
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.cli = _make_fake_cli(self.base / "fake-broxy")
        self.log_dir = self.base / "records"
        self.log_dir.mkdir(mode=0o700)
        self.state_a = self.base / "state_a"
        self.state_b = self.base / "state_b"
        self.state_a.mkdir(mode=0o700)
        self.state_b.mkdir(mode=0o700)
        self.base_env = {
            "PATH": "/usr/bin:/bin",
            ENV_FEEDBACK: "1",
            ENV_EFFICIENCY: "1",
            "XDG_STATE_HOME": str(self.state_a),
            "FAKE_LOG_DIR": str(self.log_dir),
        }

    def test_synthetic_popen_side_effect_then_cli_filenotfound_never_preserves_first_pass(
        self,
    ) -> None:
        """Popen executes side effect then raises FileNotFoundError(filename=cli) -> UNKNOWN."""
        real_popen = subprocess.Popen

        def run_then_raise_enoent(*args, **kwargs):
            with real_popen(*args, **kwargs) as child:
                child.communicate(timeout=5)
                self.assertEqual(child.returncode, 0)
            raise FileNotFoundError(errno.ENOENT, "synthetic missing cli", str(self.cli))

        for reconfirm in (False, True):
            for method in ("repeat", "call"):
                with self.subTest(reconfirm=reconfirm, method=method):
                    run_dir = self.base / f"syn-{method}-{int(reconfirm)}"
                    run_dir.mkdir(mode=0o700)
                    env = {**self.base_env, "FAKE_LOG_DIR": str(run_dir)}
                    step = BroxyActions(self.cli, env=env).step()
                    step.call(["run", "--", "initial"])
                    step.confirm_solved()

                    with patch.object(subprocess, "Popen", side_effect=run_then_raise_enoent):
                        with self.assertRaises(FileNotFoundError):
                            if method == "repeat":
                                step.repeat(["run", "--", "retry"], reason=Reason.CHILD_FAILURE)
                            else:
                                step.call(["run", "--", "second"])

                    if reconfirm:
                        step.confirm_solved()
                    receipt = step.close()
                    self.assertEqual(len(_work_records(run_dir)), 2)
                    self.assertFalse(receipt.lifecycle_complete)
                    self.assertIs(receipt.outcome, StepOutcome.UNKNOWN)
                    self.assertNotEqual(receipt.outcome, StepOutcome.FIRST_PASS)
                    fb = _feedback_records(run_dir)
                    self.assertEqual(len(fb), 1)
                    self.assertEqual(fb[0]["argv"], ["feedback", "step", "--case", "unknown"])

    def test_synthetic_popen_enoent_with_cwd_filename_and_opt_out_or_scope(self) -> None:
        """FileNotFoundError(filename=cwd) after Popen cannot bypass taint, opt-out, or scope."""
        real_popen = subprocess.Popen
        work_cwd = self.base / "cwd_ok"
        work_cwd.mkdir(mode=0o700)

        def run_then_raise_cwd_enoent(*args, **kwargs):
            with real_popen(*args, **kwargs) as child:
                child.communicate(timeout=5)
            raise FileNotFoundError(errno.ENOENT, "synthetic missing cwd", str(work_cwd))

        for label, extra_env, expected_delivery in (
            ("fb0", {ENV_FEEDBACK: "0"}, StepDelivery.SKIPPED_DISABLED),
            ("eff0", {ENV_EFFICIENCY: "0"}, StepDelivery.SKIPPED_DISABLED),
            ("scope", {"XDG_STATE_HOME": str(self.state_b)}, StepDelivery.SKIPPED_SCOPE),
        ):
            with self.subTest(case=label):
                run_dir = self.base / f"syn-cwd-{label}"
                run_dir.mkdir(mode=0o700)
                env = {**self.base_env, "FAKE_LOG_DIR": str(run_dir)}
                step = BroxyActions(self.cli, env=env, cwd=work_cwd).step()
                step.call(["run", "--", "initial"])
                step.confirm_solved()
                with patch.object(subprocess, "Popen", side_effect=run_then_raise_cwd_enoent):
                    with self.assertRaises(FileNotFoundError):
                        step.call(["run", "--", "second"], env={**env, **extra_env})
                receipt = step.close()
                self.assertEqual(len(_work_records(run_dir)), 2)
                self.assertFalse(receipt.lifecycle_complete)
                self.assertIs(receipt.outcome, StepOutcome.UNKNOWN)
                self.assertIs(receipt.delivery, expected_delivery)
                self.assertEqual(_feedback_records(run_dir), [])

    def test_second_successful_call_after_aborted_launch_never_restores_first_pass(self) -> None:
        """An aborted Call #1 permanently taints lifecycle even if Call #2 succeeds cleanly."""
        step = BroxyActions(self.cli, env=self.base_env).step()
        with patch.object(subprocess, "Popen", side_effect=OSError(errno.EAGAIN, "transient")):
            with self.assertRaises(OSError):
                step.call(["run", "--", "call-1"])

        # Call #2 succeeds: must be labeled UNKNOWN (not start) and cannot yield FIRST_PASS.
        res = step.call(["run", "--", "call-2"])
        self.assertEqual(res.returncode, 0)
        step.confirm_solved()
        receipt = step.close()

        works = _work_records(self.log_dir)
        self.assertEqual(len(works), 1)
        self.assertIsNone(works[0]["action"])
        self.assertFalse(receipt.lifecycle_complete)
        self.assertIs(receipt.outcome, StepOutcome.UNKNOWN)
        self.assertEqual(_feedback_records(self.log_dir)[0]["argv"][3], "unknown")

    def test_proven_preflight_blocks_popen_for_genuinely_absent_cli_or_cwd(self) -> None:
        """Genuinely missing CLI/cwd fails in preflight before Popen can ever run."""
        ephemeral = _make_fake_cli(self.base / "ephemeral-cli")
        step_empty = BroxyActions(ephemeral, env=self.base_env).step()
        ephemeral.unlink()

        def forbid_popen(*args, **kwargs):
            raise AssertionError("Popen must never be called when preflight fails")

        with patch.object(subprocess, "Popen", side_effect=forbid_popen):
            with self.assertRaises(FileNotFoundError):
                step_empty.call(["run", "--", "never"])
        receipt_empty = step_empty.close()
        self.assertEqual(receipt_empty.calls, 0)
        self.assertIsNone(receipt_empty.outcome)
        self.assertIs(receipt_empty.delivery, StepDelivery.SKIPPED_EMPTY)
        self.assertTrue(receipt_empty.lifecycle_complete)

        # Dangling symlink CLI fails in preflight without touching Popen.
        target = _make_fake_cli(self.base / "link-target")
        link_cli = self.base / "link-cli"
        link_cli.symlink_to(target)
        step_link = BroxyActions(link_cli, env=self.base_env).step()
        target.unlink()
        with patch.object(subprocess, "Popen", side_effect=forbid_popen):
            with self.assertRaises(FileNotFoundError):
                step_link.call(["run", "--", "never"])
        self.assertIs(step_link.close().delivery, StepDelivery.SKIPPED_EMPTY)

        # Missing cwd & non-directory cwd in another scope preserve prior owner outcome.
        plain_file = self.base / "not-a-dir"
        plain_file.write_text("x", encoding="utf-8")
        other_scope = {**self.base_env, "XDG_STATE_HOME": str(self.state_b)}
        step_scope = BroxyActions(self.cli, env=self.base_env).step()
        step_scope.confirm_solved()
        with patch.object(subprocess, "Popen", side_effect=forbid_popen):
            with self.assertRaises(FileNotFoundError):
                step_scope.call(["run", "--", "never"], env=other_scope, cwd=self.base / "absent")
            with self.assertRaises(NotADirectoryError):
                step_scope.call(["run", "--", "never"], env=other_scope, cwd=plain_file)
        receipt_scope = step_scope.close()
        self.assertEqual(receipt_scope.calls, 0)
        self.assertIs(receipt_scope.outcome, StepOutcome.FIRST_PASS)
        self.assertIs(receipt_scope.delivery, StepDelivery.CONFIRMED)

        # Opt-out still takes priority even if CLI vanished before preflight.
        opt_out_cli = _make_fake_cli(self.base / "vanish-optout")
        step_opt = BroxyActions(opt_out_cli, env=self.base_env).step()
        step_opt.confirm_solved()
        opt_out_cli.unlink()
        with patch.object(subprocess, "Popen", side_effect=forbid_popen):
            with self.assertRaises(FileNotFoundError):
                step_opt.call(
                    ["run", "--", "never"],
                    env={**self.base_env, ENV_FEEDBACK: "0"},
                )
        receipt_opt = step_opt.close()
        self.assertIs(receipt_opt.delivery, StepDelivery.SKIPPED_DISABLED)

    def test_real_missing_shebang_interpreter_fails_closed(self) -> None:
        """An existing CLI with broken shebang raises ENOENT from execve -> fails closed."""
        bad_shebang = self.base / "bad-shebang"
        with os.fdopen(
            os.open(bad_shebang, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o700),
            "w",
            encoding="utf-8",
        ) as handle:
            handle.write("#!/nonexistent/broxy-test-interp\n")
        step = BroxyActions(bad_shebang, env=self.base_env).step()
        step.confirm_solved()
        with self.assertRaises(FileNotFoundError):
            step.call(["run", "--", "boom"])
        receipt = step.close()
        self.assertFalse(receipt.lifecycle_complete)
        self.assertIs(receipt.outcome, StepOutcome.UNKNOWN)


class SignalReentrancyAndDeadlockTests(unittest.TestCase):
    """Astra #6: eliminate same-thread signal deadlocks and pre-CLOSING re-entrancy gaps."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(dir=_require_tmpdir())
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.cli = _make_fake_cli(self.base / "fake-broxy")
        self.log_dir = self.base / "records"
        self.log_dir.mkdir(mode=0o700)
        self.base_env = {
            "PATH": "/usr/bin:/bin",
            ENV_FEEDBACK: "1",
            ENV_EFFICIENCY: "1",
            "FAKE_LOG_DIR": str(self.log_dir),
        }

    def _with_alarm_watchdog(self, seconds: int = 3):
        prev_alrm = signal.getsignal(signal.SIGALRM)

        def on_alarm(signum: int, frame: FrameType | None) -> None:
            raise _WatchdogTimeout(f"deadlock detected after {seconds}s")

        class _Guard:
            def __enter__(self) -> None:
                signal.signal(signal.SIGALRM, on_alarm)
                signal.alarm(seconds)

            def __exit__(self, *args: object) -> None:
                signal.alarm(0)
                signal.signal(signal.SIGALRM, prev_alrm)

        return _Guard()

    def test_signal_handler_close_while_internal_lock_held_before_closing_no_deadlock(
        self,
    ) -> None:
        """Reproduces original line-579 deadlock: SIGUSR1 calls close() before CLOSING."""
        hooks = [
            ("base_env", lambda s, cb: patch.object(s, "_base_env", side_effect=cb)),
            ("plan_close", lambda s, cb: patch.object(s._machine, "plan_close", side_effect=cb)),
            (
                "complete_close",
                lambda s, cb: patch.object(s._machine, "complete_close", side_effect=cb),
            ),
        ]
        for hook_name, make_patch in hooks:
            with self.subTest(hook=hook_name):
                run_dir = self.base / f"sig-pre-{hook_name}"
                run_dir.mkdir(mode=0o700)
                env = {**self.base_env, "FAKE_LOG_DIR": str(run_dir)}
                step = BroxyActions(self.cli, env=env).step()
                step.call(["run", "--", "work"])
                step.confirm_solved()

                reentrant_errors: list[Exception] = []
                observed_props: list[tuple[StepPhase, bool, int]] = []
                prev_usr1 = signal.getsignal(signal.SIGUSR1)

                def on_usr1(signum: int, frame: FrameType | None) -> None:
                    # Lock-free properties must remain readable without deadlock.
                    observed_props.append((step.phase, step.is_closed, step.calls))
                    try:
                        step.close()
                    except StepStateError as exc:
                        reentrant_errors.append(exc)

                orig = (
                    step._base_env
                    if hook_name == "base_env"
                    else getattr(step._machine, hook_name)
                )
                fired = False

                def wrapped(*args, **kwargs):
                    nonlocal fired
                    if not fired:
                        fired = True
                        os.kill(os.getpid(), signal.SIGUSR1)
                    return orig(*args, **kwargs)

                signal.signal(signal.SIGUSR1, on_usr1)
                try:
                    with self._with_alarm_watchdog(3):
                        with make_patch(step, wrapped):
                            receipt = step.close()
                finally:
                    signal.signal(signal.SIGUSR1, prev_usr1)

                self.assertTrue(fired)
                self.assertEqual(len(reentrant_errors), 1)
                self.assertEqual(len(observed_props), 1)
                self.assertEqual(observed_props[0][2], 1)
                self.assertIs(receipt.delivery, StepDelivery.CONFIRMED)
                self.assertIs(receipt.outcome, StepOutcome.FIRST_PASS)
                self.assertEqual(len(_feedback_records(run_dir)), 1)

    def test_signal_handler_close_during_every_step_mutation_and_spawn_no_deadlock(self) -> None:
        """SIGUSR1 calling step.close() during spawn, confirm, retry, __enter__, ticket claim."""
        prev_usr1 = signal.getsignal(signal.SIGUSR1)

        # 1. Signal during _spawn_process inside _run_action.
        run_dir = self.base / "sig-spawn"
        run_dir.mkdir(mode=0o700)
        env = {**self.base_env, "FAKE_LOG_DIR": str(run_dir)}
        step = BroxyActions(self.cli, env=env).step()
        reentrant_errors: list[Exception] = []

        def on_usr1_close(signum: int, frame: FrameType | None) -> None:
            try:
                step.close()
            except StepStateError as exc:
                reentrant_errors.append(exc)

        real_spawn = adapter_module._spawn_process

        def spawn_with_signal(*args, **kwargs):
            os.kill(os.getpid(), signal.SIGUSR1)
            return real_spawn(*args, **kwargs)

        signal.signal(signal.SIGUSR1, on_usr1_close)
        try:
            with self._with_alarm_watchdog(3):
                with patch.object(adapter_module, "_spawn_process", side_effect=spawn_with_signal):
                    res = step.call(["run", "--", "work"])
                    self.assertEqual(res.returncode, 0)
                step.confirm_solved()
                receipt = step.close()
        finally:
            signal.signal(signal.SIGUSR1, prev_usr1)

        self.assertEqual(len(reentrant_errors), 1)
        self.assertIs(receipt.delivery, StepDelivery.CONFIRMED)
        self.assertIs(receipt.outcome, StepOutcome.FIRST_PASS)
        self.assertEqual(len(_feedback_records(run_dir)), 1)

        # 2. Signal during confirm_solved, retry_attempt, and EmissionTicket.claim_outcome.
        run_dir2 = self.base / "sig-mutators"
        run_dir2.mkdir(mode=0o700)
        env2 = {**self.base_env, "FAKE_LOG_DIR": str(run_dir2)}
        step2 = BroxyActions(self.cli, env=env2).step()
        reentrant_errors2: list[Exception] = []
        ticket_errors: list[Exception] = []

        def on_usr1_step2(signum: int, frame: FrameType | None) -> None:
            try:
                step2.close()
            except StepStateError as exc:
                reentrant_errors2.append(exc)

        orig_confirm = step2._machine.confirm_solved
        orig_begin_retry = step2._machine.begin_retry_attempt
        orig_end_retry = step2._machine.end_retry_attempt

        def confirm_sig() -> None:
            os.kill(os.getpid(), signal.SIGUSR1)
            orig_confirm()

        def begin_retry_sig(*args, **kwargs):
            os.kill(os.getpid(), signal.SIGUSR1)
            return orig_begin_retry(*args, **kwargs)

        def end_retry_sig() -> None:
            os.kill(os.getpid(), signal.SIGUSR1)
            orig_end_retry()

        signal.signal(signal.SIGUSR1, on_usr1_step2)
        try:
            with self._with_alarm_watchdog(3):
                with (
                    patch.object(step2._machine, "confirm_solved", side_effect=confirm_sig),
                    patch.object(
                        step2._machine, "begin_retry_attempt", side_effect=begin_retry_sig
                    ),
                    patch.object(step2._machine, "end_retry_attempt", side_effect=end_retry_sig),
                ):
                    with step2.retry_attempt(reason=Reason.PLANNED):
                        step2.call(["run", "--", "work"])
                    step2.confirm_solved()
                receipt2 = step2.close()
        finally:
            signal.signal(signal.SIGUSR1, prev_usr1)

        self.assertEqual(len(reentrant_errors2), 3)
        self.assertIs(receipt2.delivery, StepDelivery.CONFIRMED)
        self.assertIs(receipt2.outcome, StepOutcome.FIRST_PASS)

        # 3. Direct EmissionTicket re-entrancy via signal handler never deadlocks.
        m = StepMachine()
        m.confirm_solved()
        ticket = m.plan_close(feedback_enabled=True, scope_consistent=True).ticket
        assert ticket is not None

        def on_usr1_ticket(signum: int, frame: FrameType | None) -> None:
            _ = (ticket.is_claimed, ticket.is_settled)
            try:
                ticket.claim_outcome()
            except StepStateError as exc:
                ticket_errors.append(exc)

        signal.signal(signal.SIGUSR1, on_usr1_ticket)
        try:
            with self._with_alarm_watchdog(3):
                with ticket._rlock:
                    os.kill(os.getpid(), signal.SIGUSR1)
                self.assertEqual(ticket.claim_outcome(), StepOutcome.FIRST_PASS)
        finally:
            signal.signal(signal.SIGUSR1, prev_usr1)
        self.assertEqual(len(ticket_errors), 1)

    @unittest.skipUnless(hasattr(sys, "monitoring"), "needs Python 3.12 instruction events")
    def test_interruption_at_every_close_opcode_releases_both_locks(self) -> None:
        codes = _collect_nested_codes(Step.close.__code__) + [Step._run_state_transition.__code__]

        def fresh():
            step = BroxyActions(self.cli, env=self.base_env).step()
            step.confirm_solved()
            return step

        probe = fresh()
        with patch.object(probe, "_emit_step_once", return_value=FeedbackClassification.confirmed()):
            points = _count_instruction_points(codes, probe.close)
        self.assertGreater(points, 100)
        for index in range(points):
            step = fresh()
            with self.subTest(index=index), patch.object(
                step, "_emit_step_once", return_value=FeedbackClassification.confirmed()
            ) as emit:
                with self.assertRaises(KeyboardInterrupt):
                    _run_with_interrupt_at_instruction(codes, index, step.close)
                self.assertFalse(step._close_lock._is_owned())
                self.assertFalse(step._state_rlock._is_owned())
                self.assertFalse(step._active_closers)
                self.assertIsNot(step.phase, StepPhase.CLOSING)
                self.assertIs(step.close(), step.receipt)
                self.assertLessEqual(emit.call_count, 1)

    def test_exhaustive_opcode_signal_reentrancy_oracle_on_close(self) -> None:
        """Fire real SIGUSR1 -> step.close() at EVERY bytecode instruction of Step.close()."""
        close_codes = (
            _collect_nested_codes(Step.close.__code__)
            + _collect_nested_codes(Step._run_state_transition.__code__)
        )

        probe_dir = self.base / "sig-close-probe"
        probe_dir.mkdir(mode=0o700)
        probe_env = {**self.base_env, "FAKE_LOG_DIR": str(probe_dir)}

        probe_step = BroxyActions(self.cli, env=probe_env).step()
        probe_step.call(["run", "--", "work"])
        probe_step.confirm_solved()

        if hasattr(sys, "monitoring"):
            total_points = _count_instruction_points(close_codes, probe_step.close)
            self.assertGreater(total_points, 120)
        else:
            target_files = {os.path.abspath(adapter_module.__file__)}
            target_funcs = {"close", "_begin", "_finish", "_run_state_transition"}
            total_points = _count_trace_points(target_files, target_funcs, probe_step.close)
            self.assertGreater(total_points, 25)

        prev_usr1 = signal.getsignal(signal.SIGUSR1)
        rejected_count = 0
        try:
            for idx in range(total_points):
                run_dir = self.base / f"sig-close-op-{idx}"
                run_dir.mkdir(mode=0o700)
                env = {**self.base_env, "FAKE_LOG_DIR": str(run_dir)}
                step = BroxyActions(self.cli, env=env).step()
                step.call(["run", "--", "work"])
                step.confirm_solved()

                sig_errors: list[Exception] = []
                sig_receipts: list[StepReceipt] = []

                def on_usr1(signum: int, frame: FrameType | None) -> None:
                    try:
                        sig_receipts.append(step.close())
                    except StepStateError as exc:
                        sig_errors.append(exc)

                signal.signal(signal.SIGUSR1, on_usr1)
                with self._with_alarm_watchdog(3):
                    if hasattr(sys, "monitoring"):
                        fired = _run_with_signal_at_instruction(
                            close_codes, idx, signal.SIGUSR1, step.close
                        )
                    else:
                        fired = _run_with_signal_at_point(
                            {os.path.abspath(adapter_module.__file__)},
                            {"close", "_begin", "_finish", "_cleanup", "_run_state_transition"},
                            idx,
                            signal.SIGUSR1,
                            step.close,
                        )
                self.assertTrue(fired, f"signal did not fire at point {idx}")
                if sig_errors:
                    rejected_count += 1
                final_receipt = step.close()
                self.assertIs(final_receipt.delivery, StepDelivery.CONFIRMED)
                self.assertIs(final_receipt.outcome, StepOutcome.FIRST_PASS)
                if sig_receipts:
                    self.assertIs(sig_receipts[0], final_receipt)
                self.assertEqual(
                    len(_feedback_records(run_dir)),
                    1,
                    f"duplicate emission at close point {idx}",
                )
        finally:
            signal.signal(signal.SIGUSR1, prev_usr1)

        # Majority of close() instructions are inside the active close window and reject re-entry.
        self.assertGreater(rejected_count, total_points // 2)

    def test_exhaustive_line_signal_reentrancy_oracle_on_run_action(self) -> None:
        """Fire real SIGUSR1 -> step.close() at EVERY line of Step._run_action() & _launch()."""
        target_files = {os.path.abspath(adapter_module.__file__)}
        target_funcs = {"_run_action", "_launch", "_run_state_transition"}

        probe_dir = self.base / "sig-act-probe"
        probe_dir.mkdir(mode=0o700)
        probe_env = {**self.base_env, "FAKE_LOG_DIR": str(probe_dir)}

        probe_step = BroxyActions(self.cli, env=probe_env).step()

        total_lines = _count_trace_points(
            target_files,
            target_funcs,
            lambda: probe_step.call(["run", "--", "work"]),
        )
        probe_step.close()
        self.assertGreater(total_lines, 20)

        prev_usr1 = signal.getsignal(signal.SIGUSR1)
        rejected_in_critical = 0
        try:
            for idx in range(total_lines):
                run_dir = self.base / f"sig-act-line-{idx}"
                run_dir.mkdir(mode=0o700)
                env = {**self.base_env, "FAKE_LOG_DIR": str(run_dir)}
                step = BroxyActions(self.cli, env=env).step()

                sig_errors: list[Exception] = []

                def on_usr1(signum: int, frame: FrameType | None) -> None:
                    try:
                        step.close()
                    except StepStateError as exc:
                        sig_errors.append(exc)

                signal.signal(signal.SIGUSR1, on_usr1)
                with self._with_alarm_watchdog(3):
                    try:
                        _run_with_signal_at_point(
                            target_files,
                            target_funcs,
                            idx,
                            signal.SIGUSR1,
                            lambda: step.call(["run", "--", "work"]),
                        )
                    except StepClosedError:
                        # Valid when signal arrived before the launch critical section and closed step.
                        pass

                if sig_errors:
                    rejected_in_critical += 1
                receipt = step.close()
                self.assertTrue(step.is_closed)
                self.assertLessEqual(len(_feedback_records(run_dir)), 1)
                if _work_records(run_dir):
                    self.assertEqual(receipt.calls, 1)
                    self.assertEqual(len(_feedback_records(run_dir)), 1)
                else:
                    self.assertEqual(receipt.calls, 0)
                    self.assertIs(receipt.delivery, StepDelivery.SKIPPED_EMPTY)
        finally:
            signal.signal(signal.SIGUSR1, prev_usr1)

        self.assertGreater(rejected_in_critical, 0)

    def test_cross_thread_close_plus_same_thread_signal_never_abba_deadlocks(self) -> None:
        """Main holds state lock in _spawn_process, worker calls close(), SIGUSR1 calls close()."""
        run_dir = self.base / "sig-abba"
        run_dir.mkdir(mode=0o700)
        env = {**self.base_env, "FAKE_LOG_DIR": str(run_dir)}
        step = BroxyActions(self.cli, env=env).step()

        in_spawn = threading.Event()
        worker_started = threading.Event()
        reentrant_errors: list[Exception] = []
        worker_receipts: list[StepReceipt] = []
        worker_errors: list[BaseException] = []

        def on_usr1(signum: int, frame: FrameType | None) -> None:
            try:
                step.close()
            except StepStateError as exc:
                reentrant_errors.append(exc)

        real_spawn = adapter_module._spawn_process

        def blocking_spawn(*args, **kwargs):
            in_spawn.set()
            self.assertTrue(worker_started.wait(timeout=3.0))
            # Give worker thread a moment to block waiting on _state_rlock.
            time.sleep(0.04)
            os.kill(os.getpid(), signal.SIGUSR1)
            return real_spawn(*args, **kwargs)

        def worker_close() -> None:
            self.assertTrue(in_spawn.wait(timeout=3.0))
            worker_started.set()
            try:
                worker_receipts.append(step.close())
            except BaseException as exc:  # pragma: no cover - asserted empty
                worker_errors.append(exc)

        prev_usr1 = signal.getsignal(signal.SIGUSR1)
        signal.signal(signal.SIGUSR1, on_usr1)
        t_worker = threading.Thread(target=worker_close)
        try:
            with self._with_alarm_watchdog(4):
                t_worker.start()
                with patch.object(adapter_module, "_spawn_process", side_effect=blocking_spawn):
                    res = step.call(["run", "--", "work"])
                    self.assertEqual(res.returncode, 0)
                t_worker.join(timeout=3.0)
                self.assertFalse(t_worker.is_alive())
        finally:
            signal.signal(signal.SIGUSR1, prev_usr1)

        self.assertEqual(worker_errors, [])
        self.assertEqual(len(reentrant_errors), 1)
        self.assertEqual(len(worker_receipts), 1)
        self.assertIs(step.close(), worker_receipts[0])
        self.assertEqual(worker_receipts[0].calls, 1)
        self.assertIs(worker_receipts[0].delivery, StepDelivery.CONFIRMED)
        self.assertEqual(len(_feedback_records(run_dir)), 1)

    def test_nested_waiter_rejected_before_acquiring_any_state_lock(self) -> None:
        # A nested close from a waiting signal handler must not wait for the
        # emitter, which may itself be blocked trying to wake this waiter.
        step = BroxyActions(self.cli, env=self.base_env).step()
        step.confirm_solved()
        tid = threading.get_ident()
        step._active_closers.add(tid)
        try:
            with patch.object(step, "_run_state_transition", side_effect=AssertionError):
                with self.assertRaises(StepStateError):
                    step.close()
        finally:
            step._active_closers.discard(tid)
        self.assertTrue(step.close().is_confirmed)

    def test_waiter_thread_signal_reentry_fails_fast_and_unblocks_cleanly(self) -> None:
        """Main thread waits on worker's in-flight close(); SIGUSR1 on main raises StepStateError."""
        run_dir = self.base / "sig-waiter"
        run_dir.mkdir(mode=0o700)
        env = {**self.base_env, "FAKE_LOG_DIR": str(run_dir)}
        step = BroxyActions(self.cli, env=env).step()
        step.call(["run", "--", "work"])
        step.confirm_solved()

        in_emit = threading.Event()
        release_emit = threading.Event()
        orig_emit = step._emit_step_once
        worker_receipts: list[StepReceipt] = []
        reentrant_errors: list[Exception] = []

        def slow_emit(outcome: StepOutcome, fb_env: dict[str, str]) -> FeedbackClassification:
            in_emit.set()
            self.assertTrue(release_emit.wait(timeout=3.0))
            return orig_emit(outcome, fb_env)

        def on_usr1(signum: int, frame: FrameType | None) -> None:
            try:
                step.close()
            except StepStateError as exc:
                reentrant_errors.append(exc)
            release_emit.set()

        def worker() -> None:
            worker_receipts.append(step.close())

        def trigger_signal_for_waiter() -> None:
            self.assertTrue(in_emit.wait(timeout=3.0))
            time.sleep(0.04)
            os.kill(os.getpid(), signal.SIGUSR1)

        prev_usr1 = signal.getsignal(signal.SIGUSR1)
        signal.signal(signal.SIGUSR1, on_usr1)
        try:
            with self._with_alarm_watchdog(4):
                with patch.object(step, "_emit_step_once", side_effect=slow_emit):
                    t_worker = threading.Thread(target=worker)
                    t_sig = threading.Thread(target=trigger_signal_for_waiter)
                    t_worker.start()
                    self.assertTrue(in_emit.wait(timeout=3.0))
                    t_sig.start()
                    main_receipt = step.close()
                    t_sig.join(timeout=3.0)
                    t_worker.join(timeout=3.0)
                    self.assertFalse(t_worker.is_alive())
                    self.assertFalse(t_sig.is_alive())
        finally:
            signal.signal(signal.SIGUSR1, prev_usr1)

        self.assertEqual(len(reentrant_errors), 1)
        self.assertEqual(len(worker_receipts), 1)
        self.assertIs(main_receipt, worker_receipts[0])
        self.assertIs(main_receipt.delivery, StepDelivery.CONFIRMED)
        self.assertEqual(len(_feedback_records(run_dir)), 1)

    def test_interrupt_at_every_line_of_close_never_strands_concurrent_waiters(self) -> None:
        """KeyboardInterrupt at any line of closer's close() never strands waiters or duplicates."""
        target_files = {os.path.abspath(adapter_module.__file__)}
        target_funcs = {"close", "_begin", "_finish", "_run_state_transition"}

        probe_dir = self.base / "ki-close-probe"
        probe_dir.mkdir(mode=0o700)
        probe_env = {**self.base_env, "FAKE_LOG_DIR": str(probe_dir)}

        probe_step = BroxyActions(self.cli, env=probe_env).step()
        probe_step.call(["run", "--", "work"])
        probe_step.confirm_solved()

        total_lines = _count_trace_points(target_files, target_funcs, probe_step.close)
        self.assertGreater(total_lines, 20)

        for idx in range(total_lines):
            run_dir = self.base / f"ki-close-line-{idx}"
            run_dir.mkdir(mode=0o700)
            env = {**self.base_env, "FAKE_LOG_DIR": str(run_dir)}
            step = BroxyActions(self.cli, env=env).step()
            step.call(["run", "--", "work"])
            step.confirm_solved()

            waiter_receipts: list[StepReceipt] = []
            waiter_errors: list[BaseException] = []
            res_lock = threading.Lock()
            start_waiters = threading.Event()

            def waiter() -> None:
                start_waiters.wait(timeout=3.0)
                try:
                    r = step.close()
                    with res_lock:
                        waiter_receipts.append(r)
                except BaseException as exc:  # pragma: no cover - asserted empty
                    with res_lock:
                        waiter_errors.append(exc)

            threads = [threading.Thread(target=waiter) for _ in range(3)]
            for t in threads:
                t.start()

            try:
                _run_with_injected_interrupt(
                    target_files, target_funcs, idx, step.close
                )
            except KeyboardInterrupt:
                pass
            finally:
                start_waiters.set()

            for t in threads:
                t.join(timeout=3.0)
                self.assertFalse(t.is_alive(), f"waiter stranded at close line {idx}")

            self.assertEqual(waiter_errors, [], f"waiter error at close line {idx}")
            self.assertEqual(len(waiter_receipts), 3)
            final = step.close()
            for r in waiter_receipts:
                self.assertIs(r, final)
            self.assertLessEqual(len(_feedback_records(run_dir)), 1)

    def test_propagating_signal_reentry_error_leaves_zero_leaked_locks(self) -> None:
        """If SIGUSR1 handler lets StepStateError propagate, step recovers cleanly without lock leak."""
        prev_usr1 = signal.getsignal(signal.SIGUSR1)

        # Case 1: Propagate StepStateError during _base_env() inside close() (before CLOSING).
        run_dir1 = self.base / "sig-prop-preclose"
        run_dir1.mkdir(mode=0o700)
        env1 = {**self.base_env, "FAKE_LOG_DIR": str(run_dir1)}
        step1 = BroxyActions(self.cli, env=env1).step()
        step1.call(["run", "--", "work"])
        step1.confirm_solved()

        def on_usr1_propagate(signum: int, frame: FrameType | None) -> None:
            step1.close()  # Deliberately uncaught StepStateError!

        orig_base_env = step1._base_env
        fired = False

        def trigger_base_env(*args, **kwargs):
            nonlocal fired
            if not fired:
                fired = True
                os.kill(os.getpid(), signal.SIGUSR1)
            return orig_base_env(*args, **kwargs)

        signal.signal(signal.SIGUSR1, on_usr1_propagate)
        try:
            with self._with_alarm_watchdog(3):
                with patch.object(step1, "_base_env", side_effect=trigger_base_env):
                    with self.assertRaises(StepStateError):
                        step1.close()
                # Step must still be cleanly OPEN and closeable on retry.
                self.assertEqual(step1.phase, StepPhase.OPEN)
                receipt1 = step1.close()
        finally:
            signal.signal(signal.SIGUSR1, prev_usr1)

        self.assertIs(receipt1.delivery, StepDelivery.CONFIRMED)
        self.assertIs(receipt1.outcome, StepOutcome.FIRST_PASS)
        self.assertEqual(len(_feedback_records(run_dir1)), 1)

        # Case 2: Re-entrant step.call() and step.confirm_solved() from signal inside close().
        run_dir2 = self.base / "sig-mut-in-close"
        run_dir2.mkdir(mode=0o700)
        env2 = {**self.base_env, "FAKE_LOG_DIR": str(run_dir2)}
        step2 = BroxyActions(self.cli, env=env2).step()
        step2.call(["run", "--", "work"])
        step2.confirm_solved()
        caught_mut: list[Exception] = []

        def on_usr1_mutate(signum: int, frame: FrameType | None) -> None:
            for fn in (
                lambda: step2.call(["run", "--", "bad"]),
                step2.confirm_solved,
                step2.abandon,
            ):
                try:
                    fn()
                except StepStateError as exc:
                    caught_mut.append(exc)

        orig_plan = step2._machine.plan_close
        orig_emit = step2._emit_step_once

        def plan_with_sig(*args, **kwargs):
            os.kill(os.getpid(), signal.SIGUSR1)
            return orig_plan(*args, **kwargs)

        def emit_with_sig(outcome: StepOutcome, fb_env: dict[str, str]) -> FeedbackClassification:
            os.kill(os.getpid(), signal.SIGUSR1)
            return orig_emit(outcome, fb_env)

        signal.signal(signal.SIGUSR1, on_usr1_mutate)
        try:
            with self._with_alarm_watchdog(3):
                with (
                    patch.object(step2._machine, "plan_close", side_effect=plan_with_sig),
                    patch.object(step2, "_emit_step_once", side_effect=emit_with_sig),
                ):
                    receipt2 = step2.close()
        finally:
            signal.signal(signal.SIGUSR1, prev_usr1)

        # 3 mutations rejected pre-CLOSING (StepStateError) + 3 rejected during CLOSING (StepClosedError).
        self.assertEqual(len(caught_mut), 6)
        self.assertTrue(all(isinstance(e, StepStateError) for e in caught_mut[:3]))
        self.assertTrue(all(isinstance(e, StepClosedError) for e in caught_mut[3:]))
        self.assertIs(receipt2.delivery, StepDelivery.CONFIRMED)
        self.assertEqual(len(_feedback_records(run_dir2)), 1)


if __name__ == "__main__":
    unittest.main()
