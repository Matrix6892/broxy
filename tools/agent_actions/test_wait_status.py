"""An exact reply is insufficient without an observed child status."""

import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

if __package__:
    from . import BroxyActions, FeedbackLossReason, StepDelivery, adapter, observed
else:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from agent_actions import BroxyActions, FeedbackLossReason, StepDelivery, adapter, observed


class FeedbackStatusTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.cli = self.root / "cli"
        self.env = {
            "BROXY_FEEDBACK": "1", "BROXY_EFFICIENCY": "1",
            "HOME": tmp.name, "PATH": "/usr/bin:/bin",
        }

    def submit(self, command, timeout=3):
        self.cli.write_text(
            "#!/bin/sh\necho attempt >> attempts\nprintf 'recorded locally\\n'\n"
            + command + "\n", encoding="ascii",
        )
        self.cli.chmod(0o700)
        attempts = self.root / "attempts"
        attempts.unlink(missing_ok=True)
        step = BroxyActions(
            self.cli, env=self.env, cwd=self.root, feedback_timeout=timeout,
        ).step()
        step.confirm_solved()
        result = step.close()
        self.assertIs(step.close(), result)
        self.assertEqual(attempts.read_bytes(), b"attempt\n")
        return result

    def assert_unknown_status(self, result):
        self.assertIs(result.delivery, StepDelivery.LOST)
        self.assertIsNone(result.feedback_returncode)
        self.assertTrue(result.may_be_recorded)

    def test_discarded_child_status_cannot_confirm_any_exit(self):
        old = signal.signal(signal.SIGCHLD, signal.SIG_IGN)
        try:
            for command in ("exit 7", "kill -TERM $$", "exit 0"):
                with self.subTest(command=command):
                    self.assert_unknown_status(self.submit(command))
        finally:
            signal.signal(signal.SIGCHLD, old)

    def test_other_waiter_consumed_exit(self):
        spawn = subprocess.Popen

        def consumed(*args, **kwargs):
            child = spawn(*args, **kwargs)
            pid, status = os.waitpid(child.pid, 0)
            self.assertEqual(pid, child.pid)
            self.assertEqual(os.waitstatus_to_exitcode(status), 7)
            return child

        with patch.object(subprocess, "Popen", side_effect=consumed):
            self.assert_unknown_status(self.submit("exit 7"))

    def test_status_observed_past_deadline_is_lost(self):
        waitpid = os.waitpid
        now = time.monotonic()

        def delayed_status(pid, flags):
            nonlocal now
            result = waitpid(pid, flags)
            if result[0] == pid:
                now += 10
            return result

        with patch.object(time, "monotonic", side_effect=lambda: now), patch.object(
            os, "waitpid", side_effect=delayed_status
        ):
            late = self.submit("exit 0")
        self.assertIs(late.loss_reason, FeedbackLossReason.TIMEOUT)
        self.assert_unknown_status(late)

    def test_interrupt_during_owner_timeout_cleanup_cannot_defer_stop(self):
        self.cli.write_text("#!/bin/sh\nsleep .17\necho late > marker\n", encoding="ascii")
        self.cli.chmod(0o700)
        stop = adapter._kill_process_group

        def interrupted(*args):
            raise InterruptedError

        for handler, error in ((signal.default_int_handler, KeyboardInterrupt),
                               (interrupted, InterruptedError)):
            with self.subTest(error=error.__name__):
                marker = self.root / "marker"
                marker.unlink(missing_ok=True)
                step = BroxyActions(self.cli, env=self.env, cwd=self.root).step()
                children = []

                def interrupt_once(proc):
                    children.append(proc)
                    if len(children) == 1:
                        signal.raise_signal(signal.SIGINT)
                    stop(proc)

                old = signal.signal(signal.SIGINT, handler)
                try:
                    with patch.object(adapter, "_kill_process_group", side_effect=interrupt_once):
                        with self.assertRaises(error):
                            step.call(["run", "--", "work"], timeout=0.045)
                    self.assertFalse(marker.exists())
                    self.assertEqual(children[0].returncode, -signal.SIGKILL)
                    self.assertEqual(step.calls, 1)
                finally:
                    signal.signal(signal.SIGINT, old)
                    for child in children:
                        if child.poll() is None:
                            stop(child)
                            child.wait(timeout=1)

    def test_signal_during_timeout_cleanup_cannot_leave_a_delayed_write(self):
        self.cli.write_text("#!/bin/sh\nsleep 1.5\necho late > marker\n", encoding="ascii")
        self.cli.chmod(0o700)
        step = BroxyActions(
            self.cli, env=self.env, cwd=self.root, feedback_timeout=0.08,
        ).step()
        step.confirm_solved()
        stop = observed.kill_process_group
        attempts = []
        children = []

        def interrupt_once(proc):
            children.append(proc)
            if not attempts:
                attempts.append(proc.pid)
                signal.raise_signal(signal.SIGINT)
            stop(proc)

        old = signal.signal(signal.SIGINT, signal.default_int_handler)
        try:
            with patch.object(observed, "kill_process_group", side_effect=interrupt_once):
                with self.assertRaises(KeyboardInterrupt):
                    step.close()
            self.assertEqual(children[0].returncode, -signal.SIGKILL)
        finally:
            signal.signal(signal.SIGINT, old)
            for child in children:
                if child.poll() is None:
                    stop(child)
                    child.wait(timeout=1)
        self.assertFalse((self.root / "marker").exists())
        self.assert_unknown_status(step.close())

    def test_interrupt_after_acquiring_process_stops_the_child(self):
        spawn = subprocess.Popen
        children = []
        trigger = False

        def capture(*args, **kwargs):
            child = spawn(*args, **kwargs)
            children.append(child)
            return child

        def trace(frame, event, arg):
            nonlocal trigger
            if (event == "line" and children and not trigger
                    and frame.f_code.co_name in ("_run_process", "run_observed")
                    and frame.f_locals.get("proc") is children[0]):
                trigger = True
                raise KeyboardInterrupt
            return trace

        self.cli.write_text("#!/bin/sh\nexec sleep 3\n", encoding="ascii")
        self.cli.chmod(0o700)
        step = BroxyActions(self.cli, env=self.env, cwd=self.root).step()
        step.confirm_solved()
        previous = sys.gettrace()
        try:
            with patch.object(subprocess, "Popen", side_effect=capture):
                with self.assertRaises(KeyboardInterrupt):
                    sys.settrace(trace)
                    try:
                        step.close()
                    finally:
                        sys.settrace(previous)
            self.assertTrue(trigger)
            self.assertEqual(children[0].returncode, -signal.SIGKILL)
            self.assert_unknown_status(step.close())
        finally:
            for proc in children:
                with proc:
                    if proc.poll() is None:
                        proc.kill()

    def test_observed_exit_required_after_complete_output(self):
        self.assertIs(self.submit("exit 0").delivery, StepDelivery.CONFIRMED)
        self.assertEqual(self.submit("exit 7").feedback_returncode, 7)
        self.assertEqual(self.submit("kill -TERM $$").feedback_returncode, -signal.SIGTERM)
        late = self.submit("exec >&- 2>&-; sleep 2", timeout=0.15)
        self.assertIs(late.loss_reason, FeedbackLossReason.TIMEOUT)

    def test_large_contradictory_output_is_drained_and_not_stored(self):
        extra = self.submit("head -c 200000 /dev/zero >&2")
        self.assertIs(extra.delivery, StepDelivery.LOST)
        self.assertEqual(extra.feedback_returncode, 0)
        self.assertNotIn("\x00", repr(extra))
