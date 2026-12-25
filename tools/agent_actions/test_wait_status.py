"""An exact reply is insufficient without an observed child status."""

import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

if __package__:
    from . import BroxyActions, FeedbackLossReason, StepDelivery
else:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from agent_actions import BroxyActions, FeedbackLossReason, StepDelivery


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

