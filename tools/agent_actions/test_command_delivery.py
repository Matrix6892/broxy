"""The installed CLI may return 2 for a refusal or for the program's own exit."""

import os
from pathlib import Path
import tempfile
import unittest

if __package__:
    from .adapter import BroxyGroup, _classify_completed_delivery
    from .test_accounting import BroxyActions, CallDeliveryOutcome, _RecordingObserver
else:
    from test_accounting import BroxyActions, CallDeliveryOutcome, _RecordingObserver
    from agent_actions.adapter import BroxyGroup, _classify_completed_delivery


class CommandDeliveryTests(unittest.TestCase):
    def test_capture_refusal_requires_one_diagnostic_and_trusted_stderr(self):
        msg = ("broxy: capture refused (child status 0, stage=capture, "
               "reason=capture_error, safe_summary=none): capture error")
        for group, out, err, expected in (
            (BroxyGroup.PAIRS, "", msg, CallDeliveryOutcome.FAILED),
            (BroxyGroup.PAIRS, "prefix", msg, CallDeliveryOutcome.PARTIAL),
            (BroxyGroup.PAIRS, "", msg.replace("reason=", "\nreason="), CallDeliveryOutcome.COMPLETE),
            (BroxyGroup.RAW, "", msg, CallDeliveryOutcome.UNKNOWN),
        ):
            with self.subTest(group=group, expected=expected):
                self.assertEqual(_classify_completed_delivery(
                    2, out, err, group=group, capture_output=True, text=True,
                ), expected)

    def test_program_exit_and_output_refusal_are_independent(self):
        cli = os.environ.get("BROXY_PILOT_TEST_CLI")
        if not cli:
            self.skipTest("set BROXY_PILOT_TEST_CLI to an absolute path to the candidate CLI")
        with tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"]) as tmp:
            root = Path(tmp)
            env = dict(PATH="/usr/bin:/bin", HOME=tmp, XDG_STATE_HOME=tmp, TMPDIR=tmp,
                       BROXY_SESSION_MODE="manual", BROXY_AGENT="1",
                       BROXY_FEEDBACK="1", BROXY_EFFICIENCY="1")
            controller = BroxyActions(cli, cwd=root, env=env, timeout=10)
            for index, (data, code, expected) in enumerate((
                (b"child diagnostic", 2, CallDeliveryOutcome.COMPLETE),
                (b'{"token":"Cobalt","n":NaN}', 0, CallDeliveryOutcome.FAILED),
                (b"\xff", 0, CallDeliveryOutcome.FAILED),
                (b"\xff", 7, CallDeliveryOutcome.FAILED),
            ), 1):
                with self.subTest(index=index):
                    (root / "sample").write_bytes(data)
                    observer = _RecordingObserver()
                    with controller.step(observer=observer) as step:
                        result = step.call([
                            "run", "--exec", "--", "sh", "-c",
                            f"printf x >> counter; cat sample; exit {code}",
                        ])
                        step.mark_unresolved()
                    self.assertEqual((root / "counter").read_bytes(), b"x" * index)
                    self.assertEqual(result.returncode, 2)
                    self.assertFalse(step.observer_failed)
                    if expected is CallDeliveryOutcome.FAILED:
                        self.assertEqual(result.stdout, b"")
                        self.assertIn(f"child status {code}".encode(), result.stderr)
                        self.assertNotIn(b"Cobalt", result.stderr)
                    else:
                        self.assertIn(data, result.stdout)
                    deliveries = [ev[3] for ev in observer.events if ev[0] == "after"]
                    self.assertEqual(deliveries, [expected])
