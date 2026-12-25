"""The verifier must be safe even when a CLI returns malformed counters."""

import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from agent_controllers import verify


class ReportBoundaryTests(unittest.TestCase):
    def test_untrusted_counters_are_never_serialized(self):
        marker = "PRIVATE_FIXTURE"
        for value in (marker, {"nested": marker}, [marker], None, -1, True, 1.0, 2**64):
            with self.subTest(kind=type(value)):
                rec = verify.CheckRecorder()
                rec.expect("exit", True)
                report = verify._scenario_result(rec, {"report_pairs_7d": value})
                self.assertFalse(report["ok"])
                self.assertEqual(report["totals"], {})
                self.assertNotIn(marker, json.dumps(report))

    def test_nested_counts_require_numbers_even_when_windows_agree(self):
        rec = verify.CheckRecorder()
        expected = {"steps": {"recovered": 1}, "extra": [0]}
        self.assertTrue(rec.expect_eq("counts", {"extra": [0], "steps": {"recovered": 1}}, expected))
        for bad in ({"steps": {"recovered": True}, "extra": [0]},
                    {"steps": {"recovered": 1}, "extra": [False]}):
            self.assertFalse(rec.expect_eq("counts", bad, expected))
            self.assertFalse(verify.windows_equal({
                "last_7_days": {"counts": expected},
                "last_30_days": {"counts": bad},
            }))
        self.assertEqual(verify.get_calls({"scan": {"calls": True}}, "scan"), -1)

    def test_only_boolean_values_can_describe_window_equality(self):
        rec = verify.CheckRecorder()
        rec.expect("exit", True)
        values = {"calls_7d": 0, "steps_30d": 2**64 - 1, "windows_equal": False}
        self.assertEqual(verify._scenario_result(rec, values)["totals"], values)
        self.assertFalse(verify._scenario_result(rec, {"windows_equal": 1})["ok"])
        self.assertFalse(rec.expect_eq("empty_count", False, 0))
