"""Independent synthetic checks for conflicting measurements and incomplete controls."""

from __future__ import annotations

import unittest

import step_compare
import step_schema as schema
import test_pilot


def sample(arm, size, *, reported=None, delivery="complete", day=1000,
           verification="verified_correct", duration=100, swap=False):
    state = schema.fresh_arm_state(
        "lab", arm, 1000, bypass_observability="controller_observed", token_truth="api_usage",
    )
    schema.apply_begin_step(state, 1000)
    for group in ("pairs", "other"):
        schema.apply_call_before(state, group, "initial", "planned", "unchanged",
                                 expected_step_seq=1, collected=True, day=1000)
        schema.apply_call_after(
            state, group, "complete" if group == "pairs" else delivery,
            purpose="initial" if group == "pairs" else None,
            output_bytes=size, duration_ms=1, expected_step_seq=1, day=1000,
        )
    schema.apply_finish_step(
        state, outcome="first_pass", verification="verified_correct", ack="confirmed",
        wall_duration_ms=100, tokens=(100, 0, 20), zero_read=True, expected_step_seq=1, day=1000,
    )
    schema.apply_begin_step(state, 1000)
    schema.apply_finish_step(
        state, outcome="recovered", recovered_cause="task_fix", verification=verification,
        ack="skipped_empty", wall_duration_ms=duration, tokens=(100, 0, 20),
        zero_read=True, zero_broxy_call=True, expected_step_seq=2, day=1000,
    )
    # Construct the independent outcome × delivery oracle.
    joint = {outcome: dict.fromkeys(schema.STEP_ACKS, 0) for outcome in schema.STEPS}
    joint["first_pass"]["confirmed"] = 1
    joint["recovered"]["skipped_empty"] = 1
    if state["outcome_by_ack"] != joint:
        raise AssertionError("incorrect allocation of deliveries by outcome")
    events = [("pairs", "initial", "planned", "unchanged", True, 2000,
               size if reported is None else reported)]
    counts = {"recovered" if swap else "first_pass": 1}
    window = test_pilot.Pilot()._full_report(events, counts)["last_30_days"]
    return step_compare.reconcile_arm(state, (window, None), day)


class IndependentMeasurementTests(unittest.TestCase):
    def assert_no_win(self, control, variant):
        result = step_compare.compare_arms(control, variant)
        self.assertEqual(result["verdict"]["proven_scope"], "none")

    def test_clean_observations_still_discriminate(self):
        result = step_compare.compare_arms(sample("control", 600), sample("variant", 500))
        self.assertEqual(result["verdict"]["status"], "full_observed_win")

    def test_disjoint_bytes_never_cancel(self):
        for reported, minimum in ((1000, 1500), (400, 1000)):
            with self.subTest(reported=reported):
                variant = sample("variant", 500, reported=reported)
                output = variant["metrics"]["total_output_bytes"]
                self.assertEqual(output["conservative_lower"], minimum)
                self.assertIsNone(output["conservative_upper"])
                self.assertEqual(variant["local_minus_efficiency1"]["pairs"]["output_bytes"], 500 - reported)
                self.assert_no_win(sample("control", 600), variant)

    def test_unsent_outcome_cannot_replace_confirmed_outcome(self):
        variant = sample("variant", 500, swap=True)
        steps = variant["reconciliation"]["steps"]
        self.assertEqual(steps["outcome_diffs"], {"first_pass": 1, "recovered": -1})
        self.assertEqual((steps["missing_sent_steps"], steps["extra_efficiency1_steps"]), (1, 1))
        self.assert_no_win(sample("control", 600), variant)

    def test_both_arms_require_complete_observations(self):
        for gap in ({"day": 1030}, {"verification": "unverified"},
                    {"duration": None}, {"delivery": "unknown"}):
            with self.subTest(gap=gap):
                self.assert_no_win(sample("control", 600, **gap), sample("variant", 500))
                self.assert_no_win(sample("control", 600), sample("variant", 500, **gap))
