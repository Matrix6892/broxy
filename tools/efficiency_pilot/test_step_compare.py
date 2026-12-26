"""Independent synthetic checks for conflicting measurements and incomplete controls."""

from __future__ import annotations

import unittest

import step_compare
import step_schema as schema
import test_pilot


def sample(arm, size, *, reported=None, delivery="complete", day=1000,
           verification="verified_correct", duration=100, swap=False,
           second_ack="skipped_empty", first_ack="confirmed", skipped_time=None,
           mislabel_bytes=False, pair_delivery="complete", first_verification="verified_correct",
           work_units=4, side_effect="clean", side_effect_mode="controller_observed"):
    state = schema.fresh_arm_state(
        "lab", arm, 1000, bypass_observability="controller_observed",
        token_truth="api_usage", side_effect_observability=side_effect_mode,
    )
    schema.apply_begin_step(state, 1000, difficulty="standard", work_units=work_units, task_kind="diagnose")
    labels = [("pairs", "initial"), ("other", "initial")]
    if mislabel_bytes:
        labels.append(("pairs", "verify"))
    for group, purpose in labels:
        call_seq = schema.apply_call_before(
            state, group, purpose, "planned", "unchanged",
            expected_step_seq=1, collected=True, day=1000,
        )
        schema.apply_call_after(
            state, group, pair_delivery if group == "pairs" else delivery,
            purpose=purpose if group == "pairs" else None,
            output_bytes=size if purpose == "initial" else 0,
            duration_ms=None if skipped_time == group else 1, expected_step_seq=1,
            expected_call_seq=call_seq, day=1000,
        )
    if skipped_time == "external":
        call_seq = schema.apply_external_call_before(state, expected_step_seq=1, day=1000)
        schema.apply_external_call_after(state, output_bytes=0, duration_ms=None,
                                         expected_step_seq=1, expected_call_seq=call_seq, day=1000)
    resolved_se = None if side_effect_mode == "unobserved" else side_effect
    schema.apply_finish_step(
        state, outcome="first_pass", verification=first_verification, ack=first_ack,
        side_effect=resolved_se, wall_duration_ms=100, tokens=(100, 0, 20),
        zero_read=True, expected_step_seq=1, day=1000,
    )
    # Construct the independent outcome × delivery oracle.
    joint = {outcome: dict.fromkeys(schema.STEP_ACKS, 0) for outcome in schema.STEPS}
    joint["first_pass"][first_ack] = 1
    if second_ack is not None:
        schema.apply_begin_step(state, 1000, difficulty="standard", work_units=work_units, task_kind="diagnose")
        schema.apply_finish_step(
            state, outcome="recovered", recovered_cause="task_fix", verification=verification,
            ack=second_ack, side_effect=resolved_se, wall_duration_ms=duration, tokens=(100, 0, 20),
            zero_read=True, zero_broxy_call=True, expected_step_seq=2, day=1000,
        )
        joint["recovered"][second_ack] = 1
    if state["outcome_by_ack"] != joint:
        raise AssertionError("incorrect allocation of deliveries by outcome")
    events = [("pairs", "initial", "planned", "unchanged", pair_delivery == "complete", 2000,
               size if reported is None else reported)]
    counts = {"recovered" if swap else "first_pass": 1}
    if second_ack == "confirmed":
        counts["recovered"] = counts.get("recovered", 0) + 1
    if mislabel_bytes:
        events[0] = (*events[0][:-1], 0)
        events.append(("pairs", "verify", "planned", "unchanged", True, 2000, size))
    window = test_pilot.Pilot()._full_report(events, counts)["last_30_days"]
    return step_compare.reconcile_arm(state, (window, None), day)


def _verified_proof(n: int, *, work_units: int = 4) -> schema.PairedProtocolProof:
    profs = tuple(
        schema.TaskProfile(difficulty="standard", work_units=work_units, task_kind="diagnose")
        for _ in range(n)
    )
    return schema.PairedProtocolProof(
        plan=schema.TrialPlan.from_profiles(profs),
        planned_profiles=profs,
        control_profiles=profs,
        variant_profiles=profs,
        inputs_isolated=True,
        independent_verifier=True,
    )


class IndependentMeasurementTests(unittest.TestCase):
    def test_empty_step_can_be_reported_but_nonempty_step_cannot_skip_as_empty(self):
        for arm in ("control", "variant"):
            valid = sample(arm, 100, second_ack="confirmed")
            self.assertNotIn("incomplete_step_collection", valid["issues"])
            with self.assertRaisesRegex(schema.Refusal, "invalid_ack"):
                sample(arm, 100, first_ack="skipped_empty", second_ack="confirmed")

    def test_cancelling_purpose_bytes_still_block_credit(self):
        variant = sample("variant", 100, mislabel_bytes=True)
        self.assertEqual(variant["local_minus_efficiency1"]["purpose_output_bytes"],
                         {"initial": 100, "verify": -100})
        self.assert_no_win(sample("control", 2000), variant)

    def test_missing_call_time_disqualifies_either_arm(self):
        for group in ("other", "external", "pairs"):
            with self.subTest(group=group):
                variant = sample("variant", 100, skipped_time=group)
                self.assertIn("unmeasured_call_duration", variant["issues"])
                self.assert_no_win(sample("control", 2000), variant)
                self.assert_no_win(sample("control", 2000, skipped_time=group),
                                   sample("variant", 100))

    def assert_no_win(self, control, variant):
        result = step_compare.compare_arms(control, variant, expected_steps=2)
        self.assertEqual(result["verdict"]["proven_scope"], "none")

    def test_clean_observations_still_discriminate(self):
        ctrl, var = sample("control", 600), sample("variant", 500)
        agg = step_compare.compare_arms(ctrl, var, expected_steps=2)
        self.assertEqual(agg["comparability"]["status"], "aggregate_only")
        self.assertEqual(agg["verdict"]["evidence_level"], "aggregate_only")
        self.assertEqual(agg["verdict"]["status"], "inconclusive")
        self.assertEqual(agg["verdict"]["proven_scope"], "none")

        result = step_compare.compare_arms(ctrl, var, protocol_proof=_verified_proof(2))
        self.assertEqual(result["verdict"]["status"], "full_observed_win")
        self.assertEqual(result["verdict"]["evidence_level"], "verified_paired_protocol")
        self.assertEqual(result["step_coverage"]["status"], "matched")

    def test_shorter_wrong_answer_is_not_a_saving(self):
        # Only the incorrect step emits bytes. The correct step is unchanged.
        control = sample("control", 1000, first_verification="verified_wrong")
        variant = sample("variant", 100, first_verification="verified_wrong")
        self.assertFalse(variant["reconciliation"]["gaps_detected"])
        self.assert_no_win(control, variant)

    def test_missing_output_cannot_save_bytes_even_when_both_reports_agree(self):
        for channel in ("delivery", "pair_delivery"):
            for status in ("partial", "failed"):
                with self.subTest(channel=channel, status=status):
                    variant = sample("variant", 0, **{channel: status})
                    self.assertFalse(variant["reconciliation"]["gaps_detected"])
                    self.assert_no_win(sample("control", 500), variant)

    def test_observed_steps_cannot_confirm_their_own_coverage(self):
        control, variant = sample("control", 600), sample("variant", 60)
        unknown = step_compare.compare_arms(control, variant)
        self.assertEqual(unknown["verdict"]["proven_scope"], "none")
        self.assertEqual(unknown["step_coverage"]["status"], "unconfirmed")
        for count in (1, 3):
            result = step_compare.compare_arms(control, variant, expected_steps=count)
            self.assertEqual(result["verdict"]["proven_scope"], "none")
            self.assertEqual(result["step_coverage"]["status"], "mismatch")
        for bad in (True, 0, -1, 2.0):
            with self.assertRaises(schema.Refusal):
                step_compare.compare_arms(control, variant, expected_steps=bad)

    def test_missing_step_or_explicit_opt_out_blocks_any_win(self):
        for ack in (None, "skipped_disabled", "skipped_scope", "not_sent"):
            with self.subTest(ack=ack):
                self.assert_no_win(sample("control", 600), sample("variant", 60, second_ack=ack))
                self.assert_no_win(sample("control", 600, second_ack=ack), sample("variant", 60))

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

    def test_incomplete_tokens_on_control_cannot_award_broxy_scoped_win(self):
        # Zero Broxy improvement (identical 500 B / calls / wall_ms), Control missing 1 step's tokens
        # while token_truth == "api_usage". Must NOT award broxy_scoped_win!
        def make_arm(arm, token_list):
            state = schema.fresh_arm_state(
                "lab", arm, 1000, bypass_observability="controller_observed", token_truth="api_usage",
            )
            events = []
            for seq, tok in enumerate(token_list, start=1):
                schema.apply_begin_step(state, 1000)
                cseq = schema.apply_call_before(
                    state, "pairs", "initial", "planned", "unchanged",
                    expected_step_seq=seq, collected=True, day=1000,
                )
                schema.apply_call_after(
                    state, "pairs", "complete", purpose="initial", output_bytes=500,
                    duration_ms=10, expected_step_seq=seq, expected_call_seq=cseq, day=1000,
                )
                schema.apply_finish_step(
                    state, outcome="first_pass", verification="verified_correct", ack="confirmed",
                    wall_duration_ms=100, tokens=tok, zero_read=True, expected_step_seq=seq, day=1000,
                )
                events.append(("pairs", "initial", "planned", "unchanged", True, 2000, 500))
            window = test_pilot.Pilot()._full_report(events, {"first_pass": len(token_list)})["last_30_days"]
            return step_compare.reconcile_arm(state, (window, None), 1000)

        ctrl = make_arm("control", [(500, 0, 100), None])
        var = make_arm("variant", [(100, 0, 20), (100, 0, 20)])
        res = step_compare.compare_arms(ctrl, var, expected_steps=2)
        self.assertEqual(res["verdict"]["proven_scope"], "none")
        self.assertEqual(res["verdict"]["status"], "inconclusive")

    def test_provable_p95_tail_latency_regression_blocks_mean_latency_win(self):
        # Control: 10 steps @ 4,000 ms (bucket 1s_5s, p95 in [1000, 5000)), 1000 B.
        # Variant: 9 steps @ 100 ms + 1 step @ 35,000 ms (mean 3,590 ms < 4,000 ms,
        #          200 B < 1,000 B, BUT p95 in [30000, 120000) -> >= 6x tail blowup!).
        def make_latency_arm(arm, size, durations):
            state = schema.fresh_arm_state(
                "lab", arm, 1000, bypass_observability="controller_observed",
                token_truth="api_usage", side_effect_observability="controller_observed",
            )
            events = []
            for seq, dur in enumerate(durations, start=1):
                schema.apply_begin_step(state, 1000, difficulty="standard", work_units=4, task_kind="diagnose")
                cseq = schema.apply_call_before(
                    state, "pairs", "initial", "planned", "unchanged",
                    expected_step_seq=seq, collected=True, day=1000,
                )
                schema.apply_call_after(
                    state, "pairs", "complete", purpose="initial", output_bytes=size,
                    duration_ms=10, expected_step_seq=seq, expected_call_seq=cseq, day=1000,
                )
                schema.apply_finish_step(
                    state, outcome="first_pass", verification="verified_correct", ack="confirmed",
                    side_effect="clean", wall_duration_ms=dur, tokens=(100, 0, 20), zero_read=True,
                    expected_step_seq=seq, day=1000,
                )
                events.append(("pairs", "initial", "planned", "unchanged", True, 2000, size))
            window = test_pilot.Pilot()._full_report(events, {"first_pass": len(durations)})["last_30_days"]
            return step_compare.reconcile_arm(state, (window, None), 1000)

        ctrl = make_latency_arm("control", 1000, [4000] * 10)
        var_tail = make_latency_arm("variant", 200, [100] * 9 + [35000])
        res = step_compare.compare_arms(ctrl, var_tail, expected_steps=10)
        self.assertIn("verified_correct_p95_ms", res["verdict"]["regressions"])
        self.assertIn("naive_log_savings_hides_latency_regression", res["verdict"]["false_win_flags"])
        self.assertEqual(res["verdict"]["status"], "regression_hidden_as_log_win")
        self.assertEqual(res["verdict"]["proven_scope"], "none")

        # Closest valid case: Variant stays in same/lower p95 bucket -> clean full_observed_win
        # under strict verified paired protocol, while aggregate-only stays inconclusive!
        var_clean = make_latency_arm("variant", 200, [100] * 9 + [4000])
        res_agg = step_compare.compare_arms(ctrl, var_clean, expected_steps=10)
        self.assertEqual(res_agg["verdict"]["status"], "inconclusive")
        self.assertEqual(res_agg["verdict"]["evidence_level"], "aggregate_only")
        res_ok = step_compare.compare_arms(ctrl, var_clean, protocol_proof=_verified_proof(10))
        self.assertEqual(res_ok["verdict"]["status"], "full_observed_win")
