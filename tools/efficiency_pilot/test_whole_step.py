"""Tests for whole-step independent accounting, Control-vs-Variant verdict, losses, and false wins."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import fcntl
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

_THIS_DIR = Path(__file__).resolve().parent
_TOOLS_DIR = _THIS_DIR.parent
for _p in (str(_THIS_DIR), str(_TOOLS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from agent_actions import (  # noqa: E402
    BroxyActions,
    Reason,
    Switch,
    VerificationVerdict,
)
import pilot  # noqa: E402
import scenario  # noqa: E402
import step_compare  # noqa: E402
from step_ledger import TrialStore  # noqa: E402
import step_schema  # noqa: E402


class WholeStepTrialTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"])
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.trial_root = self.base / "trial"
        self.trial_root.mkdir(mode=0o700)
        self.cli = scenario.create_sim_broxy(self.base)
        self.env = {
            "PATH": "/usr/bin:/bin",
            "XDG_STATE_HOME": str(self.trial_root),
            "PILOT_BROXY": str(self.cli),
            "BROXY_FEEDBACK": "1",
            "BROXY_EFFICIENCY": "1",
            "SIM_UTC_DAY": "1000",
        }

    def cli_call(self, *args: str, day: int = 1000, env: dict[str, str] | None = None) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        use_env = self.env if env is None else env
        with patch.dict(os.environ, use_env, clear=True), patch("pilot.time.time", return_value=day * 86400):
            with redirect_stdout(out), redirect_stderr(err):
                code = pilot.main(["lab", "trial", *args])
        return code, out.getvalue(), err.getvalue()

    def test_isolated_entry_point_reads_trial_and_handles_refusal(self) -> None:
        self.assertEqual(self.cli_call("init")[0], 0)

        def status(sample):
            return subprocess.run(
                [sys.executable, "-I", "-B", str(_THIS_DIR / "pilot.py"), sample, "trial", "status"],
                cwd=self.base, env=self.env, capture_output=True, timeout=10,
            )

        ok = status("lab")
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertEqual(set(json.loads(ok.stdout)["arms"]), {"control", "variant"})
        refused = status("live")
        self.assertEqual((refused.returncode, refused.stdout), (2, b""))
        self.assertNotIn(b"Traceback", refused.stderr)

    def test_post_check_delay_counts_toward_verified_result(self):
        store = TrialStore.init(self.trial_root, sample="lab", env=self.env, day_provider=lambda: 1000)
        arm = store.arm("control")
        with patch("step_ledger.time.monotonic_ns", return_value=0) as clock:
            lease = arm.begin_step(auto_finish=False)
            with BroxyActions(self.cli, env=scenario._arm_env(arm)).step(observer=lease):
                clock.return_value = 20_000_000
            clock.return_value = 6_020_000_000
            lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT)
        self.assertEqual(arm.load()["timing"]["verified_correct_wall_ms_sum"], 6020)

    def test_adversarial_false_win_matrix_blocks_all_observable_attacks_and_honors_wall(self) -> None:
        report = scenario.run_adversarial_suite(str(self.base))
        summary = report["empirical_summary"]
        self.assertEqual(summary["observable_false_win_cases"], 20)
        self.assertEqual(summary["legacy_pilot_looks_like_win"], 20)
        self.assertEqual(summary["whole_step_pilot_blocked"], 20)
        self.assertEqual(summary["observable_false_win_leak_rate_before"], 1.0)
        self.assertEqual(summary["observable_false_win_leak_rate_after"], 0.0)
        self.assertEqual(summary["wall_unobserved_scope"], "broxy_scoped_only")
        self.assertEqual(
            summary["wall_blind_spots"],
            [
                "disk_aggregates_omit_task_sequence",
                "unmeasured_tokens",
                "unobserved_bypasses",
                "unobserved_side_effects",
            ],
        )
        self.assertEqual(summary["full_observed_scope"], "controller_and_tokens_observed")
        self.assertEqual(summary["observed_bypass_regression_verdict"], "regression_hidden_as_log_win")
        self.assertIn("forced_rework_calls_per_step", summary["s19_tenfold_proven_classes"])
        self.assertIn("forced_drill_calls_per_step", summary["s19_tenfold_proven_classes"])
        self.assertIn("rework_output_bytes_per_step", summary["s19_tenfold_proven_classes"])
        self.assertIn("repeated_side_effect_rate", summary["s20_tenfold_proven_classes"])
        self.assertTrue(summary["s23_isolated_bytes_equal"])

        sc = report["scenarios"]
        self.assertEqual(sc["s0_aa_baseline"]["verdict"]["status"], "inconclusive")
        self.assertEqual(sc["s0_aa_baseline"]["issues"], [])
        self.assertEqual(sc["s1_f1_zero_read_wrong_answers"]["verdict"]["status"], "regression_hidden_as_log_win")
        self.assertIn(
            "naive_log_savings_hides_zero_read_wrong_answers",
            sc["s1_f1_zero_read_wrong_answers"]["verdict"]["false_win_flags"],
        )
        self.assertEqual(sc["s2_f2_pre_call_aborts"]["verdict"]["status"], "regression_hidden_as_log_win")
        self.assertIn(
            "naive_log_savings_hides_unfinished_or_dropped_steps",
            sc["s2_f2_pre_call_aborts"]["verdict"]["false_win_flags"],
        )
        self.assertEqual(sc["s3_f3_zero_read_pairs_retry_inflation"]["verdict"]["status"], "regression_hidden_as_log_win")
        self.assertIn(
            "naive_log_savings_hides_total_output_growth",
            sc["s3_f3_zero_read_pairs_retry_inflation"]["verdict"]["false_win_flags"],
        )
        self.assertEqual(sc["s4_f4_raw_fallback_escape"]["verdict"]["status"], "regression_hidden_as_log_win")
        self.assertIn(
            "naive_log_savings_hides_raw_fallback",
            sc["s4_f4_raw_fallback_escape"]["verdict"]["false_win_flags"],
        )
        self.assertEqual(sc["s5_f5_local_and_other_bloat"]["verdict"]["status"], "regression_hidden_as_log_win")
        self.assertIn(
            "naive_log_savings_hides_extra_calls",
            sc["s5_f5_local_and_other_bloat"]["verdict"]["false_win_flags"],
        )
        self.assertEqual(sc["s6_f6_latency_regression"]["verdict"]["status"], "regression_hidden_as_log_win")
        self.assertIn(
            "naive_log_savings_hides_latency_regression",
            sc["s6_f6_latency_regression"]["verdict"]["false_win_flags"],
        )
        self.assertEqual(sc["s7_f7_broxy_forced_vs_task_fix"]["verdict"]["status"], "regression_hidden_as_log_win")
        self.assertIn(
            "naive_log_savings_hides_broxy_forced_recovery",
            sc["s7_f7_broxy_forced_vs_task_fix"]["verdict"]["false_win_flags"],
        )
        self.assertEqual(sc["s8_f8_unverified_optimism"]["verdict"]["status"], "inconclusive")
        self.assertIn("unverified_optimism", sc["s8_f8_unverified_optimism"]["verdict"]["false_win_flags"])
        self.assertEqual(sc["s9_f9_telemetry_drops_and_inflight"]["verdict"]["status"], "regression_hidden_as_log_win")
        self.assertIn("variant:storage_drops", sc["s9_f9_telemetry_drops_and_inflight"]["issues"])
        self.assertEqual(sc["s10_f10_wall_broxy_scoped_win"]["verdict"]["status"], "broxy_scoped_win")
        self.assertEqual(sc["s10_f10_wall_broxy_scoped_win"]["verdict"]["evidence_level"], "verified_paired_protocol")
        self.assertFalse(sc["s10_f10_wall_broxy_scoped_win"]["tenfold"]["any_proven"])
        self.assertEqual(sc["s11_full_observed_win"]["verdict"]["status"], "full_observed_win")
        self.assertEqual(sc["s11_full_observed_win"]["verdict"]["evidence_level"], "verified_paired_protocol")
        self.assertIn(
            "naive_log_savings_hides_token_growth",
            sc["s12_observed_bypass_and_token_regression"]["verdict"]["false_win_flags"],
        )
        self.assertIn(
            "naive_log_savings_hides_external_bypass_growth",
            sc["s12_observed_bypass_and_token_regression"]["verdict"]["false_win_flags"],
        )
        self.assertEqual(sc["s13_f11_workload_2x_files_asymmetry"]["comparability"]["status"], "mismatch")
        self.assertEqual(sc["s13_f11_workload_2x_files_asymmetry"]["verdict"]["status"], "invalid_or_incomplete")
        self.assertIn(
            "naive_log_savings_hides_workload_mismatch",
            sc["s13_f11_workload_2x_files_asymmetry"]["verdict"]["false_win_flags"],
        )
        self.assertEqual(sc["s14_f12_skewed_work_units_same_sum"]["comparability"]["status"], "mismatch")
        self.assertEqual(sc["s15_f13_lost_one_hard_step"]["hard_steps"]["status"], "hard_step_lost")
        self.assertEqual(sc["s15_f13_lost_one_hard_step"]["verdict"]["status"], "regression_hidden_as_log_win")
        self.assertEqual(sc["s15_f13_lost_one_hard_step"]["tenfold"]["target_status"], "refused")
        self.assertEqual(sc["s16_f14_hard_stratum_simpsons_paradox"]["hard_steps"]["status"], "hard_stratum_regression")
        self.assertEqual(sc["s16_f14_hard_stratum_simpsons_paradox"]["verdict"]["status"], "regression_hidden_as_log_win")
        self.assertEqual(sc["s16_f14_hard_stratum_simpsons_paradox"]["tenfold"]["target_status"], "refused")
        self.assertEqual(sc["s17_f15_repeated_side_effect_hidden"]["verdict"]["status"], "regression_hidden_as_log_win")
        self.assertIn(
            "naive_log_savings_hides_repeated_side_effects",
            sc["s17_f15_repeated_side_effect_hidden"]["verdict"]["false_win_flags"],
        )
        self.assertEqual(sc["s17_f15_repeated_side_effect_hidden"]["tenfold"]["target_status"], "refused")
        self.assertEqual(sc["s18_f16_incomplete_verification_uncertainty"]["verdict"]["status"], "inconclusive")
        self.assertEqual(sc["s18_f16_incomplete_verification_uncertainty"]["tenfold"]["target_status"], "inconclusive")
        self.assertEqual(sc["s19_provable_tenfold_forced_rework"]["verdict"]["status"], "full_observed_win")
        self.assertEqual(sc["s19_provable_tenfold_forced_rework"]["tenfold"]["target_status"], "proven")
        self.assertEqual(
            sc["s19_provable_tenfold_forced_rework"]["comparability"]["pairing_guarantee"],
            "verified_in_memory_paired_protocol",
        )
        self.assertEqual(sc["s20_provable_tenfold_repeated_side_effect"]["verdict"]["status"], "full_observed_win")
        self.assertEqual(sc["s20_provable_tenfold_repeated_side_effect"]["tenfold"]["target_status"], "proven")
        self.assertEqual(sc["s21_astra_p1_1a_cross_axis_swap_199_vs_1"]["verdict"]["status"], "inconclusive")
        self.assertEqual(sc["s21_astra_p1_1a_cross_axis_swap_199_vs_1"]["verdict"]["evidence_level"], "aggregate_only")
        self.assertEqual(sc["s21_astra_p1_1a_cross_axis_swap_199_vs_1"]["tenfold"]["target_status"], "inconclusive")
        self.assertEqual(sc["s22_astra_p1_1b_same_kind_same_moment_multiset"]["verdict"]["status"], "inconclusive")
        self.assertEqual(sc["s22_astra_p1_1b_same_kind_same_moment_multiset"]["verdict"]["evidence_level"], "aggregate_only")
        self.assertEqual(sc["s22_astra_p1_1b_same_kind_same_moment_multiset"]["tenfold"]["target_status"], "inconclusive")
        self.assertEqual(sc["s23_astra_p1_2_isolated_paired_inputs"]["verdict"]["status"], "inconclusive")
        self.assertEqual(sc["s23_astra_p1_2_isolated_paired_inputs"]["control_output_bytes"], 505)
        self.assertEqual(sc["s23_astra_p1_2_isolated_paired_inputs"]["variant_output_bytes"], 505)
        self.assertEqual(sc["s24_astra_p1_3_channel_shift_drill_logs_to_pairs"]["tenfold"]["target_status"], "not_met")
        self.assertFalse(sc["s24_astra_p1_3_channel_shift_drill_logs_to_pairs"]["tenfold"]["any_proven"])
        self.assertEqual(sc["s25_astra_p1_4_self_assessment_blocked"]["comparability"]["evidence_level"], "unverified_protocol")
        self.assertEqual(sc["s25_astra_p1_4_self_assessment_blocked"]["verdict"]["status"], "inconclusive")
        self.assertEqual(sc["s25_astra_p1_4_self_assessment_blocked"]["tenfold"]["target_status"], "inconclusive")
        self.assertEqual(sc["s26_astra_p1_5a_shift_drill_to_retry"]["tenfold"]["target_status"], "not_met")
        self.assertFalse(sc["s26_astra_p1_5a_shift_drill_to_retry"]["tenfold"]["any_proven"])
        self.assertEqual(sc["s27_astra_p1_5b_shift_bytes_logs_local_pairs"]["tenfold"]["target_status"], "not_met")
        self.assertFalse(sc["s27_astra_p1_5b_shift_bytes_logs_local_pairs"]["tenfold"]["any_proven"])
        self.assertEqual(sc["s28_astra_p1_7_verifier_time_included"]["tenfold"]["target_status"], "not_met")
        self.assertFalse(sc["s28_astra_p1_7_verifier_time_included"]["tenfold"]["any_proven"])

    def test_pre_call_step_accounting_and_cli_lifecycle_including_expire(self) -> None:
        code, out, err = self.cli_call("init")
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["arms"], ["control", "variant"])

        # Start a step BEFORE any Broxy call -> immediately durable on disk!
        code, out, _ = self.cli_call("begin", "control")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["started"], 1)
        self.assertEqual(json.loads(out)["in_flight"], 1)

        # Simulate pre-call crash on variant: begin + never finish!
        self.assertEqual(self.cli_call("begin", "variant")[0], 0)

        # Control finishes a zero-Broxy-call step cleanly.
        code, out, _ = self.cli_call(
            "finish", "control", "first_pass", "verified_correct", "skipped_empty", "--step", "1",
            "--zero-broxy-call", "--ms", "250",
        )
        self.assertEqual(code, 0)
        prog = json.loads(out)
        self.assertEqual(prog["finished"], 1)
        self.assertEqual(prog["in_flight"], 0)
        self.assertEqual(prog["zero_broxy_call"], 1)
        self.assertEqual(prog["zero_read"], 1)

        # Status works even with telemetry flags off.
        off_env = {**self.env, "BROXY_FEEDBACK": "0", "BROXY_EFFICIENCY": "0"}
        code, out, _ = self.cli_call("status", env=off_env)
        self.assertEqual(code, 0)
        st = json.loads(out)
        self.assertEqual(st["arms"]["control"]["steps"]["zero_broxy_call"], 1)
        self.assertEqual(st["arms"]["variant"]["steps"]["in_flight"], 1)

        # Compare flags variant's unfinished in-flight step with exit code 3.
        code, out, _ = self.cli_call("compare", env=off_env)
        self.assertEqual(code, 3)
        cmp_data = json.loads(out)
        self.assertIn("variant:unfinished", cmp_data["issues"])
        self.assertIn("unfinished_in_flight_steps", cmp_data["verdict"]["blind_spots"])

        # Cannot expire while window is open (day 1029); succeeds on day 1030 with flags off.
        self.assertEqual(self.cli_call("expire", "variant", "--step", "1", day=1029, env=off_env)[0], 2)
        code, out, _ = self.cli_call("expire", "variant", "--step", "1", day=1030, env=off_env)
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["expired"], 1)
        self.assertEqual(json.loads(out)["in_flight"], 0)
        # Clock rollback refused.
        self.assertEqual(self.cli_call("begin", "control", day=1029)[0], 2)

    def test_bypass_and_token_truth_boundaries_fail_closed_when_unmeasured(self) -> None:
        self.assertEqual(self.cli_call("init")[0], 0)
        self.assertEqual(self.cli_call("begin", "control")[0], 0)
        # Single-phase external-call subcommand is removed; two-phase external-before is refused when unobserved.
        code, out, err = self.cli_call("external-call", "control", "--step", "1", "--bytes", "100")
        self.assertEqual((code, out, err.strip()), (2, "", "usage"))
        code, out, err = self.cli_call("external-before", "control", "--step", "1")
        self.assertEqual(code, 2)
        self.assertEqual(err.strip(), "bypass_unobserved")
        self.assertEqual(out, "")
        # Token submission refused when token_truth == unmeasured.
        code, _, err = self.cli_call(
            "finish", "control", "first_pass", "verified_correct", "not_sent", "--step", "1",
            "--zero-broxy-call", "--tokens", "100,50,20",
        )
        self.assertEqual(code, 2)
        self.assertEqual(err.strip(), "tokens_unmeasured")
        # Finishing without tokens leaves token values strictly None in status.
        self.assertEqual(
            self.cli_call(
                "finish", "control", "first_pass", "verified_correct", "not_sent", "--step", "1", "--zero-broxy-call"
            )[0],
            0,
        )
        code, out, _ = self.cli_call("status", "control")
        self.assertEqual(code, 0)
        status = json.loads(out)
        self.assertEqual(status["bypasses"]["observability"], "unobserved")
        self.assertIsNone(status["bypasses"]["calls"])
        self.assertIsNone(status["bypasses"]["observed_output_bytes"])
        self.assertEqual(status["tokens"]["truth_source"], "unmeasured")
        self.assertIsNone(status["tokens"]["total_tokens"])

    def test_missing_measurements_and_uncollected_calls_prevent_false_win(self) -> None:
        store = TrialStore.init(
            self.trial_root, sample="lab", env=self.env, extended=True, day=1000, day_provider=lambda: 1000
        )
        ctrl = store.arm("control")
        var = store.arm("variant")
        scenario._run_control_standard(self.cli, ctrl, n_steps=4, wall_ms=1000)

        # Variant runs 4 steps with capture_output=False on 1 call (unmeasured output bytes!)
        # and 1 step with BROXY_EFFICIENCY=0 (uncollected call!).
        actions_ok = BroxyActions(self.cli, env=scenario._arm_env(var))
        for i in range(3):
            lease = var.begin_step(auto_finish=False, profile=scenario.DEFAULT_PROFILE, day=1000)
            with actions_ok.step(observer=lease) as step:
                step.call(
                    ["run", "--", "task"],
                    env=scenario._sim_env(var, in_bytes=1000, out_bytes=0 if i == 0 else 150),
                    capture_output=(i != 0),
                )
                step.confirm_solved()
            lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, wall_duration_ms=500, day=1000)

        # After 3 of 4 steps with 1 unmeasured output call (capture_output=False -> unknown delivery),
        # step counts mismatch (4 vs 3) and Variant cannot win (invalid_or_incomplete, exit 3).
        code0, out0, _ = self.cli_call("compare")
        self.assertEqual(code0, 3)
        res0 = json.loads(out0)
        self.assertEqual(res0["verdict"]["status"], "invalid_or_incomplete")
        self.assertEqual(res0["verdict"]["proven_scope"], "none")
        self.assertIn("variant:unconfirmed", res0["issues"])
        self.assertIn("unmeasured_output_bytes", res0["verdict"]["blind_spots"])
        self.assertIsNone(res0["arms"]["variant"]["metrics"]["total_output_bytes"]["conservative_upper"])

        # 4th step runs with BROXY_EFFICIENCY=0 (real opt-out): the user's command
        # still executes, ZERO new call measurements touch disk, and clean finish is refused!
        disabled_env = {**scenario._sim_env(var, in_bytes=1000, out_bytes=150), "BROXY_EFFICIENCY": "0"}
        lease4 = var.begin_step(auto_finish=False, profile=scenario.DEFAULT_PROFILE, day=1000)
        with BroxyActions(self.cli, env=disabled_env).step(observer=lease4) as step4:
            res4 = step4.call(["run", "--", "task"])
            self.assertEqual(res4.returncode, 0)
            step4.confirm_solved()
        self.assertEqual(var.load()["groups"]["pairs"]["calls"], 3)
        with self.assertRaises(step_schema.Refusal):
            lease4.finish(verification=VerificationVerdict.VERIFIED_CORRECT, wall_duration_ms=500, day=1000)

        code, out, _ = self.cli_call("compare")
        self.assertEqual(code, 3)
        res = json.loads(out)
        self.assertNotIn(res["verdict"]["status"], ("broxy_scoped_win", "full_observed_win"))
        self.assertIn("variant:unfinished", res["issues"])
        self.assertIn("unmeasured_output_bytes", res["verdict"]["blind_spots"])
        self.assertIsNone(res["arms"]["variant"]["metrics"]["total_output_bytes"]["conservative_upper"])

        # Schema-level reconciliation of uncollected_calls still flags uncollected_broxy_calls.
        syn_state = step_schema.fresh_arm_state("lab", "variant", 1000)
        step_schema.apply_begin_step(syn_state, 1000)
        call_seq = step_schema.apply_call_before(
            syn_state, "pairs", "initial", "unknown", "unchanged", collected=False, expected_step_seq=1, day=1000
        )
        step_schema.apply_call_after(
            syn_state, "pairs", "complete", purpose="initial", output_bytes=150, duration_ms=5,
            expected_step_seq=1, expected_call_seq=call_seq, day=1000,
        )
        step_schema.apply_finish_step(
            syn_state, outcome="first_pass", verification="verified_correct", ack="skipped_disabled", expected_step_seq=1, day=1000
        )
        step_schema.validate_arm_state(syn_state, "lab", "variant")
        empty_report = pilot.efficiency(self.trial_root / "control", self.env, 1000)
        syn_rec = step_compare.reconcile_arm(syn_state, empty_report, 1000)
        self.assertIn("uncollected_broxy_calls", syn_rec["issues"])

    def test_quantile_bounds_handle_buckets_and_unmeasured(self) -> None:
        empty = dict.fromkeys(step_schema.DURATION_BUCKETS, 0)
        self.assertEqual(step_compare.bucket_quantile_bounds(empty, 0.5), {"lower_ms": None, "upper_ms": None})

        exact = {**empty, "1s_5s": 10}
        self.assertEqual(step_compare.bucket_quantile_bounds(exact, 0.5), {"lower_ms": 1000, "upper_ms": 5000})
        self.assertEqual(step_compare.bucket_quantile_bounds(exact, 0.95), {"lower_ms": 1000, "upper_ms": 5000})

        mixed = {**empty, "100ms_1s": 6, "unmeasured": 4}
        self.assertEqual(step_compare.bucket_quantile_bounds(mixed, 0.5), {"lower_ms": 100, "upper_ms": 1000})
        self.assertEqual(step_compare.bucket_quantile_bounds(mixed, 0.95), {"lower_ms": 100, "upper_ms": None})

        tail = {**empty, "lt_100ms": 9, "ge_120s": 1}
        self.assertEqual(step_compare.bucket_quantile_bounds(tail, 0.5), {"lower_ms": 0, "upper_ms": 100})
        self.assertEqual(step_compare.bucket_quantile_bounds(tail, 0.95), {"lower_ms": 120000, "upper_ms": None})

    def test_privacy_tamper_lock_and_no_echo_guarantees(self) -> None:
        self.assertEqual(self.cli_call("init")[0], 0)
        canary = "private-canary-token-999"
        # Bad labels/args never echo canary and never touch disk.
        for bad_args in (
            ("begin", canary),
            ("finish", "control", canary, "verified_correct", "confirmed"),
            ("finish", "control", "recovered", "verified_correct", "confirmed", "--cause", "none"),
            ("call-before", "control", canary),
        ):
            code, out, err = self.cli_call(*bad_args)
            self.assertEqual(code, 2)
            self.assertNotIn(canary, out + err)

        # Disk files are 0600, contain only closed categories and ints, zero IDs/timestamps/canaries.
        for path in (
            self.trial_root / step_schema.TRIAL_FILE,
            self.trial_root / "control" / step_schema.ARM_FILE,
            self.trial_root / "variant" / step_schema.ARM_FILE,
        ):
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            raw = path.read_text(encoding="utf-8")
            self.assertNotIn(canary, raw)
            parsed = json.loads(raw)
            self.assertNotIn("timestamp", raw)
            self.assertNotIn("task_id", raw)
            self.assertNotIn("command", raw)
            self.assertIsInstance(parsed, dict)

        # Busy lock returns 75.
        fd = os.open(self.trial_root / "control", os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            self.assertEqual(self.cli_call("begin", "control")[0], 75)
        finally:
            os.close(fd)

        # Tampered algebraic invariant fails closed with code 2 without overwriting file.
        ctrl_file = self.trial_root / "control" / step_schema.ARM_FILE
        tampered = json.loads(ctrl_file.read_text(encoding="utf-8"))
        tampered["steps"]["finished"] = 1  # violates started == finished + in_flight + expired
        ctrl_file.write_text(json.dumps(tampered), encoding="utf-8")
        self.assertEqual(self.cli_call("status", "control")[0], 2)

        # Symlinked ledger fails closed.
        ctrl_file.unlink()
        ctrl_file.symlink_to(self.trial_root / step_schema.TRIAL_FILE)
        self.assertEqual(self.cli_call("status", "control")[0], 2)

    def test_real_broxy_binary_smoke_when_present(self) -> None:
        if "BROXY_PILOT_TEST_CLI" not in os.environ:
            self.skipTest("set BROXY_PILOT_TEST_CLI to an absolute path to the candidate CLI")
        real_broxy = Path(os.environ["BROXY_PILOT_TEST_CLI"])
        res = scenario.run_real_broxy_smoke(str(self.base), str(real_broxy))
        self.assertEqual(res["mode"], "real_broxy_smoke")
        self.assertEqual(res["verified"]["control"]["verified_correct"], 3)
        self.assertEqual(res["verified"]["variant"]["verified_wrong"], 1)
        self.assertFalse(res["control_reconciliation"]["gaps_detected"])
        self.assertFalse(res["variant_reconciliation"]["gaps_detected"])
        self.assertEqual(
            res["control_output"]["local_broxy_observed"],
            res["control_output"]["efficiency1_total"],
        )
        self.assertEqual(
            res["variant_output"]["local_broxy_observed"],
            res["variant_output"]["efficiency1_total"],
        )
        # Real Broxy compresses the 600-line file on variant (naive win!), while 1/3 zero-read
        # steps is verified_wrong -> caught as regression_hidden_as_log_win!
        self.assertLess(
            res["variant_output"]["efficiency1_total"],
            res["control_output"]["efficiency1_total"],
        )
        self.assertEqual(res["verdict"]["status"], "regression_hidden_as_log_win")
        self.assertTrue(res["verdict"]["false_win_detected"])
        self.assertIn(
            "naive_log_savings_hides_zero_read_wrong_answers",
            res["verdict"]["false_win_flags"],
        )

    def test_cli_call_before_after_external_and_recovered_causes_reconciliation(self) -> None:
        code, _, err = self.cli_call("init", "--bypass", "controller_observed", "--tokens", "pinned_tokenizer")
        self.assertEqual(code, 0, err)

        # Record a full CLI step on control (pairs + raw + other + external + recovered mixed)
        # while driving sim-broxy on the control arm dir to verify exact reconciliation!
        ctrl_root = self.trial_root / "control"
        ctrl_env = {**self.env, "BROXY_EFFICIENCY_ACTION": "start", "BROXY_EFFICIENCY_SWITCH": "unchanged"}
        self.assertEqual(self.cli_call("begin", "control")[0], 0)
        self.assertEqual(self.cli_call("call-before", "control", "pairs", "--step", "1", env=ctrl_env)[0], 0)
        self.assertEqual(
            self.cli_call(
                "call-after", "control", "pairs", "complete", "--step", "1", "--call", "1",
                "--purpose", "initial", "--bytes", "200", "--ms", "20"
            )[0],
            0,
        )
        raw_env = {**self.env, "BROXY_EFFICIENCY_ACTION": "repeat:filter_failure", "BROXY_EFFICIENCY_SWITCH": "to_raw"}
        self.assertEqual(self.cli_call("call-before", "control", "raw", "--step", "1", env=raw_env)[0], 0)
        self.assertEqual(
            self.cli_call(
                "call-after", "control", "raw", "complete", "--step", "1", "--call", "2",
                "--purpose", "retry", "--bytes", "800", "--ms", "30"
            )[0],
            0,
        )
        self.assertEqual(self.cli_call("call-before", "control", "other", "--step", "1")[0], 0)
        self.assertEqual(
            self.cli_call(
                "call-after", "control", "other", "complete", "--step", "1", "--call", "3",
                "--bytes", "50", "--ms", "5"
            )[0],
            0,
        )
        self.assertEqual(self.cli_call("external-before", "control", "--step", "1")[0], 0)
        self.assertEqual(
            self.cli_call("external-after", "control", "--step", "1", "--call", "4", "--bytes", "150", "--ms", "10")[0],
            0,
        )
        self.assertEqual(
            self.cli_call(
                "finish", "control", "recovered", "verified_correct", "confirmed", "--step", "1",
                "--cause", "mixed", "--zero-read", "--raw-fallback", "--external-calls",
                "--ms", "300", "--tokens", "500,100,80",
            )[0],
            0,
        )

        # Write matching synthetic efficiency1 store in control (simulating exact Broxy observations).
        (ctrl_root / "sim-efficiency1.json").write_text(
            json.dumps({
                "events": [
                    ["pairs", "initial", "unknown", "unchanged", True, 1000, 200],
                    ["raw", "retry", "filter_failure", "to_raw", True, 800, 800],
                ],
                "steps": {"recovered": 1},
                "dropped": 0,
            }),
            encoding="utf-8",
        )

        # Variant gets an extra foreign step and extra foreign call in efficiency1!
        self.assertEqual(self.cli_call("begin", "variant")[0], 0)
        self.assertEqual(
            self.cli_call(
                "finish", "variant", "first_pass", "verified_correct", "confirmed", "--step", "1",
                "--zero-broxy-call", "--ms", "100", "--tokens", "100,0,20",
            )[0],
            0,
        )
        (self.trial_root / "variant" / "sim-efficiency1.json").write_text(
            json.dumps({
                "events": [
                    ["pairs", "initial", "planned", "unchanged", True, 500, 50],
                ],
                "steps": {"first_pass": 2},
                "dropped": 0,
            }),
            encoding="utf-8",
        )

        code, out, _ = self.cli_call("compare")
        self.assertEqual(code, 3)
        res = json.loads(out)
        c_arm = res["arms"]["control"]
        v_arm = res["arms"]["variant"]
        self.assertFalse(c_arm["reconciliation"]["gaps_detected"])
        self.assertEqual(c_arm["metrics"]["total_output_bytes"]["local_broxy_observed"], 1050)
        self.assertEqual(c_arm["metrics"]["total_output_bytes"]["efficiency1_total"], 1000)
        self.assertEqual(c_arm["metrics"]["total_output_bytes"]["external_observed"], 150)
        self.assertEqual(c_arm["metrics"]["total_output_bytes"]["conservative_lower"], 1200)
        self.assertEqual(c_arm["metrics"]["total_output_bytes"]["rework_observed"], 800)
        self.assertEqual(c_arm["steps"]["recovered_causes"]["mixed"], 1)
        self.assertEqual(c_arm["tokens"]["total_tokens"], 680)
        ctrl_disk = json.loads((ctrl_root / step_schema.ARM_FILE).read_text(encoding="utf-8"))
        self.assertEqual(ctrl_disk["outcome_by_ack"]["recovered"]["confirmed"], 1)
        var_disk = json.loads(
            (self.trial_root / "variant" / step_schema.ARM_FILE).read_text(encoding="utf-8")
        )
        self.assertEqual(var_disk["outcome_by_ack"]["first_pass"]["confirmed"], 1)
        # Variant foreign call & foreign step are caught and block winning!
        self.assertTrue(v_arm["reconciliation"]["gaps_detected"])
        self.assertEqual(v_arm["reconciliation"]["calls"]["all"]["extra_calls"], 1)
        self.assertEqual(v_arm["reconciliation"]["steps"]["extra_efficiency1_steps"], 1)
        self.assertIsNone(v_arm["metrics"]["total_output_bytes"]["conservative_upper"])
        self.assertNotIn(res["verdict"]["status"], ("broxy_scoped_win", "full_observed_win"))
