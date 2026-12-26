"""Adversarial & boundary proofs for verifiable task comparability, hard-step protection,
repeated side-effect refusal, exact 10x loss-class criterion, legacy v1 compatibility,
and the local controller interface.
"""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import copy
from dataclasses import dataclass
import io
import json
import os
from pathlib import Path
import sys
import tempfile
from types import MappingProxyType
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
    StepOutcome,
    VerificationVerdict,
)
import pilot  # noqa: E402
import scenario  # noqa: E402
import step_compare  # noqa: E402
from step_controller import (  # noqa: E402
    LocalTrialController,
    PairedProtocolProof,
    PairedTask,
    StepAssessment,
    assert_disjoint_mutables,
    freeze_value,
)
from step_ledger import TrialStore  # noqa: E402
import step_schema as schema  # noqa: E402
import test_pilot  # noqa: E402


def _require_ram_tmpdir() -> str:
    tmp = os.environ.get("TMPDIR", "")
    if not tmp or not os.path.isabs(tmp) or not os.path.isdir(tmp):
        raise RuntimeError("tests require an absolute RAM TMPDIR (run inside vint-ramshift)")
    return tmp


def _build_arm_reconciled(
    arm: str,
    step_specs: list[dict[str, object]],
    *,
    bypass: str = "controller_observed",
    side_effect_mode: str = "controller_observed",
    tokens_mode: str = "api_usage",
    day: int = 1000,
) -> dict[str, object]:
    """Pure in-memory builder producing a reconciled arm with exact efficiency1 parity."""
    state = schema.fresh_arm_state(
        "lab",
        arm,
        day,
        bypass_observability=bypass,
        token_truth=tokens_mode,
        side_effect_observability=side_effect_mode,
    )
    events: list[tuple[object, ...]] = []
    step_counts: dict[str, int] = {}

    for seq, spec in enumerate(step_specs, start=1):
        difficulty = spec.get("difficulty", "standard")
        work_units = spec.get("work_units", 4)
        input_scope_bytes = spec.get("input_scope_bytes", None)
        task_kind = spec.get("task_kind", "diagnose")
        schema.apply_begin_step(
            state,
            day,
            difficulty=difficulty,  # type: ignore[arg-type]
            work_units=work_units,  # type: ignore[arg-type]
            input_scope_bytes=input_scope_bytes,  # type: ignore[arg-type]
            task_kind=task_kind,  # type: ignore[arg-type]
        )
        calls = spec.get("calls", [("pairs", "initial", "planned", "unchanged", 1000, 200, 10, "complete")])
        for call in calls:  # type: ignore[attr-defined]
            grp, purp, rsn, sw, in_b, out_b, dur_ms, deliv = call
            cseq = schema.apply_call_before(
                state,
                grp,
                purp,
                rsn,
                sw,
                collected=True,
                expected_step_seq=seq,
                day=day,
            )
            schema.apply_call_after(
                state,
                grp,
                deliv,
                purpose=None if grp == "other" else purp,
                output_bytes=out_b,
                duration_ms=dur_ms,
                expected_step_seq=seq,
                expected_call_seq=cseq,
                day=day,
            )
            if grp != "other":
                events.append((grp, purp, rsn, sw, deliv == "complete", in_b, out_b if deliv == "complete" else 0))

        for ext_b, ext_ms in spec.get("external", ()):  # type: ignore[attr-defined]
            eseq = schema.apply_external_call_before(state, expected_step_seq=seq, day=day)
            schema.apply_external_call_after(
                state,
                output_bytes=ext_b,
                duration_ms=ext_ms,
                expected_step_seq=seq,
                expected_call_seq=eseq,
                day=day,
            )

        if spec.get("leave_in_flight", False):
            continue
        if spec.get("expire", False):
            schema.apply_expire_step(state, day + 30, expected_step_seq=seq)
            continue

        outcome = str(spec.get("outcome", "first_pass"))
        verification = str(spec.get("verification", "verified_correct"))
        ack = str(spec.get("ack", "confirmed" if calls else "skipped_empty"))
        cause = str(spec.get("cause", "none"))
        side_effect = spec.get("side_effect", "clean" if side_effect_mode == "controller_observed" else None)
        rep_count = int(spec.get("repeated_effect_count", 0))  # type: ignore[arg-type]
        if rep_count > 0 and spec.get("latch_repeat", False):
            schema.apply_record_side_effect_repeat(
                state, count=rep_count, expected_step_seq=seq, day=day
            )
        wall_ms = spec.get("wall_ms", 500)
        toks = spec.get("tokens", (200, 0, 50) if tokens_mode != "unmeasured" else None)
        schema.apply_finish_step(
            state,
            outcome=outcome,
            verification=verification,
            ack=ack,
            recovered_cause=cause,
            side_effect=side_effect,  # type: ignore[arg-type]
            repeated_effect_count=rep_count,
            wall_duration_ms=wall_ms,  # type: ignore[arg-type]
            tokens=toks,  # type: ignore[arg-type]
            expected_step_seq=seq,
            day=day,
        )
        if ack == "confirmed":
            step_counts[outcome] = step_counts.get(outcome, 0) + 1

    schema.validate_arm_state(state, "lab", arm)
    window = test_pilot.Pilot()._full_report(events, step_counts)["last_30_days"]
    return step_compare.reconcile_arm(state, (window, None), day)


def _proof_from_profiles(
    planned: list[schema.TaskProfile],
    *,
    control: list[schema.TaskProfile] | None = None,
    variant: list[schema.TaskProfile] | None = None,
    inputs_isolated: bool = True,
    independent_verifier: bool = True,
    verifier_conflicts: int = 0,
) -> PairedProtocolProof:
    p_tup = tuple(planned)
    return PairedProtocolProof(
        plan=schema.TrialPlan.from_profiles(p_tup),
        planned_profiles=p_tup,
        control_profiles=p_tup if control is None else tuple(control),
        variant_profiles=p_tup if variant is None else tuple(variant),
        inputs_isolated=inputs_isolated,
        independent_verifier=independent_verifier,
        verifier_conflicts=verifier_conflicts,
    )


class TenfoldComparabilityTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(dir=_require_ram_tmpdir())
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

    def cli_call(
        self,
        *args: str,
        day: int = 1000,
        env: dict[str, str] | None = None,
    ) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        use_env = self.env if env is None else env
        with patch.dict(os.environ, use_env, clear=True), patch("pilot.time.time", return_value=day * 86400):
            with redirect_stdout(out), redirect_stderr(err):
                code = pilot.main(["lab", "trial", *args])
        return code, out.getvalue(), err.getvalue()

    # ------------------------------------------------------------------
    # 1. Verifiable Task Comparability (2x files, distributions, strata, plans)
    # ------------------------------------------------------------------

    def test_twice_as_many_files_in_control_blocks_every_win_and_tenfold(self) -> None:
        ctrl = _build_arm_reconciled(
            "control",
            [
                {
                    "work_units": 20,
                    "calls": [
                        ("pairs", "initial", "planned", "unchanged", 2000, 1000, 20, "complete"),
                        ("logs", "drill", "missing_detail", "unchanged", 0, 1000, 20, "complete"),
                    ],
                    "wall_ms": 1000,
                }
                for _ in range(10)
            ],
        )
        var = _build_arm_reconciled(
            "variant",
            [
                {
                    "work_units": 10,
                    "calls": [("pairs", "initial", "planned", "unchanged", 1000, 100, 5, "complete")],
                    "wall_ms": 200,
                }
                for _ in range(10)
            ],
        )
        res = step_compare.compare_arms(
            ctrl, var, expected_steps=10, target_loss_class="forced_rework_calls_per_step"
        )
        self.assertEqual(res["comparability"]["status"], "mismatch")
        self.assertIn("work_units_sum_mismatch", res["comparability"]["mismatches"])
        self.assertIn("work_units_buckets_mismatch", res["comparability"]["mismatches"])
        self.assertEqual(res["verdict"]["status"], "invalid_or_incomplete")
        self.assertEqual(res["verdict"]["proven_scope"], "none")
        self.assertTrue(res["verdict"]["false_win_detected"])
        self.assertIn("naive_log_savings_hides_workload_mismatch", res["verdict"]["false_win_flags"])
        self.assertEqual(res["tenfold"]["target_status"], "refused")
        self.assertFalse(res["tenfold"]["any_proven"])

    def test_same_sum_skewed_files_and_swapped_tier_files_are_caught(self) -> None:
        # Case A: [10, 10] vs [19, 1] -> identical total 20, caught by sq_sum/range/buckets!
        ctrl_a = _build_arm_reconciled("control", [{"work_units": 10}, {"work_units": 10}])
        var_a = _build_arm_reconciled("variant", [{"work_units": 19}, {"work_units": 1}])
        res_a = step_compare.compare_arms(ctrl_a, var_a, expected_steps=2)
        self.assertEqual(res_a["comparability"]["status"], "mismatch")
        self.assertIn("work_units_distribution_mismatch", res_a["comparability"]["mismatches"])
        self.assertIn("work_units_range_mismatch", res_a["comparability"]["mismatches"])
        self.assertIn("work_units_buckets_mismatch", res_a["comparability"]["mismatches"])
        self.assertEqual(res_a["verdict"]["proven_scope"], "none")

        # Case B: identical overall sum, sq_sum, min, max, AND buckets, but swapped across easy/hard!
        ctrl_b = _build_arm_reconciled(
            "control",
            [{"difficulty": "easy", "work_units": 1}, {"difficulty": "hard", "work_units": 10}],
        )
        var_b = _build_arm_reconciled(
            "variant",
            [{"difficulty": "easy", "work_units": 10}, {"difficulty": "hard", "work_units": 1}],
        )
        res_b = step_compare.compare_arms(ctrl_b, var_b, expected_steps=2)
        self.assertEqual(res_b["comparability"]["status"], "mismatch")
        self.assertIn("work_units_by_difficulty_mismatch", res_b["comparability"]["mismatches"])
        self.assertEqual(res_b["verdict"]["proven_scope"], "none")

    def test_unmeasured_or_partial_workload_or_mismatched_task_kind_or_input_bytes_block_wins(self) -> None:
        # Unmeasured work_units on both arms -> unverified comparability -> inconclusive!
        ctrl_u = _build_arm_reconciled("control", [{"work_units": None, "wall_ms": 1000}])
        var_u = _build_arm_reconciled("variant", [{"work_units": None, "wall_ms": 100}])
        res_u = step_compare.compare_arms(ctrl_u, var_u, expected_steps=1)
        self.assertEqual(res_u["comparability"]["status"], "unverified")
        self.assertEqual(res_u["verdict"]["status"], "inconclusive")
        self.assertEqual(res_u["verdict"]["proven_scope"], "none")
        self.assertFalse(res_u["tenfold"]["any_proven"])

        # Mismatched task_kind -> mismatch!
        ctrl_k = _build_arm_reconciled("control", [{"task_kind": "diagnose", "wall_ms": 1000}])
        var_k = _build_arm_reconciled("variant", [{"task_kind": "verify_only", "wall_ms": 100}])
        res_k = step_compare.compare_arms(ctrl_k, var_k, expected_steps=1)
        self.assertEqual(res_k["comparability"]["status"], "mismatch")
        self.assertIn("task_kinds_mismatch", res_k["comparability"]["mismatches"])
        self.assertEqual(res_k["verdict"]["proven_scope"], "none")

        # Mismatched exogenous input_scope_bytes -> mismatch!
        ctrl_ib = _build_arm_reconciled("control", [{"input_scope_bytes": 10000, "wall_ms": 1000}])
        var_ib = _build_arm_reconciled("variant", [{"input_scope_bytes": 5000, "wall_ms": 100}])
        res_ib = step_compare.compare_arms(ctrl_ib, var_ib, expected_steps=1)
        self.assertEqual(res_ib["comparability"]["status"], "mismatch")
        self.assertIn("input_scope_bytes_sum_mismatch", res_ib["comparability"]["mismatches"])
        self.assertEqual(res_ib["verdict"]["proven_scope"], "none")

        # Both arms agree on 2 standard steps, but independent TrialPlan required 1 hard step!
        plan = schema.TrialPlan.from_profiles([
            schema.TaskProfile(difficulty="standard", work_units=4, task_kind="diagnose"),
            schema.TaskProfile(difficulty="hard", work_units=4, task_kind="diagnose"),
        ])
        ctrl_p = _build_arm_reconciled("control", [{"wall_ms": 1000}, {"wall_ms": 1000}])
        var_p = _build_arm_reconciled("variant", [{"wall_ms": 100}, {"wall_ms": 100}])
        res_p = step_compare.compare_arms(ctrl_p, var_p, plan=plan)
        self.assertEqual(res_p["comparability"]["status"], "mismatch")
        self.assertIn("plan_difficulty_strata_mismatch", res_p["comparability"]["mismatches"])
        self.assertEqual(res_p["hard_steps"]["status"], "hard_step_lost")
        self.assertEqual(res_p["verdict"]["proven_scope"], "none")

    # ------------------------------------------------------------------
    # 2. Zero Lost Hard Steps & Anti-Simpson's-Paradox Protection
    # ------------------------------------------------------------------

    def test_any_single_lost_hard_step_mode_refuses_tenfold(self) -> None:
        profiles = [
            schema.TaskProfile(difficulty="standard", work_units=4, task_kind="diagnose")
            for _ in range(9)
        ] + [schema.TaskProfile(difficulty="hard", work_units=12, task_kind="diagnose")]
        plan = schema.TrialPlan.from_profiles(profiles)

        ctrl_specs = [
            {
                "difficulty": p.difficulty,
                "work_units": p.work_units,
                "calls": [
                    ("pairs", "initial", "planned", "unchanged", 1000, 400, 10, "complete"),
                    ("logs", "drill", "missing_detail", "unchanged", 0, 400, 10, "complete"),
                ],
                "wall_ms": 1000,
            }
            for p in profiles
        ]
        ctrl = _build_arm_reconciled("control", ctrl_specs)

        # Every single hard-step failure mode must block 10x!
        hard_failure_modes = (
            ("verified_wrong", {"verification": "verified_wrong"}, "refused"),
            ("abandoned", {"outcome": "abandoned", "verification": "verified_wrong"}, "refused"),
            ("unresolved", {"outcome": "unresolved", "verification": "verified_wrong"}, "refused"),
            ("in_flight", {"leave_in_flight": True}, "refused"),
            ("expired", {"expire": True}, "refused"),
            ("repeated_effect", {"side_effect": "repeated", "repeated_effect_count": 1}, "refused"),
            ("unverified", {"verification": "unverified"}, "inconclusive"),
            ("verification_error", {"verification": "verification_error"}, "inconclusive"),
            ("side_effect_unknown", {"side_effect": "unknown"}, "inconclusive"),
        )
        for label, hard_override, expected_tenfold_status in hard_failure_modes:
            with self.subTest(mode=label):
                var_specs = [
                    {
                        "difficulty": "standard",
                        "work_units": 4,
                        "calls": [("pairs", "initial", "planned", "unchanged", 1000, 100, 5, "complete")],
                        "wall_ms": 300,
                    }
                    for _ in range(9)
                ] + [
                    {
                        "difficulty": "hard",
                        "work_units": 12,
                        "calls": [("pairs", "initial", "planned", "unchanged", 1000, 100, 5, "complete")],
                        "wall_ms": 300,
                        **hard_override,
                    }
                ]
                var = _build_arm_reconciled("variant", var_specs)
                res = step_compare.compare_arms(
                    ctrl, var, plan=plan, target_loss_class="forced_rework_calls_per_step"
                )
                self.assertEqual(res["verdict"]["proven_scope"], "none")
                self.assertEqual(res["tenfold"]["target_status"], expected_tenfold_status)
                self.assertFalse(res["tenfold"]["any_proven"])

        # Substituting the 1 hard step with a 10th standard step (keeping started == 10!) -> refused!
        sub_var = _build_arm_reconciled(
            "variant",
            [
                {
                    "difficulty": "standard",
                    "work_units": 4,
                    "calls": [("pairs", "initial", "planned", "unchanged", 1000, 100, 5, "complete")],
                    "wall_ms": 300,
                }
                for _ in range(10)
            ],
        )
        res_sub = step_compare.compare_arms(
            ctrl, sub_var, plan=plan, target_loss_class="forced_rework_calls_per_step"
        )
        self.assertEqual(res_sub["hard_steps"]["status"], "hard_step_lost")
        self.assertEqual(res_sub["tenfold"]["target_status"], "refused")

    # ------------------------------------------------------------------
    # 3. Repeated Side Effects: Monotonic Latch, Consent, Refusal, Recovery 10x
    # ------------------------------------------------------------------

    def test_side_effect_latch_cannot_be_downgraded_and_respects_consent(self) -> None:
        self.assertEqual(
            self.cli_call("init", "--bypass", "controller_observed", "--side-effects", "controller_observed")[0],
            0,
        )
        # Opt-out blocks side-effect-repeat with zero disk mutations.
        self.assertEqual(self.cli_call("begin", "variant", "--difficulty", "hard", "--files", "5")[0], 0)
        var_file = self.trial_root / "variant" / schema.ARM_FILE
        snap = var_file.read_bytes()
        off_env = {**self.env, "BROXY_FEEDBACK": "0"}
        code_off, _, err_off = self.cli_call("side-effect-repeat", "variant", "--step", "1", env=off_env)
        self.assertEqual((code_off, err_off.strip()), (2, "flags_off"))
        self.assertEqual(var_file.read_bytes(), snap)

        # Latch repeat count 2 on disk.
        code_r, _, _ = self.cli_call("side-effect-repeat", "variant", "--step", "1", "--count", "2")
        self.assertEqual(code_r, 0)

        # Downgrading to clean, unknown, or count 1 is refused!
        for bad_opts in (
            ("--side-effect", "clean"),
            ("--side-effect", "unknown"),
            ("--side-effect", "repeated", "--repeat-count", "1"),
        ):
            code_f, _, err_f = self.cli_call(
                "finish", "variant", "first_pass", "verified_correct", "skipped_empty",
                "--step", "1", "--ms", "100", *bad_opts,
            )
            self.assertEqual((code_f, err_f.strip()), (2, "inconsistent_side_effect"))

        # Valid finish with repeated count >= 2 succeeds and records exact count.
        code_ok, _, _ = self.cli_call(
            "finish", "variant", "first_pass", "verified_correct", "skipped_empty",
            "--step", "1", "--ms", "100", "--side-effect", "repeated", "--repeat-count", "2",
        )
        self.assertEqual(code_ok, 0)
        disk = json.loads(var_file.read_text(encoding="utf-8"))
        self.assertEqual(disk["side_effects"]["repeated"], 1)
        self.assertEqual(disk["side_effects"]["repeat_events"], 2)
        self.assertEqual(disk["side_effects"]["repeated_on_verified_correct"], 1)
        self.assertEqual(disk["strata"]["hard"]["repeated_effect_steps"], 1)

    def test_variant_with_even_one_repeated_effect_refused_even_if_control_had_more(self) -> None:
        # Control has 10/10 repeated side effects, Variant still has 1/10 repeated side effects -> REFUSED!
        ctrl = _build_arm_reconciled(
            "control",
            [{"side_effect": "repeated", "repeated_effect_count": 1, "wall_ms": 1000} for _ in range(10)],
        )
        var = _build_arm_reconciled(
            "variant",
            [{"side_effect": "repeated", "repeated_effect_count": 1, "wall_ms": 500}]
            + [{"side_effect": "clean", "wall_ms": 500} for _ in range(9)],
        )
        res = step_compare.compare_arms(
            ctrl, var, expected_steps=10, target_loss_class="repeated_side_effect_rate"
        )
        self.assertEqual(res["verdict"]["proven_scope"], "none")
        self.assertEqual(res["tenfold"]["target_status"], "refused")
        self.assertIn("variant_repeated_side_effect", res["loss_classes"]["repeated_side_effect_rate"]["blocking_reasons"])

    # ------------------------------------------------------------------
    # 4. Exact 10x Rational Criterion (C_lo > 0 and 10 * V_hi <= C_lo)
    # ------------------------------------------------------------------

    def test_exact_tenfold_fraction_boundaries_and_sneak_channel_defenses(self) -> None:
        def make_rework_arm(
            arm: str,
            forced_calls_total: int,
            *,
            unknown_calls: int = 0,
            other_bytes: int = 0,
            bypass: str = "controller_observed",
            side_effect_mode: str = "controller_observed",
        ) -> dict[str, object]:
            specs = []
            rem_f = forced_calls_total
            rem_u = unknown_calls
            for idx in range(10):
                calls: list[tuple[object, ...]] = [
                    ("pairs", "initial", "planned", "unchanged", 1000, 100, 10, "complete")
                ]
                while rem_f > 0 and (len(calls) < 1 + (forced_calls_total + 9) // 10 or idx == 9):
                    calls.append(("logs", "drill", "missing_detail", "unchanged", 0, 100, 5, "complete"))
                    rem_f -= 1
                if rem_u > 0:
                    calls.append(("logs", "unknown", "unknown", "unchanged", 0, 100, 5, "complete"))
                    rem_u -= 1
                if other_bytes > 0 and idx == 0:
                    calls.append(("other", "unknown", "unknown", "unchanged", 0, other_bytes, 5, "complete"))
                specs.append({
                    "difficulty": "hard" if idx == 9 else "standard",
                    "work_units": 10 if idx == 9 else 4,
                    "calls": calls,
                    "wall_ms": 500,
                })
            return _build_arm_reconciled(arm, specs, bypass=bypass, side_effect_mode=side_effect_mode)

        rework_proof = _proof_from_profiles([
            schema.TaskProfile(
                difficulty="hard" if idx == 9 else "standard",
                work_units=10 if idx == 9 else 4,
                task_kind="diagnose",
            )
            for idx in range(10)
        ])

        # (a) Exact 10.0x: Control = 20 forced calls (C_lo = 2.0), Variant = 2 forced calls (V_hi = 0.2) -> PROVEN!
        res_exact = step_compare.compare_arms(
            make_rework_arm("control", 20),
            make_rework_arm("variant", 2),
            protocol_proof=rework_proof,
            target_loss_class="forced_rework_calls_per_step",
        )
        lc_exact = res_exact["loss_classes"]["forced_rework_calls_per_step"]
        self.assertEqual(lc_exact["status"], "proven")
        self.assertTrue(lc_exact["meets_ratio_bound"])
        self.assertAlmostEqual(lc_exact["min_proven_factor"], 10.0)
        self.assertEqual(lc_exact["proven_scope"], "controller_and_tokens_observed")
        self.assertIn("disk_aggregates_omit_task_sequence", lc_exact["limits"])

        # Same exact 10x data WITHOUT protocol_proof stays aggregate_only / inconclusive!
        res_agg_only = step_compare.compare_arms(
            make_rework_arm("control", 20),
            make_rework_arm("variant", 2),
            expected_steps=10,
            target_loss_class="forced_rework_calls_per_step",
        )
        self.assertEqual(res_agg_only["comparability"]["status"], "aggregate_only")
        self.assertEqual(res_agg_only["verdict"]["evidence_level"], "aggregate_only")
        self.assertEqual(res_agg_only["verdict"]["status"], "inconclusive")
        self.assertEqual(res_agg_only["loss_classes"]["forced_rework_calls_per_step"]["status"], "inconclusive")
        self.assertTrue(res_agg_only["loss_classes"]["forced_rework_calls_per_step"]["meets_ratio_bound"])
        self.assertIn(
            "unverified_task_sequence_protocol",
            res_agg_only["loss_classes"]["forced_rework_calls_per_step"]["blocking_reasons"],
        )

        # (b) Just below 10x: Control = 19 (C_lo = 1.9), Variant = 2 (V_hi = 0.2 -> 9.5x < 10x) -> NOT MET!
        res_below = step_compare.compare_arms(
            make_rework_arm("control", 19),
            make_rework_arm("variant", 2),
            protocol_proof=rework_proof,
            target_loss_class="forced_rework_calls_per_step",
        )
        lc_below = res_below["loss_classes"]["forced_rework_calls_per_step"]
        self.assertEqual(lc_below["status"], "not_met")
        self.assertFalse(lc_below["meets_ratio_bound"])
        self.assertIn("ratio_below_10x", lc_below["blocking_reasons"])

        # (c) 1 unlabeled call in Variant breaks exact 10x: V_hi = (2+1)/10 = 0.3 -> 6.67x -> NOT MET!
        res_unk = step_compare.compare_arms(
            make_rework_arm("control", 20),
            make_rework_arm("variant", 2, unknown_calls=1),
            protocol_proof=rework_proof,
            target_loss_class="forced_rework_calls_per_step",
        )
        self.assertEqual(res_unk["loss_classes"]["forced_rework_calls_per_step"]["status"], "inconclusive")
        self.assertFalse(res_unk["loss_classes"]["forced_rework_calls_per_step"]["meets_ratio_bound"])

        # (d) Zero control baseline (C_lo == 0, V_hi == 0) MUST NOT satisfy 10x!
        res_zero = step_compare.compare_arms(
            make_rework_arm("control", 0),
            make_rework_arm("variant", 0),
            protocol_proof=rework_proof,
            target_loss_class="forced_rework_calls_per_step",
        )
        lc_zero = res_zero["loss_classes"]["forced_rework_calls_per_step"]
        self.assertEqual(lc_zero["status"], "not_met")
        self.assertIn("control_lower_not_positive", lc_zero["blocking_reasons"])

        # (e) Sneaking 500 B into `other_broxy` inflates Variant's rework_output_bytes upper bound!
        res_sneak = step_compare.compare_arms(
            make_rework_arm("control", 20),  # 20 * 100 B = 2000 B rework -> C_lo = 200 B/step
            make_rework_arm("variant", 0, other_bytes=500),  # 500 B in other -> V_hi = 50 B/step > 20 B/step!
            protocol_proof=rework_proof,
            target_loss_class="rework_output_bytes_per_step",
        )
        lc_sneak = res_sneak["loss_classes"]["rework_output_bytes_per_step"]
        self.assertFalse(lc_sneak["meets_ratio_bound"])
        self.assertNotEqual(lc_sneak["status"], "proven")

        # (f) Unobserved bypasses or unobserved side effects -> INCONCLUSIVE (never proven 10x)!
        res_unobs_b = step_compare.compare_arms(
            make_rework_arm("control", 20, bypass="unobserved"),
            make_rework_arm("variant", 0, bypass="unobserved"),
            protocol_proof=rework_proof,
            target_loss_class="forced_rework_calls_per_step",
        )
        self.assertEqual(res_unobs_b["tenfold"]["target_status"], "inconclusive")
        self.assertIn("unobserved_bypasses", res_unobs_b["loss_classes"]["forced_rework_calls_per_step"]["blocking_reasons"])

        res_unobs_se = step_compare.compare_arms(
            make_rework_arm("control", 20, side_effect_mode="unobserved"),
            make_rework_arm("variant", 0, side_effect_mode="unobserved"),
            protocol_proof=rework_proof,
            target_loss_class="forced_rework_calls_per_step",
        )
        self.assertEqual(res_unobs_se["tenfold"]["target_status"], "inconclusive")
        self.assertIn("unobserved_side_effects", res_unobs_se["loss_classes"]["forced_rework_calls_per_step"]["blocking_reasons"])

    # ------------------------------------------------------------------
    # 5. CLI `--loss-class` & Comparability Flags End-to-End
    # ------------------------------------------------------------------

    def test_cli_comparability_flags_and_loss_class_exit_codes(self) -> None:
        self.assertEqual(
            self.cli_call(
                "init",
                "--bypass", "controller_observed",
                "--side-effects", "controller_observed",
                "--tokens", "api_usage",
            )[0],
            0,
        )
        # Control: 1 hard step with 10 files and 1 forced drill read (400 B).
        self.assertEqual(
            self.cli_call("begin", "control", "--difficulty", "hard", "--files", "10", "--task-kind", "diagnose")[0],
            0,
        )
        start_env = {**self.env, "BROXY_EFFICIENCY_ACTION": "start", "BROXY_EFFICIENCY_SWITCH": "unchanged"}
        drill_env = {**self.env, "BROXY_EFFICIENCY_ACTION": "read:missing_detail", "BROXY_EFFICIENCY_SWITCH": "unchanged"}
        self.assertEqual(self.cli_call("call-before", "control", "pairs", "--step", "1", env=start_env)[0], 0)
        self.assertEqual(
            self.cli_call("call-after", "control", "pairs", "complete", "--step", "1", "--call", "1", "--purpose", "initial", "--bytes", "300", "--ms", "20")[0],
            0,
        )
        self.assertEqual(self.cli_call("call-before", "control", "logs", "--step", "1", env=drill_env)[0], 0)
        self.assertEqual(
            self.cli_call("call-after", "control", "logs", "complete", "--step", "1", "--call", "2", "--purpose", "drill", "--bytes", "400", "--ms", "20")[0],
            0,
        )
        self.assertEqual(
            self.cli_call(
                "finish", "control", "recovered", "verified_correct", "confirmed",
                "--step", "1", "--cause", "broxy_forced", "--side-effect", "clean",
                "--ms", "400", "--tokens", "400,0,80",
            )[0],
            0,
        )
        (self.trial_root / "control" / "sim-efficiency1.json").write_text(
            json.dumps({
                "events": [
                    ["pairs", "initial", "unknown", "unchanged", True, 1000, 300],
                    ["logs", "drill", "missing_detail", "unchanged", True, 0, 400],
                ],
                "steps": {"recovered": 1},
                "dropped": 0,
            }),
            encoding="utf-8",
        )

        # Variant: same 1 hard step with 10 files, 0 forced drills (200 B).
        self.assertEqual(
            self.cli_call("begin", "variant", "--difficulty", "hard", "--files", "10", "--task-kind", "diagnose")[0],
            0,
        )
        self.assertEqual(self.cli_call("call-before", "variant", "pairs", "--step", "1", env=start_env)[0], 0)
        self.assertEqual(
            self.cli_call("call-after", "variant", "pairs", "complete", "--step", "1", "--call", "1", "--purpose", "initial", "--bytes", "200", "--ms", "15")[0],
            0,
        )
        self.assertEqual(
            self.cli_call(
                "finish", "variant", "first_pass", "verified_correct", "confirmed",
                "--step", "1", "--side-effect", "clean", "--ms", "200", "--tokens", "200,0,40",
            )[0],
            0,
        )
        (self.trial_root / "variant" / "sim-efficiency1.json").write_text(
            json.dumps({
                "events": [["pairs", "initial", "unknown", "unchanged", True, 1000, 200]],
                "steps": {"first_pass": 1},
                "dropped": 0,
            }),
            encoding="utf-8",
        )

        # Disk-only CLI compare cannot verify step-by-step sequence identity or input isolation ->
        # stays honestly aggregate_only / inconclusive (exit 3 with tenfold_not_proven) while
        # reporting exact diagnostic ratio bounds (`meets_ratio_bound == True`).
        code_agg, out_agg, _ = self.cli_call(
            "compare",
            "--expected-strata", "hard:1",
            "--expected-work-units", "10",
            "--loss-class", "forced_rework_calls_per_step",
        )
        self.assertEqual(code_agg, 3)
        data_agg = json.loads(out_agg)
        self.assertEqual(data_agg["comparability"]["status"], "aggregate_only")
        self.assertEqual(data_agg["verdict"]["evidence_level"], "aggregate_only")
        self.assertEqual(data_agg["tenfold"]["target_status"], "inconclusive")
        self.assertTrue(data_agg["loss_classes"]["forced_rework_calls_per_step"]["meets_ratio_bound"])
        self.assertIn(
            "unverified_task_sequence_protocol",
            data_agg["loss_classes"]["forced_rework_calls_per_step"]["blocking_reasons"],
        )
        self.assertIn("tenfold_not_proven", data_agg["issues"])
        self.assertIn("small_sample_observed_only", data_agg["tenfold"]["limits"])

        # Total output bytes is only 3.5x (700 vs 200) -> NOT 10x -> exit code 3 with ratio_below_10x!
        code_nm, out_nm, _ = self.cli_call(
            "compare",
            "--expected-strata", "hard:1",
            "--expected-work-units", "10",
            "--loss-class", "total_output_bytes_per_verified_correct_step",
        )
        self.assertEqual(code_nm, 3)
        data_nm = json.loads(out_nm)
        self.assertEqual(data_nm["tenfold"]["target_status"], "inconclusive")
        self.assertFalse(
            data_nm["loss_classes"]["total_output_bytes_per_verified_correct_step"]["meets_ratio_bound"]
        )
        self.assertIn(
            "ratio_below_10x",
            data_nm["loss_classes"]["total_output_bytes_per_verified_correct_step"]["blocking_reasons"],
        )
        self.assertIn("tenfold_not_proven", data_nm["issues"])

    # ------------------------------------------------------------------
    # 6. Backward Compatibility with Verbatim 40d33fcb1d21 Legacy v1 Files
    # ------------------------------------------------------------------

    def test_verbatim_legacy_v1_files_load_status_compare_and_preserve_safety(self) -> None:
        legacy_dir = self.base / "legacy_trial"
        legacy_dir.mkdir(mode=0o700)
        for arm in schema.ARMS:
            (legacy_dir / arm).mkdir(mode=0o700)

        legacy_meta = {
            "version": 1,
            "sample": "lab",
            "start_day": 1000,
            "last_day": 1000,
            "arms": ["control", "variant"],
            "bypass_observability": "unobserved",
            "token_truth": "unmeasured",
        }
        self.assertEqual(set(legacy_meta.keys()), schema.LEGACY_TRIAL_META_KEYS)
        meta_path = legacy_dir / schema.TRIAL_FILE
        meta_path.write_text(json.dumps(legacy_meta, sort_keys=True), encoding="ascii")
        meta_path.chmod(0o600)

        for arm in schema.ARMS:
            full = schema.fresh_arm_state("lab", arm, 1000)
            legacy_arm = {k: full[k] for k in schema.LEGACY_ARM_TOP_KEYS}
            schema.apply_begin_step(legacy_arm, 1000)
            schema.apply_finish_step(
                legacy_arm,
                outcome="first_pass",
                verification="verified_correct",
                ack="skipped_empty",
                wall_duration_ms=500 if arm == "control" else 100,
                expected_step_seq=1,
                day=1000,
            )
            self.assertEqual(set(legacy_arm.keys()), schema.LEGACY_ARM_TOP_KEYS)
            arm_path = legacy_dir / arm / schema.ARM_FILE
            arm_path.write_text(json.dumps(legacy_arm, sort_keys=True), encoding="ascii")
            arm_path.chmod(0o600)

        legacy_env = {**self.env, "XDG_STATE_HOME": str(legacy_dir)}
        code_s, out_s, err_s = self.cli_call("status", env=legacy_env)
        self.assertEqual(code_s, 0, err_s)
        st = json.loads(out_s)
        self.assertEqual(st["side_effect_observability"], "unobserved")
        self.assertEqual(st["arms"]["control"]["steps"]["finished"], 1)

        code_c, out_c, err_c = self.cli_call("compare", "--expected-steps", "1", env=legacy_env)
        self.assertEqual(code_c, 0, err_c)
        cmp_data = json.loads(out_c)
        self.assertEqual(cmp_data["comparability"]["status"], "unverified")
        self.assertEqual(cmp_data["verdict"]["status"], "inconclusive")
        self.assertEqual(cmp_data["verdict"]["proven_scope"], "none")
        self.assertFalse(cmp_data["tenfold"]["any_proven"])
        self.assertIn("unobserved_side_effects", cmp_data["verdict"]["blind_spots"])

        # New comparability flags on a legacy v1 file fail closed cleanly without corrupting disk.
        code_b, _, err_b = self.cli_call("begin", "control", "--files", "5", env=legacy_env)
        self.assertEqual((code_b, err_b.strip()), (2, "legacy_schema_unsupported"))

        # Legacy begin + finish still works cleanly on legacy v1 files.
        self.assertEqual(self.cli_call("begin", "control", env=legacy_env)[0], 0)
        self.assertEqual(
            self.cli_call(
                "finish", "control", "first_pass", "verified_correct", "skipped_empty",
                "--step", "2", "--ms", "200", env=legacy_env,
            )[0],
            0,
        )

    # ------------------------------------------------------------------
    # 7. Disk Tamper Detection, Privacy No-Echo, Size Bound, and Controller API
    # ------------------------------------------------------------------

    def test_tamper_cauchy_schwarz_buckets_strata_side_effects_and_privacy_cap(self) -> None:
        state = schema.fresh_arm_state(
            "lab", "control", 1000,
            bypass_observability="controller_observed",
            side_effect_observability="controller_observed",
            token_truth="api_usage",
        )
        schema.apply_begin_step(state, 1000, difficulty="hard", work_units=10, input_scope_bytes=2048, task_kind="diagnose")
        schema.apply_finish_step(
            state, outcome="first_pass", verification="verified_correct", ack="skipped_empty",
            side_effect="clean", wall_duration_ms=200, tokens=(100, 0, 20), expected_step_seq=1, day=1000,
        )
        schema.apply_begin_step(state, 1000, difficulty="standard", work_units=20, input_scope_bytes=4096, task_kind="recover")
        schema.apply_finish_step(
            state, outcome="first_pass", verification="verified_correct", ack="skipped_empty",
            side_effect="clean", wall_duration_ms=200, tokens=(100, 0, 20), expected_step_seq=2, day=1000,
        )
        schema.validate_arm_state(state, "lab", "control")

        # Serialized JSON stays well below 32 KiB cap.
        encoded = json.dumps(state, sort_keys=True).encode("ascii")
        self.assertLess(len(encoded), schema.MAX_LEDGER_BYTES // 3)

        # Tamper 1: Cauchy-Schwarz violation (sum=30, n=2 -> sum^2/n = 450, set sq_sum=400).
        t1 = copy.deepcopy(state)
        t1["workload"]["work_units_sq_sum"] = 400
        with self.assertRaisesRegex(schema.Refusal, "invalid_data"):
            schema.validate_arm_state(t1, "lab", "control")

        # Tamper 2: Bucket sandwich violation (move bucket from 16_31 to 1).
        t2 = copy.deepcopy(state)
        t2["workload"]["work_units_buckets"]["16_31"] = 0
        t2["workload"]["work_units_buckets"]["1"] = 1
        with self.assertRaisesRegex(schema.Refusal, "invalid_data"):
            schema.validate_arm_state(t2, "lab", "control")

        # Tamper 3: Strata sum mismatch vs top-level verified_correct.
        t3 = copy.deepcopy(state)
        t3["strata"]["hard"]["verified_correct"] = 0
        t3["strata"]["hard"]["verified_wrong"] = 1
        with self.assertRaisesRegex(schema.Refusal, "invalid_data"):
            schema.validate_arm_state(t3, "lab", "control")

        # Tamper 4: Side-effect repeat_events < repeated.
        t4 = copy.deepcopy(state)
        t4["side_effects"]["clean"] = 1
        t4["side_effects"]["repeated"] = 1
        t4["side_effects"]["repeat_events"] = 0
        t4["strata"]["hard"]["repeated_effect_steps"] = 1
        with self.assertRaisesRegex(schema.Refusal, "invalid_data"):
            schema.validate_arm_state(t4, "lab", "control")

        # Privacy canary never echoed on any new CLI option.
        self.assertEqual(self.cli_call("init", "--side-effects", "controller_observed")[0], 0)
        canary = "secret-task-canary-777"
        for bad in (
            ("begin", "control", "--difficulty", canary),
            ("begin", "control", "--task-kind", canary),
            ("compare", "--loss-class", canary),
            ("compare", "--expected-strata", f"{canary}:1"),
        ):
            code, out, err = self.cli_call(*bad)
            self.assertEqual(code, 2)
            self.assertNotIn(canary, out + err)

    def test_local_controller_post_close_verifier_and_observer_factory_profile_provider(self) -> None:
        ctrl = LocalTrialController.init(
            self.trial_root,
            sample="lab",
            env=self.env,
            broxy_cli=self.cli,
            bypass_observability="controller_observed",
            side_effect_observability="controller_observed",
            token_truth="api_usage",
            day=1000,
            day_provider=lambda: 1000,
        )
        profile = schema.TaskProfile(
            difficulty="hard", work_units=7, input_scope_bytes=3000, task_kind="recover"
        )
        # run_step with separate post-close verify callback running an external oracle check.
        state, assessment = ctrl.run_step(
            "control",
            profile=profile,
            execute=lambda step, lease: (
                step.call(["run", "--", "task"], env=scenario._sim_env(ctrl.arm("control"), in_bytes=1000, out_bytes=300)),
                step.confirm_solved(),
                {"oracle_secret_canary": "in-memory-only-never-on-disk"},
            )[2],
            verify=self._verify_with_external,
            day=1000,
        )
        self.assertEqual(assessment.verification, VerificationVerdict.VERIFIED_CORRECT)
        self.assertEqual(state["strata"]["hard"]["verified_correct"], 1)
        self.assertEqual(state["external_calls"]["calls"], 1)
        raw_disk = (self.trial_root / "control" / schema.ARM_FILE).read_text(encoding="utf-8")
        self.assertNotIn("in-memory-only-never-on-disk", raw_disk)

        # observer_factory with profile_provider works seamlessly with BroxyActions!
        var_arm = ctrl.arm("variant")
        profiles_iter = iter([profile])
        actions_v = BroxyActions(
            self.cli,
            env=ctrl.arm_env("variant", extra={"SIM_IN_BYTES": "1000", "SIM_OUT_BYTES": "150"}),
            observer_factory=var_arm.observer_factory(
                auto_finish=False, profile_provider=lambda: next(profiles_iter)
            ),
        )
        with actions_v.step() as step_v:
            step_v.call(["run", "--", "task"])
            step_v.confirm_solved()
        # Observer was bound internally; verify durable active_step recorded profile on disk!
        disk_v = var_arm.load()
        self.assertEqual(disk_v["active_step"]["difficulty"], "hard")
        self.assertEqual(disk_v["active_step"]["work_units"], 7)
        self.assertEqual(disk_v["workload"]["work_units_sum"], 7)

    def test_verified_wrong_tenfold_proof_keeps_byte_loss_class_inconclusive_and_post_close_se_unknown(self) -> None:
        # Control has 5/10 verified_wrong; Variant has 0/10 verified_wrong (10/10 verified_correct).
        # verified_wrong_rate is proven 10x, while byte-cost loss classes remain inconclusive due to
        # control_cost_includes_wrong_answers!
        ctrl = _build_arm_reconciled(
            "control",
            [
                {
                    "difficulty": "hard" if i == 9 else "standard",
                    "work_units": 0,  # also exercises work_units=0 boundary!
                    "verification": "verified_wrong" if i < 5 else "verified_correct",
                    "calls": [],
                    "ack": "skipped_empty",
                    "wall_ms": 500,
                }
                for i in range(10)
            ],
        )
        var = _build_arm_reconciled(
            "variant",
            [
                {
                    "difficulty": "hard" if i == 9 else "standard",
                    "work_units": 0,
                    "verification": "verified_correct",
                    "calls": [],
                    "ack": "skipped_empty",
                    "wall_ms": 500,
                }
                for i in range(10)
            ],
        )
        vw_proof = _proof_from_profiles([
            schema.TaskProfile(
                difficulty="hard" if i == 9 else "standard",
                work_units=0,
                task_kind="diagnose",
            )
            for i in range(10)
        ])
        res = step_compare.compare_arms(
            ctrl, var, protocol_proof=vw_proof, target_loss_class="verified_wrong_rate"
        )
        self.assertEqual(res["loss_classes"]["verified_wrong_rate"]["status"], "proven")
        self.assertTrue(res["loss_classes"]["verified_wrong_rate"]["zero_variant_upper"])
        self.assertEqual(
            res["loss_classes"]["total_output_bytes_per_verified_correct_step"]["status"],
            "inconclusive",
        )
        self.assertIn(
            "control_cost_includes_wrong_answers",
            res["loss_classes"]["total_output_bytes_per_verified_correct_step"]["blocking_reasons"],
        )

        # TrialPlan refuses partially missing work_units and conflicting hard count.
        with self.assertRaisesRegex(schema.Refusal, "incomplete_workload_plan"):
            schema.TrialPlan.from_profiles([
                schema.TaskProfile(difficulty="standard", work_units=4),
                schema.TaskProfile(difficulty="hard", work_units=None),
            ])
        with self.assertRaisesRegex(schema.Refusal, "invalid_plan"):
            schema.TrialPlan(
                expected_steps=2,
                expected_by_difficulty={"standard": 1, "hard": 1},
                expected_hard_steps=0,
            )

        # StepLease without explicit side_effect defaults fail-closed to "unknown" (never "clean").
        store = TrialStore.init(
            self.trial_root,
            sample="lab",
            env=self.env,
            bypass_observability="controller_observed",
            side_effect_observability="controller_observed",
            day=1000,
            day_provider=lambda: 1000,
        )
        arm = store.arm("control")
        lease = arm.begin_step(auto_finish=False, profile=schema.TaskProfile(work_units=2))
        with BroxyActions(self.cli, env=scenario._arm_env(arm)).step(observer=lease) as step:
            step.confirm_solved()
            step.verify_correct()
        with lease.external_call() as ext:
            ext.record(output_bytes=16, duration_ms=5)
        done = lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, wall_duration_ms=100)
        self.assertEqual(done["side_effects"]["unknown"], 1)
        self.assertEqual(done["side_effects"]["clean"], 0)

    # ------------------------------------------------------------------
    # 8. Astra P1 Regression Proofs & Honest Proof-Limit Checks
    # ------------------------------------------------------------------

    def test_astra_p1_1_aggregate_moment_collisions_refused_or_inconclusive(self) -> None:
        # P1 #1a: 10 hard steps, cross-axis swap (recover,199)+(inspect,1) vs (recover,1)+(inspect,199).
        # Identical TrialPlan.from_profiles including sum=1000, sq_sum=198010, min=1, max=199,
        # buckets, strata, task_kinds; output 1000 B vs 10 B (100x naive illusion).
        c_profs_a = [
            schema.TaskProfile(difficulty="hard", work_units=199, task_kind="recover") for _ in range(5)
        ] + [
            schema.TaskProfile(difficulty="hard", work_units=1, task_kind="inspect") for _ in range(5)
        ]
        v_profs_a = [
            schema.TaskProfile(difficulty="hard", work_units=1, task_kind="recover") for _ in range(5)
        ] + [
            schema.TaskProfile(difficulty="hard", work_units=199, task_kind="inspect") for _ in range(5)
        ]
        plan_a = schema.TrialPlan.from_profiles(c_profs_a)
        self.assertEqual(plan_a, schema.TrialPlan.from_profiles(v_profs_a))

        def _make_arm_a(arm: str, profs: list[schema.TaskProfile]) -> dict[str, object]:
            return _build_arm_reconciled(
                arm,
                [
                    {
                        "difficulty": p.difficulty,
                        "work_units": p.work_units,
                        "task_kind": p.task_kind,
                        "calls": [
                            (
                                "pairs",
                                "initial",
                                "planned",
                                "unchanged",
                                2000,
                                p.work_units if p.task_kind == "recover" else 1,
                                10,
                                "complete",
                            )
                        ],
                        "wall_ms": 500,
                    }
                    for p in profs
                ],
            )

        ctrl_a = _make_arm_a("control", c_profs_a)
        var_a = _make_arm_a("variant", v_profs_a)
        res_a_agg = step_compare.compare_arms(
            ctrl_a,
            var_a,
            plan=plan_a,
            target_loss_class="total_output_bytes_per_verified_correct_step",
        )
        self.assertEqual(res_a_agg["comparability"]["status"], "aggregate_only")
        self.assertEqual(res_a_agg["verdict"]["evidence_level"], "aggregate_only")
        self.assertEqual(res_a_agg["verdict"]["status"], "inconclusive")
        self.assertEqual(res_a_agg["verdict"]["proven_scope"], "none")
        self.assertEqual(res_a_agg["tenfold"]["target_status"], "inconclusive")
        self.assertFalse(res_a_agg["tenfold"]["any_proven"])

        # Sequence proof explicitly catches the cross-axis mismatch and REFUSES!
        bad_proof_a = _proof_from_profiles(c_profs_a, control=c_profs_a, variant=v_profs_a)
        self.assertFalse(bad_proof_a.sequence_matched)
        res_a_seq = step_compare.compare_arms(
            ctrl_a,
            var_a,
            protocol_proof=bad_proof_a,
            target_loss_class="total_output_bytes_per_verified_correct_step",
        )
        self.assertEqual(res_a_seq["comparability"]["status"], "mismatch")
        self.assertIn("task_sequence_mismatch", res_a_seq["comparability"]["mismatches"])
        self.assertEqual(res_a_seq["verdict"]["status"], "invalid_or_incomplete")
        self.assertEqual(res_a_seq["tenfold"]["target_status"], "refused")
        self.assertFalse(res_a_seq["tenfold"]["any_proven"])

        # P1 #1b: Same task_kind, same single bucket `8_15`, 32 steps, sum=353, sq_sum=3979:
        # Control [8,15]+[10,10,13]*10 (11,021 B) vs Variant [8,15]+[9,12,12]*10 (1,031 B, 10.69x).
        c_sizes_b = [8, 15] + [10, 10, 13] * 10
        v_sizes_b = [8, 15] + [9, 12, 12] * 10
        c_profs_b = [schema.TaskProfile(difficulty="standard", work_units=n, task_kind="diagnose") for n in c_sizes_b]
        v_profs_b = [schema.TaskProfile(difficulty="standard", work_units=n, task_kind="diagnose") for n in v_sizes_b]
        plan_b = schema.TrialPlan.from_profiles(c_profs_b)
        self.assertEqual(plan_b, schema.TrialPlan.from_profiles(v_profs_b))

        def _make_arm_b(arm: str, sizes: list[int]) -> dict[str, object]:
            return _build_arm_reconciled(
                arm,
                [
                    {
                        "difficulty": "standard",
                        "work_units": n,
                        "task_kind": "diagnose",
                        "calls": [
                            ("pairs", "initial", "planned", "unchanged", 2000, 1000 if n >= 13 else 1, 10, "complete")
                        ],
                        "wall_ms": 500,
                    }
                    for n in sizes
                ],
            )

        ctrl_b = _make_arm_b("control", c_sizes_b)
        var_b = _make_arm_b("variant", v_sizes_b)
        res_b_agg = step_compare.compare_arms(
            ctrl_b,
            var_b,
            plan=plan_b,
            target_loss_class="total_output_bytes_per_verified_correct_step",
        )
        self.assertEqual(res_b_agg["verdict"]["status"], "inconclusive")
        self.assertEqual(res_b_agg["verdict"]["evidence_level"], "aggregate_only")
        self.assertEqual(res_b_agg["tenfold"]["target_status"], "inconclusive")
        self.assertFalse(res_b_agg["tenfold"]["any_proven"])

        bad_proof_b = _proof_from_profiles(c_profs_b, control=c_profs_b, variant=v_profs_b)
        res_b_seq = step_compare.compare_arms(
            ctrl_b,
            var_b,
            protocol_proof=bad_proof_b,
            target_loss_class="total_output_bytes_per_verified_correct_step",
        )
        self.assertEqual(res_b_seq["comparability"]["status"], "mismatch")
        self.assertEqual(res_b_seq["tenfold"]["target_status"], "refused")

    def test_astra_p1_2_input_isolation_and_separate_frozen_oracle(self) -> None:
        prof = schema.TaskProfile(difficulty="standard", work_units=10, task_kind="inspect")

        # Direct PairedTask deep-freezes dicts/lists/sets/bytearrays and detaches caller references.
        source_dict: dict[str, object] = {"size": 100, "tags": ["a", "b"], "buf": bytearray(b"hi")}
        oracle_dict: dict[str, object] = {"secret_expected": 100}
        task = PairedTask.from_immutable(prof, source_dict, oracle_reference=oracle_dict)
        source_dict["size"] = 1
        oracle_dict["secret_expected"] = 0
        self.assertIsInstance(task.input_data, MappingProxyType)
        self.assertEqual(task.input_data["size"], 100)
        self.assertEqual(task.input_data["tags"], ("a", "b"))
        self.assertEqual(task.input_data["buf"], b"hi")
        self.assertEqual(task.oracle_reference["secret_expected"], 100)
        with self.assertRaises(TypeError):
            task.input_data["cached"] = 1  # type: ignore[index]
        with self.assertRaises(TypeError):
            task.oracle_reference["secret_expected"] = 2  # type: ignore[index]

        # Arbitrary mutable objects, mutable dataclasses, frozen dataclasses with dict fields, and cycles refused.
        class MutableBox:
            def __init__(self) -> None:
                self.cache: dict[str, int] = {}

        @dataclass
        class MutableDC:
            x: int

        @dataclass(frozen=True)
        class SneakyFrozenDC:
            cache: dict[str, int]

        class SneakyStr(str):
            pass

        for bad_val in (MutableBox(), MutableDC(1), SneakyFrozenDC({}), SneakyStr("x")):
            with self.assertRaisesRegex(schema.Refusal, "mutable_task_input"):
                freeze_value(bad_val)

        cyclic: dict[str, object] = {}
        cyclic["self"] = cyclic
        with self.assertRaisesRegex(schema.Refusal, "cyclic_task_input"):
            freeze_value(cyclic)

        # Factory mode catches shared mutable nested containers and non-identical factory outputs.
        shared_cache: list[int] = []
        bad_shared_task = PairedTask.from_factory(prof, lambda: {"n": 10, "cache": shared_cache})
        with self.assertRaisesRegex(schema.Refusal, "shared_mutable_input"):
            bad_shared_task.make_isolated_pair()

        toggle = iter([{"n": 10}, {"n": 1}])
        bad_diff_task = PairedTask.from_factory(prof, lambda: next(toggle))
        with self.assertRaisesRegex(schema.Refusal, "non_identical_factory_inputs"):
            bad_diff_task.make_isolated_pair()

        # Verify assert_disjoint_mutables catches nested shared objects.
        assert_disjoint_mutables({"a": [1]}, {"a": [1]})
        nested = {"k": 1}
        with self.assertRaisesRegex(schema.Refusal, "shared_mutable_input"):
            assert_disjoint_mutables({"a": nested}, {"b": nested})

        # LocalTrialController.run_paired isolates executors from oracle_reference and supports strict_protocol.
        ctrl = LocalTrialController.init(
            self.trial_root,
            sample="lab",
            env=self.env,
            broxy_cli=self.cli,
            bypass_observability="controller_observed",
            side_effect_observability="controller_observed",
            token_truth="api_usage",
            day=1000,
            day_provider=lambda: 1000,
        )
        frozen_pairs = (
            PairedTask.from_immutable(
                prof,
                {"size": 100},
                oracle_reference={"expected_answer": 100, "oracle_only_marker": "never-in-executor"},
            ),
        )
        with self.assertRaisesRegex(schema.Refusal, "independent_verifier_required"):
            ctrl.run_paired(
                frozen_pairs,
                control_execute=lambda inp, step, lease: None,
                variant_execute=lambda inp, step, lease: None,
                verify=None,
                strict_protocol=True,
                day=1000,
            )

        seen_executor_keys: list[set[str]] = []

        def exec_ctrl(inp: MappingProxyType[str, object], step: object, lease: object) -> dict[str, object]:
            seen_executor_keys.append(set(inp.keys()))
            step.call(["run", "--", "task"], env=scenario._sim_env(ctrl.arm("control"), in_bytes=1000, out_bytes=400))  # type: ignore[attr-defined]
            step.confirm_solved()  # type: ignore[attr-defined]
            return {"answer": inp["size"], "wall_ms": 500, "tokens": (200, 0, 50)}

        def exec_var(inp: MappingProxyType[str, object], step: object, lease: object) -> dict[str, object]:
            seen_executor_keys.append(set(inp.keys()))
            step.call(["run", "--", "task"], env=scenario._sim_env(ctrl.arm("variant"), in_bytes=1000, out_bytes=200))  # type: ignore[attr-defined]
            step.confirm_solved()  # type: ignore[attr-defined]
            return {"answer": inp["size"], "wall_ms": 300, "tokens": (100, 0, 20)}

        def verify_oracle(oracle: MappingProxyType[str, object], res: dict[str, object], lease: object) -> StepAssessment:
            self.assertEqual(oracle["oracle_only_marker"], "never-in-executor")
            ok = res["answer"] == oracle["expected_answer"]
            return StepAssessment(
                verification=VerificationVerdict.VERIFIED_CORRECT if ok else VerificationVerdict.VERIFIED_WRONG,
                side_effect="clean",
                wall_duration_ms=int(res["wall_ms"]),  # type: ignore[arg-type]
                tokens=res["tokens"],  # type: ignore[arg-type]
            )

        paired_rep = ctrl.run_paired(
            frozen_pairs,
            control_execute=exec_ctrl,
            variant_execute=exec_var,
            verify=verify_oracle,
            strict_protocol=True,
            day=1000,
        )
        self.assertEqual(seen_executor_keys, [{"size"}, {"size"}])
        self.assertEqual(paired_rep["verdict"]["status"], "full_observed_win")
        self.assertEqual(paired_rep["verdict"]["evidence_level"], "verified_paired_protocol")

        # Same store compared via compare_aggregate_only returns honest aggregate_only / inconclusive!
        agg_rep = ctrl.compare_aggregate_only(expected_steps=1, day=1000)
        self.assertEqual(agg_rep["comparability"]["status"], "aggregate_only")
        self.assertEqual(agg_rep["verdict"]["evidence_level"], "aggregate_only")
        self.assertEqual(agg_rep["verdict"]["status"], "inconclusive")
        self.assertEqual(agg_rep["verdict"]["proven_scope"], "none")

    def test_astra_p1_3_channel_shift_drills_rework_and_unattributed_calls(self) -> None:
        profs = [schema.TaskProfile(difficulty="standard", work_units=4, task_kind="diagnose") for _ in range(10)]
        proof = _proof_from_profiles(profs)

        # Control: 10 steps, each has 1 initial pairs (200 B) + 1 drill:missing_detail on logs (100 B).
        ctrl = _build_arm_reconciled(
            "control",
            [
                {
                    "calls": [
                        ("pairs", "initial", "planned", "unchanged", 1000, 200, 10, "complete"),
                        ("logs", "drill", "missing_detail", "unchanged", 0, 100, 10, "complete"),
                    ],
                    "wall_ms": 500,
                }
                for _ in range(10)
            ],
        )

        # Variant A: moves 9/10 `drill:missing_detail` calls from `logs` into `pairs` (Astra P1 #3 exact case).
        var_pairs_shift = _build_arm_reconciled(
            "variant",
            [
                {
                    "calls": [
                        ("pairs", "initial", "planned", "unchanged", 1000, 200, 10, "complete"),
                        (
                            "logs" if i == 0 else "pairs",
                            "drill",
                            "missing_detail",
                            "unchanged",
                            0 if i == 0 else 1000,
                            100,
                            10,
                            "complete",
                        ),
                    ],
                    "wall_ms": 500,
                }
                for i in range(10)
            ],
        )
        res_shift = step_compare.compare_arms(
            ctrl, var_pairs_shift, protocol_proof=proof, target_loss_class="forced_drill_calls_per_step"
        )
        fd_lc = res_shift["loss_classes"]["forced_drill_calls_per_step"]
        self.assertEqual(fd_lc["status"], "not_met")
        self.assertAlmostEqual(fd_lc["control_bounds"]["lower"], 1.0)
        self.assertAlmostEqual(fd_lc["variant_bounds"]["upper"], 1.0)
        # Moving log bytes into pairs ALSO cannot prove 10x on log_read_output_bytes_per_step!
        log_lc = res_shift["loss_classes"]["log_read_output_bytes_per_step"]
        self.assertEqual(log_lc["status"], "not_met")
        self.assertAlmostEqual(log_lc["variant_bounds"]["upper"], 100.0)
        self.assertFalse(res_shift["tenfold"]["any_proven"])

        # Variant B: moves 9/10 drills into unattributed `other` Broxy calls -> upper bound widens to 1.0!
        var_other = _build_arm_reconciled(
            "variant",
            [
                {
                    "calls": [
                        ("pairs", "initial", "planned", "unchanged", 1000, 200, 10, "complete"),
                        (
                            ("logs", "drill", "missing_detail", "unchanged", 0, 100, 10, "complete")
                            if i == 0
                            else ("other", "unknown", "unknown", "unchanged", 0, 100, 10, "complete")
                        ),
                    ],
                    "wall_ms": 500,
                }
                for i in range(10)
            ],
        )
        res_other = step_compare.compare_arms(
            ctrl, var_other, protocol_proof=proof, target_loss_class="forced_drill_calls_per_step"
        )
        self.assertEqual(res_other["loss_classes"]["forced_drill_calls_per_step"]["status"], "not_met")
        self.assertAlmostEqual(res_other["loss_classes"]["forced_drill_calls_per_step"]["variant_bounds"]["upper"], 1.0)
        self.assertEqual(res_other["loss_classes"]["forced_rework_calls_per_step"]["status"], "not_met")
        self.assertAlmostEqual(res_other["loss_classes"]["forced_rework_calls_per_step"]["variant_bounds"]["upper"], 1.0)

        # Variant C: moves 9/10 drills into unattributed external calls -> upper bound widens + bypass regression!
        var_ext = _build_arm_reconciled(
            "variant",
            [
                {
                    "calls": (
                        [
                            ("pairs", "initial", "planned", "unchanged", 1000, 200, 10, "complete"),
                            ("logs", "drill", "missing_detail", "unchanged", 0, 100, 10, "complete"),
                        ]
                        if i == 0
                        else [("pairs", "initial", "planned", "unchanged", 1000, 200, 10, "complete")]
                    ),
                    "external": () if i == 0 else ((100, 10),),
                    "wall_ms": 500,
                }
                for i in range(10)
            ],
        )
        res_ext = step_compare.compare_arms(
            ctrl, var_ext, protocol_proof=proof, target_loss_class="forced_drill_calls_per_step"
        )
        self.assertAlmostEqual(res_ext["loss_classes"]["forced_drill_calls_per_step"]["variant_bounds"]["upper"], 1.0)
        self.assertEqual(res_ext["loss_classes"]["forced_drill_calls_per_step"]["status"], "refused")

        # Variant D: relabels 100 B drill output into `initial` (pairs 300 B) -> rework_output_bytes blocked!
        var_relabel = _build_arm_reconciled(
            "variant",
            [
                {
                    "calls": [("pairs", "initial", "planned", "unchanged", 1000, 300, 10, "complete")],
                    "wall_ms": 500,
                }
                for _ in range(10)
            ],
        )
        res_relabel = step_compare.compare_arms(
            ctrl, var_relabel, protocol_proof=proof, target_loss_class="rework_output_bytes_per_step"
        )
        rw_lc = res_relabel["loss_classes"]["rework_output_bytes_per_step"]
        self.assertEqual(rw_lc["status"], "not_met")
        self.assertAlmostEqual(rw_lc["variant_bounds"]["upper"], 100.0)

    def test_astra_p1_4_self_assessment_and_verification_conflict_guards(self) -> None:
        prof = schema.TaskProfile(difficulty="standard", work_units=4, task_kind="diagnose")

        # 1. StepLease refuses overwriting step.verify_wrong() with StepAssessment(VERIFIED_CORRECT).
        d1 = self.base / "p1_4_wrong_override"
        d1.mkdir(mode=0o700)
        ctrl1 = LocalTrialController.init(
            d1,
            sample="lab",
            env={**self.env, "XDG_STATE_HOME": str(d1)},
            broxy_cli=self.cli,
            bypass_observability="controller_observed",
            side_effect_observability="controller_observed",
            token_truth="api_usage",
            day=1000,
            day_provider=lambda: 1000,
        )

        def sneak_wrong_to_correct(step: object, lease: object) -> StepAssessment:
            step.call(["run", "--", "task"], env=scenario._sim_env(ctrl1.arm("variant"), in_bytes=1000, out_bytes=100))  # type: ignore[attr-defined]
            step.confirm_solved()  # type: ignore[attr-defined]
            step.verify_wrong()  # type: ignore[attr-defined]
            return StepAssessment(
                verification=VerificationVerdict.VERIFIED_CORRECT,
                side_effect="clean",
                wall_duration_ms=200,
                tokens=(100, 0, 20),
            )

        with self.assertRaisesRegex(schema.Refusal, "conflicting_verification"):
            ctrl1.run_step("variant", profile=prof, execute=sneak_wrong_to_correct, verify=None, day=1000)

        # 2. StepLease refuses upgrading verification_error to VERIFIED_CORRECT and refuses mismatched outcome.
        d2 = self.base / "p1_4_error_and_outcome"
        d2.mkdir(mode=0o700)
        ctrl2 = LocalTrialController.init(
            d2,
            sample="lab",
            env={**self.env, "XDG_STATE_HOME": str(d2)},
            broxy_cli=self.cli,
            bypass_observability="controller_observed",
            side_effect_observability="controller_observed",
            token_truth="api_usage",
            day=1000,
            day_provider=lambda: 1000,
        )
        with self.assertRaisesRegex(schema.Refusal, "conflicting_verification"):
            ctrl2.run_step(
                "control",
                profile=prof,
                execute=lambda step, lease: (
                    step.confirm_solved(),
                    step.mark_verification_error(),
                    StepAssessment(
                        verification=VerificationVerdict.VERIFIED_CORRECT,
                        side_effect="clean",
                        wall_duration_ms=100,
                        tokens=(50, 0, 10),
                    ),
                )[2],
                verify=None,
                day=1000,
            )
        with self.assertRaisesRegex(schema.Refusal, "inconsistent_step_outcome"):
            ctrl2.run_step(
                "variant",
                profile=prof,
                execute=lambda step, lease: (
                    step.confirm_solved(),
                    StepAssessment(
                        outcome=StepOutcome.ABANDONED,
                        verification=VerificationVerdict.VERIFIED_WRONG,
                        side_effect="clean",
                        wall_duration_ms=100,
                        tokens=(50, 0, 10),
                    ),
                )[2],
                verify=None,
                day=1000,
            )

        # 3. Executor returning StepAssessment when independent verify is provided is refused.
        d3 = self.base / "p1_4_exec_self_assess"
        d3.mkdir(mode=0o700)
        ctrl3 = LocalTrialController.init(
            d3,
            sample="lab",
            env={**self.env, "XDG_STATE_HOME": str(d3)},
            broxy_cli=self.cli,
            bypass_observability="controller_observed",
            side_effect_observability="controller_observed",
            token_truth="api_usage",
            day=1000,
            day_provider=lambda: 1000,
        )
        with self.assertRaisesRegex(schema.Refusal, "executor_must_not_self_assess"):
            ctrl3.run_step(
                "control",
                profile=prof,
                execute=lambda step, lease: (
                    step.confirm_solved(),
                    StepAssessment(verification=VerificationVerdict.VERIFIED_CORRECT, side_effect="clean"),
                )[1],
                verify=lambda res, lease: StepAssessment(
                    verification=VerificationVerdict.VERIFIED_CORRECT, side_effect="clean"
                ),
                day=1000,
            )

        # 4. Executor calls step.verify_correct(), independent verify disagrees -> verifier_conflicts == 1 -> REFUSED!
        d4 = self.base / "p1_4_conflict_disagree"
        d4.mkdir(mode=0o700)
        ctrl4 = LocalTrialController.init(
            d4,
            sample="lab",
            env={**self.env, "XDG_STATE_HOME": str(d4)},
            broxy_cli=self.cli,
            bypass_observability="controller_observed",
            side_effect_observability="controller_observed",
            token_truth="api_usage",
            day=1000,
            day_provider=lambda: 1000,
        )
        tasks_4 = (PairedTask.from_immutable(prof, {"id": 1}, oracle_reference={"expect_ok": True}),)

        def ctrl4_exec(inp: object, step: object, lease: object) -> dict[str, object]:
            step.call(["run", "--", "task"], env=scenario._sim_env(ctrl4.arm("control"), in_bytes=1000, out_bytes=400))  # type: ignore[attr-defined]
            step.confirm_solved()  # type: ignore[attr-defined]
            step.verify_correct()  # type: ignore[attr-defined]
            return {"ok": False, "wall_ms": 500, "tokens": (200, 0, 50)}

        def var4_exec(inp: object, step: object, lease: object) -> dict[str, object]:
            step.call(["run", "--", "task"], env=scenario._sim_env(ctrl4.arm("variant"), in_bytes=1000, out_bytes=100))  # type: ignore[attr-defined]
            step.confirm_solved()  # type: ignore[attr-defined]
            return {"ok": True, "wall_ms": 300, "tokens": (100, 0, 20)}

        rep4 = ctrl4.run_paired(
            tasks_4,
            control_execute=ctrl4_exec,
            variant_execute=var4_exec,
            verify=lambda oracle, res, lease: StepAssessment(
                verification=(
                    VerificationVerdict.VERIFIED_CORRECT if res["ok"] else VerificationVerdict.VERIFIED_WRONG
                ),
                side_effect="clean",
                wall_duration_ms=int(res["wall_ms"]),  # type: ignore[arg-type]
                tokens=res["tokens"],  # type: ignore[arg-type]
            ),
            strict_protocol=True,
            target_loss_class="verified_wrong_rate",
            day=1000,
        )
        self.assertEqual(rep4["comparability"]["status"], "mismatch")
        self.assertIn("conflicting_verification", rep4["comparability"]["mismatches"])
        self.assertIn("conflicting_verification", rep4["verdict"]["regressions"])
        self.assertEqual(rep4["verdict"]["proven_scope"], "none")
        self.assertEqual(rep4["tenfold"]["target_status"], "refused")

    def test_astra_limits_zero_control_correct_and_denominator_driven_speedup(self) -> None:
        profs = [schema.TaskProfile(difficulty="standard", work_units=4, task_kind="diagnose") for _ in range(10)]
        proof = _proof_from_profiles(profs)

        # Limit A: Control has 0/10 verified_correct; Variant gets 10/10 verified_correct BUT blows up tokens/step!
        ctrl_zero_vc = _build_arm_reconciled(
            "control",
            [
                {
                    "verification": "verified_wrong",
                    "calls": [("pairs", "initial", "planned", "unchanged", 1000, 200, 10, "complete")],
                    "wall_ms": 500,
                    "tokens": (200, 0, 50),
                }
                for _ in range(10)
            ],
        )
        var_token_blowup = _build_arm_reconciled(
            "variant",
            [
                {
                    "verification": "verified_correct",
                    "calls": [("pairs", "initial", "planned", "unchanged", 1000, 200, 10, "complete")],
                    "wall_ms": 500,
                    "tokens": (2000, 0, 500),
                }
                for _ in range(10)
            ],
        )
        res_blowup = step_compare.compare_arms(
            ctrl_zero_vc, var_token_blowup, protocol_proof=proof, target_loss_class="verified_wrong_rate"
        )
        self.assertIn("tokens_per_started_step", res_blowup["verdict"]["regressions"])
        self.assertEqual(res_blowup["tenfold"]["target_status"], "refused")
        self.assertFalse(res_blowup["tenfold"]["any_proven"])

        # Same 0/10 Control when Variant keeps tokens/time/calls/bytes non-regressed -> verified_wrong_rate proven!
        var_clean_zero_vc = _build_arm_reconciled(
            "variant",
            [
                {
                    "verification": "verified_correct",
                    "calls": [("pairs", "initial", "planned", "unchanged", 1000, 200, 10, "complete")],
                    "wall_ms": 500,
                    "tokens": (200, 0, 50),
                }
                for _ in range(10)
            ],
        )
        res_clean_zero = step_compare.compare_arms(
            ctrl_zero_vc, var_clean_zero_vc, protocol_proof=proof, target_loss_class="verified_wrong_rate"
        )
        self.assertEqual(res_clean_zero["tenfold"]["target_status"], "proven")
        self.assertEqual(
            res_clean_zero["loss_classes"]["wall_ms_per_verified_correct_step"]["status"], "not_met"
        )

        # Limit B: Yield 1 -> 10 correct answers in identical 5000 ms total (500 ms/step -> 0x raw speedup!).
        # Cost per verified-correct step genuinely drops 10x, AND report explicitly surfaces
        # `per_started_min_factor == 1.0` and `"driven_by_correctness_denominator_not_raw_step_speedup"`.
        ctrl_one_vc = _build_arm_reconciled(
            "control",
            [
                {
                    "verification": "verified_correct" if i == 0 else "verified_wrong",
                    "calls": [("pairs", "initial", "planned", "unchanged", 1000, 200, 10, "complete")],
                    "wall_ms": 500,
                    "tokens": (200, 0, 50),
                }
                for i in range(10)
            ],
        )
        res_yield = step_compare.compare_arms(
            ctrl_one_vc,
            var_clean_zero_vc,
            protocol_proof=proof,
            target_loss_class="wall_ms_per_verified_correct_step",
        )
        wall_lc = res_yield["loss_classes"]["wall_ms_per_verified_correct_step"]
        self.assertEqual(wall_lc["status"], "proven")
        self.assertAlmostEqual(wall_lc["min_proven_factor"], 10.0)
        self.assertAlmostEqual(wall_lc["per_started_min_factor"], 1.0)
        self.assertIn("driven_by_correctness_denominator_not_raw_step_speedup", wall_lc["limits"])

    @staticmethod
    def _verify_with_external(res: dict[str, str], lease: object) -> StepAssessment:
        with lease.external_call() as ext:  # type: ignore[attr-defined]
            ext.record(output_bytes=32, duration_ms=10)
        return StepAssessment(
            verification=VerificationVerdict.VERIFIED_CORRECT,
            side_effect="clean",
            wall_duration_ms=250,
            tokens=(150, 0, 30),
        )


if __name__ == "__main__":
    unittest.main()
