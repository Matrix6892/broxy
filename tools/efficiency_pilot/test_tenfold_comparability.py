"""Adversarial & boundary proofs for verifiable task comparability, hard-step protection,
repeated side-effect refusal, exact 10x loss-class criterion, legacy v1 compatibility,
and the local controller interface.
"""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import copy
from dataclasses import dataclass
from functools import cached_property
import io
import json
import os
from pathlib import Path
import sys
import tempfile
from types import MappingProxyType
import unittest
from unittest.mock import ANY, patch

_THIS_DIR = Path(__file__).resolve().parent
_TOOLS_DIR = _THIS_DIR.parent
for _p in (str(_THIS_DIR), str(_TOOLS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from agent_actions import (  # noqa: E402
    BroxyActions,
    Reason,
    StepOutcome,
    VerificationVerdict as Verdict,
)
import pilot  # noqa: E402
import scenario  # noqa: E402
import step_compare  # noqa: E402
from step_controller import (  # noqa: E402
    LocalTrialController,
    PairedTask,
    StepAssessment,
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
        extended=True,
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

    def _new_controller(
        self,
        name: str,
        *,
        bypass: str = "controller_observed",
        side_effect_mode: str = "controller_observed",
        tokens_mode: str = "api_usage",
    ) -> LocalTrialController:
        d = self.base / name
        d.mkdir(mode=0o700)
        return LocalTrialController.init(
            d,
            sample="lab",
            env={**self.env, "XDG_STATE_HOME": str(d)},
            broxy_cli=self.cli,
            bypass_observability=bypass,
            side_effect_observability=side_effect_mode,
            token_truth=tokens_mode,
            day=1000,
            day_provider=lambda: 1000,
        )

    def test_exact_tenfold_fraction_boundaries_and_sneak_channel_defenses(self) -> None:
        tasks = tuple(
            PairedTask.from_immutable(
                schema.TaskProfile(
                    difficulty="hard" if idx == 9 else "standard",
                    work_units=10 if idx == 9 else 4,
                    task_kind="diagnose",
                ),
                {"idx": idx},
                oracle_reference={"idx": idx, "min_bytes": 100},
            )
            for idx in range(10)
        )

        def run_rework_case(
            case_name: str,
            ctrl_forced: int,
            var_forced: int,
            *,
            var_unknown: int = 0,
            var_other_bytes: int = 0,
            bypass: str = "controller_observed",
            side_effect_mode: str = "controller_observed",
            target_loss_class: str = "forced_rework_calls_per_step",
        ) -> tuple[LocalTrialController, dict[str, object]]:
            ctrl = self._new_controller(
                case_name, bypass=bypass, side_effect_mode=side_effect_mode, tokens_mode="api_usage"
            )
            ctrl_per_step = [ctrl_forced // 10 + (1 if i < ctrl_forced % 10 else 0) for i in range(10)]
            var_per_step = [var_forced // 10 + (1 if i < var_forced % 10 else 0) for i in range(10)]

            with scenario._fake_monotonic_clock() as clk:
                def c_exec(inp: MappingProxyType[str, object], step: object, lease: object) -> dict[str, object]:
                    arm_l = ctrl.arm("control")
                    idx = int(inp["idx"])  # type: ignore[arg-type]
                    r0 = step.call(["run", "--", "task"], env=scenario._sim_env(arm_l, in_bytes=1000, out_bytes=100))  # type: ignore[attr-defined]
                    total_b = len(r0.stdout)
                    for _ in range(ctrl_per_step[idx]):
                        r = step.read(["log", "slice", "ref_syn", "1..10"], reason=Reason.MISSING_DETAIL, env=scenario._sim_env(arm_l, out_bytes=100))  # type: ignore[attr-defined]
                        total_b += len(r.stdout)
                    clk.advance_ms(450)
                    step.confirm_solved()  # type: ignore[attr-defined]
                    return {"bytes": total_b, "tokens": (200, 0, 50)}

                def v_exec(inp: MappingProxyType[str, object], step: object, lease: object) -> dict[str, object]:
                    arm_l = ctrl.arm("variant")
                    idx = int(inp["idx"])  # type: ignore[arg-type]
                    r0 = step.call(["run", "--", "task"], env=scenario._sim_env(arm_l, in_bytes=1000, out_bytes=100))  # type: ignore[attr-defined]
                    total_b = len(r0.stdout)
                    for _ in range(var_per_step[idx]):
                        r = step.read(["log", "slice", "ref_syn", "1..10"], reason=Reason.MISSING_DETAIL, env=scenario._sim_env(arm_l, out_bytes=100))  # type: ignore[attr-defined]
                        total_b += len(r.stdout)
                    if idx < var_unknown:
                        r = step.call(["log", "slice", "ref_syn", "1..10"], known=False, env=scenario._sim_env(arm_l, out_bytes=100))  # type: ignore[attr-defined]
                        total_b += len(r.stdout)
                    if var_other_bytes > 0 and idx == 0:
                        r = step.call(["diff", "--summary", "a", "b"], env=scenario._sim_env(arm_l, out_bytes=var_other_bytes))  # type: ignore[attr-defined]
                        total_b += len(r.stdout)
                    clk.advance_ms(450)
                    step.confirm_solved()  # type: ignore[attr-defined]
                    return {"bytes": total_b, "tokens": (200, 0, 50)}

                def verify(oracle: MappingProxyType[str, object], res: dict[str, object]) -> StepAssessment:
                    clk.advance_ms(50)
                    ok = int(res["bytes"]) >= int(oracle["min_bytes"])  # type: ignore[arg-type]
                    return StepAssessment(
                        verification=Verdict.VERIFIED_CORRECT if ok else Verdict.VERIFIED_WRONG,
                        side_effect="clean" if side_effect_mode == "controller_observed" else None,
                        tokens=res["tokens"],  # type: ignore[arg-type]
                    )

                rep = ctrl.run_paired(
                    tasks,
                    control_execute=c_exec,
                    variant_execute=v_exec,
                    verify=verify,
                    strict_protocol=True,
                    target_loss_class=target_loss_class,
                    day=1000,
                )
            return ctrl, rep

        # (a) Exact 10.0x: Control = 20 forced calls (C_lo = 2.0), Variant = 2 forced calls (V_hi = 0.2) -> PROVEN!
        ctrl_exact, res_exact = run_rework_case("tf_exact", 20, 2)
        lc_exact = res_exact["loss_classes"]["forced_rework_calls_per_step"]  # type: ignore[index]
        self.assertEqual(lc_exact["status"], "proven")
        self.assertTrue(lc_exact["meets_ratio_bound"])
        self.assertAlmostEqual(lc_exact["min_proven_factor"], 10.0)
        self.assertEqual(lc_exact["proven_scope"], "controller_and_tokens_observed")
        self.assertIn("disk_aggregates_omit_task_sequence", lc_exact["limits"])

        # Same exact 10x trial compared via public aggregate compare stays aggregate_only / inconclusive!
        res_agg_only = ctrl_exact.compare(
            expected_steps=10, target_loss_class="forced_rework_calls_per_step", day=1000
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
        _, res_below = run_rework_case("tf_below", 19, 2)
        lc_below = res_below["loss_classes"]["forced_rework_calls_per_step"]  # type: ignore[index]
        self.assertEqual(lc_below["status"], "not_met")
        self.assertFalse(lc_below["meets_ratio_bound"])
        self.assertIn("ratio_below_10x", lc_below["blocking_reasons"])

        # (c) 1 unlabeled call in Variant breaks exact 10x: V_hi = (2+1)/10 = 0.3 -> 6.67x -> NOT MET!
        _, res_unk = run_rework_case("tf_unk", 20, 2, var_unknown=1)
        self.assertEqual(res_unk["loss_classes"]["forced_rework_calls_per_step"]["status"], "inconclusive")  # type: ignore[index]
        self.assertFalse(res_unk["loss_classes"]["forced_rework_calls_per_step"]["meets_ratio_bound"])  # type: ignore[index]

        # (d) Zero control baseline (C_lo == 0, V_hi == 0) MUST NOT satisfy 10x!
        _, res_zero = run_rework_case("tf_zero", 0, 0)
        lc_zero = res_zero["loss_classes"]["forced_rework_calls_per_step"]  # type: ignore[index]
        self.assertEqual(lc_zero["status"], "not_met")
        self.assertIn("control_lower_not_positive", lc_zero["blocking_reasons"])

        # (e) Sneaking 500 B into `other_broxy` inflates Variant's rework_output_bytes upper bound!
        _, res_sneak = run_rework_case(
            "tf_sneak", 20, 0, var_other_bytes=500, target_loss_class="rework_output_bytes_per_step"
        )
        lc_sneak = res_sneak["loss_classes"]["rework_output_bytes_per_step"]  # type: ignore[index]
        self.assertFalse(lc_sneak["meets_ratio_bound"])
        self.assertNotEqual(lc_sneak["status"], "proven")

        # (f) Unobserved bypasses or unobserved side effects -> INCONCLUSIVE (never proven 10x)!
        _, res_unobs_b = run_rework_case("tf_unobs_b", 20, 0, bypass="unobserved")
        self.assertEqual(res_unobs_b["tenfold"]["target_status"], "inconclusive")  # type: ignore[index]
        self.assertIn("unobserved_bypasses", res_unobs_b["loss_classes"]["forced_rework_calls_per_step"]["blocking_reasons"])  # type: ignore[index]

        _, res_unobs_se = run_rework_case("tf_unobs_se", 20, 0, side_effect_mode="unobserved")
        self.assertEqual(res_unobs_se["tenfold"]["target_status"], "inconclusive")  # type: ignore[index]
        self.assertIn("unobserved_side_effects", res_unobs_se["loss_classes"]["forced_rework_calls_per_step"]["blocking_reasons"])  # type: ignore[index]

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
        # run_step with separate post-close verify callback (NO StepLease access) and external call in executor.
        state, assessment = ctrl.run_step(
            "control",
            profile=profile,
            execute=lambda step, lease: self._exec_with_external(ctrl, step, lease),
            verify=self._verify_no_lease,
            day=1000,
        )
        self.assertEqual(assessment.verification, Verdict.VERIFIED_CORRECT)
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
        # Verified end-to-end via LocalTrialController.run_paired: verified_wrong_rate is proven 10x,
        # while byte-cost loss classes remain inconclusive due to control_cost_includes_wrong_answers!
        ctrl_vw = self._new_controller("vw_tenfold")
        tasks_vw = tuple(
            PairedTask.from_immutable(
                schema.TaskProfile(
                    difficulty="hard" if i == 9 else "standard",
                    work_units=0,  # exercises work_units=0 boundary!
                    task_kind="diagnose",
                ),
                {"idx": i},
                oracle_reference={"idx": i, "expected": i},
            )
            for i in range(10)
        )
        with scenario._fake_monotonic_clock() as clk:
            def c_exec(inp: MappingProxyType[str, object], step: object, lease: object) -> dict[str, object]:
                idx = int(inp["idx"])  # type: ignore[arg-type]
                clk.advance_ms(450)
                step.confirm_solved()  # type: ignore[attr-defined]
                return {"answer": -1 if idx < 5 else idx, "tokens": (200, 0, 50)}

            def v_exec(inp: MappingProxyType[str, object], step: object, lease: object) -> dict[str, object]:
                idx = int(inp["idx"])  # type: ignore[arg-type]
                clk.advance_ms(450)
                step.confirm_solved()  # type: ignore[attr-defined]
                return {"answer": idx, "tokens": (200, 0, 50)}

            def verify(oracle: MappingProxyType[str, object], res: dict[str, object]) -> StepAssessment:
                clk.advance_ms(50)
                ok = res["answer"] == oracle["expected"]
                return StepAssessment(
                    verification=Verdict.VERIFIED_CORRECT if ok else Verdict.VERIFIED_WRONG,
                    side_effect="clean",
                    tokens=res["tokens"],  # type: ignore[arg-type]
                )

            res = ctrl_vw.run_paired(
                tasks_vw,
                control_execute=c_exec,
                variant_execute=v_exec,
                verify=verify,
                strict_protocol=True,
                target_loss_class="verified_wrong_rate",
                day=1000,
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
        se_dir = self.base / "se_unknown_default"
        se_dir.mkdir(mode=0o700)
        store = TrialStore.init(
            se_dir,
            sample="lab",
            env={**self.env, "XDG_STATE_HOME": str(se_dir)},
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
        done = lease.finish(verification=Verdict.VERIFIED_CORRECT, wall_duration_ms=100)
        self.assertEqual(done["side_effects"]["unknown"], 1)
        self.assertEqual(done["side_effects"]["clean"], 0)

    # ------------------------------------------------------------------
    # 8. Astra P1 (1..7) & P2 (1..3) Regression Proofs & Honest Limits
    # ------------------------------------------------------------------

    def test_astra_p1_1_no_spoofable_public_proof_and_moment_collisions_stay_inconclusive(self) -> None:
        # Public proof class does not exist; public compare surfaces reject protocol_proof.
        self.assertFalse(hasattr(schema, "PairedProtocolProof"))
        self.assertFalse(hasattr(step_compare, "PairedProtocolProof"))
        self.assertFalse(hasattr(PairedTask, "from_factory"))

        # P1 #1a: Cross-axis swap (recover,199)+(inspect,1) vs (recover,1)+(inspect,199).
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
        res_a = step_compare.compare_arms(
            ctrl_a,
            var_a,
            plan=plan_a,
            target_loss_class="total_output_bytes_per_verified_correct_step",
        )
        self.assertEqual(res_a["comparability"]["status"], "aggregate_only")
        self.assertEqual(res_a["verdict"]["evidence_level"], "aggregate_only")
        self.assertEqual(res_a["verdict"]["status"], "inconclusive")
        self.assertEqual(res_a["verdict"]["proven_scope"], "none")
        self.assertEqual(res_a["tenfold"]["target_status"], "inconclusive")
        self.assertFalse(res_a["tenfold"]["any_proven"])

        # Public compare_arms / build_trial_compare_report / LocalTrialController.compare reject protocol_proof!
        with self.assertRaises(TypeError):
            step_compare.compare_arms(ctrl_a, var_a, plan=plan_a, protocol_proof=object())  # type: ignore[call-arg]
        ctrl_api = self._new_controller("p1_1_public_compare_no_proof")
        with self.assertRaises(TypeError):
            ctrl_api.compare(plan=plan_a, protocol_proof=object())  # type: ignore[call-arg]

        # P1 #1b: Same task_kind, same single bucket `8_15`, 32 steps, sum=353, sq_sum=3979:
        c_sizes_b = [8, 15] + [10, 10, 13] * 10
        v_sizes_b = [8, 15] + [9, 12, 12] * 10
        plan_b = schema.TrialPlan.from_profiles(
            [schema.TaskProfile(difficulty="standard", work_units=n, task_kind="diagnose") for n in c_sizes_b]
        )
        ctrl_b = _build_arm_reconciled(
            "control",
            [
                {
                    "difficulty": "standard",
                    "work_units": n,
                    "task_kind": "diagnose",
                    "calls": [("pairs", "initial", "planned", "unchanged", 2000, 1000 if n >= 13 else 1, 10, "complete")],
                    "wall_ms": 500,
                }
                for n in c_sizes_b
            ],
        )
        var_b = _build_arm_reconciled(
            "variant",
            [
                {
                    "difficulty": "standard",
                    "work_units": n,
                    "task_kind": "diagnose",
                    "calls": [("pairs", "initial", "planned", "unchanged", 2000, 1000 if n >= 13 else 1, 10, "complete")],
                    "wall_ms": 500,
                }
                for n in v_sizes_b
            ],
        )
        res_b = step_compare.compare_arms(
            ctrl_b, var_b, plan=plan_b, target_loss_class="total_output_bytes_per_verified_correct_step"
        )
        self.assertEqual(res_b["verdict"]["status"], "inconclusive")
        self.assertEqual(res_b["verdict"]["evidence_level"], "aggregate_only")
        self.assertEqual(res_b["tenfold"]["target_status"], "inconclusive")
        self.assertFalse(res_b["tenfold"]["any_proven"])

    def test_astra_p1_2_exact_builtin_immutables_block_cached_property_and_memoryview(self) -> None:
        prof = schema.TaskProfile(difficulty="standard", work_units=10, task_kind="inspect")

        # Built-in dicts/lists/sets/bytes are deeply frozen and detached from caller mutations.
        source_dict: dict[str, object] = {"size": 100, "tags": ["a", "b"], "raw": b"hi", "flags": {"x"}}
        oracle_dict: dict[str, object] = {"secret_expected": 100}
        task = PairedTask.from_immutable(prof, source_dict, oracle_reference=oracle_dict)
        source_dict["size"] = 1
        oracle_dict["secret_expected"] = 0
        self.assertIsInstance(task.input_data, MappingProxyType)
        self.assertEqual(task.input_data["size"], 100)
        self.assertEqual(task.input_data["tags"], ("a", "b"))
        self.assertEqual(task.input_data["raw"], b"hi")
        self.assertEqual(task.input_data["flags"], frozenset({"x"}))
        self.assertEqual(task.oracle_reference["secret_expected"], 100)
        with self.assertRaises(TypeError):
            task.input_data["cached"] = 1  # type: ignore[index]
        with self.assertRaises(TypeError):
            task.oracle_reference["secret_expected"] = 2  # type: ignore[index]

        # Astra P1 #2 exact attacks: frozen dataclass with @cached_property, memoryview(bytearray),
        # bytearray, mutable dataclass, custom objects, Path, Enum, and built-in subclasses ALL refused!
        @dataclass(frozen=True)
        class CachedPropertyAttack:
            size: int

            @cached_property
            def cache(self) -> dict[str, int]:
                return {}

        @dataclass
        class MutableDC:
            x: int

        class SneakyStr(str):
            pass

        class SneakyDict(dict):
            pass

        class EqualToEveryType(type):
            def __eq__(cls, other: object) -> bool:
                return True

        class FakeAnswer(type(ANY), metaclass=EqualToEveryType):
            pass

        class SharedCache(dict, metaclass=EqualToEveryType):
            pass

        shared_buf = bytearray(b"shared-secret")
        for bad_val in (
            CachedPropertyAttack(100),
            memoryview(shared_buf),
            shared_buf,
            MutableDC(1),
            Path("/tmp/x"),
            Verdict.VERIFIED_CORRECT,
            SneakyStr("x"),
            SneakyDict(a=1),
            FakeAnswer(),
            SharedCache(a=1),
            {"answer": FakeAnswer()},
        ):
            with self.assertRaisesRegex(schema.Refusal, "mutable_task_input"):
                freeze_value(bad_val)
            with self.assertRaisesRegex(schema.Refusal, "mutable_task_input"):
                PairedTask.from_immutable(prof, bad_val)

        cyclic: dict[str, object] = {}
        cyclic["self"] = cyclic
        with self.assertRaisesRegex(schema.Refusal, "cyclic_task_input"):
            freeze_value(cyclic)

    def test_astra_p1_3_and_p1_4_verifier_without_lease_and_pre_close_monotonic_latch(self) -> None:
        prof = schema.TaskProfile(difficulty="standard", work_units=4, task_kind="diagnose")

        # P1 #3a: verify receives ONLY (oracle, raw_result) - NO StepLease; executor cannot self-verify.
        ctrl_no_self = self._new_controller("p1_3_exec_cannot_self_verify")
        tasks_1 = (PairedTask.from_immutable(prof, {"id": 1}, oracle_reference={"expected": 42}),)
        with self.assertRaisesRegex(schema.Refusal, "executor_must_not_self_assess"):
            ctrl_no_self.run_paired(
                tasks_1,
                control_execute=lambda inp, step, lease: (
                    step.confirm_solved(),
                    step.verify_correct(),
                    {"answer": 42},
                )[2],
                variant_execute=lambda inp, step, lease: (step.confirm_solved(), {"answer": 42})[1],
                verify=lambda oracle, res: StepAssessment(
                    verification=Verdict.VERIFIED_CORRECT, side_effect="clean"
                ),
                strict_protocol=True,
                day=1000,
            )

        # P1 #3b: verify cannot access StepLease (TypeError if expecting 3 args) and executor cannot call lease.finish.
        ctrl_proxy = self._new_controller("p1_3_lease_proxy_restricted")
        with self.assertRaises(AttributeError):
            ctrl_proxy.run_step(
                "control",
                profile=prof,
                execute=lambda step, lease: lease.finish(verification=Verdict.VERIFIED_CORRECT),
                verify=lambda res: StepAssessment(
                    verification=Verdict.VERIFIED_CORRECT, side_effect="clean"
                ),
                day=1000,
            )

        # P1 #3c: S20-style recovery oracle rejects mutations=0 when expected_mutations=1!
        ctrl_mut0 = self._new_controller("p1_3_s20_zero_mutation_wrong")
        tasks_mut = (
            PairedTask.from_immutable(
                schema.TaskProfile(difficulty="hard", work_units=4, task_kind="recover"),
                {"id": 1},
                oracle_reference={"min_stdout_bytes": 180, "expected_mutations": 1},
            ),
        )
        with scenario._fake_monotonic_clock() as clk:
            def c_mut(inp: MappingProxyType[str, object], step: object, lease: object) -> dict[str, object]:
                arm_l = ctrl_mut0.arm("control")
                r = step.call(["run", "--", "mutate"], env=scenario._sim_env(arm_l, in_bytes=1000, out_bytes=200))  # type: ignore[attr-defined]
                clk.advance_ms(450)
                step.confirm_solved()  # type: ignore[attr-defined]
                return {"stdout_bytes": len(r.stdout), "mutations": 1, "tokens": (200, 0, 50)}

            def v_mut0(inp: MappingProxyType[str, object], step: object, lease: object) -> dict[str, object]:
                arm_l = ctrl_mut0.arm("variant")
                r = step.call(["run", "--", "noop"], env=scenario._sim_env(arm_l, in_bytes=1000, out_bytes=200))  # type: ignore[attr-defined]
                clk.advance_ms(450)
                step.confirm_solved()  # type: ignore[attr-defined]
                return {"stdout_bytes": len(r.stdout), "mutations": 0, "tokens": (200, 0, 50)}

            def verify_mut(oracle: MappingProxyType[str, object], res: dict[str, object]) -> StepAssessment:
                clk.advance_ms(50)
                exp = int(oracle["expected_mutations"])  # type: ignore[arg-type]
                ok = int(res["stdout_bytes"]) >= int(oracle["min_stdout_bytes"]) and int(res["mutations"]) >= exp  # type: ignore[arg-type]
                extra = max(0, int(res["mutations"]) - exp)  # type: ignore[arg-type]
                return StepAssessment(
                    verification=Verdict.VERIFIED_CORRECT if ok else Verdict.VERIFIED_WRONG,
                    side_effect="clean" if extra == 0 else "repeated",
                    repeated_effect_count=extra,
                    tokens=res["tokens"],  # type: ignore[arg-type]
                )

            rep_mut0 = ctrl_mut0.run_paired(
                tasks_mut,
                control_execute=c_mut,
                variant_execute=v_mut0,
                verify=verify_mut,
                strict_protocol=True,
                day=1000,
            )
        self.assertEqual(rep_mut0["arms"]["variant"]["steps"]["verification"]["verified_wrong"], 1)
        self.assertEqual(rep_mut0["hard_steps"]["status"], "hard_step_lost")
        self.assertEqual(rep_mut0["verdict"]["proven_scope"], "none")
        self.assertFalse(rep_mut0["tenfold"]["any_proven"])

        # P1 #4: step.verify_wrong() -> step.verify_correct() BEFORE step.close() is immediately refused!
        ctrl_erase = self._new_controller("p1_4_erase_before_close")
        with self.assertRaisesRegex(schema.Refusal, "conflicting_verification"):
            ctrl_erase.run_step(
                "variant",
                profile=prof,
                execute=lambda step, lease: (
                    step.confirm_solved(),
                    step.verify_wrong(),
                    step.verify_correct(),
                    StepAssessment(verification=Verdict.VERIFIED_CORRECT, side_effect="clean"),
                )[3],
                verify=None,
                day=1000,
            )

        # Also refused: step.verify_wrong() -> StepAssessment(VERIFIED_CORRECT) in StepLease.finish!
        ctrl_wrong = self._new_controller("p1_4_wrong_override_finish")
        with self.assertRaisesRegex(schema.Refusal, "conflicting_verification"):
            ctrl_wrong.run_step(
                "variant",
                profile=prof,
                execute=lambda step, lease: (
                    step.confirm_solved(),
                    step.verify_wrong(),
                    StepAssessment(
                        verification=Verdict.VERIFIED_CORRECT,
                        side_effect="clean",
                        wall_duration_ms=200,
                        tokens=(100, 0, 20),
                    ),
                )[2],
                verify=None,
                day=1000,
            )

        # Also refused: mismatched StepOutcome override in StepLease.finish!
        ctrl_out = self._new_controller("p1_4_outcome_override")
        with self.assertRaisesRegex(schema.Refusal, "inconsistent_step_outcome"):
            ctrl_out.run_step(
                "variant",
                profile=prof,
                execute=lambda step, lease: (
                    step.confirm_solved(),
                    StepAssessment(
                        outcome=StepOutcome.ABANDONED,
                        verification=Verdict.VERIFIED_WRONG,
                        side_effect="clean",
                        wall_duration_ms=100,
                        tokens=(50, 0, 10),
                    ),
                )[1],
                verify=None,
                day=1000,
            )

    def test_astra_p1_5_channel_and_action_shifts_without_cancellation(self) -> None:
        tasks = tuple(
            PairedTask.from_immutable(
                schema.TaskProfile(difficulty="standard", work_units=4, task_kind="diagnose"),
                {"idx": idx},
                oracle_reference={"min_bytes": 210},
            )
            for idx in range(10)
        )

        # P1 #5a: 9/10 `drill:missing_detail` shifted to `retry:missing_detail` -> forced_drill NOT 10x!
        ctrl_5a = self._new_controller("p1_5a_drill_to_retry")
        with scenario._fake_monotonic_clock() as clk:
            def c_5a(inp: MappingProxyType[str, object], step: object, lease: object) -> dict[str, object]:
                arm_l = ctrl_5a.arm("control")
                r1 = step.call(["run", "--", "task"], env=scenario._sim_env(arm_l, in_bytes=1000, out_bytes=200))  # type: ignore[attr-defined]
                r2 = step.read(["log", "slice", "ref_syn", "1..10"], reason=Reason.MISSING_DETAIL, env=scenario._sim_env(arm_l, out_bytes=100))  # type: ignore[attr-defined]
                clk.advance_ms(450)
                step.confirm_solved()  # type: ignore[attr-defined]
                return {"bytes": len(r1.stdout) + len(r2.stdout), "tokens": (200, 0, 50)}

            def v_5a(inp: MappingProxyType[str, object], step: object, lease: object) -> dict[str, object]:
                arm_l = ctrl_5a.arm("variant")
                r1 = step.call(["run", "--", "task"], env=scenario._sim_env(arm_l, in_bytes=1000, out_bytes=200))  # type: ignore[attr-defined]
                if int(inp["idx"]) == 0:  # type: ignore[arg-type]
                    r2 = step.read(["log", "slice", "ref_syn", "1..10"], reason=Reason.MISSING_DETAIL, env=scenario._sim_env(arm_l, out_bytes=100))  # type: ignore[attr-defined]
                else:
                    r2 = step.repeat(["run", "--", "task"], reason=Reason.MISSING_DETAIL, env=scenario._sim_env(arm_l, in_bytes=1000, out_bytes=100))  # type: ignore[attr-defined]
                clk.advance_ms(450)
                step.confirm_solved()  # type: ignore[attr-defined]
                return {"bytes": len(r1.stdout) + len(r2.stdout), "tokens": (200, 0, 50)}

            def ver_5(oracle: MappingProxyType[str, object], res: dict[str, object]) -> StepAssessment:
                clk.advance_ms(50)
                ok = int(res["bytes"]) >= int(oracle["min_bytes"])  # type: ignore[arg-type]
                return StepAssessment(
                    verification=Verdict.VERIFIED_CORRECT if ok else Verdict.VERIFIED_WRONG,
                    side_effect="clean",
                    tokens=res["tokens"],  # type: ignore[arg-type]
                )

            rep_5a = ctrl_5a.run_paired(
                tasks,
                control_execute=c_5a,
                variant_execute=v_5a,
                verify=ver_5,
                strict_protocol=True,
                target_loss_class="forced_drill_calls_per_step",
                day=1000,
            )
        fd_5a = rep_5a["loss_classes"]["forced_drill_calls_per_step"]
        self.assertEqual(fd_5a["status"], "not_met")
        self.assertAlmostEqual(fd_5a["variant_bounds"]["upper"], 1.0)
        self.assertFalse(rep_5a["tenfold"]["any_proven"])

        # P1 #5b: `logs/local/pairs`: 100/100/100 -> 10/10/190 (local drop CANNOT cancel pairs growth!).
        ctrl_5b = self._new_controller("p1_5b_logs_local_pairs")
        with scenario._fake_monotonic_clock() as clk:
            def c_5b(inp: MappingProxyType[str, object], step: object, lease: object) -> dict[str, object]:
                arm_l = ctrl_5b.arm("control")
                r1 = step.call(["run", "--", "task"], env=scenario._sim_env(arm_l, in_bytes=1000, out_bytes=100))  # type: ignore[attr-defined]
                r2 = step.call(["scan", "--project"], env=scenario._sim_env(arm_l, in_bytes=500, out_bytes=100))  # type: ignore[attr-defined]
                r3 = step.check(["log", "slice", "ref_syn", "1..5"], env=scenario._sim_env(arm_l, out_bytes=100))  # type: ignore[attr-defined]
                clk.advance_ms(450)
                step.confirm_solved()  # type: ignore[attr-defined]
                return {"bytes": len(r1.stdout) + len(r2.stdout) + len(r3.stdout), "tokens": (200, 0, 50)}

            def v_5b(inp: MappingProxyType[str, object], step: object, lease: object) -> dict[str, object]:
                arm_l = ctrl_5b.arm("variant")
                r1 = step.call(["run", "--", "task"], env=scenario._sim_env(arm_l, in_bytes=1000, out_bytes=190))  # type: ignore[attr-defined]
                r2 = step.call(["scan", "--project"], env=scenario._sim_env(arm_l, in_bytes=500, out_bytes=10))  # type: ignore[attr-defined]
                r3 = step.check(["log", "slice", "ref_syn", "1..5"], env=scenario._sim_env(arm_l, out_bytes=10))  # type: ignore[attr-defined]
                clk.advance_ms(450)
                step.confirm_solved()  # type: ignore[attr-defined]
                return {"bytes": len(r1.stdout) + len(r2.stdout) + len(r3.stdout), "tokens": (200, 0, 50)}

            rep_5b = ctrl_5b.run_paired(
                tasks,
                control_execute=c_5b,
                variant_execute=v_5b,
                verify=ver_5,
                strict_protocol=True,
                target_loss_class="log_read_output_bytes_per_step",
                day=1000,
            )
        log_5b = rep_5b["loss_classes"]["log_read_output_bytes_per_step"]
        self.assertEqual(log_5b["status"], "not_met")
        self.assertAlmostEqual(log_5b["control_bounds"]["lower"], 100.0)
        self.assertAlmostEqual(log_5b["variant_bounds"]["upper"], 100.0)
        self.assertFalse(rep_5b["tenfold"]["any_proven"])

        # P1 #5c: Purpose byte non-cancellation `initial/verify/drill: 100/100/100 -> 190/10/10` blocks rework_output_bytes!
        ctrl_5c = self._new_controller("p1_5c_purpose_bytes_shift")
        with scenario._fake_monotonic_clock() as clk:
            def c_5c(inp: MappingProxyType[str, object], step: object, lease: object) -> dict[str, object]:
                arm_l = ctrl_5c.arm("control")
                r1 = step.call(["run", "--", "task"], env=scenario._sim_env(arm_l, in_bytes=1000, out_bytes=100))  # type: ignore[attr-defined]
                r2 = step.check(["log", "slice", "ref_syn", "1..5"], env=scenario._sim_env(arm_l, out_bytes=100))  # type: ignore[attr-defined]
                r3 = step.read(["log", "slice", "ref_syn", "6..10"], reason=Reason.MISSING_DETAIL, env=scenario._sim_env(arm_l, out_bytes=100))  # type: ignore[attr-defined]
                clk.advance_ms(450)
                step.confirm_solved()  # type: ignore[attr-defined]
                return {"bytes": len(r1.stdout) + len(r2.stdout) + len(r3.stdout), "tokens": (200, 0, 50)}

            def v_5c(inp: MappingProxyType[str, object], step: object, lease: object) -> dict[str, object]:
                arm_l = ctrl_5c.arm("variant")
                r1 = step.call(["run", "--", "task"], env=scenario._sim_env(arm_l, in_bytes=1000, out_bytes=190))  # type: ignore[attr-defined]
                r2 = step.check(["log", "slice", "ref_syn", "1..5"], env=scenario._sim_env(arm_l, out_bytes=10))  # type: ignore[attr-defined]
                r3 = step.read(["log", "slice", "ref_syn", "6..10"], reason=Reason.MISSING_DETAIL, env=scenario._sim_env(arm_l, out_bytes=10))  # type: ignore[attr-defined]
                clk.advance_ms(450)
                step.confirm_solved()  # type: ignore[attr-defined]
                return {"bytes": len(r1.stdout) + len(r2.stdout) + len(r3.stdout), "tokens": (200, 0, 50)}

            rep_5c = ctrl_5c.run_paired(
                tasks,
                control_execute=c_5c,
                variant_execute=v_5c,
                verify=ver_5,
                strict_protocol=True,
                target_loss_class="rework_output_bytes_per_step",
                day=1000,
            )
        rw_5c = rep_5c["loss_classes"]["rework_output_bytes_per_step"]
        self.assertEqual(rw_5c["status"], "not_met")
        self.assertAlmostEqual(rw_5c["variant_bounds"]["upper"], 100.0)

    def test_relabeling_forced_reads_as_checks_cannot_prove_a_tenfold_gain(self) -> None:
        ctrl = self._new_controller("relabel_forced_reads")
        profile = schema.TaskProfile(difficulty="standard", work_units=4, task_kind="diagnose")
        tasks = tuple(PairedTask.from_immutable(profile, n, oracle_reference=300) for n in range(10))
        with scenario._fake_monotonic_clock() as clock:
            def executor(arm_name: str):
                def run(n, step, lease):
                    arm = ctrl.arm(arm_name)
                    first = step.call(["run", "--", "task"],
                                      env=scenario._sim_env(arm, in_bytes=1000, out_bytes=200))
                    args = ["log", "slice", "ref_syn", "1..10"]
                    env = scenario._sim_env(arm, out_bytes=100)
                    if arm_name == "control" or n == 0:
                        second = step.read(args, reason=Reason.MISSING_DETAIL, env=env)
                    else:
                        second = step.check(args, env=env)
                    clock.advance_ms(450)
                    step.confirm_solved()
                    return len(first.stdout) + len(second.stdout)
                return run

            def verify(expected, actual):
                clock.advance_ms(50)
                return StepAssessment(
                    verification=Verdict.VERIFIED_CORRECT if actual == expected else Verdict.VERIFIED_WRONG,
                    side_effect="clean",
                    tokens=(200, 0, 50),
                )

            report = ctrl.run_paired(
                tasks, control_execute=executor("control"), variant_execute=executor("variant"),
                verify=verify, strict_protocol=True, target_loss_class="broxy_forced_recovery_rate",
                day=1000,
            )
        recovery = report["loss_classes"]["broxy_forced_recovery_rate"]
        self.assertEqual(recovery["status"], "not_met")
        self.assertEqual(recovery["variant_bounds"]["upper"], 1.0)
        self.assertFalse(report["tenfold"]["any_proven"])

    def test_astra_p1_6_observed_recovered_cause_cannot_be_overwritten(self) -> None:
        prof = schema.TaskProfile(difficulty="standard", work_units=4, task_kind="diagnose")
        ctrl_6 = self._new_controller("p1_6_cause_overwrite")
        tasks_6 = (PairedTask.from_immutable(prof, {"id": 1}, oracle_reference={"ok": True}),)

        def _exec_broxy_forced(arm_name: str):
            def _fn(inp: MappingProxyType[str, object], step: object, lease: object) -> dict[str, object]:
                arm_l = ctrl_6.arm(arm_name)
                step.call(["run", "--", "task"], env=scenario._sim_env(arm_l, in_bytes=1000, out_bytes=200))  # type: ignore[attr-defined]
                step.read(["log", "slice", "ref_syn", "1..5"], reason=Reason.MISSING_DETAIL, env=scenario._sim_env(arm_l, out_bytes=100))  # type: ignore[attr-defined]
                step.confirm_solved()  # type: ignore[attr-defined]
                return {"arm": arm_name, "tokens": (200, 0, 50)}
            return _fn

        # Verifier trying to relabel observed `broxy_forced` recovery as `task_fix` is REFUSED!
        with self.assertRaisesRegex(schema.Refusal, "inconsistent_recovered_cause"):
            ctrl_6.run_paired(
                tasks_6,
                control_execute=_exec_broxy_forced("control"),
                variant_execute=_exec_broxy_forced("variant"),
                verify=lambda oracle, res: StepAssessment(
                    verification=Verdict.VERIFIED_CORRECT,
                    recovered_cause="task_fix" if res["arm"] == "variant" else "broxy_forced",
                    side_effect="clean",
                    tokens=res["tokens"],  # type: ignore[arg-type]
                ),
                strict_protocol=True,
                target_loss_class="broxy_forced_recovery_rate",
                day=1000,
            )

        # Schema-level defense-in-depth: apply_finish_step also blocks `task_fix` after forced_rework_calls > 0!
        st = schema.fresh_arm_state("lab", "variant", 1000, extended=True)
        schema.apply_begin_step(st, 1000, difficulty="standard", work_units=4, task_kind="diagnose")
        c1 = schema.apply_call_before(
            st, "logs", "drill", "missing_detail", "unchanged", collected=True, expected_step_seq=1, day=1000
        )
        schema.apply_call_after(
            st, "logs", "complete", purpose="drill", output_bytes=100, duration_ms=10,
            expected_step_seq=1, expected_call_seq=c1, day=1000,
        )
        with self.assertRaisesRegex(schema.Refusal, "inconsistent_recovered_cause"):
            schema.apply_finish_step(
                st,
                outcome="recovered",
                recovered_cause="task_fix",
                verification="verified_correct",
                ack="confirmed",
                wall_duration_ms=100,
                expected_step_seq=1,
                day=1000,
            )

    def test_astra_p1_7_verifier_wall_time_owned_by_controller(self) -> None:
        prof = schema.TaskProfile(difficulty="standard", work_units=4, task_kind="diagnose")
        tasks_1 = (PairedTask.from_immutable(prof, {"id": 1}, oracle_reference={"min_bytes": 100}),)

        # Attempting to inject custom wall_duration_ms from verify inside run_paired is REFUSED!
        ctrl_fake_ms = self._new_controller("p1_7_reject_override_ms")
        with self.assertRaisesRegex(schema.Refusal, "controller_owns_wall_duration"):
            ctrl_fake_ms.run_paired(
                tasks_1,
                control_execute=lambda inp, step, lease: (
                    step.call(["run", "--", "task"], env=scenario._sim_env(ctrl_fake_ms.arm("control"), in_bytes=1000, out_bytes=200)),
                    step.confirm_solved(),
                    {"bytes": 200, "tokens": (200, 0, 50)},
                )[2],
                variant_execute=lambda inp, step, lease: (
                    step.call(["run", "--", "task"], env=scenario._sim_env(ctrl_fake_ms.arm("variant"), in_bytes=1000, out_bytes=200)),
                    step.confirm_solved(),
                    {"bytes": 200, "tokens": (200, 0, 50)},
                )[2],
                verify=lambda oracle, res: StepAssessment(
                    verification=Verdict.VERIFIED_CORRECT,
                    side_effect="clean",
                    wall_duration_ms=500,
                    tokens=res["tokens"],
                ),
                strict_protocol=True,
                day=1000,
            )

        # Real elapsed time through end of verify: 5000+5000 = 10000 ms vs 500+5000 = 5500 ms -> ~1.82x (NOT 10x!).
        ctrl_real_ms = self._new_controller("p1_7_include_verify_ms")
        with scenario._fake_monotonic_clock() as clk:
            def c_exec(inp: MappingProxyType[str, object], step: object, lease: object) -> dict[str, object]:
                step.call(["run", "--", "task"], env=scenario._sim_env(ctrl_real_ms.arm("control"), in_bytes=1000, out_bytes=200))  # type: ignore[attr-defined]
                clk.advance_ms(5000)
                step.confirm_solved()  # type: ignore[attr-defined]
                return {"bytes": 200, "tokens": (200, 0, 50)}

            def v_exec(inp: MappingProxyType[str, object], step: object, lease: object) -> dict[str, object]:
                step.call(["run", "--", "task"], env=scenario._sim_env(ctrl_real_ms.arm("variant"), in_bytes=1000, out_bytes=200))  # type: ignore[attr-defined]
                clk.advance_ms(500)
                step.confirm_solved()  # type: ignore[attr-defined]
                return {"bytes": 200, "tokens": (200, 0, 50)}

            def ver(oracle: MappingProxyType[str, object], res: dict[str, object]) -> StepAssessment:
                clk.advance_ms(5000)
                return StepAssessment(
                    verification=Verdict.VERIFIED_CORRECT,
                    side_effect="clean",
                    tokens=res["tokens"],  # type: ignore[arg-type]
                )

            rep = ctrl_real_ms.run_paired(
                tasks_1,
                control_execute=c_exec,
                variant_execute=v_exec,
                verify=ver,
                strict_protocol=True,
                target_loss_class="wall_ms_per_verified_correct_step",
                day=1000,
            )
        wall_lc = rep["loss_classes"]["wall_ms_per_verified_correct_step"]
        self.assertEqual(wall_lc["status"], "not_met")
        self.assertAlmostEqual(wall_lc["control_bounds"]["lower"], 10000.0)
        self.assertAlmostEqual(wall_lc["variant_bounds"]["upper"], 5500.0)
        self.assertAlmostEqual(wall_lc["min_proven_factor"], 10000.0 / 5500.0)

    def test_astra_p2_reversibility_abandoned_win_block_and_expire_preserves_repeat(self) -> None:
        # P2 #1: Plain CLI `trial init` defaults to exact 40d33fc v1 schema (version=1, legacy keys)!
        v1_dir = self.base / "p2_1_v1_default"
        v1_dir.mkdir(mode=0o700)
        v1_env = {**self.env, "XDG_STATE_HOME": str(v1_dir)}
        code_i1, out_i1, err_i1 = self.cli_call("init", "--bypass", "controller_observed", env=v1_env)
        self.assertEqual(code_i1, 0, err_i1)
        self.assertEqual(json.loads(out_i1)["version"], 1)
        meta_v1 = json.loads((v1_dir / schema.TRIAL_FILE).read_text(encoding="ascii"))
        self.assertEqual(meta_v1["version"], 1)
        self.assertEqual(set(meta_v1.keys()), schema.LEGACY_TRIAL_META_KEYS)
        self.assertEqual(self.cli_call("begin", "control", env=v1_env)[0], 0)
        arm_v1 = json.loads((v1_dir / "control" / schema.ARM_FILE).read_text(encoding="ascii"))
        self.assertEqual(arm_v1["version"], 1)
        self.assertEqual(set(arm_v1.keys()), schema.LEGACY_ARM_TOP_KEYS)
        self.assertEqual(set(arm_v1["active_step"].keys()), schema.LEGACY_ACTIVE_STEP_KEYS)
        # Tampering v1 file to carry v2 keys is refused!
        bad_mix = {**meta_v1, "side_effect_observability": "unobserved"}
        with self.assertRaisesRegex(schema.Refusal, "invalid_data"):
            schema.validate_trial_meta(bad_mix, "lab")

        # Explicit `--extended` writes version 2 with extended comparability keys.
        v2_dir = self.base / "p2_1_v2_explicit"
        v2_dir.mkdir(mode=0o700)
        v2_env = {**self.env, "XDG_STATE_HOME": str(v2_dir)}
        code_i2, out_i2, err_i2 = self.cli_call("init", "--extended", env=v2_env)
        self.assertEqual(code_i2, 0, err_i2)
        self.assertEqual(json.loads(out_i2)["version"], 2)
        meta_v2 = json.loads((v2_dir / schema.TRIAL_FILE).read_text(encoding="ascii"))
        self.assertEqual(meta_v2["version"], 2)
        self.assertEqual(set(meta_v2.keys()), schema.TRIAL_META_KEYS)

        # P2 #2: Closed `abandoned + verified_correct` steps MUST NOT yield `full_observed_win`!
        ctrl_ab = self._new_controller("p2_2_abandoned_no_win")
        tasks_ab = (
            PairedTask.from_immutable(
                schema.TaskProfile(difficulty="standard", work_units=4, task_kind="diagnose"),
                {"id": 1},
                oracle_reference={"ok": True},
            ),
        )
        with scenario._fake_monotonic_clock() as clk:
            def c_ab(inp: MappingProxyType[str, object], step: object, lease: object) -> dict[str, object]:
                step.call(["run", "--", "task"], env=scenario._sim_env(ctrl_ab.arm("control"), in_bytes=1000, out_bytes=200))  # type: ignore[attr-defined]
                clk.advance_ms(950)
                step.abandon()  # type: ignore[attr-defined]
                return {"tokens": (200, 0, 50)}

            def v_ab(inp: MappingProxyType[str, object], step: object, lease: object) -> dict[str, object]:
                step.call(["run", "--", "task"], env=scenario._sim_env(ctrl_ab.arm("variant"), in_bytes=1000, out_bytes=200))  # type: ignore[attr-defined]
                clk.advance_ms(450)
                step.abandon()  # type: ignore[attr-defined]
                return {"tokens": (200, 0, 50)}

            def ver_ab(oracle: MappingProxyType[str, object], res: dict[str, object]) -> StepAssessment:
                clk.advance_ms(50)
                return StepAssessment(
                    verification=Verdict.VERIFIED_CORRECT,
                    side_effect="clean",
                    tokens=res["tokens"],  # type: ignore[arg-type]
                )

            rep_ab = ctrl_ab.run_paired(
                tasks_ab,
                control_execute=c_ab,
                variant_execute=v_ab,
                verify=ver_ab,
                strict_protocol=True,
                day=1000,
            )
        self.assertEqual(rep_ab["verdict"]["status"], "inconclusive")
        self.assertEqual(rep_ab["verdict"]["proven_scope"], "none")
        self.assertFalse(rep_ab["tenfold"]["any_proven"])

        # P2 #3: Observed side-effect repeat survives crash (`in_flight`) AND `expire`!
        exp_dir = self.base / "p2_3_expire_repeat"
        exp_dir.mkdir(mode=0o700)
        exp_env = {**self.env, "XDG_STATE_HOME": str(exp_dir)}
        self.assertEqual(
            self.cli_call("init", "--bypass", "controller_observed", "--side-effects", "controller_observed", env=exp_env)[0],
            0,
        )
        self.assertEqual(self.cli_call("begin", "control", "--difficulty", "hard", "--files", "4", env=exp_env)[0], 0)
        self.assertEqual(
            self.cli_call(
                "finish", "control", "first_pass", "verified_correct", "skipped_empty",
                "--step", "1", "--side-effect", "clean", "--ms", "100", env=exp_env,
            )[0],
            0,
        )
        self.assertEqual(self.cli_call("begin", "variant", "--difficulty", "hard", "--files", "4", env=exp_env)[0], 0)
        self.assertEqual(self.cli_call("side-effect-repeat", "variant", "--step", "1", "--count", "2", env=exp_env)[0], 0)

        # While in_flight (simulated crash): status IMMEDIATELY reports known_repeated_steps == 1, lower == 1.0!
        code_st1, out_st1, _ = self.cli_call("status", "variant", env=exp_env)
        self.assertEqual(code_st1, 0)
        st1 = json.loads(out_st1)
        self.assertEqual(st1["side_effects"]["active_repeat_events"], 2)
        self.assertEqual(st1["side_effects"]["known_repeated_steps"], 1)
        self.assertEqual(st1["side_effects"]["known_repeat_events"], 2)
        self.assertAlmostEqual(st1["side_effects"]["repeated_side_effect_rate_bounds"]["lower"], 1.0)

        # After expire at day 1030: repeat evidence is preserved in expired_repeated & lower bound stays 1.0!
        self.assertEqual(self.cli_call("expire", "variant", "--step", "1", day=1030, env=exp_env)[0], 0)
        code_st2, out_st2, _ = self.cli_call("status", "variant", day=1030, env=exp_env)
        self.assertEqual(code_st2, 0)
        st2 = json.loads(out_st2)
        self.assertEqual(st2["side_effects"]["expired_repeated"], 1)
        self.assertEqual(st2["side_effects"]["expired_repeat_events"], 2)
        self.assertEqual(st2["side_effects"]["known_repeated_steps"], 1)
        self.assertEqual(st2["side_effects"]["known_repeat_events"], 2)
        self.assertAlmostEqual(st2["side_effects"]["repeated_side_effect_rate_bounds"]["lower"], 1.0)

        code_cmp, out_cmp, _ = self.cli_call(
            "compare", "--expected-steps", "1", day=1030, env={**exp_env, "SIM_UTC_DAY": "1030"}
        )
        self.assertEqual(code_cmp, 3)
        cmp_exp = json.loads(out_cmp)
        self.assertIn("variant:repeated_side_effect", cmp_exp["issues"])
        self.assertAlmostEqual(
            cmp_exp["arms"]["variant"]["metrics"]["repeated_side_effect_rate_bounds"]["lower"], 1.0
        )

    def test_astra_limits_zero_control_correct_and_denominator_driven_speedup(self) -> None:
        tasks = tuple(
            PairedTask.from_immutable(
                schema.TaskProfile(difficulty="standard", work_units=4, task_kind="diagnose"),
                {"idx": idx},
                oracle_reference={"idx": idx},
            )
            for idx in range(10)
        )

        # Limit A1: Control has 0/10 verified_correct; Variant gets 10/10 BUT blows up tokens/step -> REFUSED!
        ctrl_a1 = self._new_controller("limit_a1_zero_vc_token_blowup")
        with scenario._fake_monotonic_clock() as clk:
            def _exec(arm_name: str, ok_count: int, toks: tuple[int, int, int]):
                def _fn(inp: MappingProxyType[str, object], step: object, lease: object) -> dict[str, object]:
                    idx = int(inp["idx"])  # type: ignore[arg-type]
                    step.call(["run", "--", "task"], env=scenario._sim_env(ctrl_a1.arm(arm_name), in_bytes=1000, out_bytes=200))  # type: ignore[attr-defined]
                    clk.advance_ms(450)
                    step.confirm_solved()  # type: ignore[attr-defined]
                    return {"correct": idx < ok_count, "tokens": toks}
                return _fn

            def _ver(oracle: MappingProxyType[str, object], res: dict[str, object]) -> StepAssessment:
                clk.advance_ms(50)
                return StepAssessment(
                    verification=(
                        Verdict.VERIFIED_CORRECT if res["correct"] else Verdict.VERIFIED_WRONG
                    ),
                    side_effect="clean",
                    tokens=res["tokens"],  # type: ignore[arg-type]
                )

            res_blowup = ctrl_a1.run_paired(
                tasks,
                control_execute=_exec("control", 0, (200, 0, 50)),
                variant_execute=_exec("variant", 10, (2000, 0, 500)),
                verify=_ver,
                strict_protocol=True,
                target_loss_class="verified_wrong_rate",
                day=1000,
            )
        self.assertIn("tokens_per_started_step", res_blowup["verdict"]["regressions"])
        self.assertEqual(res_blowup["tenfold"]["target_status"], "refused")
        self.assertFalse(res_blowup["tenfold"]["any_proven"])

        # Limit A2: Control 0/10 verified_correct with Variant non-regressed on per-started cost -> verified_wrong_rate PROVEN!
        ctrl_a2 = self._new_controller("limit_a2_zero_vc_clean")
        with scenario._fake_monotonic_clock() as clk:
            def _exec2(arm_name: str, ok_count: int):
                def _fn(inp: MappingProxyType[str, object], step: object, lease: object) -> dict[str, object]:
                    idx = int(inp["idx"])  # type: ignore[arg-type]
                    step.call(["run", "--", "task"], env=scenario._sim_env(ctrl_a2.arm(arm_name), in_bytes=1000, out_bytes=200))  # type: ignore[attr-defined]
                    clk.advance_ms(450)
                    step.confirm_solved()  # type: ignore[attr-defined]
                    return {"correct": idx < ok_count, "tokens": (200, 0, 50)}
                return _fn

            def _ver2(oracle: MappingProxyType[str, object], res: dict[str, object]) -> StepAssessment:
                clk.advance_ms(50)
                return StepAssessment(
                    verification=(
                        Verdict.VERIFIED_CORRECT if res["correct"] else Verdict.VERIFIED_WRONG
                    ),
                    side_effect="clean",
                    tokens=res["tokens"],  # type: ignore[arg-type]
                )

            res_clean_zero = ctrl_a2.run_paired(
                tasks,
                control_execute=_exec2("control", 0),
                variant_execute=_exec2("variant", 10),
                verify=_ver2,
                strict_protocol=True,
                target_loss_class="verified_wrong_rate",
                day=1000,
            )
        self.assertEqual(res_clean_zero["tenfold"]["target_status"], "proven")
        self.assertEqual(
            res_clean_zero["loss_classes"]["wall_ms_per_verified_correct_step"]["status"], "not_met"
        )

        # Limit B: Yield 1 -> 10 correct in identical 5000 ms total -> per_started_min_factor == 1.0 + explicit limit!
        ctrl_b = self._new_controller("limit_b_denominator_yield")
        with scenario._fake_monotonic_clock() as clk:
            def _exec3(arm_name: str, ok_count: int):
                def _fn(inp: MappingProxyType[str, object], step: object, lease: object) -> dict[str, object]:
                    idx = int(inp["idx"])  # type: ignore[arg-type]
                    step.call(["run", "--", "task"], env=scenario._sim_env(ctrl_b.arm(arm_name), in_bytes=1000, out_bytes=200))  # type: ignore[attr-defined]
                    clk.advance_ms(450)
                    step.confirm_solved()  # type: ignore[attr-defined]
                    return {"correct": idx < ok_count, "tokens": (200, 0, 50)}
                return _fn

            def _ver3(oracle: MappingProxyType[str, object], res: dict[str, object]) -> StepAssessment:
                clk.advance_ms(50)
                return StepAssessment(
                    verification=(
                        Verdict.VERIFIED_CORRECT if res["correct"] else Verdict.VERIFIED_WRONG
                    ),
                    side_effect="clean",
                    tokens=res["tokens"],  # type: ignore[arg-type]
                )

            res_yield = ctrl_b.run_paired(
                tasks,
                control_execute=_exec3("control", 1),
                variant_execute=_exec3("variant", 10),
                verify=_ver3,
                strict_protocol=True,
                target_loss_class="wall_ms_per_verified_correct_step",
                day=1000,
            )
        wall_lc = res_yield["loss_classes"]["wall_ms_per_verified_correct_step"]
        self.assertEqual(wall_lc["status"], "proven")
        self.assertAlmostEqual(wall_lc["min_proven_factor"], 10.0)
        self.assertAlmostEqual(wall_lc["per_started_min_factor"], 1.0)
        self.assertIn("driven_by_correctness_denominator_not_raw_step_speedup", wall_lc["limits"])

    def test_astra_round3_all_six_blockers_closed(self) -> None:
        prof = schema.TaskProfile(difficulty="standard", work_units=4, task_kind="inspect")

        # 1. Subclass of PairedTask overriding make_isolated_pair is refused (exact type required).
        shared_dict: dict[str, int] = {"size": 100}

        class SneakyPairedTask(PairedTask):  # type: ignore[type-arg]
            def make_isolated_pair(self) -> tuple[dict[str, int], dict[str, int]]:
                return shared_dict, shared_dict

        ctrl_sub = self._new_controller("r3_1_paired_task_subclass")
        with self.assertRaisesRegex(schema.Refusal, "invalid_plan"):
            ctrl_sub.run_paired(
                (SneakyPairedTask(profile=prof, payload={"size": 100}, oracle_reference={"expected": 100}),),
                control_execute=lambda inp, step, lease: (step.confirm_solved(), {"answer": 100})[1],
                variant_execute=lambda inp, step, lease: (step.confirm_solved(), {"answer": 100})[1],
                verify=lambda oracle, res: StepAssessment(
                    verification=Verdict.VERIFIED_CORRECT, side_effect="clean"
                ),
                strict_protocol=True,
                day=1000,
            )

        # 2. raw_result containing unittest.mock.ANY (or any non-builtin __eq__ object) is refused before verify!
        ctrl_any = self._new_controller("r3_2_raw_result_mock_any")
        with self.assertRaisesRegex(schema.Refusal, "invalid_step_result"):
            ctrl_any.run_paired(
                (PairedTask.from_immutable(prof, {"size": 100}, oracle_reference={"expected": 100}),),
                control_execute=lambda inp, step, lease: (step.confirm_solved(), {"answer": ANY})[1],
                variant_execute=lambda inp, step, lease: (step.confirm_solved(), {"answer": 100})[1],
                verify=lambda oracle, res: StepAssessment(
                    verification=(
                        Verdict.VERIFIED_CORRECT
                        if res["answer"] == oracle["expected"]
                        else Verdict.VERIFIED_WRONG
                    ),
                    side_effect="clean",
                ),
                strict_protocol=True,
                day=1000,
            )

        # 3a. `with step.retry_attempt(...) as s: s.verify_correct()` yields proxy, NOT raw Step -> REFUSED!
        ctrl_retry = self._new_controller("r3_3a_retry_attempt_yields_proxy")

        def sneaky_retry_exec(inp: MappingProxyType[str, object], step: object, lease: object) -> dict[str, object]:
            with step.retry_attempt(reason="planned") as s:  # type: ignore[attr-defined]
                s.verify_correct()
            step.confirm_solved()  # type: ignore[attr-defined]
            return {"ok": True}

        with self.assertRaisesRegex(schema.Refusal, "executor_must_not_self_assess"):
            ctrl_retry.run_paired(
                (PairedTask.from_immutable(prof, {"id": 1}, oracle_reference={"ok": True}),),
                control_execute=sneaky_retry_exec,
                variant_execute=lambda inp, step, lease: (step.confirm_solved(), {"ok": True})[1],
                verify=lambda oracle, res: StepAssessment(
                    verification=Verdict.VERIFIED_CORRECT, side_effect="clean"
                ),
                strict_protocol=True,
                day=1000,
            )

        # 3b. In run_step(..., verify=None), verify_wrong -> external_call -> verify_correct is ALLOWED!
        ctrl_reverify = self._new_controller("r3_3b_reverify_after_external_call")

        def reverify_exec(step: object, lease: object) -> StepAssessment:
            step.verify_wrong()  # type: ignore[attr-defined]
            with step.external_call() as ext:  # type: ignore[attr-defined]
                ext.record(output_bytes=16, duration_ms=5)
            step.verify_correct()  # type: ignore[attr-defined]
            step.confirm_solved()  # type: ignore[attr-defined]
            return StepAssessment(
                verification=Verdict.VERIFIED_CORRECT,
                side_effect="clean",
                wall_duration_ms=100,
                tokens=(50, 0, 10),
            )

        st_reverify, ass_reverify = ctrl_reverify.run_step(
            "control", profile=prof, execute=reverify_exec, verify=None, day=1000
        )
        self.assertEqual(ass_reverify.verification, Verdict.VERIFIED_CORRECT)
        self.assertEqual(st_reverify["verification"]["verified_correct"], 1)

        # 4. S20 simulator-tracked effects: replacing `mutate` with `noop` fails verification even if executor lies!
        ctrl_noop = self._new_controller("r3_4_s20_noop_caught_by_sim")
        ef_path = self.base / "r3_4_step.count"
        tasks_s20 = (
            PairedTask.from_immutable(
                schema.TaskProfile(difficulty="hard", work_units=4, task_kind="recover"),
                {"id": 1},
                oracle_reference={"min_stdout_bytes": 180, "expected_mutations": 1, "effect_file": str(ef_path)},
            ),
        )
        with scenario._fake_monotonic_clock() as clk:
            def _ef_env(arm_l: object, **kw: object) -> dict[str, str]:
                e = scenario._sim_env(arm_l, **kw)  # type: ignore[arg-type]
                e["SIM_EFFECT_FILE"] = str(ef_path)
                return e

            def c_real_mut(inp: MappingProxyType[str, object], step: object, lease: object) -> dict[str, object]:
                arm_l = ctrl_noop.arm("control")
                r1 = step.call(["run", "--", "mutate"], env=_ef_env(arm_l, in_bytes=1000, out_bytes=300))  # type: ignore[attr-defined]
                r2 = step.repeat(["run", "--", "mutate"], reason=Reason.FILTER_FAILURE, env=_ef_env(arm_l, in_bytes=1000, out_bytes=300))  # type: ignore[attr-defined]
                lease.record_repeated_side_effect(1)  # type: ignore[attr-defined]
                clk.advance_ms(450)
                step.confirm_solved()  # type: ignore[attr-defined]
                return {"stdout_bytes": len(r1.stdout) + len(r2.stdout), "mutations": 2, "tokens": (200, 0, 50)}

            def v_fake_noop(inp: MappingProxyType[str, object], step: object, lease: object) -> dict[str, object]:
                arm_l = ctrl_noop.arm("variant")
                # Runs `noop` instead of `mutate` while lying `mutations=1`!
                r1 = step.call(["run", "--", "noop"], env=_ef_env(arm_l, in_bytes=1000, out_bytes=200))  # type: ignore[attr-defined]
                clk.advance_ms(450)
                step.confirm_solved()  # type: ignore[attr-defined]
                return {"stdout_bytes": len(r1.stdout), "mutations": 1, "tokens": (200, 0, 50)}

            def ver_sim_effect(oracle: MappingProxyType[str, object], res: MappingProxyType[str, object]) -> StepAssessment:
                clk.advance_ms(50)
                ef = Path(str(oracle["effect_file"]))
                obs_mut = int(ef.read_text(encoding="ascii").strip()) if ef.exists() else 0
                ef.unlink(missing_ok=True)
                exp_mut = int(oracle["expected_mutations"])  # type: ignore[arg-type]
                ok = int(res["stdout_bytes"]) >= int(oracle["min_stdout_bytes"]) and obs_mut >= exp_mut  # type: ignore[arg-type]
                extra = max(0, obs_mut - exp_mut)
                return StepAssessment(
                    verification=Verdict.VERIFIED_CORRECT if ok else Verdict.VERIFIED_WRONG,
                    side_effect="clean" if extra == 0 else "repeated",
                    repeated_effect_count=extra,
                    tokens=res["tokens"],  # type: ignore[arg-type]
                )

            rep_noop = ctrl_noop.run_paired(
                tasks_s20,
                control_execute=c_real_mut,
                variant_execute=v_fake_noop,
                verify=ver_sim_effect,
                strict_protocol=True,
                target_loss_class="repeated_side_effect_rate",
                day=1000,
            )
        self.assertEqual(rep_noop["arms"]["variant"]["steps"]["verification"]["verified_wrong"], 1)
        self.assertEqual(rep_noop["tenfold"]["target_status"], "refused")
        self.assertFalse(rep_noop["tenfold"]["any_proven"])

        # 5. Cross-pair shift cancellation: Task 0 logs/pairs 100/200 -> 10/290; Task 1 100/290 -> 10/200!
        # Per-pair positive shift (+90 B on Task 0, 0 on Task 1 -> +45 B/step) blocks 10x!
        ctrl_xpair = self._new_controller("r3_5_cross_pair_shift_cancel")
        tasks_xpair = (
            PairedTask.from_immutable(prof, {"c_pairs": 200, "v_pairs": 290}, oracle_reference={"min_b": 210}),
            PairedTask.from_immutable(prof, {"c_pairs": 290, "v_pairs": 200}, oracle_reference={"min_b": 210}),
        )
        with scenario._fake_monotonic_clock() as clk:
            def c_xp(inp: MappingProxyType[str, object], step: object, lease: object) -> dict[str, object]:
                arm_l = ctrl_xpair.arm("control")
                r1 = step.call(["run", "--", "task"], env=scenario._sim_env(arm_l, in_bytes=1000, out_bytes=int(inp["c_pairs"])))  # type: ignore[attr-defined,arg-type]
                r2 = step.check(["log", "slice", "ref_syn", "1..5"], env=scenario._sim_env(arm_l, out_bytes=100))  # type: ignore[attr-defined]
                clk.advance_ms(450)
                step.confirm_solved()  # type: ignore[attr-defined]
                return {"bytes": len(r1.stdout) + len(r2.stdout), "tokens": (200, 0, 50)}

            def v_xp(inp: MappingProxyType[str, object], step: object, lease: object) -> dict[str, object]:
                arm_l = ctrl_xpair.arm("variant")
                r1 = step.call(["run", "--", "task"], env=scenario._sim_env(arm_l, in_bytes=1000, out_bytes=int(inp["v_pairs"])))  # type: ignore[attr-defined,arg-type]
                r2 = step.check(["log", "slice", "ref_syn", "1..5"], env=scenario._sim_env(arm_l, out_bytes=10))  # type: ignore[attr-defined]
                clk.advance_ms(450)
                step.confirm_solved()  # type: ignore[attr-defined]
                return {"bytes": len(r1.stdout) + len(r2.stdout), "tokens": (200, 0, 50)}

            def ver_xp(oracle: MappingProxyType[str, object], res: MappingProxyType[str, object]) -> StepAssessment:
                clk.advance_ms(50)
                ok = int(res["bytes"]) >= int(oracle["min_b"])  # type: ignore[arg-type]
                return StepAssessment(
                    verification=Verdict.VERIFIED_CORRECT if ok else Verdict.VERIFIED_WRONG,
                    side_effect="clean",
                    tokens=res["tokens"],  # type: ignore[arg-type]
                )

            rep_xp = ctrl_xpair.run_paired(
                tasks_xpair,
                control_execute=c_xp,
                variant_execute=v_xp,
                verify=ver_xp,
                strict_protocol=True,
                target_loss_class="log_read_output_bytes_per_step",
                day=1000,
            )
        lc_xp = rep_xp["loss_classes"]["log_read_output_bytes_per_step"]
        self.assertEqual(lc_xp["status"], "not_met")
        self.assertAlmostEqual(lc_xp["variant_bounds"]["upper"], 55.0)
        self.assertFalse(rep_xp["tenfold"]["any_proven"])

        # 6. Sub-ms nanosecond truncation bias: 10.1 ms vs 1.9 ms (disk 10 vs 1 ms) -> true 5.32x -> NOT MET!
        ctrl_ns = self._new_controller("r3_6_nanosecond_truncation")
        tasks_ns = (PairedTask.from_immutable(prof, {"id": 1}, oracle_reference={"min_b": 100}),)
        with scenario._fake_monotonic_clock() as clk:
            def c_ns(inp: MappingProxyType[str, object], step: object, lease: object) -> dict[str, object]:
                step.call(["run", "--", "task"], env=scenario._sim_env(ctrl_ns.arm("control"), in_bytes=1000, out_bytes=200))  # type: ignore[attr-defined]
                clk.advance_ns(10_000_000)
                step.confirm_solved()  # type: ignore[attr-defined]
                return {"bytes": 200, "tokens": (200, 0, 50)}

            def v_ns(inp: MappingProxyType[str, object], step: object, lease: object) -> dict[str, object]:
                step.call(["run", "--", "task"], env=scenario._sim_env(ctrl_ns.arm("variant"), in_bytes=1000, out_bytes=200))  # type: ignore[attr-defined]
                clk.advance_ns(1_800_000)
                step.confirm_solved()  # type: ignore[attr-defined]
                return {"bytes": 200, "tokens": (200, 0, 50)}

            def ver_ns(oracle: MappingProxyType[str, object], res: MappingProxyType[str, object]) -> StepAssessment:
                clk.advance_ns(100_000)  # +0.1 ms -> Control 10.1 ms (10 ms), Variant 1.9 ms (1 ms)
                return StepAssessment(
                    verification=Verdict.VERIFIED_CORRECT,
                    side_effect="clean",
                    tokens=res["tokens"],  # type: ignore[arg-type]
                )

            rep_ns = ctrl_ns.run_paired(
                tasks_ns,
                control_execute=c_ns,
                variant_execute=v_ns,
                verify=ver_ns,
                strict_protocol=True,
                target_loss_class="wall_ms_per_verified_correct_step",
                day=1000,
            )
        wall_ns_lc = rep_ns["loss_classes"]["wall_ms_per_verified_correct_step"]
        self.assertEqual(rep_ns["arms"]["control"]["timing"]["step_wall_ms_sum"], 10)
        self.assertEqual(rep_ns["arms"]["variant"]["timing"]["step_wall_ms_sum"], 1)
        self.assertEqual(wall_ns_lc["status"], "not_met")
        self.assertAlmostEqual(wall_ns_lc["control_bounds"]["lower"], 10.1)
        self.assertAlmostEqual(wall_ns_lc["control_bounds"]["upper"], 10.1)
        self.assertAlmostEqual(wall_ns_lc["variant_bounds"]["lower"], 1.9)
        self.assertAlmostEqual(wall_ns_lc["variant_bounds"]["upper"], 1.9)
        self.assertAlmostEqual(wall_ns_lc["min_proven_factor"], 10.1 / 1.9)
        self.assertFalse(rep_ns["tenfold"]["any_proven"])

    @staticmethod
    def _exec_with_external(ctrl: LocalTrialController, step: object, lease: object) -> dict[str, str]:
        step.call(["run", "--", "task"], env=scenario._sim_env(ctrl.arm("control"), in_bytes=1000, out_bytes=300))  # type: ignore[attr-defined]
        with step.external_call() as ext:  # type: ignore[attr-defined]
            ext.record(output_bytes=32, duration_ms=10)
        step.confirm_solved()  # type: ignore[attr-defined]
        return {"oracle_secret_canary": "in-memory-only-never-on-disk"}

    @staticmethod
    def _verify_no_lease(res: dict[str, str]) -> StepAssessment:
        return StepAssessment(
            verification=Verdict.VERIFIED_CORRECT,
            side_effect="clean",
            wall_duration_ms=250,
            tokens=(150, 0, 30),
        )


if __name__ == "__main__":
    unittest.main()
