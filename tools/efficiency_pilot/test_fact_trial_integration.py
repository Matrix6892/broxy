"""Controller & TrialStore integration tests: zero re-runs, consent alignment, locking, compare."""

from __future__ import annotations

import os
from pathlib import Path
import sys
import tempfile
import unittest

_THIS_DIR = Path(__file__).resolve().parent
_TOOLS_DIR = _THIS_DIR.parent
for _p in (str(_THIS_DIR), str(_TOOLS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from agent_actions import (  # noqa: E402
    BroxyActions,
    Reason,
    StepStateError,
    VerificationVerdict,
)
import fact_benchmark  # noqa: E402
import fact_compare  # noqa: E402
from fact_ledger import DetailClaim, FactArmLedger, FactTrialAdapter  # noqa: E402
from fact_predicates import FactCondition  # noqa: E402
from fact_schema import FACT_FILE, Refusal, validate_fact_state  # noqa: E402
from step_ledger import TrialStore  # noqa: E402
import step_schema  # noqa: E402


class FactTrialIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"])
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.trial_root = self.base / "trial"
        self.trial_root.mkdir(mode=0o700)
        self.cli = fact_benchmark.create_fact_sim_broxy(self.base)
        self.counter = self.base / "invocations.count"
        self.env = {
            "PATH": "/usr/bin:/bin",
            "XDG_STATE_HOME": str(self.trial_root),
            "PILOT_BROXY": str(self.cli),
            "BROXY_FEEDBACK": "1",
            "BROXY_EFFICIENCY": "1",
            "SIM_UTC_DAY": "1000",
        }
        self.store = TrialStore.init(
            self.trial_root,
            sample="lab",
            extended=True,
            env=self.env,
            day=1000,
            day_provider=lambda: 1000,
        )
        self.facts = FactTrialAdapter(self.store)

    def _arm_env(
        self,
        arm_root: Path,
        stdout_text: str = "summary ok\n",
        *,
        refuse: bool = False,
        feedback: str = "1",
        efficiency: str = "1",
    ) -> dict[str, str]:
        return {
            "PATH": "/usr/bin:/bin",
            "XDG_STATE_HOME": str(arm_root),
            "BROXY_FEEDBACK": feedback,
            "BROXY_EFFICIENCY": efficiency,
            "SIM_UTC_DAY": "1000",
            "SIM_STDOUT": stdout_text,
            "SIM_IN_BYTES": "1000",
            "SIM_REFUSE_PRESENTATION": "1" if refuse else "0",
            "SIM_CALL_COUNTER": "1",
        }

    def test_real_controller_step_zero_reruns_first_call_latch_and_uncaptured_unknown(self) -> None:
        fact_arm = self.facts.arm("variant")
        actions = BroxyActions(self.cli, env=self._arm_env(fact_arm.root, "first digest\n"))

        # Step 1: First call omits fact, second call (log slice) recovers it.
        # FactStepSession must latch ONLY the first Broxy output and run ZERO extra calls.
        with fact_arm.step(
            actions,
            conditions=[FactCondition.key_value("value", "cobalt")],
            day=1000,
        ) as session:
            session.observe_source("full log with value=cobalt\n")
            first_res = session.call(
                ["run", "--", "task"],
                env=self._arm_env(fact_arm.root, "digest without field\n"),
            )
            self.assertEqual(first_res.returncode, 0)
            # Pre-call is sealed by first call!
            with self.assertRaises(Refusal) as ctx_sealed:
                session.declare_condition(FactCondition.literal("late"))
            self.assertEqual(str(ctx_sealed.exception), "pre_call_sealed")

            session.observe_client_visible("digest without field\n")
            # Second call returns the missing detail, MUST NOT overwrite broxy_first!
            session.read(
                ["log", "slice", "ref_1", "1..10"],
                reason=Reason.MISSING_DETAIL,
                env=self._arm_env(fact_arm.root, "recovered value=cobalt\n"),
            )
            session.confirm_solved()

        session.observe_final_answer("value=cobalt")
        session.lease.finish(
            verification=VerificationVerdict.VERIFIED_CORRECT,
            day=1000,
        )
        # Exactly 2 CLI calls executed (initial run + log slice), ZERO re-runs!
        self.assertEqual(self.counter.read_bytes(), b"PL")
        self.assertEqual(session.lease.last_classifications[0].outcome, "lost_in_filter")
        self.assertEqual(session.lease.last_classifications[0].final_answer_state, "present")
        self.assertEqual(session.lease.last_classifications[0].broxy_delivery, "complete")

        # Step 2: capture_output=False -> CompletedProcess(stdout=None, stderr=None)
        # MUST record unknown(broxy_first_unobserved), NEVER fake lost_in_filter!
        with fact_arm.step(
            actions,
            conditions=[FactCondition.key_value("value", "cobalt")],
            day=1000,
        ) as session2:
            session2.observe_source("full log with value=cobalt\n")
            res2 = session2.call(
                ["run", "--", "task"],
                env=self._arm_env(fact_arm.root, "value=cobalt\n"),
                capture_output=False,
            )
            self.assertIsNone(res2.stdout)
            session2.confirm_solved()
        session2.lease.finish(
            verification=VerificationVerdict.VERIFIED_CORRECT,
            day=1000,
        )
        self.assertEqual(self.counter.read_bytes(), b"PLP")
        self.assertEqual(session2.lease.last_classifications[0].outcome, "unknown")
        self.assertEqual(
            session2.lease.last_classifications[0].unknown_reason,
            "broxy_first_unobserved",
        )

        # Both pilot-steps-v1.json and pilot-facts-v1.json are cleanly aligned and valid!
        trial_state = self.store.arm("variant").load()
        fact_state = fact_arm.load(required=True)
        assert fact_state is not None
        step_schema.validate_arm_state(trial_state, "lab", "variant")
        validate_fact_state(fact_state, "lab", "variant")
        self.assertEqual(trial_state["steps"]["finished"], 2)
        self.assertEqual(fact_state["steps"]["finished"], 2)

    def test_one_owner_for_both_ledgers_and_observer_factory(self) -> None:
        # Mode A: Reserve both ledgers through their single owner.
        trial_arm = self.store.arm("control")
        fact_arm = FactArmLedger.from_arm(trial_arm)
        fact_lease = fact_arm.begin_step(
            profile=step_schema.TaskProfile(task_kind="inspect", work_units=1, input_scope_bytes=8),
            conditions=[FactCondition.literal("ok_fact")],
            auto_finish=False,
            day=1000,
        )
        actions = BroxyActions(self.cli, env=self._arm_env(fact_arm.root, "ok_fact\n"))
        fact_lease.observe_source("ok_fact\n")
        with actions.step(observer=fact_lease) as step:
            res = step.call(["run", "--", "task"])
            fact_lease.observe_broxy_first(res)
            fact_lease.observe_client_visible(res.stdout)
            step.confirm_solved()
        fact_lease.observe_final_answer("ok_fact")
        fact_lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, day=1000)
        self.assertEqual(trial_arm.load()["steps"]["finished"], 1)
        self.assertTrue(fact_lease.is_settled)
        self.assertEqual(fact_lease.last_classifications[0].outcome, "success")

        # Mode B: Consent-aware observer_factory with BroxyActions(..., observer_factory=...).
        factory = fact_arm.observer_factory(
            conditions_factory=lambda: [FactCondition.literal("ok_fact")],
            auto_finish=True,
        )
        actions_with_factory = BroxyActions(
            self.cli,
            env=self._arm_env(fact_arm.root, "ok_fact\n"),
            observer_factory=factory,
        )
        with actions_with_factory.step() as step2:
            step2.call(["run", "--", "task"])
            step2.confirm_solved()
        self.assertEqual(fact_arm.load(required=True)["steps"]["finished"], 2)
        self.assertEqual(trial_arm.load()["steps"]["finished"], 2)

    def test_consent_opt_out_writes_zero_bytes_and_signal_reentry_safe(self) -> None:
        # 1. Flags off BEFORE begin_step -> refuses flags_off, creates ZERO pilot-facts-v1.json!
        off_env = {**self.env, "BROXY_EFFICIENCY": "0"}
        off_arm = self.facts.arm("control", env=off_env)
        with self.assertRaises(Refusal) as ctx:
            off_arm.begin_step(conditions=[FactCondition.literal("x")], day=1000)
        self.assertEqual(str(ctx.exception), "flags_off")
        self.assertFalse((off_arm.root / FACT_FILE).exists())

        # 2. Mid-step opt-out via per-call env -> command still runs, ZERO new writes, finish refused!
        var_arm = self.facts.arm("variant")
        lease = var_arm.begin_step(
            conditions=[FactCondition.literal("ok")],
            auto_finish=False,
            day=1000,
        )
        steps_before = (var_arm.root / step_schema.ARM_FILE).read_bytes()
        facts_before = (var_arm.root / FACT_FILE).read_bytes()

        disabled_call_env = self._arm_env(var_arm.root, "ok\n", efficiency="0")
        actions = BroxyActions(self.cli, env=self._arm_env(var_arm.root, "ok\n"))
        with actions.step(observer=lease) as step:
            res = step.call(["run", "--", "task"], env=disabled_call_env)
            self.assertEqual(res.returncode, 0)
            lease.observe_broxy_first(res)
            step.confirm_solved()

        self.assertEqual((var_arm.root / step_schema.ARM_FILE).read_bytes(), steps_before)
        self.assertEqual((var_arm.root / FACT_FILE).read_bytes(), facts_before)
        with self.assertRaises(Refusal) as ctx_fin:
            lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, day=1000)
        self.assertEqual(str(ctx_fin.exception), "flags_off")
        self.assertEqual((var_arm.root / FACT_FILE).read_bytes(), facts_before)

        # 3. owns_step_lock() prevents signal re-entry deadlock in Step.close().
        ctrl_arm = self.facts.arm("control")
        lock_lease = ctrl_arm.begin_step(auto_finish=False, day=1000)
        ctrl_actions = BroxyActions(self.cli, env=self._arm_env(ctrl_arm.root, "ok\n"))
        with ctrl_actions.step(observer=lock_lease) as step_lock:
            self.assertFalse(lock_lease.owns_step_lock())
            with lock_lease._lock:
                self.assertTrue(lock_lease.owns_step_lock())
                with self.assertRaises(StepStateError):
                    step_lock.close()
            step_lock.confirm_solved()
        lock_lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, day=1000)

        # 4. Post-window expire works with telemetry flags OFF and settles BOTH ledgers!
        with self.assertRaises(Refusal) as ctx_open:
            lease.expire(day=1029)
        self.assertEqual(str(ctx_open.exception), "window_open")
        lease.expire(day=1030)
        self.assertEqual(var_arm.load(required=True)["steps"]["expired"], 1)
        self.assertEqual(self.store.arm("variant").load()["steps"]["expired"], 1)

    def test_trial_reconciliation_detects_uninstrumented_steps_and_missing_detail(self) -> None:
        # Run 1 step via FactTrialAdapter, then 1 step directly on TrialStore WITH missing_detail!
        var_fact = self.facts.arm("variant")
        var_trial = self.store.arm("variant")
        actions = BroxyActions(self.cli, env=self._arm_env(var_trial.root, "ok\n"))

        with var_fact.step(actions, conditions=[FactCondition.literal("ok")], day=1000) as s:
            s.observe_source("ok\n")
            s.call(["run", "--", "task"])
            s.observe_client_visible("ok\n")
            s.confirm_solved()
        s.observe_final_answer("ok")
        s.lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, day=1000)

        # Uninstrumented trial step with a missing_detail drill!
        raw_lease = var_trial.begin_step(auto_finish=False, day=1000)
        with actions.step(observer=raw_lease) as step:
            step.call(["run", "--", "task"])
            step.read(["log", "slice", "ref_u", "1..5"], reason=Reason.MISSING_DETAIL)
            step.confirm_solved()
        raw_lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, day=1000)

        rec = fact_compare.reconcile_fact_arm_with_trial(
            var_fact.load(required=False), var_trial.load(), day=1000
        )
        tr = rec["trial_reconciliation"]
        self.assertEqual(tr["trial_started_steps"], 2)
        self.assertEqual(tr["fact_started_steps"], 1)
        self.assertEqual(tr["unobserved_trial_steps"], 1)
        self.assertTrue(tr["unobserved_missing_detail_calls"])
        self.assertIn("unobserved_trial_steps", rec["blind_spots"])
        self.assertIn("unobserved_missing_detail_calls", rec["issues"])
        # Trial-wide missing_detail filter loss upper bound widens honestly!
        self.assertEqual(tr["trial_wide_missing_detail_filter_loss_bounds"]["lower"], 0.0)
        self.assertEqual(tr["trial_wide_missing_detail_filter_loss_bounds"]["upper"], 1.0)

    def test_compare_fact_arms_exonerates_false_accusations_and_catches_silent_filter_loss(self) -> None:
        # Scenario 1: Variant has MORE missing_detail claims, yet 100% are lost_in_client (0 filter loss!).
        ctrl_arm = self.facts.arm("control")
        var_arm = self.facts.arm("variant")
        ctrl_actions = BroxyActions(self.cli, env=self._arm_env(ctrl_arm.root, "value=cobalt\n"))
        var_actions = BroxyActions(self.cli, env=self._arm_env(var_arm.root, "value=cobalt\n"))

        for _ in range(3):
            # Control: 3/3 clean success without missing_detail.
            with ctrl_arm.step(ctrl_actions, conditions=[FactCondition.key_value("value", "cobalt")], day=1000) as sc:
                sc.observe_source("value=cobalt\n")
                sc.call(["run", "--", "task"])
                sc.observe_client_visible("value=cobalt\n")
                sc.confirm_solved()
            sc.observe_final_answer("value=cobalt")
            sc.lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, day=1000)

            # Variant: Broxy ALWAYS preserves value=cobalt, but client truncates it -> 3 missing_detail claims!
            with var_arm.step(var_actions, conditions=[FactCondition.key_value("value", "cobalt")], day=1000) as sv:
                sv.observe_source("value=cobalt\n")
                sv.call(["run", "--", "task"])
                sv.observe_client_visible("[client truncated]\n")
                sv.read(["log", "slice", "ref_v", "1..2"], reason=Reason.MISSING_DETAIL)
                sv.confirm_solved()
            sv.observe_final_answer("value=cobalt")
            sv.lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, day=1000)

        arm_states = self.facts.load_arm_states()
        ctrl_sum = fact_compare.reconcile_fact_arm_with_trial(*arm_states["control"], day=1000)
        var_sum = fact_compare.reconcile_fact_arm_with_trial(*arm_states["variant"], day=1000)
        cmp = fact_compare.compare_fact_arms(ctrl_sum, var_sum)
        self.assertEqual(cmp["status"], "exonerated")
        self.assertEqual(cmp["filter_blame_verdict"], "false_filter_accusation_exposed")
        self.assertIn("variant_missing_detail_claims_exonerated", cmp["flags"])
        self.assertEqual(var_sum["missing_detail"]["proven_filter_loss"], 0)
        self.assertEqual(var_sum["missing_detail"]["proven_false_accusations"], 3)

        # Scenario 2: Missing fact ledger on one arm returns honest `incomplete`.
        missing_sum = fact_compare.summarize_fact_arm(None)
        cmp_missing = fact_compare.compare_fact_arms(missing_sum, var_sum)
        self.assertEqual(cmp_missing["status"], "incomplete")
        self.assertEqual(cmp_missing["filter_blame_verdict"], "missing_fact_observation")

        # Scenario 3: Silent filter loss regression (0 missing_detail claims, yet filter dropped fact!).
        trial2_dir = self.base / "trial2"
        trial2_dir.mkdir(mode=0o700)
        env2 = {**self.env, "XDG_STATE_HOME": str(trial2_dir)}
        store2 = TrialStore.init(trial2_dir, sample="lab", env=env2, day=1000, day_provider=lambda: 1000)
        facts2 = FactTrialAdapter(store2)
        c2, v2 = facts2.arm("control"), facts2.arm("variant")
        a_c2 = BroxyActions(self.cli, env=self._arm_env(c2.root, "value=cobalt\n"))
        a_v2 = BroxyActions(self.cli, env=self._arm_env(v2.root, "summary folded\n"))

        with c2.step(a_c2, conditions=[FactCondition.key_value("value", "cobalt")], day=1000) as sc2:
            sc2.observe_source("value=cobalt\n")
            sc2.call(["run", "--", "task"])
            sc2.observe_client_visible("value=cobalt\n")
            sc2.confirm_solved()
        sc2.observe_final_answer("value=cobalt")
        sc2.lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, day=1000)

        with v2.step(a_v2, conditions=[FactCondition.key_value("value", "cobalt")], day=1000) as sv2:
            sv2.observe_source("value=cobalt\n")
            sv2.call(["run", "--", "task"])
            sv2.observe_client_visible("summary folded\n")
            sv2.confirm_solved()
        sv2.observe_final_answer("guessed wrong")
        sv2.lease.finish(verification=VerificationVerdict.VERIFIED_WRONG, day=1000)

        s2 = facts2.load_arm_states()
        cmp2 = fact_compare.compare_fact_arms(
            fact_compare.reconcile_fact_arm_with_trial(*s2["control"], day=1000),
            fact_compare.reconcile_fact_arm_with_trial(*s2["variant"], day=1000),
        )
        self.assertEqual(cmp2["status"], "regression")
        self.assertIn("silent_filter_loss_growth", cmp2["flags"])
        self.assertIn("filter_loss_rate", cmp2["regressions"])

    def test_package_import_compatibility(self) -> None:
        from efficiency_pilot import fact_compare as pkg_cmp
        from efficiency_pilot import fact_ledger as pkg_led
        from efficiency_pilot import fact_predicates as pkg_pred
        from efficiency_pilot import fact_schema as pkg_sch

        self.assertEqual(pkg_sch.FACT_VERSION, 1)
        self.assertTrue(hasattr(pkg_pred, "FactCondition"))
        self.assertTrue(hasattr(pkg_led, "FactTrialAdapter"))
        self.assertTrue(hasattr(pkg_cmp, "compare_fact_arms"))

    def test_adapter_status_compare_improvement_and_stream_modes(self) -> None:
        # Scenario: Control suffers 3/3 lost_in_filter; Variant fixes filter -> 3/3 success!
        ctrl_arm = self.facts.arm("control")
        var_arm = self.facts.arm("variant")
        ctrl_actions = BroxyActions(self.cli, env=self._arm_env(ctrl_arm.root, "folded digest\n"))
        var_actions = BroxyActions(self.cli, env=self._arm_env(var_arm.root, "value=cobalt\n"))

        for _ in range(3):
            with ctrl_arm.step(ctrl_actions, conditions=[FactCondition.key_value("value", "cobalt")], day=1000) as sc:
                sc.observe_source("value=cobalt\n")
                sc.call(["run", "--", "task"])
                sc.observe_client_visible("folded digest\n")
                sc.read(["log", "slice", "ref_c", "1..2"], reason=Reason.MISSING_DETAIL, env=self._arm_env(ctrl_arm.root, "value=cobalt\n"))
                sc.confirm_solved()
            sc.observe_final_answer("value=cobalt")
            sc.lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, day=1000)

            with var_arm.step(var_actions, conditions=[FactCondition.key_value("value", "cobalt")], day=1000) as sv:
                sv.observe_source("value=cobalt\n")
                sv.call(["run", "--", "task"])
                sv.observe_client_visible("value=cobalt\n")
                sv.confirm_solved()
            sv.observe_final_answer("value=cobalt")
            sv.lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, day=1000)

        # Read-only status() and compare() work even with telemetry flags OFF.
        off_store = TrialStore(
            self.trial_root,
            sample="lab",
            env={**self.env, "BROXY_FEEDBACK": "0", "BROXY_EFFICIENCY": "0"},
            day_provider=lambda: 1000,
        )
        off_facts = FactTrialAdapter(off_store)
        st_all = off_facts.status(day=1000)
        self.assertEqual(set(st_all["arms"]), {"control", "variant"})
        st_ctrl = off_facts.status("control", day=1000)
        self.assertEqual(st_ctrl["outcomes"]["lost_in_filter"], 3)

        cmp = off_facts.compare(day=1000)
        self.assertEqual(cmp["status"], "improved")
        self.assertEqual(cmp["filter_blame_verdict"], "filter_loss_improvement")
        self.assertIn("filter_loss_rate", cmp["improvements"])
        self.assertEqual(cmp["deltas_variant_minus_control"]["filter_loss_rate"], {"lower": -1.0, "upper": -1.0})

        # Stream isolation: stdout-only observation ignores refusal diagnostic on stderr.
        st_dir = self.base / "standalone-stream"
        st_dir.mkdir(mode=0o700)
        st_ledger = FactArmLedger.init(
            st_dir, sample="lab", arm="standalone", env=self.env, day=1000, day_provider=lambda: 1000
        )
        st_actions = BroxyActions(self.cli, env=self._arm_env(st_dir, "", refuse=True))
        with st_ledger.step(
            st_actions,
            conditions=[FactCondition.literal("synthetic")],
            broxy_stream="stdout",
            day=1000,
        ) as ss:
            ss.observe_source("synthetic payload\n")
            ss.call(["run", "--", "task"])
            ss.observe_client_visible("")
            ss.mark_unresolved()
        ss.observe_final_answer("none")
        ss.lease.finish(verification=VerificationVerdict.VERIFIED_WRONG, day=1000)
        # Stderr contained "synthetic", but stdout was empty -> cleanly localized as lost_in_filter (failed delivery)!
        self.assertEqual(ss.lease.last_classifications[0].outcome, "lost_in_filter")
        self.assertEqual(ss.lease.last_classifications[0].broxy_delivery, "failed")


if __name__ == "__main__":
    unittest.main()
