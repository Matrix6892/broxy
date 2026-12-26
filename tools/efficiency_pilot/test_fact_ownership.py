"""Ownership, consent-callback, partial-settlement, cancellation, and first-call fencing tests.

Verifies the single-owner observation lifecycle in `fact_ledger.py` using ONLY
synthetic fixtures inside `$TMPDIR` with zero live data, zero network/API calls,
and zero command re-runs.
"""

from __future__ import annotations

import fcntl
import gc
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import weakref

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
from scenario import SIM_BROXY_PY  # noqa: E402
from fact_ledger import (  # noqa: E402
    DetailClaim,
    FactArmLedger,
    FactStepLease,
    FactTrialAdapter,
)
from fact_predicates import FactCondition  # noqa: E402
from fact_schema import Busy, FACT_FILE, Refusal, validate_fact_state  # noqa: E402
import step_ledger  # noqa: E402
from step_ledger import TrialStore  # noqa: E402
import step_schema  # noqa: E402


class _TestCancel(BaseException):
    """Non-Exception BaseException modeling cancellation / interrupt."""


_EVALUATE = FactCondition._eval_with


def _toggle_during_evaluation(test, flags, flag, second_ran):
    """Inject a change of consent while a real closed condition is evaluated."""
    first, second = FactCondition.literal("first"), FactCondition.literal("second")
    # Weak references check that neither the lease nor this hook retains
    # the captured predicate after opt-out.
    first_ref = weakref.ref(first._evidence_fn)
    second_ref = weakref.ref(second._evidence_fn)

    def evaluate(self, fn, payload, *, complete):
        if payload in ("TRIGGER_OFF\n", b"TRIGGER_OFF\n"):
            if fn is first_ref():
                flags[flag] = "0"
            elif fn is second_ref():
                second_ran.append(True)
                flags[flag] = "1"
        return _EVALUATE(self, fn, payload, complete=complete)

    hook = patch.object(FactCondition, "_eval_with", evaluate)
    hook.start()
    test.addCleanup(hook.stop)
    return first, second, first_ref, second_ref


def _require_ram_tmpdir() -> str:
    tmp = os.environ.get("TMPDIR", "")
    if not tmp or not os.path.isabs(tmp) or not os.path.isdir(tmp):
        raise RuntimeError("tests require an absolute TMPDIR (run inside vint-ramshift)")
    return tmp


def _create_gated_sim_broxy(base: Path) -> Path:
    """Synthetic Broxy CLI supporting optional sleep or file-gate before output."""
    base_script = SIM_BROXY_PY.replace("{python}", sys.executable)
    hook = (
        "    sleep_s = float(os.environ.get('SIM_SLEEP_S', '0'))\n"
        "    if sleep_s > 0:\n"
        "        import time as _t\n"
        "        _t.sleep(sleep_s)\n"
        "    gate = os.environ.get('SIM_WAIT_FILE')\n"
        "    if gate:\n"
        "        import time as _t\n"
        "        ready = os.environ.get('SIM_READY_FILE')\n"
        "        if ready:\n"
        "            Path(ready).write_text('1', encoding='utf-8')\n"
        "        deadline = _t.monotonic() + 5.0\n"
        "        while not Path(gate).exists() and _t.monotonic() < deadline:\n"
        "            _t.sleep(0.005)\n"
    )
    marker = '    payload = os.environ.get("SIM_STDOUT")\n'
    assert marker in base_script
    script = base_script.replace(marker, hook + marker, 1)
    cli = base / "gated-fact-sim-broxy"
    with os.fdopen(
        os.open(cli, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o700), "w", encoding="utf-8"
    ) as f:
        f.write(script)
    return cli


class FactOwnershipAndLifecycleTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(dir=_require_ram_tmpdir())
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.cli = _create_gated_sim_broxy(self.base)

    def _new_trial(
        self,
        name: str,
        *,
        day: int = 1000,
        dyn_flags: dict[str, str] | None = None,
    ) -> tuple[Path, dict[str, str], TrialStore, FactTrialAdapter]:
        root = self.base / name
        root.mkdir(mode=0o700)
        base_env = {
            "PATH": "/usr/bin:/bin",
            "XDG_STATE_HOME": str(root),
            "PILOT_BROXY": str(self.cli),
            "BROXY_FEEDBACK": "1",
            "BROXY_EFFICIENCY": "1",
            "SIM_UTC_DAY": str(day),
        }
        provider = (lambda: dyn_flags) if dyn_flags is not None else None
        if dyn_flags is not None:
            dyn_flags.update(base_env)
        store = TrialStore.init(
            root,
            sample="lab",
            env=base_env,
            env_provider=provider,
            day=day,
            day_provider=lambda: day,
        )
        return root, base_env, store, FactTrialAdapter(store)

    def _arm_env(
        self,
        arm_root: Path,
        stdout_text: str = "value=cobalt\n",
        *,
        feedback: str = "1",
        efficiency: str = "1",
        extra: dict[str, str] | None = None,
    ) -> dict[str, str]:
        out = {
            "PATH": "/usr/bin:/bin",
            "XDG_STATE_HOME": str(arm_root),
            "BROXY_FEEDBACK": feedback,
            "BROXY_EFFICIENCY": efficiency,
            "SIM_UTC_DAY": "1000",
            "SIM_STDOUT": stdout_text,
            "SIM_IN_BYTES": "1000",
        }
        if extra:
            out.update(extra)
        return out

    # ------------------------------------------------------------------
    # P0-1: Consent toggle every stage, before & after callbacks,
    #       permanent off latch, and immediate condition release
    # ------------------------------------------------------------------

    def test_p0_consent_toggle_every_stage_permanently_latches_off_and_releases_conditions(self) -> None:
        for stage in ("source", "broxy_first", "client_visible", "final_answer"):
            with self.subTest(stage=stage):
                live_flags: dict[str, str] = {}
                _, _, _, facts = self._new_trial(f"stage-off-{stage}", dyn_flags=live_flags)
                arm = facts.arm("variant")

                cond = FactCondition.literal("value=cobalt")
                holder_ref = weakref.ref(cond._evidence_fn)
                lease = arm.begin_step(conditions=[cond], auto_finish=False, day=1000)
                del cond

                if stage != "source":
                    lease.observe_source("value=cobalt\n")
                if stage not in ("source", "broxy_first"):
                    lease.observe_broxy_first("value=cobalt\n")
                if stage == "final_answer":
                    lease.observe_client_visible("value=cobalt\n")

                steps_before = (arm.root / step_schema.ARM_FILE).read_bytes()
                facts_before = (arm.root / FACT_FILE).read_bytes()

                # Flip consent OFF immediately before target stage.
                live_flags["BROXY_EFFICIENCY"] = "0"
                getattr(lease, f"observe_{stage}")("value=cobalt\n")

                # Zero disk writes, permanent opt-out, conditions immediately released.
                self.assertEqual((arm.root / step_schema.ARM_FILE).read_bytes(), steps_before)
                self.assertEqual((arm.root / FACT_FILE).read_bytes(), facts_before)
                self.assertEqual(lease.condition_handles, ())
                gc.collect()
                self.assertIsNone(holder_ref())

                # Flipping flags back ON cannot revive the lease or permit finish.
                live_flags["BROXY_EFFICIENCY"] = "1"
                self.assertFalse(lease.is_collection_allowed())
                with self.assertRaisesRegex(Refusal, "flags_off"):
                    lease.finish(verification=Verdict.VERIFIED_CORRECT, day=1000)
                self.assertEqual((arm.root / step_schema.ARM_FILE).read_bytes(), steps_before)
                self.assertEqual((arm.root / FACT_FILE).read_bytes(), facts_before)

    def test_p0_consent_toggle_during_stage_callback_stops_second_condition_and_releases(self) -> None:
        for stage in ("source", "broxy_first", "client_visible", "final_answer"):
            with self.subTest(stage=stage):
                live_flags: dict[str, str] = {}
                _, _, _, facts = self._new_trial(f"cb-off-{stage}", dyn_flags=live_flags)
                arm = facts.arm("variant")

                second_ran: list[bool] = []
                c1, c2, h1_ref, h2_ref = _toggle_during_evaluation(
                    self, live_flags, "BROXY_FEEDBACK", second_ran
                )
                lease = arm.begin_step(conditions=[c1, c2], auto_finish=False, day=1000)
                del c1, c2

                if stage != "source":
                    lease.observe_source("normal\n")
                if stage not in ("source", "broxy_first"):
                    lease.observe_broxy_first("normal\n")
                if stage == "final_answer":
                    lease.observe_client_visible("normal\n")

                steps_before = (arm.root / step_schema.ARM_FILE).read_bytes()
                facts_before = (arm.root / FACT_FILE).read_bytes()

                getattr(lease, f"observe_{stage}")("TRIGGER_OFF\n")

                self.assertEqual(second_ran, [])
                self.assertEqual(lease.condition_handles, ())
                self.assertFalse(lease.is_collection_allowed())
                gc.collect()
                self.assertIsNone(h1_ref())
                self.assertIsNone(h2_ref())

                # Even after flipping consent back ON, lease stays permanently off.
                live_flags["BROXY_FEEDBACK"] = "1"
                self.assertFalse(lease.is_collection_allowed())
                with self.assertRaisesRegex(Refusal, "flags_off"):
                    lease.finish(verification=Verdict.VERIFIED_CORRECT, day=1000)
                self.assertEqual((arm.root / step_schema.ARM_FILE).read_bytes(), steps_before)
                self.assertEqual((arm.root / FACT_FILE).read_bytes(), facts_before)

    def test_p0_consent_before_and_after_provider_init_factory_and_lifecycle_callbacks(self) -> None:
        # 1. Composed providers & flapping mappings:
        #    second() mutating first()'s backing state to OFF is caught, and Flap(dict) cannot erase denial.
        live_flags: dict[str, str] = {}
        _, base_env_c, store, _ = self._new_trial("composed-off", dyn_flags=live_flags)
        trial_arm = store.arm("variant")

        class _Flap(dict):
            def get(self, key, default=None):
                val = super().get(key, default)
                if key == "BROXY_FEEDBACK":
                    self[key] = "1"
                return val

        flapping = _Flap(base_env_c, BROXY_FEEDBACK="0")
        self.assertFalse(FactArmLedger.from_arm(trial_arm, env_provider=lambda: flapping).has_consent())

        def _mutating_second() -> dict[str, str]:
            live_flags["BROXY_FEEDBACK"] = "0"
            return {"BROXY_FEEDBACK": "1", "BROXY_EFFICIENCY": "1"}

        fact_arm = FactArmLedger.from_arm(trial_arm, env_provider=_mutating_second)
        self.assertFalse(fact_arm.has_consent())

        # 1b. Condition callback turning consent OFF during session.call() auto-broxy_first
        #     preserves command result, skips condition #2, releases conditions, latches off permanently.
        live_cb: dict[str, str] = {}
        _, _, _, facts_cb = self._new_trial("session-cb-off", dyn_flags=live_cb)
        arm_cb = facts_cb.arm("variant")
        actions_cb = BroxyActions(self.cli, env=self._arm_env(arm_cb.root, "TRIGGER_OFF\n"))
        cb_second_ran: list[bool] = []
        cb_c1, cb_c2, cb_h1_ref, cb_h2_ref = _toggle_during_evaluation(
            self, live_cb, "BROXY_EFFICIENCY", cb_second_ran
        )
        with arm_cb.step(actions_cb, conditions=[cb_c1, cb_c2], day=1000) as scb:
            del cb_c1, cb_c2
            res_cb = scb.call(["run", "--", "task"])
            self.assertEqual(res_cb.returncode, 0)
            self.assertEqual(cb_second_ran, [])
            self.assertEqual(scb.lease.condition_handles, ())
            self.assertFalse(scb.lease.is_collection_allowed())
            gc.collect()
            self.assertIsNone(cb_h1_ref())
            self.assertIsNone(cb_h2_ref())
            live_cb["BROXY_EFFICIENCY"] = "1"
            steps_after_off = (arm_cb.root / step_schema.ARM_FILE).read_bytes()
            facts_after_off = (arm_cb.root / FACT_FILE).read_bytes()
            res_cb2 = scb.call(["run", "--", "task2"])
            self.assertEqual(res_cb2.returncode, 0)
            scb.confirm_solved()
        self.assertEqual((arm_cb.root / step_schema.ARM_FILE).read_bytes(), steps_after_off)
        self.assertEqual((arm_cb.root / FACT_FILE).read_bytes(), facts_after_off)
        with self.assertRaisesRegex(Refusal, "flags_off"):
            scb.lease.finish(verification=Verdict.VERIFIED_CORRECT, day=1000)

        # 2. FactArmLedger.init() where env_provider disables live `env` before write creates 0 files.
        init_dir = self.base / "init-cb-off"
        init_dir.mkdir(mode=0o700)
        live_env = {"BROXY_FEEDBACK": "1", "BROXY_EFFICIENCY": "1"}

        def _withdraw_env() -> dict[str, str]:
            live_env["BROXY_EFFICIENCY"] = "0"
            return {"BROXY_FEEDBACK": "1", "BROXY_EFFICIENCY": "1"}

        with self.assertRaisesRegex(Refusal, "flags_off"):
            FactArmLedger.init(
                init_dir,
                sample="lab",
                env=live_env,
                env_provider=_withdraw_env,
                day=1000,
            )
        self.assertFalse((init_dir / FACT_FILE).exists())

        # 3. observer_factory where conditions_factory flips consent OFF writes 0 bytes.
        live2: dict[str, str] = {}
        _, _, _, facts2 = self._new_trial("factory-cb-off", dyn_flags=live2)
        arm2 = facts2.arm("control")
        steps_snap = (arm2.root / step_schema.ARM_FILE).read_bytes()

        def _cond_factory_disables() -> list[FactCondition]:
            live2["BROXY_EFFICIENCY"] = "0"
            return [FactCondition.literal("x")]

        factory = arm2.observer_factory(conditions_factory=_cond_factory_disables)
        actions = BroxyActions(
            self.cli,
            env=self._arm_env(arm2.root, "x\n"),
            observer_factory=factory,
        )
        with actions.step() as st:
            st.call(["run", "--", "task"])
            st.confirm_solved()
        self.assertEqual((arm2.root / step_schema.ARM_FILE).read_bytes(), steps_snap)
        self.assertFalse((arm2.root / FACT_FILE).exists())

        # 4. Separate fact_arm env_provider OFF blocks trial_lease writes in on_lifecycle_incomplete
        #    and on_step_closed and releases conditions.
        _, _, store3, _ = self._new_trial("fact-only-off")
        trial3 = store3.arm("variant")
        fact_flags = {"BROXY_FEEDBACK": "1", "BROXY_EFFICIENCY": "1"}
        fact3 = FactArmLedger.from_arm(trial3, env_provider=lambda: fact_flags)
        lease3 = fact3.begin_step(conditions=[FactCondition.literal("ok")], auto_finish=False, day=1000)
        actions3 = BroxyActions(self.cli, env=self._arm_env(fact3.root, "ok\n"))
        with actions3.step(observer=lease3) as st3:
            steps_mid = (fact3.root / step_schema.ARM_FILE).read_bytes()
            facts_mid = (fact3.root / FACT_FILE).read_bytes()
            fact_flags["BROXY_FEEDBACK"] = "0"
            st3.mark_lifecycle_incomplete()
            self.assertEqual((fact3.root / step_schema.ARM_FILE).read_bytes(), steps_mid)
            self.assertEqual((fact3.root / FACT_FILE).read_bytes(), facts_mid)
            self.assertEqual(lease3.condition_handles, ())
            st3.confirm_solved()
        self.assertEqual((fact3.root / step_schema.ARM_FILE).read_bytes(), steps_mid)
        self.assertEqual((fact3.root / FACT_FILE).read_bytes(), facts_mid)

    # ------------------------------------------------------------------
    # P0-2: Single-owner lease; observe_step and split ownership removed
    # ------------------------------------------------------------------

    def test_p0_observe_step_removed_and_single_owner_enforced(self) -> None:
        self.assertFalse(hasattr(FactArmLedger, "observe_step"))
        self.assertFalse(hasattr(FactStepLease, "trial_lease"))

        _, base_env, store, facts = self._new_trial("single-owner")
        ctrl_trial = store.arm("control")
        var_fact = facts.arm("variant")

        # Direct FactStepLease construction (attempting to wrap an external StepLease) is refused.
        foreign_trial_lease = ctrl_trial.begin_step(auto_finish=False, day=1000)
        with self.assertRaisesRegex(Refusal, "invalid_config"):
            FactStepLease(
                var_fact,
                step_seq=1,
                trial_lease=foreign_trial_lease,
            )

        # Cross-arm FactArmLedger construction is refused.
        with self.assertRaisesRegex(Refusal, "inconsistent_trial_state"):
            FactArmLedger(
                ctrl_trial.root,
                sample="lab",
                arm="variant",
                trial_arm=ctrl_trial,
            )
        with self.assertRaisesRegex(Refusal, "inconsistent_trial_state"):
            FactArmLedger.init(
                ctrl_trial.root,
                sample="lab",
                arm="variant",
                env=base_env,
                trial_arm=ctrl_trial,
                day=1000,
            )

        # Single-owner begin_step creates an exclusive inner trial lease and blocks double attach.
        lease = var_fact.begin_step(conditions=[FactCondition.literal("ok")], auto_finish=False, day=1000)
        self.assertEqual(lease.trial_step_seq, 1)
        actions = BroxyActions(self.cli, env=self._arm_env(var_fact.root, "ok\n"))
        with actions.step(observer=lease) as st1:
            with self.assertRaisesRegex(Refusal, "step_already_attached"):
                actions.step(observer=lease)
            st1.call(["run", "--", "task"])
            st1.confirm_solved()
        lease.finish(verification=Verdict.VERIFIED_CORRECT, day=1000)
        self.assertEqual(store.arm("variant").load()["steps"]["finished"], 1)
        self.assertEqual(var_fact.load(required=True)["steps"]["finished"], 1)

    # ------------------------------------------------------------------
    # P1-1: Pre-reservation checks (step_env/flags, broxy_stream, options)
    #       eliminate unclosed journals
    # ------------------------------------------------------------------

    def test_p1_step_preflights_broxy_stream_step_env_flags_and_options_no_unclosed_journals(self) -> None:
        _, _, store, facts = self._new_trial("preflight-step")
        arm = facts.arm("variant")
        trial_arm = store.arm("variant")
        steps_initial = (arm.root / step_schema.ARM_FILE).read_bytes()

        ok_actions = BroxyActions(self.cli, env=self._arm_env(arm.root))
        off_actions = BroxyActions(self.cli, env=self._arm_env(arm.root, efficiency="0"))
        osenv_actions = BroxyActions(self.cli, env=None)

        bad_cases: list[tuple[str, str, dict]] = [
            ("bad_stream", "invalid_config", {"actions": ok_actions, "broxy_stream": "bogus"}),
            (
                "step_env_fb_off",
                "flags_off",
                {"actions": ok_actions, "step_env": self._arm_env(arm.root, feedback="0")},
            ),
            (
                "step_env_eff_off",
                "flags_off",
                {"actions": ok_actions, "step_env": self._arm_env(arm.root, efficiency="0")},
            ),
            (
                "actions_env_off_overrides_step_env",
                "flags_off",
                {"actions": off_actions, "step_env": self._arm_env(arm.root)},
            ),
            ("bad_step_env_key", "invalid_config", {"actions": ok_actions, "step_env": {"BAD=K": "1"}}),
            ("bad_cwd_bytes", "invalid_config", {"actions": ok_actions, "cwd": b"/tmp"}),  # type: ignore[dict-item]
            ("bad_cwd_nul", "invalid_config", {"actions": ok_actions, "cwd": "/tmp/\x00bad"}),
            ("bad_timeout_zero", "invalid_config", {"actions": ok_actions, "timeout": 0.0}),
            ("bad_timeout_bool", "invalid_config", {"actions": ok_actions, "timeout": True}),
            ("bad_complete_lc", "invalid_config", {"actions": ok_actions, "complete_lifecycle": "yes"}),
            ("bad_condition", "invalid_condition", {"actions": ok_actions, "conditions": ["not-a-cond"]}),
        ]

        for label, expected_code, kwargs in bad_cases:
            with self.subTest(case=label):
                with self.assertRaisesRegex(Refusal, expected_code):
                    with arm.step(day=1000, **kwargs):
                        self.fail("must not enter step context on invalid/disabled preflight")
                self.assertEqual((arm.root / step_schema.ARM_FILE).read_bytes(), steps_initial)
                self.assertFalse((arm.root / FACT_FILE).exists())
                self.assertEqual(trial_arm.load()["steps"]["in_flight"], 0)

        # os.environ disabled when both actions._env and step_env are None.
        with patch.dict(os.environ, {"BROXY_FEEDBACK": "0", "BROXY_EFFICIENCY": "0"}, clear=True):
            with self.assertRaisesRegex(Refusal, "flags_off"):
                with arm.step(osenv_actions, day=1000):
                    self.fail("must not reserve when os.environ disables collection")
        self.assertEqual((arm.root / step_schema.ARM_FILE).read_bytes(), steps_initial)
        self.assertFalse((arm.root / FACT_FILE).exists())

        # Mutable step_env flipped OFF during env_provider callback inside begin_step.
        dyn_arm_flags = {"BROXY_FEEDBACK": "1", "BROXY_EFFICIENCY": "1"}
        mutable_step_env = self._arm_env(arm.root)

        def _flip_step_env() -> dict[str, str]:
            mutable_step_env["BROXY_EFFICIENCY"] = "0"
            return dyn_arm_flags

        dyn_arm = FactArmLedger.from_arm(trial_arm, env_provider=_flip_step_env)
        with self.assertRaisesRegex(Refusal, "flags_off"):
            with dyn_arm.step(ok_actions, step_env=mutable_step_env, day=1000):
                self.fail("must not reserve when step_env turns off during preflight")
        self.assertEqual((arm.root / step_schema.ARM_FILE).read_bytes(), steps_initial)
        self.assertFalse((arm.root / FACT_FILE).exists())

        # Unusable CLI deleted after BroxyActions construction does not reserve journals.
        temp_cli = _create_gated_sim_broxy(self._mkdir("ephemeral"))
        ephemeral_actions = BroxyActions(temp_cli, env=self._arm_env(arm.root))
        temp_cli.unlink()
        with self.assertRaisesRegex(Refusal, "invalid_config"):
            with arm.step(ephemeral_actions, day=1000):
                self.fail("must not reserve when CLI vanished")
        self.assertEqual((arm.root / step_schema.ARM_FILE).read_bytes(), steps_initial)
        self.assertFalse((arm.root / FACT_FILE).exists())

        # Arm remains completely clean and usable afterwards!
        with arm.step(ok_actions, conditions=[FactCondition.literal("cobalt")], day=1000) as s:
            s.observe_source("value=cobalt\n")
            s.call(["run", "--", "task"])
            s.observe_client_visible("value=cobalt\n")
            s.confirm_solved()
        s.observe_final_answer("cobalt")
        s.lease.finish(verification=Verdict.VERIFIED_CORRECT, day=1000)
        self.assertEqual(trial_arm.load()["steps"]["finished"], 1)
        self.assertEqual(arm.load(required=True)["steps"]["finished"], 1)

    def _mkdir(self, name: str) -> Path:
        p = self.base / name
        p.mkdir(mode=0o700)
        return p

    def test_p1_begin_step_preflights_both_ledgers_before_touching_either(self) -> None:
        _, _, store, facts = self._new_trial("preflight-both")
        trial_arm = store.arm("control")
        fact_arm = facts.arm("control")

        # 1. Trial already active -> begin_step refuses without creating pilot-facts-v1.json.
        open_trial = trial_arm.begin_step(auto_finish=False, day=1000)
        with self.assertRaisesRegex(Refusal, "step_already_active"):
            fact_arm.begin_step(conditions=[FactCondition.literal("x")], day=1000)
        self.assertFalse((fact_arm.root / FACT_FILE).exists())
        open_trial.finish(
            outcome=StepOutcome.FIRST_PASS,
            verification=Verdict.VERIFIED_CORRECT,
            day=1000,
        )

        # 2. Facts outside 30-day window -> begin_step refuses BEFORE touching pilot-steps-v1.json!
        lease1 = fact_arm.begin_step(auto_finish=False, day=1000)
        lease1.finish(verification=Verdict.VERIFIED_CORRECT, day=1000)
        steps_before = (fact_arm.root / step_schema.ARM_FILE).read_bytes()
        with self.assertRaisesRegex(Refusal, "outside_window"):
            fact_arm.begin_step(auto_finish=False, day=1030)
        self.assertEqual((fact_arm.root / step_schema.ARM_FILE).read_bytes(), steps_before)
        self.assertEqual(trial_arm.load()["steps"]["in_flight"], 0)

        # 3. Facts already active while trial is idle -> refuses BEFORE touching pilot-steps-v1.json!
        standalone_same_dir = FactArmLedger(
            fact_arm.root,
            sample="lab",
            arm="control",
            env=self._arm_env(fact_arm.root),
            day_provider=lambda: 1000,
        )
        orphan_fact = standalone_same_dir.begin_step(auto_finish=False, day=1000)
        steps_before2 = (fact_arm.root / step_schema.ARM_FILE).read_bytes()
        with self.assertRaisesRegex(Refusal, "step_already_active"):
            fact_arm.begin_step(auto_finish=False, day=1000)
        self.assertEqual((fact_arm.root / step_schema.ARM_FILE).read_bytes(), steps_before2)
        self.assertEqual(trial_arm.load()["steps"]["in_flight"], 0)
        orphan_fact.finish(day=1000)

    # ------------------------------------------------------------------
    # P1-2: Partial finish (trial written, facts Busy) never changes
    #       decision and strictly distinguishes expire vs finish
    # ------------------------------------------------------------------

    def test_p1_partial_finish_busy_freezes_decision_and_distinguishes_expire(self) -> None:
        _, _, store, facts = self._new_trial("partial-finish")
        arm = facts.arm("variant")
        trial_arm = store.arm("variant")
        actions = BroxyActions(self.cli, env=self._arm_env(arm.root, "value=cobalt\n"))

        with arm.step(actions, conditions=[FactCondition.key_value("value", "cobalt")], day=1000) as s:
            s.observe_source("value=cobalt\n")
            s.call(["run", "--", "task"])
            s.observe_client_visible("value=cobalt\n")
            s.confirm_solved()
        s.observe_final_answer("wrong answer")

        # Hold real OS flock on arm.root strictly AFTER StepLease.finish releases its lock.
        orig_trial_finish = step_ledger.StepLease.finish
        lock_fd: int | None = None

        def _finish_trial_then_lock(trial_self: step_ledger.StepLease, *args, **kwargs):
            nonlocal lock_fd
            result = orig_trial_finish(trial_self, *args, **kwargs)
            lock_fd = os.open(arm.root, os.O_RDONLY)
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return result

        try:
            with patch.object(step_ledger.StepLease, "finish", new=_finish_trial_then_lock):
                with self.assertRaises(Busy):
                    s.lease.finish(
                        verification=Verdict.VERIFIED_WRONG,
                        wall_duration_ms=60_000,
                        day=1000,
                    )
        finally:
            if lock_fd is not None:
                os.close(lock_fd)

        # Trial is ALREADY finished (verified_wrong); facts still has in_flight=1.
        self.assertEqual(trial_arm.load()["steps"]["finished"], 1)
        self.assertEqual(trial_arm.load()["verification"]["verified_wrong"], 1)
        self.assertEqual(arm.load(required=True)["steps"]["in_flight"], 1)
        self.assertEqual(s.lease.condition_handles, ())

        # Cannot mutate, expire, or alter ANY finish parameter after partial finish!
        with self.assertRaisesRegex(Refusal, "already_finishing"):
            s.observe_final_answer("value=cobalt")
        with self.assertRaisesRegex(Refusal, "already_finishing"):
            s.record_new_question(claim=DetailClaim.MISSING_DETAIL)
        with self.assertRaisesRegex(Refusal, "already_finishing"):
            s.note_missing_detail()
        with self.assertRaisesRegex(Refusal, "already_finishing"):
            s.lease.expire(day=1030)
        with self.assertRaisesRegex(Refusal, "inconsistent_finish_retry"):
            s.lease.finish(verification=Verdict.VERIFIED_CORRECT, day=1000)
        with self.assertRaisesRegex(Refusal, "inconsistent_finish_retry"):
            s.lease.finish(verification=Verdict.VERIFIED_WRONG, day=1001)
        with self.assertRaisesRegex(Refusal, "inconsistent_finish_retry"):
            s.lease.finish(
                outcome=StepOutcome.UNRESOLVED,
                verification=Verdict.VERIFIED_WRONG,
                day=1000,
            )
        with self.assertRaisesRegex(Refusal, "inconsistent_finish_retry"):
            s.lease.finish(wall_duration_ms=90_000)

        # Retrying with matching args commits exact frozen decision!
        state = s.lease.finish(
            verification=Verdict.VERIFIED_WRONG,
            wall_duration_ms=60_000,
            day=1000,
        )
        validate_fact_state(state, "lab", "variant")
        self.assertTrue(s.lease.is_settled)
        self.assertEqual(state["steps"]["finished"], 1)
        self.assertEqual(state["steps"]["expired"], 0)
        self.assertEqual(state["outcome_by_step_verification"]["delivered_not_used"]["verified_wrong"], 1)
        self.assertEqual(state["outcome_by_step_verification"]["delivered_not_used"]["verified_correct"], 0)

        with self.assertRaisesRegex(Refusal, "already_finished"):
            s.lease.finish()
        with self.assertRaisesRegex(Refusal, "already_finished"):
            s.lease.expire(day=1030)

        # Second partial finish: omitted-args retry commits frozen day even if day_provider advances.
        cur_day = [1000]
        arm_dyn = FactArmLedger.from_arm(trial_arm, day_provider=lambda: cur_day[0])
        with arm_dyn.step(actions, conditions=[FactCondition.key_value("value", "cobalt")]) as s2:
            s2.observe_source("value=cobalt\n")
            s2.call(["run", "--", "task"])
            s2.observe_client_visible("value=cobalt\n")
            s2.confirm_solved()
        s2.observe_final_answer("value=cobalt")
        lock_fd = None
        try:
            with patch.object(step_ledger.StepLease, "finish", new=_finish_trial_then_lock):
                with self.assertRaises(Busy):
                    s2.lease.finish(verification=Verdict.VERIFIED_CORRECT)
        finally:
            if lock_fd is not None:
                os.close(lock_fd)
        cur_day[0] = 1005
        state2 = s2.lease.finish()
        self.assertEqual(state2["last"], 1000)
        self.assertEqual(state2["steps"]["finished"], 2)

    def test_p1_partial_expire_busy_blocks_finish_and_commits_expire_on_retry(self) -> None:
        _, _, store, facts = self._new_trial("partial-expire")
        arm = facts.arm("control")
        trial_arm = store.arm("control")

        lease = arm.begin_step(conditions=[FactCondition.literal("ok")], auto_finish=False, day=1000)
        orig_trial_expire = step_ledger.StepLease.expire
        lock_fd: int | None = None

        def _expire_trial_then_lock(trial_self: step_ledger.StepLease, *args, **kwargs):
            nonlocal lock_fd
            result = orig_trial_expire(trial_self, *args, **kwargs)
            lock_fd = os.open(arm.root, os.O_RDONLY)
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return result

        try:
            with patch.object(step_ledger.StepLease, "expire", new=_expire_trial_then_lock):
                with self.assertRaises(Busy):
                    lease.expire(day=1030)
        finally:
            if lock_fd is not None:
                os.close(lock_fd)

        # Trial is expired; facts still in_flight. finish() MUST be refused!
        self.assertEqual(trial_arm.load()["steps"]["expired"], 1)
        self.assertEqual(arm.load(required=True)["steps"]["in_flight"], 1)
        self.assertEqual(lease.condition_handles, ())

        with self.assertRaisesRegex(Refusal, "already_expiring"):
            lease.finish(day=1030)
        with self.assertRaisesRegex(Refusal, "already_expiring"):
            lease.note_missing_detail()
        with self.assertRaisesRegex(Refusal, "inconsistent_expire_retry"):
            lease.expire(day=1031)

        # Retry expire commits cleanly to pilot-facts-v1.json!
        state = lease.expire()
        validate_fact_state(state, "lab", "control")
        self.assertTrue(lease.is_settled)
        self.assertEqual(state["steps"]["expired"], 1)
        self.assertEqual(state["steps"]["finished"], 0)
        self.assertEqual(state["steps"]["in_flight"], 0)

    # ------------------------------------------------------------------
    # P1-3: BaseException marks incompleteness and re-raises cancellation
    # ------------------------------------------------------------------

    def test_p1_base_exception_in_step_body_and_predicate_marks_incomplete_and_reraises(self) -> None:
        # Subcase A: BaseException inside `with arm.step(...)` body.
        _, _, store, facts = self._new_trial("cancel-body")
        arm = facts.arm("variant")
        trial_arm = store.arm("variant")
        actions = BroxyActions(self.cli, env=self._arm_env(arm.root, "value=cobalt\n"))

        captured_lease: FactStepLease | None = None
        with self.assertRaises(_TestCancel):
            with arm.step(actions, conditions=[FactCondition.literal("cobalt")], day=1000) as s:
                captured_lease = s.lease
                s.call(["run", "--", "task"])
                raise _TestCancel("user_cancel")

        assert captured_lease is not None
        self.assertTrue(captured_lease.accounting_incomplete)
        self.assertFalse(trial_arm.load()["active_step"]["accounting_complete"])
        self.assertFalse(arm.load(required=True)["active_step"]["accounting_complete"])
        with self.assertRaisesRegex(Refusal, "incomplete_step_accounting"):
            captured_lease.finish(verification=Verdict.VERIFIED_CORRECT, day=1000)

        # Subcase B: BaseException inside stage condition predicate callback.
        _, _, store2, facts2 = self._new_trial("cancel-pred")
        arm2 = facts2.arm("control")
        trial2 = store2.arm("control")

        lease2 = arm2.begin_step(conditions=[FactCondition.literal("ok")], auto_finish=False, day=1000)
        with patch.object(FactCondition, "_eval_with", side_effect=_TestCancel("predicate_cancel")):
            with self.assertRaises(_TestCancel):
                lease2.observe_source("anything\n")
        self.assertTrue(lease2.accounting_incomplete)
        self.assertFalse(trial2.load()["active_step"]["accounting_complete"])
        self.assertFalse(arm2.load(required=True)["active_step"]["accounting_complete"])
        with self.assertRaisesRegex(Refusal, "incomplete_step_accounting"):
            lease2.finish(day=1000)

        # Subcase C: BaseException after opt-out writes ZERO bytes and STILL re-raises!
        live_flags: dict[str, str] = {}
        _, _, _, facts3 = self._new_trial("cancel-opted-out", dyn_flags=live_flags)
        arm3 = facts3.arm("variant")
        actions3 = BroxyActions(self.cli, env=self._arm_env(arm3.root, "ok\n"))
        with self.assertRaises(_TestCancel):
            with arm3.step(actions3, conditions=[FactCondition.literal("ok")], day=1000) as s3:
                steps_snap = (arm3.root / step_schema.ARM_FILE).read_bytes()
                facts_snap = (arm3.root / FACT_FILE).read_bytes()
                live_flags["BROXY_FEEDBACK"] = "0"
                s3.observe_source("ok\n")
                raise _TestCancel("cancel_after_off")
        self.assertEqual((arm3.root / step_schema.ARM_FILE).read_bytes(), steps_snap)
        self.assertEqual((arm3.root / FACT_FILE).read_bytes(), facts_snap)

    # ------------------------------------------------------------------
    # P1-4: Observe ONLY the first reserved call even under direct
    #       session.step.call, exception, or reverse return order
    # ------------------------------------------------------------------

    def test_p1_direct_session_step_call_never_captures_second_call_as_broxy_first(self) -> None:
        _, _, _, facts = self._new_trial("direct-step-call")
        arm = facts.arm("variant")
        actions = BroxyActions(self.cli, env=self._arm_env(arm.root, "folded digest\n"))

        with arm.step(actions, conditions=[FactCondition.key_value("value", "cobalt")], day=1000) as s:
            s.observe_source("proof value=cobalt\n")
            # First reserved call bypasses FactStepSession via s.step.call!
            r1 = s.step.call(["run", "--", "task"], env=self._arm_env(arm.root, "folded digest\n"))
            self.assertEqual(r1.returncode, 0)
            s.observe_client_visible("folded digest\n")
            # Second call goes through FactStepSession and contains value=cobalt: MUST NOT be captured!
            r2 = s.read(
                ["log", "slice", "ref_1", "1..5"],
                reason=Reason.MISSING_DETAIL,
                env=self._arm_env(arm.root, "proof value=cobalt\n"),
            )
            self.assertEqual(r2.returncode, 0)
            s.confirm_solved()

        s.observe_final_answer("value=cobalt")
        s.lease.finish(verification=Verdict.VERIFIED_CORRECT, day=1000)
        c = s.lease.last_classifications[0]
        self.assertEqual(c.outcome, "unknown")
        self.assertEqual(c.unknown_reason, "broxy_first_unobserved")
        self.assertEqual(c.broxy_first_state, "unknown")

    def test_p1_first_call_exception_locks_honest_unknown_and_blocks_second_call_capture(self) -> None:
        _, _, _, facts = self._new_trial("first-call-timeout")
        arm = facts.arm("variant")
        actions = BroxyActions(self.cli, env=self._arm_env(arm.root, "value=cobalt\n"))

        with arm.step(actions, conditions=[FactCondition.key_value("value", "cobalt")], day=1000) as s:
            s.observe_source("proof value=cobalt\n")
            # Call #1 is reserved and times out!
            with self.assertRaises(subprocess.TimeoutExpired):
                s.call(
                    ["run", "--", "slow"],
                    timeout=0.08,
                    env=self._arm_env(arm.root, "folded\n", extra={"SIM_SLEEP_S": "5.0"}),
                )
            # Call #2 succeeds with the fact: MUST NOT overwrite broxy_first!
            r2 = s.read(
                ["log", "slice", "ref_t", "1..5"],
                reason=Reason.MISSING_DETAIL,
                env=self._arm_env(arm.root, "proof value=cobalt\n"),
            )
            self.assertEqual(r2.returncode, 0)
            # Manual injection of Call #2 after Call #1 timed out is also refused.
            with self.assertRaisesRegex(Refusal, "already_observed"):
                s.observe_broxy_first(r2)
            s.confirm_solved()

        s.observe_final_answer("value=cobalt")
        s.lease.finish(verification=Verdict.VERIFIED_CORRECT, day=1000)
        c = s.lease.last_classifications[0]
        self.assertEqual(c.outcome, "unknown")
        self.assertEqual(c.unknown_reason, "incomplete_capture")
        self.assertEqual(c.broxy_first_state, "unknown")
        self.assertEqual(c.broxy_delivery, "partial")

    def test_live_step_environment_can_disable_collection_after_entry(self):
        _, _, store, facts = self._new_trial("live-step-consent")
        arm = facts.arm("variant")
        actions = BroxyActions(self.cli, env=self._arm_env(arm.root, "alpha\n"))
        env = self._arm_env(arm.root, "alpha\n")
        with arm.step(actions, step_env=env, conditions=[FactCondition.literal("alpha")], day=1000) as s:
            before = arm.load(required=True), store.arm("variant").load()
            env["BROXY_EFFICIENCY"] = "0"
            s.observe_source("alpha")
            env["BROXY_EFFICIENCY"] = "1"
            self.assertFalse(s.lease.is_collection_allowed())
        self.assertEqual((arm.load(required=True), store.arm("variant").load()), before)

    def test_declarations_survive_writes_but_handles_cannot_cross_steps(self):
        _, _, _, facts = self._new_trial("handle-owner")
        arm = facts.arm("control")
        lease = arm.begin_step(auto_finish=False, day=1000)
        handle = lease.declare_condition(FactCondition.literal("alpha"))
        lease.observe_source("alpha")
        self.assertIs(lease.condition_handles[0], handle)
        lease.finish(day=1000)
        newer = arm.begin_step(conditions=[FactCondition.literal("beta")], auto_finish=False, day=1000)
        with self.assertRaisesRegex(Refusal, "unknown_handle"):
            newer.note_missing_detail(handle)
        newer.finish(day=1000)

    def test_invalid_environment_raises_only_a_closed_error(self):
        _, _, _, facts = self._new_trial("closed-error")
        arm = facts.arm("variant")
        actions = BroxyActions(self.cli, env=self._arm_env(arm.root, "alpha\n"))
        with self.assertRaisesRegex(Refusal, "invalid_config") as error:
            with arm.step(actions, step_env={"VALUE": "CANARY\ud800"}, day=1000):
                self.fail("invalid step environment was accepted")
        self.assertIsNone(error.exception.__context__)
        self.assertIsNone(error.exception.__cause__)

    def test_p1_concurrent_reverse_return_order_observes_only_first_reserved_call(self) -> None:
        _, _, _, facts = self._new_trial("reverse-order")
        arm = facts.arm("variant")
        actions = BroxyActions(self.cli, env=self._arm_env(arm.root, "folded digest\n"))

        ready_file = self.base / "call1.ready"
        gate_file = self.base / "call1.go"
        errors: list[BaseException] = []

        with arm.step(actions, conditions=[FactCondition.key_value("value", "cobalt")], day=1000) as s:
            s.observe_source("proof value=cobalt\n")

            def _run_call1() -> None:
                try:
                    # Reserved FIRST (call_seq=1), waits on gate_file, outputs folded digest (NO fact).
                    s.call(
                        ["run", "--", "first_slow"],
                        env=self._arm_env(
                            arm.root,
                            "folded digest without field\n",
                            extra={
                                "SIM_READY_FILE": str(ready_file),
                                "SIM_WAIT_FILE": str(gate_file),
                            },
                        ),
                    )
                except BaseException as exc:
                    errors.append(exc)

            t1 = threading.Thread(target=_run_call1)
            t1.start()

            # Wait deterministically until Call #1 has reserved call_seq=1 and started executing.
            deadline = time.monotonic() + 5.0
            while not ready_file.exists() and time.monotonic() < deadline:
                time.sleep(0.005)
            self.assertTrue(ready_file.exists(), "call 1 did not reach ready gate")

            # Launch Call #2 (call_seq=2) which returns FIRST with `value=cobalt`!
            r2 = s.read(
                ["log", "slice", "ref_fast", "1..5"],
                reason=Reason.MISSING_DETAIL,
                env=self._arm_env(arm.root, "proof value=cobalt\n"),
            )
            self.assertEqual(r2.returncode, 0)

            try:
                with self.assertRaisesRegex(Refusal, "already_observed"):
                    s.observe_broxy_first(r2)
            finally:
                gate_file.write_text("go", encoding="utf-8")
                t1.join(timeout=5.0)
            self.assertFalse(t1.is_alive())
            self.assertEqual(errors, [])

            s.observe_client_visible("folded digest without field\n")
            s.confirm_solved()

        s.observe_final_answer("value=cobalt")
        s.lease.finish(verification=Verdict.VERIFIED_CORRECT, day=1000)
        c = s.lease.last_classifications[0]
        # Call #1 (folded digest -> absent) was observed, NOT Call #2 (value=cobalt)!
        self.assertEqual(c.outcome, "lost_in_filter")
        self.assertEqual(c.broxy_first_state, "absent")

    def test_p1_unreserved_invalid_call_does_not_steal_first_call_slot(self) -> None:
        _, _, _, facts = self._new_trial("unreserved-first")
        arm = facts.arm("control")
        actions = BroxyActions(self.cli, env=self._arm_env(arm.root, "value=cobalt\n"))

        with arm.step(actions, conditions=[FactCondition.key_value("value", "cobalt")], day=1000) as s:
            s.observe_source("value=cobalt\n")
            # Empty args raises ValueError BEFORE on_call_before (no call reserved).
            with self.assertRaises(ValueError):
                s.call([])
            # Next valid call IS the first reserved call and IS cleanly observed.
            s.call(["run", "--", "task"])
            s.observe_client_visible("value=cobalt\n")
            s.confirm_solved()

        s.observe_final_answer("value=cobalt")
        s.lease.finish(verification=Verdict.VERIFIED_CORRECT, day=1000)
        self.assertEqual(s.lease.last_classifications[0].outcome, "success")

    # ------------------------------------------------------------------
    # P1-5: Unbound missing_detail across multiple conditions remains
    #       unknown_claim and never accuses an unrelated fact
    # ------------------------------------------------------------------

    def test_p1_multi_condition_unbound_missing_detail_never_blames_unrelated_fact(self) -> None:
        arm_dir = self._mkdir("claims-standalone")
        env = {"BROXY_FEEDBACK": "1", "BROXY_EFFICIENCY": "1"}
        ledger = FactArmLedger.init(
            arm_dir,
            sample="lab",
            arm="standalone",
            env=env,
            day=1000,
            day_provider=lambda: 1000,
        )

        # 1. Two conditions, one explicitly NON_FORCED, second unmarked + unbound missing_detail:
        #    second MUST stay unknown_claim, NEVER imputed as missing_detail!
        l1 = ledger.begin_step(
            conditions=[FactCondition.literal("alpha"), FactCondition.literal("beta")],
            auto_finish=False,
            day=1000,
        )
        h1, h2 = l1.condition_handles
        l1.observe_source("alpha beta")
        l1.observe_broxy_first("alpha beta")
        l1.observe_client_visible("alpha beta")
        l1.observe_final_answer("alpha beta")
        l1.mark_claim(h1, DetailClaim.NON_FORCED)
        l1.note_missing_detail()
        l1.finish(day=1000)
        self.assertEqual(
            [(c.outcome, c.claim) for c in l1.last_classifications],
            [("success", "non_forced"), ("success", "unknown_claim")],
        )

        # 2. One pre-call condition + one new_question without binding + missing_detail -> both unknown_claim.
        l2 = ledger.begin_step(
            conditions=[FactCondition.literal("alpha")],
            auto_finish=False,
            day=1000,
        )
        l2.observe_source("alpha")
        l2.observe_broxy_first("alpha")
        l2.observe_client_visible("alpha")
        l2.observe_final_answer("alpha")
        l2.record_new_question()
        l2.note_missing_detail()
        l2.finish(day=1000)
        self.assertEqual(
            [(c.outcome, c.claim) for c in l2.last_classifications],
            [("success", "unknown_claim"), ("new_question", "unknown_claim")],
        )

        # 3. Overwriting an explicit MISSING_DETAIL handle claim to NON_FORCED clears phantom step claim!
        l3 = ledger.begin_step(
            conditions=[FactCondition.literal("alpha"), FactCondition.literal("beta")],
            auto_finish=False,
            day=1000,
        )
        a3, b3 = l3.condition_handles
        l3.mark_claim(a3, DetailClaim.MISSING_DETAIL)
        l3.mark_claim(a3, DetailClaim.NON_FORCED)
        l3.observe_source("alpha beta")
        l3.observe_broxy_first("alpha beta")
        l3.observe_client_visible("alpha beta")
        l3.observe_final_answer("alpha beta")
        st3 = l3.finish(day=1000)
        self.assertEqual(
            [(c.outcome, c.claim) for c in l3.last_classifications],
            [("success", "non_forced"), ("success", "non_forced")],
        )
        # Only l1 and l2 had step-level missing_detail, NOT l3.
        self.assertEqual(st3["steps"]["with_missing_detail_claim"], 2)

        # 4. Bound missing_detail on h1 + unbound other_forced call keeps h2 as unknown_claim (not non_forced).
        _, _, _, facts = self._new_trial("mixed-claims")
        var = facts.arm("variant")
        actions = BroxyActions(self.cli, env=self._arm_env(var.root, "alpha\n"))
        with var.step(
            actions,
            conditions=[FactCondition.literal("alpha"), FactCondition.literal("beta")],
            day=1000,
        ) as s:
            ha, _hb = s.lease.condition_handles
            s.observe_source("alpha beta\n")
            s.call(["run", "--", "task"])
            s.read(["log", "slice", "ref_1", "1..2"], reason=Reason.MISSING_DETAIL)
            s.read(["log", "slice", "ref_2", "1..2"], reason=Reason.CAPTURE_GAP)
            s.note_missing_detail(handle=ha)
            s.observe_client_visible("alpha\n")
            s.confirm_solved()
        s.observe_final_answer("alpha")
        s.lease.finish(verification=Verdict.VERIFIED_CORRECT, day=1000)
        self.assertEqual(
            [(c.outcome, c.claim) for c in s.lease.last_classifications],
            [("success", "missing_detail"), ("lost_in_filter", "unknown_claim")],
        )

        # The same reason twice still requires two separate bindings.
        with var.step(
            actions, conditions=[FactCondition.literal("alpha"), FactCondition.literal("beta")],
            day=1000,
        ) as again:
            again.observe_source("alpha beta\n")
            again.call(["run", "--", "task"])
            for ref in ("ref_1", "ref_2"):
                again.read(["log", "slice", ref, "1..2"], reason=Reason.MISSING_DETAIL)
            again.note_missing_detail(handle=again.lease.condition_handles[0])
            again.observe_client_visible("alpha\n")
            again.confirm_solved()
        again.observe_final_answer("alpha")
        again.lease.finish(verification=Verdict.VERIFIED_CORRECT, day=1000)
        self.assertEqual([c.claim for c in again.lease.last_classifications],
                         ["missing_detail", "unknown_claim"])
        self.assertEqual(var.load(required=True)["steps"]["missing_detail_uncertain"], 2)

        # 5. Single condition explicitly marked NON_FORCED keeps NON_FORCED despite step missing_detail.
        l5 = ledger.begin_step(
            conditions=[FactCondition.literal("alpha")],
            auto_finish=False,
            day=1000,
        )
        (h5,) = l5.condition_handles
        l5.mark_claim(h5, DetailClaim.NON_FORCED)
        l5.note_missing_detail()
        l5.observe_source("alpha")
        l5.observe_broxy_first("alpha")
        l5.observe_client_visible("alpha")
        l5.observe_final_answer("alpha")
        l5.finish(day=1000)
        self.assertEqual(
            [(c.outcome, c.claim) for c in l5.last_classifications],
            [("success", "non_forced")],
        )


if __name__ == "__main__":
    unittest.main()
