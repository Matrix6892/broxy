"""Adversarial end-to-end proofs against false 10x savings on interrupted measurements.

Covers all four blockers and cross-process restart boundaries:
1. `lifecycle_complete=False` (`mark_lifecycle_incomplete()` / `complete_lifecycle=False`)
   durably prevents clean completion (in-process and after process restart) so a
   lost 10kB action cannot be scored as 200B vs 2000B.
2. Single-phase external call registration is removed from evidentiary mode and
   CLI; only two-phase pre-effect reservation (`step.external_call()`,
   `lease.external_call()`, CLI `external-before`/`external-after`) remains;
   `controller` vs `manual` active-step ownership prevents manual CLI bypass
   after process crash/restart while preserving completed results and opt-out
   with zero IDs stored on disk.
3. Post-close `lease.external_call()` invalidates an earlier `step.verify_correct()`
   so the step stays `unverified` until an explicit new verification is provided.
4. `max_call_duration_ms` enforces `wall_duration_ms >= max(call_duration_ms)`
   across every Broxy group and external call in both arms, including parallel
   calls and CLI, preventing a 10,000 ms call from fitting inside a 100 ms step.
"""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import copy
import fcntl
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

_THIS_DIR = Path(__file__).resolve().parent
_TOOLS_DIR = _THIS_DIR.parent
for _p in (str(_THIS_DIR), str(_TOOLS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from agent_actions import (  # noqa: E402
    BroxyActions,
    Step,
    StepDelivery,
    StepOutcome,
    VerificationVerdict,
)
import pilot  # noqa: E402
import scenario  # noqa: E402
from step_ledger import ArmLedger, StepLease, TrialStore  # noqa: E402
import step_schema  # noqa: E402


def _require_ram_tmpdir() -> str:
    tmp = os.environ.get("TMPDIR", "")
    if not tmp or not os.path.isabs(tmp) or not os.path.isdir(tmp):
        raise RuntimeError("tests require an absolute RAM TMPDIR (run inside vint-ramshift)")
    return tmp


class InterruptedMeasurementFalseSavingsTests(unittest.TestCase):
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

    def _init_store(
        self,
        *,
        bypass: str = "controller_observed",
        tokens: str = "api_usage",
        day: int = 1000,
        env_provider=None,
    ) -> TrialStore:
        return TrialStore.init(
            self.trial_root,
            sample="lab",
            env=self.env,
            env_provider=env_provider,
            bypass_observability=bypass,
            token_truth=tokens,
            day=day,
            day_provider=lambda: day,
        )

    def _run_clean_control(
        self,
        ctrl: ArmLedger,
        *,
        out_bytes: int = 2000,
        wall_ms: int = 1000,
        tokens: tuple[int, int, int] | None = (500, 0, 100),
    ) -> None:
        lease = ctrl.begin_step(auto_finish=False)
        with BroxyActions(self.cli, env=scenario._arm_env(ctrl)).step(observer=lease) as step:
            res = step.call(
                ["run", "--", "task"],
                env=scenario._sim_env(ctrl, in_bytes=out_bytes, out_bytes=out_bytes),
            )
            self.assertEqual(len(res.stdout), out_bytes)
            step.confirm_solved()
        lease.finish(
            verification=VerificationVerdict.VERIFIED_CORRECT,
            wall_duration_ms=wall_ms,
            tokens=tokens,
        )

    # ------------------------------------------------------------------
    # Blocker 1: lifecycle_complete=False blocks false 10x win durably
    # ------------------------------------------------------------------

    def test_blocker1_mark_lifecycle_incomplete_blocks_200_vs_2000_false_win_in_and_cross_process(self) -> None:
        store = self._init_store()
        self._run_clean_control(store.arm("control"), out_bytes=2000, wall_ms=1000)
        var = store.arm("variant")

        # Variant runs a 200B Broxy call, then loses a 10,000B external action and marks lifecycle incomplete.
        lease = var.begin_step(auto_finish=False)
        with BroxyActions(self.cli, env=scenario._arm_env(var)).step(observer=lease) as step:
            res = step.call(["run", "--", "task"], env=scenario._sim_env(var, in_bytes=2000, out_bytes=200))
            self.assertEqual(len(res.stdout), 200)
            step.mark_lifecycle_incomplete()
            step.confirm_solved()
            step.verify_correct()

        # Durably marked incomplete on disk with controller ownership.
        disk = var.load()
        self.assertEqual(disk["steps"]["in_flight"], 1)
        self.assertEqual(disk["active_step"]["owner"], "controller")
        self.assertFalse(disk["active_step"]["accounting_complete"])

        # In-process finish refused (even when explicitly overriding outcome/verification).
        self.assertTrue(lease.accounting_incomplete)
        with self.assertRaisesRegex(step_schema.Refusal, "incomplete_step_accounting"):
            lease.finish(
                outcome=StepOutcome.FIRST_PASS,
                verification=VerificationVerdict.VERIFIED_CORRECT,
                wall_duration_ms=500,
                tokens=(100, 0, 20),
            )

        # Cross-process restart attempt via manual CLI finish is refused (owner mismatch).
        code_f, _, err_f = self.cli_call(
            "finish", "variant", "first_pass", "verified_correct", "confirmed",
            "--step", "1", "--ms", "500", "--tokens", "100,0,20",
        )
        self.assertEqual((code_f, err_f.strip()), (2, "step_owner_mismatch"))

        # Even schema-level controller finish with matching snapshot refuses durable incomplete step.
        with self.assertRaisesRegex(step_schema.Refusal, "incomplete_step_accounting"):
            step_schema.apply_finish_step(
                copy.deepcopy(disk),
                outcome="unknown",
                verification="verified_correct",
                ack="confirmed",
                wall_duration_ms=500,
                tokens=(100, 0, 20),
                expected_step_seq=1,
                expected_owner="controller",
                expected_snapshot={
                    "broxy_calls": 1,
                    "collected_calls": 1,
                    "eff_calls": 1,
                    "log_reads": 0,
                    "raw_calls": 0,
                    "raw_switch_calls": 0,
                    "other_broxy_calls": 0,
                    "external_calls": 0,
                    "observed_output_bytes": 200,
                    "unmeasured_output_calls": 0,
                    "broxy_duration_ms": disk["active_step"]["broxy_duration_ms"],
                    "broxy_duration_missing_calls": 0,
                    "max_call_duration_ms": disk["active_step"]["max_call_duration_ms"],
                },
                day=1000,
            )

        # Compare sees unfinished step, unbounded upper bytes, and refuses any win.
        code_c, out_c, _ = self.cli_call("compare")
        self.assertEqual(code_c, 3)
        cmp_open = json.loads(out_c)
        self.assertEqual(cmp_open["verdict"]["proven_scope"], "none")
        self.assertNotIn(cmp_open["verdict"]["status"], ("broxy_scoped_win", "full_observed_win"))
        self.assertIsNone(cmp_open["arms"]["variant"]["metrics"]["total_output_bytes"]["conservative_upper"])

        # Only post-window expire can settle the slot; expired step STILL keeps upper bound None.
        import step_compare
        off_env = {**self.env, "BROXY_FEEDBACK": "0", "BROXY_EFFICIENCY": "0"}
        self.assertEqual(self.cli_call("expire", "variant", "--step", "1", day=1030, env=off_env)[0], 0)
        exp_state = var.load()
        self.assertEqual((exp_state["steps"]["in_flight"], exp_state["steps"]["expired"]), (0, 1))
        rep_c = pilot.efficiency(store.arm("control").root, off_env, 1000)
        rep_v = pilot.efficiency(var.root, off_env, 1000)
        rec_c = step_compare.reconcile_arm(store.arm("control").load(), rep_c, 1030)
        rec_v = step_compare.reconcile_arm(exp_state, rep_v, 1030)
        cmp_exp = step_compare.compare_arms(rec_c, rec_v)
        self.assertEqual(cmp_exp["verdict"]["proven_scope"], "none")
        self.assertIsNone(rec_v["metrics"]["total_output_bytes"]["conservative_upper"])

    def test_blocker1_complete_lifecycle_false_and_busy_during_mark_incomplete(self) -> None:
        store = self._init_store()
        var = store.arm("variant")

        # Subcase A: complete_lifecycle=False with auto_finish=True must not finish cleanly.
        actions = BroxyActions(self.cli, env=scenario._arm_env(var), observer_factory=var.observer_factory(auto_finish=True))
        with actions.step(complete_lifecycle=False) as step:
            res = step.call(["run", "--", "task"], env=scenario._sim_env(var, in_bytes=1000, out_bytes=100))
            self.assertEqual(res.returncode, 0)
            step.confirm_solved()
            step.verify_correct()
        self.assertTrue(step.observer_failed)
        disk = var.load()
        self.assertEqual(disk["steps"]["finished"], 0)
        self.assertEqual(disk["steps"]["in_flight"], 1)
        self.assertFalse(disk["active_step"]["accounting_complete"])

        # Subcase B: Busy during mark_lifecycle_incomplete preserves work and retries durable taint on close.
        ctrl = store.arm("control")
        c_lease = ctrl.begin_step(auto_finish=False)
        with BroxyActions(self.cli, env=scenario._arm_env(ctrl)).step(observer=c_lease) as c_step:
            c_step.call(["run", "--", "task"], env=scenario._sim_env(ctrl, in_bytes=1000, out_bytes=100))
            fd = os.open(ctrl.root, os.O_RDONLY)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                c_step.mark_lifecycle_incomplete()
            finally:
                os.close(fd)
            self.assertTrue(c_step.observer_failed)
            c_step.confirm_solved()
        # Lock cleared before step close -> durable taint persisted on disk!
        self.assertFalse(ctrl.load()["active_step"]["accounting_complete"])
        with self.assertRaisesRegex(step_schema.Refusal, "incomplete_step_accounting"):
            c_lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT)

    # ------------------------------------------------------------------
    # Blocker 2: single-phase removed, cross-process owner fencing,
    #            stale / Busy / disable before & after external calls
    # ------------------------------------------------------------------

    def test_blocker2_single_phase_apis_removed_and_manual_cannot_close_controller_step(self) -> None:
        self.assertFalse(hasattr(Step, "record_external_call"))
        self.assertFalse(hasattr(StepLease, "on_external_call"))
        self.assertFalse(hasattr(ArmLedger, "record_external_call"))
        self.assertFalse(hasattr(step_schema, "apply_external_call"))

        store = self._init_store()
        self._run_clean_control(store.arm("control"), out_bytes=2000, wall_ms=1000)
        var = store.arm("variant")

        # Deleted CLI subcommand returns usage error.
        code_u, _, err_u = self.cli_call("external-call", "variant", "--step", "1", "--bytes", "100")
        self.assertEqual((code_u, err_u.strip()), (2, "usage"))

        # Start controller step, complete 200B Broxy call, then simulate process death (no lease.finish).
        lease = var.begin_step(auto_finish=False)
        with BroxyActions(self.cli, env=scenario._arm_env(var)).step(observer=lease) as step:
            step.call(["run", "--", "task"], env=scenario._sim_env(var, in_bytes=2000, out_bytes=200))
            step.confirm_solved()
        del lease  # Process 1 died!

        # Process 2 tries every manual CLI mutation on step 1 -> ALL refused with step_owner_mismatch!
        start_env = {**self.env, "BROXY_EFFICIENCY_ACTION": "start", "BROXY_EFFICIENCY_SWITCH": "unchanged"}
        for cmd in (
            ("call-before", "variant", "pairs", "--step", "1"),
            ("call-after", "variant", "pairs", "complete", "--step", "1", "--call", "1", "--purpose", "initial", "--bytes", "1", "--ms", "1"),
            ("external-before", "variant", "--step", "1"),
            ("external-after", "variant", "--step", "1", "--call", "1", "--bytes", "1", "--ms", "1"),
            ("finish", "variant", "first_pass", "verified_correct", "confirmed", "--step", "1", "--ms", "500", "--tokens", "100,0,20"),
        ):
            code, _, err = self.cli_call(*cmd, env=start_env)
            self.assertEqual((code, err.strip()), (2, "step_owner_mismatch"), cmd)

        # Privacy check: active_step stores only closed categories & ints (no PIDs/UUIDs/IDs/timestamps).
        raw_disk = (var.root / step_schema.ARM_FILE).read_text(encoding="utf-8")
        for forbidden in ("pid", "uuid", "token_id", "session_id", "timestamp", str(os.getpid())):
            self.assertNotIn(forbidden, raw_disk)

        # Compare refuses win while orphaned controller step is open.
        code_c, out_c, _ = self.cli_call("compare")
        self.assertEqual(code_c, 3)
        self.assertEqual(json.loads(out_c)["verdict"]["proven_scope"], "none")

        # Post-window expire works even with flags disabled.
        off_env = {**self.env, "BROXY_FEEDBACK": "0", "BROXY_EFFICIENCY": "0"}
        self.assertEqual(self.cli_call("expire", "variant", "--step", "1", day=1030, env=off_env)[0], 0)

    def test_blocker2_external_call_stale_busy_and_disable_before_and_after(self) -> None:
        live_flags = dict(self.env)
        store = self._init_store(env_provider=lambda: live_flags)
        var = store.arm("variant")
        var_file = var.root / step_schema.ARM_FILE

        # 1. Disable BEFORE step.external_call() via dynamic env_provider:
        #    action still runs, ZERO bytes written to disk, finish refused, manual CLI refused.
        lease1 = var.begin_step(auto_finish=False)
        with BroxyActions(self.cli, env=scenario._arm_env(var)).step(observer=lease1) as step1:
            step1.call(["run", "--", "task"], env=scenario._sim_env(var, in_bytes=1000, out_bytes=200))
            snap_before_disable = var_file.read_bytes()
            live_flags["BROXY_EFFICIENCY"] = "0"
            ran = False
            with step1.external_call() as ext:
                ran = True
                ext.record(output_bytes=10_000, duration_ms=15)
            self.assertTrue(ran)
            self.assertEqual(var_file.read_bytes(), snap_before_disable)
            step1.confirm_solved()
        self.assertEqual(var_file.read_bytes(), snap_before_disable)
        live_flags["BROXY_EFFICIENCY"] = "1"
        with self.assertRaisesRegex(step_schema.Refusal, "flags_off"):
            lease1.finish(verification=VerificationVerdict.VERIFIED_CORRECT, wall_duration_ms=500)
        # Restarted manual CLI finish refused even after re-enabling flags!
        code_f, _, err_f = self.cli_call(
            "finish", "variant", "first_pass", "verified_correct", "confirmed", "--step", "1", "--ms", "500"
        )
        self.assertEqual((code_f, err_f.strip()), (2, "step_owner_mismatch"))

        # 2. Disable AFTER external_before (mid-action opt-out) on control arm via lease.external_call():
        #    result preserved, ZERO bytes written on exit, disk retains external_in_flight=1.
        ctrl = store.arm("control")
        ctrl_file = ctrl.root / step_schema.ARM_FILE
        c_lease = ctrl.begin_step(auto_finish=False)
        with BroxyActions(self.cli, env=scenario._arm_env(ctrl)).step(observer=c_lease) as c_step:
            c_step.call(["run", "--", "task"], env=scenario._sim_env(ctrl, in_bytes=1000, out_bytes=200))
            c_step.confirm_solved()
            c_step.verify_correct()

        with c_lease.external_call() as ext:
            snap_after_before = ctrl_file.read_bytes()
            self.assertEqual(ctrl.load()["active_step"]["external_in_flight"], 1)
            payload = "completed-external-output"
            ext.record(output_bytes=10_000, duration_ms=12)
            # Disable telemetry BEFORE exiting the block!
            live_flags["BROXY_FEEDBACK"] = "0"
        # Result preserved and ZERO bytes written to disk after opt-out!
        self.assertEqual(payload, "completed-external-output")
        self.assertEqual(ctrl_file.read_bytes(), snap_after_before)
        self.assertEqual(c_lease.verification, VerificationVerdict.UNVERIFIED)
        live_flags["BROXY_FEEDBACK"] = "1"
        with self.assertRaisesRegex(step_schema.Refusal, "flags_off"):
            c_lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, wall_duration_ms=500)
        self.assertEqual(ctrl.load()["active_step"]["external_in_flight"], 1)

    def test_blocker2_step_not_closed_and_double_attach_and_stale_external_call_refused(self) -> None:
        store = self._init_store()
        ctrl = store.arm("control")
        lease = ctrl.begin_step(auto_finish=False)

        with BroxyActions(self.cli, env=scenario._arm_env(ctrl)).step(observer=lease) as step:
            step.call(["run", "--", "task"], env=scenario._sim_env(ctrl, in_bytes=500, out_bytes=100))
            # Cannot finish lease while attached Step is still open!
            with self.assertRaisesRegex(step_schema.Refusal, "step_not_closed"):
                lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT)
            # Cannot attach a second Step to the same lease!
            with self.assertRaisesRegex(step_schema.Refusal, "step_already_attached"):
                BroxyActions(self.cli, env=scenario._arm_env(ctrl)).step(observer=lease)
            step.confirm_solved()

        lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, wall_duration_ms=200, tokens=(10, 0, 5))

        # Stale settled lease refuses external_call BEFORE running effect!
        ran = False
        with self.assertRaisesRegex(step_schema.Refusal, "already_finished"):
            with lease.external_call() as ext:
                ran = True
                ext.record(output_bytes=10, duration_ms=1)
        self.assertFalse(ran)

    # ------------------------------------------------------------------
    # Blocker 3: post-close lease.external_call() invalidates step.verify_correct()
    # ------------------------------------------------------------------

    def test_blocker3_post_close_lease_external_call_invalidates_prior_verify_correct(self) -> None:
        store = self._init_store()
        self._run_clean_control(store.arm("control"), out_bytes=2000, wall_ms=1000)
        var = store.arm("variant")

        # Case A: verify_correct inside `with`, then lease.external_call() after `with`,
        #         then finish() WITHOUT explicit new verification -> MUST be `unverified`!
        lease1 = var.begin_step(auto_finish=False)
        with BroxyActions(self.cli, env=scenario._arm_env(var)).step(observer=lease1) as step1:
            step1.call(["run", "--", "task"], env=scenario._sim_env(var, in_bytes=2000, out_bytes=200))
            step1.confirm_solved()
            step1.verify_correct()

        self.assertEqual(lease1.verification, VerificationVerdict.VERIFIED_CORRECT)
        with lease1.external_call() as ext:
            ext.record(output_bytes=50, duration_ms=5)
        self.assertEqual(lease1.verification, VerificationVerdict.UNVERIFIED)

        state1 = lease1.finish(wall_duration_ms=500, tokens=(100, 0, 20))
        self.assertEqual(state1["verification"]["unverified"], 1)
        self.assertEqual(state1["verification"]["verified_correct"], 0)

        # Because step 1 is unverified, Variant CANNOT win despite 250B vs 2000B!
        code_c, out_c, _ = self.cli_call("compare")
        self.assertEqual(code_c, 3)
        cmp1 = json.loads(out_c)
        self.assertEqual(cmp1["verdict"]["proven_scope"], "none")
        self.assertIn("unverified_optimism", cmp1["verdict"]["false_win_flags"])

        # Case B: explicit new verification AFTER lease.external_call() IS honored!
        lease2 = var.begin_step(auto_finish=False)
        with BroxyActions(self.cli, env=scenario._arm_env(var)).step(observer=lease2) as step2:
            step2.call(["run", "--", "task"], env=scenario._sim_env(var, in_bytes=2000, out_bytes=200))
            step2.confirm_solved()
            step2.verify_correct()
        with lease2.external_call() as ext:
            ext.record(output_bytes=50, duration_ms=5)
        self.assertEqual(lease2.verification, VerificationVerdict.UNVERIFIED)
        state2 = lease2.finish(
            verification=VerificationVerdict.VERIFIED_CORRECT,
            wall_duration_ms=500,
            tokens=(100, 0, 20),
        )
        self.assertEqual(state2["verification"]["verified_correct"], 1)
        self.assertEqual(state2["verification"]["unverified"], 1)

        # Case C: WITHOUT post-close lease.external_call(), step.verify_correct() still holds.
        lease3 = var.begin_step(auto_finish=False)
        with BroxyActions(self.cli, env=scenario._arm_env(var)).step(observer=lease3) as step3:
            step3.call(["run", "--", "task"], env=scenario._sim_env(var, in_bytes=2000, out_bytes=200))
            step3.confirm_solved()
            step3.verify_correct()
        self.assertEqual(lease3.verification, VerificationVerdict.VERIFIED_CORRECT)
        state3 = lease3.finish(wall_duration_ms=500, tokens=(100, 0, 20))
        self.assertEqual(state3["verification"]["verified_correct"], 2)

    # ------------------------------------------------------------------
    # Blocker 4: 10,000 ms call cannot fit inside 100 ms step (both arms,
    #            all groups, external, parallel calls, CLI, and tamper)
    # ------------------------------------------------------------------

    def test_blocker4_10000ms_call_rejected_in_100ms_step_cli_both_arms_and_parallel(self) -> None:
        self.assertEqual(
            self.cli_call("init", "--bypass", "controller_observed", "--tokens", "api_usage")[0],
            0,
        )
        start_env = {**self.env, "BROXY_EFFICIENCY_ACTION": "start", "BROXY_EFFICIENCY_SWITCH": "unchanged"}

        # Test BOTH arms (`control` and `variant`), ALL Broxy groups (`pairs`, `logs`, `raw`, `local`, `other`),
        # and parallel Broxy + external calls!
        for arm_name, group in (
            ("control", "pairs"),
            ("control", "other"),
            ("variant", "pairs"),
            ("variant", "logs"),
            ("variant", "raw"),
            ("variant", "local"),
            ("variant", "other"),
        ):
            with self.subTest(arm=arm_name, group=group):
                code, out, _ = self.cli_call("begin", arm_name)
                self.assertEqual(code, 0)
                seq = str(json.loads(out)["active_step_seq"])

                # Launch TWO parallel calls: one Broxy (6,000 ms) and one external (10,000 ms)!
                code_b1, out_b1, _ = self.cli_call("call-before", arm_name, group, "--step", seq, env=start_env)
                self.assertEqual(code_b1, 0)
                broxy_call_seq = str(json.loads(out_b1)["active_call_seq"])
                code_b2, out_b2, _ = self.cli_call("external-before", arm_name, "--step", seq)
                self.assertEqual(code_b2, 0)
                ext_call_seq = str(json.loads(out_b2)["active_call_seq"])

                after_args = [
                    "call-after", arm_name, group, "complete", "--step", seq, "--call", broxy_call_seq,
                    "--bytes", "100", "--ms", "6000",
                ]
                if group != "other":
                    after_args.extend(["--purpose", "initial"])
                self.assertEqual(self.cli_call(*after_args)[0], 0)
                self.assertEqual(
                    self.cli_call(
                        "external-after", arm_name, "--step", seq, "--call", ext_call_seq,
                        "--bytes", "100", "--ms", "10000",
                    )[0],
                    0,
                )

                # Finishing with 100 ms OR 9,999 ms is REFUSED!
                for too_small in ("100", "9999"):
                    code_f, _, err_f = self.cli_call(
                        "finish", arm_name, "first_pass", "verified_correct", "confirmed",
                        "--step", seq, "--ms", too_small, "--tokens", "100,0,20",
                    )
                    self.assertEqual((code_f, err_f.strip()), (2, "inconsistent_step_duration"))

                # Finishing with 10,000 ms (== max, < sum 16,000 ms!) SUCCEEDS for parallel calls!
                code_ok, _, err_ok = self.cli_call(
                    "finish", arm_name, "first_pass", "verified_correct", "confirmed",
                    "--step", seq, "--ms", "10000", "--tokens", "100,0,20",
                )
                self.assertEqual(code_ok, 0, err_ok)

    def test_blocker4_controller_step_and_parallel_threads_reject_underreported_wall_ms(self) -> None:
        store = self._init_store()
        self._run_clean_control(store.arm("control"), out_bytes=2000, wall_ms=1000)
        var = store.arm("variant")

        # Variant runs 200B Broxy call in parallel with a 10,000 ms external call.
        lease = var.begin_step(auto_finish=False)
        with BroxyActions(self.cli, env=scenario._arm_env(var)).step(observer=lease) as step:
            errors: list[BaseException] = []

            def run_broxy() -> None:
                try:
                    step.call(["run", "--", "task"], env=scenario._sim_env(var, in_bytes=2000, out_bytes=200))
                except BaseException as exc:
                    errors.append(exc)

            def run_ext() -> None:
                try:
                    with step.external_call() as ext:
                        ext.record(output_bytes=50, duration_ms=10_000)
                except BaseException as exc:
                    errors.append(exc)

            t1 = threading.Thread(target=run_broxy)
            t2 = threading.Thread(target=run_ext)
            t1.start()
            t2.start()
            t1.join()
            t2.join()
            self.assertEqual(errors, [])
            step.confirm_solved()

        # Cannot claim 100 ms wall duration when a single call took 10,000 ms!
        with self.assertRaisesRegex(step_schema.Refusal, "inconsistent_step_duration"):
            lease.finish(
                verification=VerificationVerdict.VERIFIED_CORRECT,
                wall_duration_ms=100,
                tokens=(100, 0, 20),
            )
        # Auto wall_duration_ms (~5 ms) is also rejected when a call reported 10,000 ms!
        with self.assertRaisesRegex(step_schema.Refusal, "inconsistent_step_duration"):
            lease.finish(
                verification=VerificationVerdict.VERIFIED_CORRECT,
                tokens=(100, 0, 20),
            )

        # Honest 10,000 ms succeeds and compare catches latency regression hidden behind byte savings!
        lease.finish(
            verification=VerificationVerdict.VERIFIED_CORRECT,
            wall_duration_ms=10_000,
            tokens=(100, 0, 20),
        )
        code_c, out_c, _ = self.cli_call("compare")
        self.assertEqual(code_c, 3)
        cmp = json.loads(out_c)
        self.assertEqual(cmp["verdict"]["status"], "regression_hidden_as_log_win")
        self.assertIn("naive_log_savings_hides_latency_regression", cmp["verdict"]["false_win_flags"])

    def test_blocker4_tampering_max_call_duration_ms_rejected_by_schema_invariants(self) -> None:
        state = step_schema.fresh_arm_state(
            "lab", "variant", 1000, bypass_observability="controller_observed"
        )
        step_schema.apply_begin_step(state, 1000, owner="manual")
        call_seq = step_schema.apply_external_call_before(state, expected_step_seq=1, day=1000)
        step_schema.apply_external_call_after(
            state, output_bytes=100, duration_ms=10_000, expected_step_seq=1, expected_call_seq=call_seq, day=1000
        )
        step_schema.validate_arm_state(state, "lab", "variant")

        # Tamper max_call_duration_ms downwards -> violates pigeonhole bound max * 1 >= 10000!
        tampered_low = copy.deepcopy(state)
        tampered_low["active_step"]["max_call_duration_ms"] = 100
        with self.assertRaises(step_schema.Refusal):
            step_schema.validate_arm_state(tampered_low, "lab", "variant")

        # Tamper max_call_duration_ms upwards -> violates upper bound max <= max(broxy, ext)!
        tampered_high = copy.deepcopy(state)
        tampered_high["active_step"]["max_call_duration_ms"] = 20_000
        with self.assertRaises(step_schema.Refusal):
            step_schema.validate_arm_state(tampered_high, "lab", "variant")

        # Tamper owner -> rejected!
        tampered_owner = copy.deepcopy(state)
        tampered_owner["active_step"]["owner"] = "forged"
        with self.assertRaises(step_schema.Refusal):
            step_schema.validate_arm_state(tampered_owner, "lab", "variant")

        # Tamper accounting_complete type -> rejected!
        tampered_flag = copy.deepcopy(state)
        tampered_flag["active_step"]["accounting_complete"] = 1
        with self.assertRaises(step_schema.Refusal):
            step_schema.validate_arm_state(tampered_flag, "lab", "variant")

    def test_blocker2_and_3_and_4_combined_edge_cases_disable_mid_step_user_exc_and_post_close_duration(self) -> None:
        # 1. Mid-action os.environ disable on step.external_call() writes ZERO bytes on exit,
        #    preserves user exception, and keeps disk slot in-flight & controller-owned.
        store = self._init_store()
        var = store.arm("variant")
        var_file = var.root / step_schema.ARM_FILE
        dyn_env = {**scenario._arm_env(var)}
        with patch.dict(os.environ, dyn_env, clear=True):
            lease = var.begin_step(auto_finish=False)
            with self.assertRaisesRegex(RuntimeError, "external_boom"):
                with BroxyActions(self.cli).step(observer=lease) as step:
                    with step.external_call() as ext:
                        snap_mid = var_file.read_bytes()
                        self.assertEqual(var.load()["active_step"]["external_in_flight"], 1)
                        os.environ["BROXY_EFFICIENCY"] = "0"
                        ext.record(output_bytes=10_000, duration_ms=50)
                        raise RuntimeError("external_boom")
            self.assertEqual(var_file.read_bytes(), snap_mid)
            self.assertTrue(step.observer_failed)
            os.environ["BROXY_EFFICIENCY"] = "1"
            with self.assertRaisesRegex(step_schema.Refusal, "flags_off"):
                lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, wall_duration_ms=200)
            self.assertEqual(var.load()["active_step"]["external_in_flight"], 1)

        # 2. Post-close lease.external_call() with 10,000 ms duration + user exception on Busy:
        #    - invalidates prior step.verify_correct()
        #    - blocks wall_duration_ms=100 (inconsistent_step_duration)
        #    - preserves original user exception if Busy hits on exit
        ctrl = store.arm("control")
        c_lease = ctrl.begin_step(auto_finish=False)
        with BroxyActions(self.cli, env=scenario._arm_env(ctrl)).step(observer=c_lease) as c_step:
            c_step.call(["run", "--", "task"], env=scenario._sim_env(ctrl, in_bytes=1000, out_bytes=200))
            c_step.confirm_solved()
            c_step.verify_correct()

        with c_lease.external_call() as ext:
            ext.record(output_bytes=100, duration_ms=10_000)
        self.assertEqual(c_lease.verification, VerificationVerdict.UNVERIFIED)
        with self.assertRaisesRegex(step_schema.Refusal, "inconsistent_step_duration"):
            c_lease.finish(
                verification=VerificationVerdict.VERIFIED_CORRECT,
                wall_duration_ms=100,
                tokens=(100, 0, 20),
            )

        # Now another post-close external_call raises a user error WHILE disk is Busy on exit:
        # user error MUST propagate untouched, and lease becomes incomplete!
        lock_fd: int | None = None
        try:
            with self.assertRaisesRegex(RuntimeError, "verifier_crash"):
                with c_lease.external_call() as ext:
                    lock_fd = os.open(ctrl.root, os.O_RDONLY)
                    fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    raise RuntimeError("verifier_crash")
        finally:
            if lock_fd is not None:
                os.close(lock_fd)

        self.assertTrue(c_lease.accounting_incomplete)
        with self.assertRaisesRegex(step_schema.Refusal, "incomplete_step_accounting"):
            c_lease.finish(
                verification=VerificationVerdict.VERIFIED_CORRECT,
                wall_duration_ms=10_000,
                tokens=(100, 0, 20),
            )

        # 3. Post-write Busy on _advance_trial_day during external_call_after marks lease UNCERTAIN
        #    without hiding the completed result, and refuses subsequent finish/external_call.
        sub_dir = self.base / "trial_post_write_busy"
        sub_dir.mkdir(mode=0o700)
        sub_env = {**self.env, "XDG_STATE_HOME": str(sub_dir)}
        sub_store = TrialStore.init(
            sub_dir,
            sample="lab",
            env=sub_env,
            bypass_observability="controller_observed",
            token_truth="api_usage",
            day=1000,
            day_provider=lambda: 1000,
        )
        s_arm = sub_store.arm("variant")
        s_lease = s_arm.begin_step(auto_finish=False)
        with s_lease.external_call() as ext:
            done_val = "preserved"
            ext.record(output_bytes=10_000, duration_ms=25)
            # Inject post-write Busy on _advance_trial_day strictly for external_call_after!
            patcher = patch.object(s_arm, "_advance_trial_day", side_effect=step_schema.Busy)
            patcher.start()
        patcher.stop()
        self.assertEqual(done_val, "preserved")
        self.assertTrue(s_lease.is_uncertain)
        with self.assertRaisesRegex(step_schema.Refusal, "ambiguous_step_lease"):
            with s_lease.external_call():
                pass
        with self.assertRaisesRegex(step_schema.Refusal, "ambiguous_step_lease"):
            s_lease.finish(
                outcome=StepOutcome.FIRST_PASS,
                verification=VerificationVerdict.VERIFIED_CORRECT,
                ack=StepDelivery.SKIPPED_EMPTY,
                wall_duration_ms=100,
                tokens=(10, 0, 5),
            )

    def test_blocker4_broxy_call_10000ms_blocked_from_100ms_step_on_controller(self) -> None:
        store = self._init_store()
        var = store.arm("variant")
        lease = var.begin_step(auto_finish=False)

        # Simulate a single Broxy call whose monotonic duration is 10,000 ms.
        ticks = iter([0, 0, 10_000_000_000, 10_000_000_000])
        with patch("agent_actions.adapter.time.monotonic_ns", side_effect=lambda: next(ticks, 10_000_000_000)):
            with BroxyActions(self.cli, env=scenario._arm_env(var)).step(observer=lease) as step:
                step.call(["run", "--", "task"], env=scenario._sim_env(var, in_bytes=2000, out_bytes=200))
                step.confirm_solved()

        self.assertEqual(var.load()["active_step"]["max_call_duration_ms"], 10_000)
        with self.assertRaisesRegex(step_schema.Refusal, "inconsistent_step_duration"):
            lease.finish(
                verification=VerificationVerdict.VERIFIED_CORRECT,
                wall_duration_ms=100,
                tokens=(100, 0, 20),
            )
        lease.finish(
            verification=VerificationVerdict.VERIFIED_CORRECT,
            wall_duration_ms=10_000,
            tokens=(100, 0, 20),
        )
        self.assertEqual(var.load()["timing"]["step_wall_ms_sum"], 10_000)


if __name__ == "__main__":
    unittest.main()
