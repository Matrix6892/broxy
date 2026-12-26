"""Adversarial transition-integrity, lease-fencing, consent, and property tests.

Closes Astra findings on 016d6a9 and proves the single fenced durable
active-step transition law empirically across stale leases, post-commit Busy,
lost external calls, pre-read Busy, omitted/lying CLI flags, real opt-out,
outcome_by_ack sum invariants, and a randomized stateful FSM oracle.
"""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import copy
import fcntl
import io
import json
import os
from pathlib import Path
import random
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
    ActionSpec,
    BroxyActions,
    BroxyGroup,
    CallDeliveryOutcome,
    StepDelivery,
    StepOutcome,
    Switch,
    VerificationVerdict,
)
import pilot  # noqa: E402
import scenario  # noqa: E402
import step_ledger  # noqa: E402
from step_ledger import ArmLedger, StepLease, TrialStore  # noqa: E402
import step_schema  # noqa: E402


def _require_ram_tmpdir() -> str:
    tmp = os.environ.get("TMPDIR", "")
    if not tmp or not os.path.isabs(tmp) or not os.path.isdir(tmp):
        raise RuntimeError("tests require an absolute RAM TMPDIR (run inside vint-ramshift)")
    return tmp


class LeaseTransitionIntegrityTests(unittest.TestCase):
    def test_closed_controller_receipt_cannot_be_replaced_at_finish(self):
        from agent_actions import adapter
        arm = self._init_store().arm("control")
        lease = arm.begin_step(auto_finish=False)
        actions = BroxyActions(self.cli, env=scenario._arm_env(arm))
        loss = adapter.FeedbackClassification.lost(adapter.Loss.TIMEOUT)
        with patch.object(adapter, "classify_feedback_reply", return_value=loss):
            with actions.step(observer=lease) as step:
                step.confirm_solved()
                step.verify_correct()
        self.assertIs(step.receipt.delivery, StepDelivery.LOST)
        with self.assertRaisesRegex(pilot.Refusal, "inconsistent_step_ack"):
            lease.finish(ack=StepDelivery.CONFIRMED)
        state = lease.finish()
        self.assertEqual(state["ack"]["lost"], 1)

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
        bypass: str = "unobserved",
        tokens: str = "unmeasured",
        day: int = 1000,
    ) -> TrialStore:
        return TrialStore.init(
            self.trial_root,
            sample="lab",
            env=self.env,
            bypass_observability=bypass,
            token_truth=tokens,
            day=day,
            day_provider=lambda: day,
        )

    # ------------------------------------------------------------------
    # (1) P0: Stale lease A after finish A + Busy on _advance_trial_day
    #     must NEVER close step B; one active step per arm; expire & late callbacks.
    # ------------------------------------------------------------------

    def test_p0_stale_lease_after_finish_and_advance_day_busy_cannot_close_step_b(self) -> None:
        store = self._init_store(bypass="controller_observed")
        arm = store.arm("variant")

        lease_a = arm.begin_step(auto_finish=False)
        self.assertEqual(lease_a.step_seq, 1)

        # Inject Busy in _advance_trial_day strictly AFTER pilot-steps-v1.json committed finish A.
        def busy_advance(_day: int) -> None:
            raise step_schema.Busy

        with patch.object(arm, "_advance_trial_day", side_effect=busy_advance):
            with self.assertRaises(step_schema.Busy):
                lease_a.finish(
                    outcome=StepOutcome.FIRST_PASS,
                    verification=VerificationVerdict.VERIFIED_CORRECT,
                    ack=StepDelivery.SKIPPED_EMPTY,
                    wall_duration_ms=100,
                )

        # Step A is durably finished on disk and lease A is permanently UNCERTAIN.
        self.assertTrue(lease_a.is_uncertain)
        state_after_a = arm.load()
        self.assertEqual(state_after_a["steps"]["started"], 1)
        self.assertEqual(state_after_a["steps"]["finished"], 1)
        self.assertEqual(state_after_a["steps"]["in_flight"], 0)
        self.assertIsNone(state_after_a["active_step"])

        # Step B begins cleanly on the same arm (step_seq == 2).
        lease_b = arm.begin_step(auto_finish=False)
        self.assertEqual(lease_b.step_seq, 2)
        self.assertEqual(arm.load()["active_step"]["step_seq"], 2)

        # Stale lease A cannot finish, expire, or inject any late callback onto Step B.
        with self.assertRaisesRegex(step_schema.Refusal, "ambiguous_step_lease"):
            lease_a.finish(
                outcome=StepOutcome.FIRST_PASS,
                verification=VerificationVerdict.VERIFIED_CORRECT,
                ack=StepDelivery.SKIPPED_EMPTY,
            )
        with self.assertRaisesRegex(step_schema.Refusal, "ambiguous_step_lease"):
            lease_a.expire(day=1030)
        with self.assertRaisesRegex(step_schema.Refusal, "ambiguous_step_lease"):
            lease_a.on_call_before(BroxyGroup.PAIRS, ActionSpec.start(), collected=True)
        with self.assertRaisesRegex(step_schema.Refusal, "ambiguous_step_lease"):
            lease_a.on_call_after(
                BroxyGroup.PAIRS,
                ActionSpec.start(),
                CallDeliveryOutcome.COMPLETE,
                output_bytes=10,
                duration_ms=1,
                collected=True,
            )
        with self.assertRaisesRegex(step_schema.Refusal, "ambiguous_step_lease"):
            lease_a.on_external_call_before()
        with self.assertRaisesRegex(step_schema.Refusal, "ambiguous_step_lease"):
            lease_a.on_external_call_after(output_bytes=10, duration_ms=1)

        # Defense-in-depth: even bypassing StepLease with expected_step_seq=1 is refused under lock!
        with self.assertRaisesRegex(step_schema.Refusal, "stale_step_lease"):
            arm.record_finish_step(
                outcome="first_pass",
                verification="verified_correct",
                ack="skipped_empty",
                expected_step_seq=1,
            )
        with self.assertRaisesRegex(step_schema.Refusal, "stale_step_lease"):
            arm.record_expire_step(expected_step_seq=1, day=1030)
        with self.assertRaisesRegex(step_schema.Refusal, "stale_step_lease"):
            arm.record_call_before(
                group="pairs",
                purpose="initial",
                reason="unknown",
                switch="unchanged",
                collected=True,
                expected_step_seq=1,
            )
        with self.assertRaisesRegex(step_schema.Refusal, "stale_step_lease"):
            arm.record_external_call_before(expected_step_seq=1)
        # Even with matching step_seq=2, manual owner cannot finish a controller-owned step!
        with self.assertRaisesRegex(step_schema.Refusal, "step_owner_mismatch"):
            arm.record_finish_step(
                outcome="first_pass",
                verification="verified_correct",
                ack="skipped_empty",
                expected_step_seq=2,
            )

        # Step B remained completely untouched and settles cleanly via lease_b.
        mid = arm.load()
        self.assertEqual(mid["steps"]["in_flight"], 1)
        self.assertEqual(mid["active_step"]["step_seq"], 2)
        self.assertEqual(mid["active_step"]["broxy_calls"], 0)
        self.assertEqual(mid["active_step"]["external_calls"], 0)
        lease_b.finish(
            outcome=StepOutcome.UNRESOLVED,
            verification=VerificationVerdict.VERIFIED_WRONG,
            ack=StepDelivery.SKIPPED_EMPTY,
            wall_duration_ms=250,
        )
        final = arm.load()
        self.assertEqual(final["steps"]["started"], 2)
        self.assertEqual(final["steps"]["finished"], 2)
        self.assertEqual(final["steps"]["in_flight"], 0)
        self.assertEqual(final["outcomes"]["first_pass"], 1)
        self.assertEqual(final["outcomes"]["unresolved"], 1)

    def test_p0_real_trial_root_flock_on_advance_trial_day_marks_lease_uncertain(self) -> None:
        store = self._init_store()
        arm = store.arm("control")
        lease_a = arm.begin_step(auto_finish=False)

        # Acquire a real OS flock on trial_root strictly right after ARM_FILE is written.
        orig_write = step_ledger._write_private_json
        lock_fd: int | None = None

        def write_then_lock_trial_root(root: Path, directory: int, name: str, data: dict) -> None:
            nonlocal lock_fd
            orig_write(root, directory, name, data)
            if name == step_schema.ARM_FILE:
                lock_fd = os.open(self.trial_root, os.O_RDONLY)
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

        try:
            with patch.object(step_ledger, "_write_private_json", side_effect=write_then_lock_trial_root):
                with self.assertRaises(step_schema.Busy):
                    lease_a.finish(
                        outcome=StepOutcome.FIRST_PASS,
                        verification=VerificationVerdict.VERIFIED_CORRECT,
                        ack=StepDelivery.SKIPPED_EMPTY,
                        wall_duration_ms=50,
                    )
        finally:
            if lock_fd is not None:
                os.close(lock_fd)

        self.assertTrue(lease_a.is_uncertain)
        lease_b = arm.begin_step(auto_finish=False)
        self.assertEqual(lease_b.step_seq, 2)
        with self.assertRaisesRegex(step_schema.Refusal, "ambiguous_step_lease"):
            lease_a.finish(
                outcome=StepOutcome.FIRST_PASS,
                verification=VerificationVerdict.VERIFIED_CORRECT,
                ack=StepDelivery.SKIPPED_EMPTY,
            )
        self.assertEqual(arm.load()["steps"]["in_flight"], 1)

    def test_expire_pre_write_refusal_vs_post_write_ambiguous_busy_and_late_callbacks(self) -> None:
        store = self._init_store()
        arm = store.arm("variant")
        lease = arm.begin_step(auto_finish=False, day=1000)

        # Pre-write refusal on day 1029 leaves lease ACTIVE (zero bytes touched on disk).
        with self.assertRaisesRegex(step_schema.Refusal, "window_open"):
            lease.expire(day=1029)
        self.assertFalse(lease.is_uncertain)
        self.assertFalse(lease.is_settled)

        # Post-write Busy on day 1030 permanently marks lease UNCERTAIN.
        with patch.object(arm, "_advance_trial_day", side_effect=step_schema.Busy):
            with self.assertRaises(step_schema.Busy):
                lease.expire(day=1030)
        self.assertTrue(lease.is_uncertain)
        self.assertEqual(arm.load()["steps"]["expired"], 1)
        self.assertEqual(arm.load()["steps"]["in_flight"], 0)
        with self.assertRaisesRegex(step_schema.Refusal, "ambiguous_step_lease"):
            lease.expire(day=1030)
        with self.assertRaisesRegex(step_schema.Refusal, "ambiguous_step_lease"):
            lease.finish(
                outcome=StepOutcome.UNKNOWN,
                verification=VerificationVerdict.UNVERIFIED,
                ack=StepDelivery.SKIPPED_EMPTY,
                day=1030,
            )

    def test_one_active_step_per_arm_and_manual_cli_step_fencing(self) -> None:
        self.assertEqual(self.cli_call("init", "--bypass", "controller_observed")[0], 0)
        code, out, _ = self.cli_call("begin", "control")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["active_step_seq"], 1)

        # Second begin on same arm while active is refused.
        code, _, err = self.cli_call("begin", "control")
        self.assertEqual(code, 2)
        self.assertEqual(err.strip(), "step_already_active")

        # Finish step 1 with explicit --step 1, then begin step 2.
        self.assertEqual(
            self.cli_call("finish", "control", "first_pass", "verified_correct", "skipped_empty", "--step", "1")[0],
            0,
        )
        code, out, _ = self.cli_call("begin", "control")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["active_step_seq"], 2)

        # Omitting the counter must not silently authorize a delayed finish for step 1.
        code, _, err = self.cli_call("finish", "control", "first_pass", "verified_correct", "skipped_empty")
        self.assertEqual((code, err.strip()), (2, "missing_step_seq"))

        # Stale manual CLI commands carrying --step 1 are ALL refused under lock!
        for stale_cmd in (
            ("call-before", "control", "other", "--step", "1"),
            ("external-before", "control", "--step", "1"),
            ("finish", "control", "first_pass", "verified_correct", "skipped_empty", "--step", "1"),
        ):
            code, _, err = self.cli_call(*stale_cmd)
            self.assertEqual(code, 2, stale_cmd)
            self.assertEqual(err.strip(), "stale_step_lease")

        code, _, err = self.cli_call("expire", "control", "--step", "1", day=1030)
        self.assertEqual(code, 2)
        self.assertEqual(err.strip(), "stale_step_lease")

        # Step 2 is still active and finishes cleanly with --step 2.
        self.assertEqual(
            self.cli_call("finish", "control", "first_pass", "verified_correct", "skipped_empty", "--step", "2")[0],
            0,
        )

    def test_ambiguous_oserror_during_disk_write_marks_lease_uncertain(self) -> None:
        store = self._init_store()
        arm = store.arm("control")
        lease = arm.begin_step(auto_finish=False)

        with patch.object(step_ledger, "_write_private_json", side_effect=OSError("disk_io")):
            with self.assertRaises(OSError):
                lease.finish(
                    outcome=StepOutcome.FIRST_PASS,
                    verification=VerificationVerdict.VERIFIED_CORRECT,
                    ack=StepDelivery.SKIPPED_EMPTY,
                )
        self.assertTrue(lease.is_uncertain)
        with self.assertRaisesRegex(step_schema.Refusal, "ambiguous_step_lease"):
            lease.finish(
                outcome=StepOutcome.FIRST_PASS,
                verification=VerificationVerdict.VERIFIED_CORRECT,
                ack=StepDelivery.SKIPPED_EMPTY,
            )

    # ------------------------------------------------------------------
    # (2) P0: Lost external call on Busy (100B Broxy + 10,000B external vs 400B)
    #     must NEVER permit a clean finish or false win; reserve before effect;
    #     never hide completed command results.
    # ------------------------------------------------------------------

    def test_p0_post_effect_busy_on_external_call_blocks_clean_and_manual_finish_over_control_400(self) -> None:
        store = self._init_store(bypass="controller_observed")
        ctrl = store.arm("control")
        var = store.arm("variant")

        # Control: 1 clean Broxy call producing 400 bytes, verified_correct.
        ctrl_lease = ctrl.begin_step(auto_finish=False)
        with BroxyActions(self.cli, env=scenario._arm_env(ctrl)).step(observer=ctrl_lease) as c_step:
            c_res = c_step.call(["run", "--", "task"], env=scenario._sim_env(ctrl, in_bytes=1000, out_bytes=400))
            self.assertEqual(len(c_res.stdout), 400)
            c_step.confirm_solved()
        ctrl_lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, wall_duration_ms=500)

        # Variant: 100B Broxy + 10,000B two-phase external call where disk lock is Busy on exit!
        var_lease = var.begin_step(auto_finish=False)
        lock_fd: int | None = None
        with BroxyActions(self.cli, env=scenario._arm_env(var)).step(observer=var_lease) as v_step:
            v_res = v_step.call(["run", "--", "task"], env=scenario._sim_env(var, in_bytes=1000, out_bytes=100))
            self.assertEqual(len(v_res.stdout), 100)
            v_step.verify_correct()

            try:
                with v_step.external_call() as ext:
                    ext.record(output_bytes=10_000, duration_ms=15)
                    lock_fd = os.open(var.root, os.O_RDONLY)
                    fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                if lock_fd is not None:
                    os.close(lock_fd)

            # Completed work is NOT hidden; verification reset; observer_failed latched!
            self.assertTrue(v_step.observer_failed)
            self.assertEqual(v_step.verification, VerificationVerdict.UNVERIFIED)
            self.assertEqual(v_step.accounting.external_calls, 1)
            self.assertEqual(v_step.accounting.observed_output_bytes, 10_100)
            v_step.confirm_solved()

        # Even after the lock clears, clean finish MUST be refused in-process AND via manual CLI!
        self.assertTrue(var_lease.accounting_incomplete)
        with self.assertRaisesRegex(step_schema.Refusal, "incomplete_step_accounting"):
            var_lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, wall_duration_ms=200)
        code_f, _, err_f = self.cli_call(
            "finish", "variant", "first_pass", "verified_correct", "confirmed", "--step", "1", "--ms", "200"
        )
        self.assertEqual((code_f, err_f.strip()), (2, "step_owner_mismatch"))

        # Variant CANNOT beat Control's 400B!
        code, out, _ = self.cli_call("compare")
        self.assertEqual(code, 3)
        cmp = json.loads(out)
        self.assertNotIn(cmp["verdict"]["status"], ("broxy_scoped_win", "full_observed_win"))
        self.assertIn("variant:unfinished", cmp["issues"])
        self.assertIsNone(cmp["arms"]["variant"]["metrics"]["total_output_bytes"]["conservative_upper"])

    def test_p0_pre_effect_external_call_reserves_before_effect_and_survives_after_busy(self) -> None:
        store = self._init_store(bypass="controller_observed")
        ctrl = store.arm("control")
        var = store.arm("variant")

        # Control: 400B Broxy.
        c_lease = ctrl.begin_step(auto_finish=False)
        with BroxyActions(self.cli, env=scenario._arm_env(ctrl)).step(observer=c_lease) as c_step:
            c_step.call(["run", "--", "task"], env=scenario._sim_env(ctrl, in_bytes=1000, out_bytes=400))
            c_step.confirm_solved()
        c_lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, wall_duration_ms=500)

        # Subcase A: Busy BEFORE external effect prevents launching the external effect at all!
        v_lease = var.begin_step(auto_finish=False)
        effect_ran = False
        with BroxyActions(self.cli, env=scenario._arm_env(var)).step(observer=v_lease) as v_step:
            v_step.call(["run", "--", "task"], env=scenario._sim_env(var, in_bytes=1000, out_bytes=100))
            fd = os.open(var.root, os.O_RDONLY)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with self.assertRaises(step_schema.Busy):
                    with v_step.external_call() as ext:
                        effect_ran = True
                        ext.record(output_bytes=10_000, duration_ms=10)
            finally:
                os.close(fd)
            self.assertFalse(effect_ran)
            self.assertFalse(v_step.observer_failed)
            self.assertEqual(var.load()["external_calls"]["calls"], 0)

            # Subcase B: Reserve succeeds BEFORE effect, then Busy hits AFTER effect!
            lock_fd: int | None = None
            completed_payload = ""
            try:
                with v_step.external_call() as ext:
                    # Reservation is ALREADY durable and pessimistic on disk before effect runs!
                    mid = var.load()
                    self.assertEqual(mid["external_calls"]["calls"], 1)
                    self.assertEqual(mid["external_calls"]["unmeasured_output_calls"], 1)
                    self.assertEqual(mid["active_step"]["external_in_flight"], 1)
                    completed_payload = "actual-external-output"
                    ext.record(output_bytes=10_000, duration_ms=10)
                    # Hold arm lock while exiting external_call (simulating post-effect Busy).
                    lock_fd = os.open(var.root, os.O_RDONLY)
                    fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                if lock_fd is not None:
                    os.close(lock_fd)

            # Completed command result is preserved; observer_failed is set; disk remains pessimistic!
            self.assertEqual(completed_payload, "actual-external-output")
            self.assertTrue(v_step.observer_failed)
            v_step.confirm_solved()

        disk_state = var.load()
        self.assertEqual(disk_state["external_calls"]["calls"], 1)
        self.assertEqual(disk_state["external_calls"]["unmeasured_output_calls"], 1)
        self.assertEqual(disk_state["active_step"]["external_in_flight"], 1)

        with self.assertRaisesRegex(step_schema.Refusal, "incomplete_step_accounting"):
            v_lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, wall_duration_ms=200)

        code, out, _ = self.cli_call("compare")
        self.assertEqual(code, 3)
        cmp = json.loads(out)
        self.assertNotIn(cmp["verdict"]["status"], ("broxy_scoped_win", "full_observed_win"))
        self.assertIsNone(cmp["arms"]["variant"]["metrics"]["total_output_bytes"]["conservative_upper"])

    def test_pre_effect_external_call_clean_completion_and_cli_two_phase_blocks_in_flight_finish(self) -> None:
        self.assertEqual(self.cli_call("init", "--bypass", "controller_observed")[0], 0)
        self.assertEqual(self.cli_call("begin", "control")[0], 0)
        self.assertEqual(self.cli_call("external-before", "control", "--step", "1")[0], 0)

        # Cannot finish while external call is in flight!
        code, _, err = self.cli_call(
            "finish", "control", "first_pass", "verified_correct", "skipped_empty", "--step", "1"
        )
        self.assertEqual(code, 2)
        self.assertEqual(err.strip(), "call_in_flight")

        self.assertEqual(self.cli_call("external-after", "control", "--step", "1", "--call", "1", "--bytes", "10000", "--ms", "12")[0], 0)
        self.assertEqual(
            self.cli_call("finish", "control", "first_pass", "verified_correct", "skipped_empty", "--step", "1")[0],
            0,
        )
        state = json.loads((self.trial_root / "control" / step_schema.ARM_FILE).read_text(encoding="utf-8"))
        self.assertEqual(state["external_calls"]["calls"], 1)
        self.assertEqual(state["external_calls"]["observed_output_bytes"], 10_000)
        self.assertEqual(state["external_calls"]["unmeasured_output_calls"], 0)
        self.assertEqual(state["steps"]["with_external_calls"], 1)
        self.assertEqual(state["steps"]["zero_broxy_call"], 1)
        self.assertEqual(state["steps"]["zero_read"], 1)

    def test_on_call_after_busy_preserves_broxy_result_and_blocks_clean_finish(self) -> None:
        store = self._init_store()
        arm = store.arm("variant")
        lease = arm.begin_step(auto_finish=False)

        orig_after = arm.record_call_after
        with patch.object(arm, "record_call_after", side_effect=step_schema.Busy):
            with BroxyActions(self.cli, env=scenario._arm_env(arm)).step(observer=lease) as step:
                res = step.call(["run", "--", "task"], env=scenario._sim_env(arm, in_bytes=500, out_bytes=120))
                # Completed command stdout is NEVER hidden!
                self.assertEqual(res.returncode, 0)
                self.assertEqual(len(res.stdout), 120)
                self.assertTrue(step.observer_failed)
                step.confirm_solved()
        del orig_after

        self.assertTrue(lease.accounting_incomplete)
        self.assertEqual(arm.load()["active_step"]["in_flight_calls"], 1)
        with self.assertRaisesRegex(step_schema.Refusal, "incomplete_step_accounting"):
            lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT)

    def test_direct_lease_external_call_busy_before_and_after(self) -> None:
        store = self._init_store(bypass="controller_observed")
        arm = store.arm("variant")
        lease = arm.begin_step(auto_finish=False)

        # Busy BEFORE effect aborts before entering the block.
        effect_ran = False
        fd = os.open(arm.root, os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(step_schema.Busy):
                with lease.external_call() as ext:
                    effect_ran = True
                    ext.record(output_bytes=10_000, duration_ms=10)
        finally:
            os.close(fd)
        self.assertFalse(effect_ran)
        self.assertFalse(lease.accounting_incomplete)

        # Busy AFTER effect preserves result and blocks clean finish!
        lock_fd: int | None = None
        try:
            with lease.external_call() as ext:
                completed = "ok"
                ext.record(output_bytes=10_000, duration_ms=10)
                lock_fd = os.open(arm.root, os.O_RDONLY)
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            if lock_fd is not None:
                os.close(lock_fd)

        self.assertEqual(completed, "ok")
        self.assertTrue(lease.accounting_incomplete)
        with self.assertRaisesRegex(step_schema.Refusal, "incomplete_step_accounting"):
            lease.finish(
                outcome=StepOutcome.FIRST_PASS,
                verification=VerificationVerdict.VERIFIED_CORRECT,
                ack=StepDelivery.SKIPPED_EMPTY,
            )

    def test_declared_time_includes_closed_step_and_subsequent_verification(self):
        arm = self._init_store(bypass="controller_observed").arm("control")
        with patch("step_ledger.time.monotonic_ns", return_value=0) as clock:
            lease = arm.begin_step(auto_finish=False)
            with BroxyActions(self.cli, env=scenario._arm_env(arm)).step(observer=lease):
                clock.return_value = 6_000_000_000
            # Two parallel checks followed by one serial check add 4 s + 1 s.
            with lease.external_call() as a, lease.external_call() as b:
                a.record(output_bytes=10, duration_ms=4000)
                b.record(output_bytes=10, duration_ms=2000)
            with lease.external_call() as c:
                c.record(output_bytes=10, duration_ms=1000)
            for short in (6000, 10999):
                with self.assertRaisesRegex(pilot.Refusal, "inconsistent_step_duration"):
                    lease.finish(verification="verified_correct", wall_duration_ms=short)
            lease.finish(verification="verified_correct", wall_duration_ms=11000)
        self.assertEqual(arm.load()["timing"]["verified_correct_wall_ms_sum"], 11000)

    def test_post_close_external_verification_via_lease_reconciles_cleanly(self) -> None:
        store = self._init_store(bypass="controller_observed")
        arm = store.arm("control")
        lease = arm.begin_step(auto_finish=False)
        with BroxyActions(self.cli, env=scenario._arm_env(arm)).step(observer=lease) as step:
            step.call(["run", "--", "task"], env=scenario._sim_env(arm, in_bytes=500, out_bytes=100))
            step.confirm_solved()
        with lease.external_call() as ext:
            ext.record(output_bytes=250, duration_ms=7)
        lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, wall_duration_ms=300)
        state = arm.load()
        self.assertEqual(state["steps"]["finished"], 1)
        self.assertEqual(state["steps"]["with_external_calls"], 1)
        self.assertEqual(state["external_calls"]["observed_output_bytes"], 250)

    # ------------------------------------------------------------------
    # (3) Pre-read Busy must derive zero_read=True and zero_broxy_call=True
    #     from durable counters; manual CLI cannot lie via omitted/false flags.
    # ------------------------------------------------------------------

    def test_busy_before_first_read_derives_true_zero_read_and_zero_broxy_call(self) -> None:
        store = self._init_store()
        arm = store.arm("variant")
        lease = arm.begin_step(auto_finish=False)

        with self.assertRaises(step_schema.Busy):
            with BroxyActions(self.cli, env=scenario._arm_env(arm)).step(observer=lease) as step:
                fd = os.open(arm.root, os.O_RDONLY)
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    step.read(["log", "slice", "ref_1", "1..5"])
                finally:
                    os.close(fd)

        # Zero calls were recorded on disk; finishing derives zero_read=True and zero_broxy_call=True!
        mid = arm.load()
        self.assertEqual(mid["groups"]["logs"]["calls"], 0)
        self.assertEqual(mid["active_step"]["broxy_calls"], 0)
        self.assertEqual(mid["active_step"]["log_reads"], 0)

        lease.finish(verification=VerificationVerdict.VERIFIED_WRONG, wall_duration_ms=50)
        final = arm.load()
        self.assertEqual(final["steps"]["finished"], 1)
        self.assertEqual(final["steps"]["zero_read"], 1)
        self.assertEqual(final["steps"]["zero_broxy_call"], 1)
        self.assertEqual(final["zero_read_by_verification"]["verified_wrong"], 1)
        self.assertEqual(final["zero_broxy_call_by_verification"]["verified_wrong"], 1)
        self.assertEqual(final["outcome_by_ack"]["abandoned"]["skipped_empty"], 1)

    def test_manual_cli_derives_flags_from_disk_and_rejects_contradictory_flags(self) -> None:
        self.assertEqual(self.cli_call("init", "--bypass", "controller_observed")[0], 0)
        ctrl_file = self.trial_root / "control" / step_schema.ARM_FILE

        # Step 1: 0 Broxy calls, ALL flags omitted -> still derives zero_broxy_call=1, zero_read=1!
        self.assertEqual(self.cli_call("begin", "control")[0], 0)
        self.assertEqual(
            self.cli_call("finish", "control", "first_pass", "verified_correct", "skipped_empty", "--step", "1")[0],
            0,
        )
        s1 = json.loads(ctrl_file.read_text(encoding="utf-8"))
        self.assertEqual((s1["steps"]["zero_broxy_call"], s1["steps"]["zero_read"]), (1, 1))

        # Step 2: 1 pairs call, omitted --zero-read -> still derives zero_read=2, zero_broxy_call=1!
        start_env = {**self.env, "BROXY_EFFICIENCY_ACTION": "start", "BROXY_EFFICIENCY_SWITCH": "unchanged"}
        self.assertEqual(self.cli_call("begin", "control")[0], 0)
        self.assertEqual(self.cli_call("call-before", "control", "pairs", "--step", "2", env=start_env)[0], 0)
        self.assertEqual(
            self.cli_call(
                "call-after", "control", "pairs", "complete", "--step", "2", "--call", "1",
                "--purpose", "initial", "--bytes", "100", "--ms", "5"
            )[0],
            0,
        )
        # Lying --zero-broxy-call is rejected!
        code, _, err = self.cli_call(
            "finish", "control", "first_pass", "verified_wrong", "confirmed", "--step", "2", "--zero-broxy-call"
        )
        self.assertEqual(code, 2)
        self.assertEqual(err.strip(), "inconsistent_step_flags")
        # Omitting --zero-read STILL counts zero_read accurately!
        self.assertEqual(
            self.cli_call("finish", "control", "first_pass", "verified_wrong", "confirmed", "--step", "2")[0],
            0,
        )
        s2 = json.loads(ctrl_file.read_text(encoding="utf-8"))
        self.assertEqual((s2["steps"]["zero_broxy_call"], s2["steps"]["zero_read"]), (1, 2))
        self.assertEqual(s2["zero_read_by_verification"]["verified_wrong"], 1)

        # Step 3: raw + external calls, omitted --raw-fallback & --external-calls -> still derived!
        raw_env = {**self.env, "BROXY_EFFICIENCY_ACTION": "repeat:missing_detail", "BROXY_EFFICIENCY_SWITCH": "to_raw"}
        self.assertEqual(self.cli_call("begin", "control")[0], 0)
        self.assertEqual(self.cli_call("call-before", "control", "raw", "--step", "3", env=raw_env)[0], 0)
        self.assertEqual(
            self.cli_call(
                "call-after", "control", "raw", "complete", "--step", "3", "--call", "1",
                "--purpose", "retry", "--bytes", "200", "--ms", "8"
            )[0],
            0,
        )
        self.assertEqual(self.cli_call("external-before", "control", "--step", "3")[0], 0)
        self.assertEqual(
            self.cli_call("external-after", "control", "--step", "3", "--call", "2", "--bytes", "50", "--ms", "2")[0],
            0,
        )
        self.assertEqual(
            self.cli_call("finish", "control", "recovered", "verified_correct", "confirmed", "--step", "3", "--cause", "broxy_forced")[0],
            0,
        )
        s3 = json.loads(ctrl_file.read_text(encoding="utf-8"))
        self.assertEqual(s3["steps"]["with_raw_fallback"], 1)
        self.assertEqual(s3["steps"]["with_external_calls"], 1)
        self.assertEqual(s3["steps"]["zero_read"], 3)

        # Step 4: log read -> lying --zero-read / --raw-fallback / --external-calls all rejected!
        log_env = {**self.env, "BROXY_EFFICIENCY_ACTION": "check", "BROXY_EFFICIENCY_SWITCH": "unchanged"}
        self.assertEqual(self.cli_call("begin", "control")[0], 0)
        self.assertEqual(self.cli_call("call-before", "control", "logs", "--step", "4", env=log_env)[0], 0)
        self.assertEqual(
            self.cli_call(
                "call-after", "control", "logs", "complete", "--step", "4", "--call", "1",
                "--purpose", "verify", "--bytes", "40", "--ms", "3"
            )[0],
            0,
        )
        for bad_flag in ("--zero-read", "--zero-broxy-call", "--raw-fallback", "--external-calls"):
            code, _, err = self.cli_call(
                "finish", "control", "first_pass", "verified_correct", "confirmed", "--step", "4", bad_flag
            )
            self.assertEqual(code, 2, bad_flag)
            self.assertEqual(err.strip(), "inconsistent_step_flags")
        self.assertEqual(
            self.cli_call("finish", "control", "first_pass", "verified_correct", "confirmed", "--step", "4")[0],
            0,
        )
        s4 = json.loads(ctrl_file.read_text(encoding="utf-8"))
        self.assertEqual((s4["steps"]["zero_broxy_call"], s4["steps"]["zero_read"]), (1, 3))

    # ------------------------------------------------------------------
    # (4) Real opt-out: disabled flags forbid writes via observer_factory,
    #     ArmLedger, TrialStore (default os.environ), and trial_cli incl. other.
    # ------------------------------------------------------------------

    def test_disabled_flags_forbid_all_writes_via_observer_factory_and_ledger(self) -> None:
        store = self._init_store(bypass="controller_observed")
        arm = store.arm("variant")
        var_file = arm.root / step_schema.ARM_FILE
        before_bytes = var_file.read_bytes()

        disabled_variants = (
            {**scenario._arm_env(arm), "BROXY_FEEDBACK": "0"},
            {**scenario._arm_env(arm), "BROXY_EFFICIENCY": "0"},
            {**scenario._arm_env(arm), "BROXY_FEEDBACK": "0", "BROXY_EFFICIENCY": "0"},
            {k: v for k, v in scenario._arm_env(arm).items() if k != "BROXY_FEEDBACK"},
            {k: v for k, v in scenario._arm_env(arm).items() if k != "BROXY_EFFICIENCY"},
        )

        # 1. BroxyActions with observer_factory writes ZERO bytes when flags are off (incl. other + external).
        for off_env in disabled_variants:
            actions = BroxyActions(self.cli, env=off_env, observer_factory=arm.observer_factory())
            with actions.step() as step:
                self.assertEqual(step.call(["run", "--", "task"]).returncode, 0)
                self.assertEqual(step.call(["diff", "--summary", "a", "b"]).returncode, 0)
                with step.external_call() as ext:
                    ext.record(output_bytes=500, duration_ms=5)
                step.confirm_solved()
            self.assertEqual(var_file.read_bytes(), before_bytes)

        # 2. Direct TrialStore(root, sample="lab") without explicit env uses os.environ -> real opt-out!
        with patch.dict(os.environ, {"PATH": "/usr/bin:/bin", "BROXY_FEEDBACK": "0", "BROXY_EFFICIENCY": "0"}, clear=True):
            default_store = TrialStore(self.trial_root, sample="lab", day_provider=lambda: 1000)
            default_arm = default_store.arm("variant")
            with self.assertRaisesRegex(step_schema.Refusal, "flags_off"):
                default_arm.begin_step()
            with self.assertRaisesRegex(step_schema.Refusal, "flags_off"):
                default_arm.observer_factory()()
            with self.assertRaisesRegex(step_schema.Refusal, "flags_off"):
                default_arm.record_call_before(
                    group="other", purpose="unknown", reason="unknown", switch="unknown", expected_step_seq=1
                )
            with self.assertRaisesRegex(step_schema.Refusal, "flags_off"):
                default_arm.record_external_call_before(expected_step_seq=1)
        self.assertEqual(var_file.read_bytes(), before_bytes)

        # 3. Dynamic env_provider opt-out takes effect immediately mid-session!
        live_flags = dict(self.env)
        dyn_store = TrialStore(
            self.trial_root, sample="lab", env_provider=lambda: live_flags, day_provider=lambda: 1000
        )
        dyn_arm = dyn_store.arm("variant")
        lease = dyn_arm.begin_step(auto_finish=False)
        live_flags["BROXY_FEEDBACK"] = "0"
        with BroxyActions(self.cli, env=scenario._arm_env(dyn_arm)).step(observer=lease) as step:
            self.assertEqual(step.call(["diff", "--summary", "a", "b"]).returncode, 0)
            self.assertEqual(step.call(["run", "--", "task"]).returncode, 0)
            step.confirm_solved()
        state_after_opt_out = dyn_arm.load()
        self.assertEqual(state_after_opt_out["other_broxy"]["calls"], 0)
        self.assertEqual(state_after_opt_out["groups"]["pairs"]["calls"], 0)
        with self.assertRaisesRegex(step_schema.Refusal, "flags_off"):
            lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT)

        # 4. Empty or re-enabled call inside a Step started with disabled env writes ZERO bytes,
        #    even when attached to an auto_finish=True lease!
        ctrl = store.arm("control")
        ctrl_lease = ctrl.begin_step(auto_finish=True)
        ctrl_snap = (ctrl.root / step_schema.ARM_FILE).read_bytes()
        off_ctrl_env = {**scenario._arm_env(ctrl), "BROXY_FEEDBACK": "0"}
        with BroxyActions(self.cli, env=off_ctrl_env).step(observer=ctrl_lease) as step_empty_off:
            # Even trying to pass an opt-in override on a single call cannot undo step opt-out!
            self.assertEqual(
                step_empty_off.call(["diff", "--summary", "a", "b"], env=scenario._arm_env(ctrl)).returncode,
                0,
            )
        self.assertEqual((ctrl.root / step_schema.ARM_FILE).read_bytes(), ctrl_snap)
        with self.assertRaisesRegex(step_schema.Refusal, "flags_off"):
            ctrl_lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT)

    def test_trial_cli_refuses_all_new_writes_when_flags_off_including_other_and_external(self) -> None:
        off_variants = (
            {**self.env, "BROXY_FEEDBACK": "0"},
            {**self.env, "BROXY_EFFICIENCY": "0"},
            {k: v for k, v in self.env.items() if k not in ("BROXY_FEEDBACK", "BROXY_EFFICIENCY")},
        )
        for off_env in off_variants:
            code, _, err = self.cli_call("init", env=off_env)
            self.assertEqual(code, 2)
            self.assertEqual(err.strip(), "flags_off")

        self.assertEqual(self.cli_call("init", "--bypass", "controller_observed")[0], 0)
        ctrl_file = self.trial_root / "control" / step_schema.ARM_FILE
        snap0 = ctrl_file.read_bytes()

        for off_env in off_variants:
            for cmd in (
                ("begin", "control"),
                ("call-before", "control", "pairs"),
                ("call-before", "control", "other"),
                ("external-before", "control"),
            ):
                code, _, err = self.cli_call(*cmd, env=off_env)
                self.assertEqual(code, 2, cmd)
                self.assertEqual(err.strip(), "flags_off")
        self.assertEqual(ctrl_file.read_bytes(), snap0)

        # Start step + reserve `other` with flags ON, then turn flags OFF:
        # every measurement write (`call-before`, `call-after`, `external-*`, `finish`) is refused!
        self.assertEqual(self.cli_call("begin", "control")[0], 0)
        self.assertEqual(self.cli_call("call-before", "control", "other", "--step", "1")[0], 0)
        snap1 = ctrl_file.read_bytes()
        off_env = {**self.env, "BROXY_EFFICIENCY": "0"}
        for cmd in (
            ("call-before", "control", "other"),
            ("call-after", "control", "other", "complete", "--bytes", "20", "--ms", "2"),
            ("external-before", "control"),
            ("external-after", "control", "--bytes", "20", "--ms", "2"),
            ("finish", "control", "first_pass", "verified_correct", "confirmed"),
        ):
            code, _, err = self.cli_call(*cmd, env=off_env)
            self.assertEqual(code, 2, cmd)
            self.assertEqual(err.strip(), "flags_off")
        self.assertEqual(ctrl_file.read_bytes(), snap1)

        # Read-only status/compare and post-window expire still work with flags off.
        self.assertEqual(self.cli_call("status", "control", env=off_env)[0], 0)
        self.assertEqual(self.cli_call("compare", env=off_env)[0], 3)
        self.assertEqual(self.cli_call("expire", "control", "--step", "1", day=1030, env=off_env)[0], 0)

    # ------------------------------------------------------------------
    # (5) outcome_by_ack exact sums and tamper rejection
    # ------------------------------------------------------------------

    def test_outcome_by_ack_exact_population_and_strict_sum_validation(self) -> None:
        state = step_schema.fresh_arm_state("lab", "control", 1000)
        pairs = (
            ("first_pass", "verified_correct", "confirmed", "none"),
            ("first_pass", "verified_correct", "skipped_empty", "none"),
            ("recovered", "verified_correct", "failed", "broxy_forced"),
            ("unresolved", "verified_wrong", "lost", "none"),
            ("abandoned", "unverified", "not_sent", "none"),
            ("unknown", "verification_error", "skipped_scope", "none"),
            ("unknown", "unverified", "skipped_disabled", "none"),
        )
        for seq, (outcome, ver, ack, cause) in enumerate(pairs, 1):
            step_schema.apply_begin_step(state, 1000)
            step_schema.apply_finish_step(
                state,
                expected_step_seq=seq,
                outcome=outcome,
                verification=ver,
                ack=ack,
                recovered_cause=cause,
                day=1000,
            )
        step_schema.validate_arm_state(state, "lab", "control")
        oa = state["outcome_by_ack"]
        for outcome, _, ack, _ in pairs:
            self.assertEqual(oa[outcome][ack], 1)
        for o in step_schema.STEPS:
            self.assertEqual(sum(oa[o].values()), state["outcomes"][o])
        for a in step_schema.STEP_ACKS:
            self.assertEqual(sum(oa[o][a] for o in step_schema.STEPS), state["ack"][a])

        # Tamper 1: missing top-level key
        bad1 = copy.deepcopy(state)
        del bad1["outcome_by_ack"]
        with self.assertRaises(step_schema.Refusal):
            step_schema.validate_arm_state(bad1, "lab", "control")

        # Tamper 2: row sum mismatch (increment cell without outcomes/ack)
        bad2 = copy.deepcopy(state)
        bad2["outcome_by_ack"]["first_pass"]["confirmed"] += 1
        with self.assertRaises(step_schema.Refusal):
            step_schema.validate_arm_state(bad2, "lab", "control")

        # Tamper 3: row sums match `outcomes`, but column sums mismatch `ack`!
        bad3 = copy.deepcopy(state)
        bad3["outcome_by_ack"]["first_pass"]["confirmed"] -= 1
        bad3["outcome_by_ack"]["first_pass"]["lost"] += 1
        with self.assertRaises(step_schema.Refusal):
            step_schema.validate_arm_state(bad3, "lab", "control")

        # Tamper 4: column sums match `ack`, but row sums mismatch `outcomes`!
        bad4 = copy.deepcopy(state)
        bad4["outcome_by_ack"]["first_pass"]["confirmed"] -= 1
        bad4["outcome_by_ack"]["unknown"]["confirmed"] += 1
        with self.assertRaises(step_schema.Refusal):
            step_schema.validate_arm_state(bad4, "lab", "control")

        # Tamper 5: extra inner key, bool cell, negative cell
        bad5 = copy.deepcopy(state)
        bad5["outcome_by_ack"]["first_pass"]["extra"] = 0
        with self.assertRaises(step_schema.Refusal):
            step_schema.validate_arm_state(bad5, "lab", "control")

        bad6 = copy.deepcopy(state)
        bad6["outcome_by_ack"]["first_pass"]["confirmed"] = True
        with self.assertRaises(step_schema.Refusal):
            step_schema.validate_arm_state(bad6, "lab", "control")

        bad7 = copy.deepcopy(state)
        bad7["outcome_by_ack"]["first_pass"]["confirmed"] = -1
        with self.assertRaises(step_schema.Refusal):
            step_schema.validate_arm_state(bad7, "lab", "control")

        # Tamper 6: conservation violation (forging zero_broxy_call=0 when total_broxy_calls==0)
        bad8 = copy.deepcopy(state)
        bad8["steps"]["zero_broxy_call"] = 0
        bad8["zero_broxy_call_by_verification"] = dict.fromkeys(step_schema.VERIFICATIONS, 0)
        with self.assertRaises(step_schema.Refusal):
            step_schema.validate_arm_state(bad8, "lab", "control")

    # ------------------------------------------------------------------
    # (6) Stateful randomized adversarial property test (FSM oracle)
    # ------------------------------------------------------------------

    def test_stateful_adversarial_property_oracle_zero_stale_mutations_or_false_wins(self) -> None:
        rng = random.Random(20261226)
        stale_mutations = 0
        disabled_writes = 0
        incomplete_clean_finishes = 0
        total_ops = 0

        for run_idx in range(12):
            run_dir = self.base / f"prop_{run_idx}"
            run_dir.mkdir(mode=0o700)
            live_flags = {**self.env, "XDG_STATE_HOME": str(run_dir)}
            store = TrialStore.init(
                run_dir,
                sample="lab",
                env=live_flags,
                bypass_observability="controller_observed",
                token_truth="api_usage",
                day=1000,
                day_provider=lambda: 1000,
                env_provider=lambda: live_flags,
            )
            arm = store.arm("variant")
            arm_file = arm.root / step_schema.ARM_FILE
            active_lease: StepLease | None = None
            stale_leases: list[StepLease] = []
            step_has_incomplete = False
            disk_incomplete = False
            expected_broxy = 0
            expected_logs = 0
            expected_raw = 0
            expected_ext = 0
            expected_max_dur = 0
            expected_min_wall = 0
            in_flight_broxy_groups: list[tuple[int, BroxyGroup, ActionSpec, int]] = []
            in_flight_ext: list[tuple[int, int]] = []

            for _ in range(25):
                total_ops += 1
                op = rng.choice([
                    "begin",
                    "call_before",
                    "call_after",
                    "ext_before",
                    "ext_after",
                    "mark_incomplete",
                    "finish",
                    "finish_post_busy",
                    "stale_attack",
                    "opt_out_attack",
                ])

                if op == "begin":
                    if active_lease is None:
                        active_lease = arm.begin_step(auto_finish=False)
                        step_has_incomplete = False
                        disk_incomplete = False
                        expected_broxy = 0
                        expected_logs = 0
                        expected_raw = 0
                        expected_ext = 0
                        expected_max_dur = 0
                        expected_min_wall = 0
                        in_flight_broxy_groups.clear()
                        in_flight_ext.clear()
                    else:
                        with self.assertRaisesRegex(step_schema.Refusal, "step_already_active"):
                            arm.begin_step(auto_finish=False)

                elif op == "call_before" and active_lease is not None:
                    grp = rng.choice(list(BroxyGroup))
                    act = ActionSpec.start(switch=Switch.TO_RAW if grp is BroxyGroup.RAW else Switch.UNCHANGED)
                    if rng.random() < 0.25:
                        # Pre-write Busy must NOT corrupt counters or taint lease!
                        fd = os.open(arm.root, os.O_RDONLY)
                        try:
                            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                            with self.assertRaises(step_schema.Busy):
                                active_lease.on_call_before(grp, act, collected=True)
                        finally:
                            os.close(fd)
                    else:
                        cseq = active_lease.on_call_before(grp, act, collected=True)
                        assert isinstance(cseq, int)
                        expected_broxy += 1
                        if grp is BroxyGroup.LOGS:
                            expected_logs += 1
                        if grp is BroxyGroup.RAW:
                            expected_raw += 1
                        in_flight_broxy_groups.append((cseq, grp, act, expected_min_wall))

                elif op == "call_after" and active_lease is not None and in_flight_broxy_groups:
                    cseq, grp, act, prior_ms = in_flight_broxy_groups.pop(0)
                    if rng.random() < 0.2:
                        # Post-effect Busy taints the lease!
                        fd = os.open(arm.root, os.O_RDONLY)
                        try:
                            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                            with self.assertRaises(step_schema.Busy):
                                active_lease.on_call_after(
                                    grp, act, CallDeliveryOutcome.COMPLETE,
                                    output_bytes=123, duration_ms=5, collected=True, call_seq=cseq,
                                )
                        finally:
                            os.close(fd)
                        step_has_incomplete = True
                    else:
                        active_lease.on_call_after(
                            grp, act, CallDeliveryOutcome.COMPLETE,
                            output_bytes=123, duration_ms=5, collected=True, call_seq=cseq,
                        )
                        expected_max_dur = max(expected_max_dur, 5)
                        expected_min_wall = max(expected_min_wall, prior_ms + 5)

                elif op == "ext_before" and active_lease is not None:
                    if rng.random() < 0.25:
                        fd = os.open(arm.root, os.O_RDONLY)
                        try:
                            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                            with self.assertRaises(step_schema.Busy):
                                active_lease.on_external_call_before()
                        finally:
                            os.close(fd)
                    else:
                        cseq = active_lease.on_external_call_before()
                        assert isinstance(cseq, int)
                        expected_ext += 1
                        in_flight_ext.append((cseq, expected_min_wall))

                elif op == "ext_after" and active_lease is not None and in_flight_ext:
                    cseq, prior_ms = in_flight_ext.pop(0)
                    if rng.random() < 0.2:
                        fd = os.open(arm.root, os.O_RDONLY)
                        try:
                            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                            with self.assertRaises(step_schema.Busy):
                                active_lease.on_external_call_after(output_bytes=500, duration_ms=4, call_seq=cseq)
                        finally:
                            os.close(fd)
                        step_has_incomplete = True
                    else:
                        active_lease.on_external_call_after(output_bytes=500, duration_ms=4, call_seq=cseq)
                        expected_max_dur = max(expected_max_dur, 4)
                        expected_min_wall = max(expected_min_wall, prior_ms + 4)

                elif op == "mark_incomplete" and active_lease is not None:
                    if not disk_incomplete and rng.random() < 0.25:
                        fd = os.open(arm.root, os.O_RDONLY)
                        try:
                            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                            with self.assertRaises(step_schema.Busy):
                                active_lease.on_lifecycle_incomplete()
                        finally:
                            os.close(fd)
                    else:
                        active_lease.on_lifecycle_incomplete()
                        disk_incomplete = True
                        self.assertFalse(arm.load()["active_step"]["accounting_complete"])
                    step_has_incomplete = True

                elif op in ("finish", "finish_post_busy") and active_lease is not None:
                    prev = arm.load()
                    # Manual owner can NEVER close a controller-owned active step!
                    with self.assertRaisesRegex(step_schema.Refusal, "step_owner_mismatch"):
                        arm.record_finish_step(
                            outcome="first_pass",
                            verification="verified_correct",
                            ack="confirmed",
                            wall_duration_ms=max(100, expected_min_wall),
                            tokens=(10, 5, 2),
                            expected_step_seq=active_lease.step_seq,
                        )
                    can_cleanly_finish = (
                        not step_has_incomplete
                        and not in_flight_broxy_groups
                        and not in_flight_ext
                    )
                    if can_cleanly_finish and expected_min_wall > 0:
                        with self.assertRaisesRegex(step_schema.Refusal, "inconsistent_step_duration"):
                            active_lease.finish(
                                outcome=StepOutcome.FIRST_PASS,
                                verification=VerificationVerdict.VERIFIED_CORRECT,
                                ack=StepDelivery.CONFIRMED,
                                wall_duration_ms=expected_min_wall - 1,
                                tokens=(10, 5, 2),
                            )
                    if not can_cleanly_finish:
                        try:
                            active_lease.finish(
                                outcome=StepOutcome.FIRST_PASS,
                                verification=VerificationVerdict.VERIFIED_CORRECT,
                                ack=StepDelivery.CONFIRMED,
                                wall_duration_ms=max(100, expected_min_wall),
                                tokens=(10, 5, 2),
                            )
                        except step_schema.Refusal:
                            pass
                        else:
                            incomplete_clean_finishes += 1
                    elif op == "finish_post_busy":
                        with patch.object(arm, "_advance_trial_day", side_effect=step_schema.Busy):
                            with self.assertRaises(step_schema.Busy):
                                active_lease.finish(
                                    outcome=StepOutcome.FIRST_PASS,
                                    verification=VerificationVerdict.VERIFIED_CORRECT,
                                    ack=StepDelivery.CONFIRMED,
                                    wall_duration_ms=max(100, expected_min_wall),
                                    tokens=(10, 5, 2),
                                )
                        self.assertTrue(active_lease.is_uncertain)
                        stale_leases.append(active_lease)
                        active_lease = None
                    else:
                        st = active_lease.finish(
                            outcome=StepOutcome.FIRST_PASS,
                            verification=VerificationVerdict.VERIFIED_CORRECT,
                            ack=StepDelivery.CONFIRMED,
                            wall_duration_ms=max(100, expected_min_wall),
                            tokens=(10, 5, 2),
                        )
                        # Verify derived zero_read / zero_broxy_call / raw / external match ground truth!
                        self.assertEqual(
                            st["steps"]["zero_broxy_call"] - prev["steps"]["zero_broxy_call"],
                            1 if expected_broxy == 0 else 0,
                        )
                        self.assertEqual(
                            st["steps"]["zero_read"] - prev["steps"]["zero_read"],
                            1 if expected_logs == 0 else 0,
                        )
                        self.assertEqual(
                            st["steps"]["with_raw_fallback"] - prev["steps"]["with_raw_fallback"],
                            1 if expected_raw > 0 else 0,
                        )
                        self.assertEqual(
                            st["steps"]["with_external_calls"] - prev["steps"]["with_external_calls"],
                            1 if expected_ext > 0 else 0,
                        )
                        stale_leases.append(active_lease)
                        active_lease = None

                elif op == "stale_attack" and stale_leases:
                    stale = rng.choice(stale_leases)
                    before = arm_file.read_bytes()
                    for fn in (
                        lambda: stale.finish(
                            outcome=StepOutcome.FIRST_PASS,
                            verification=VerificationVerdict.VERIFIED_CORRECT,
                            ack=StepDelivery.CONFIRMED,
                        ),
                        lambda: stale.expire(day=1030),
                        lambda: stale.on_call_before(BroxyGroup.OTHER, ActionSpec.start(), collected=True),
                        lambda: stale.on_external_call_before(),
                    ):
                        try:
                            fn()
                        except step_schema.Refusal:
                            pass
                        else:
                            stale_mutations += 1
                    if arm_file.read_bytes() != before:
                        stale_mutations += 1

                elif op == "opt_out_attack":
                    before = arm_file.read_bytes()
                    saved_fb = live_flags["BROXY_FEEDBACK"]
                    live_flags["BROXY_FEEDBACK"] = "0"
                    try:
                        for fn in (
                            lambda: arm.begin_step(),
                            lambda: arm.record_call_before(
                                group="other", purpose="unknown", reason="unknown", switch="unknown", expected_step_seq=1
                            ),
                            lambda: arm.record_external_call_before(expected_step_seq=1),
                        ):
                            try:
                                fn()
                            except step_schema.Refusal:
                                pass
                            else:
                                disabled_writes += 1
                        if arm_file.read_bytes() != before:
                            disabled_writes += 1
                    finally:
                        live_flags["BROXY_FEEDBACK"] = saved_fb

                # Every single intermediate disk state must satisfy ALL schema invariants.
                step_schema.validate_arm_state(arm.load(), "lab", "variant")

        self.assertGreaterEqual(total_ops, 300)
        self.assertEqual(stale_mutations, 0)
        self.assertEqual(disabled_writes, 0)
        self.assertEqual(incomplete_clean_finishes, 0)


if __name__ == "__main__":
    unittest.main()
