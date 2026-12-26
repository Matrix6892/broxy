"""Adversarial, concurrency, fault-injection, and property tests for dual-ledger reservation.

Proves closure of the Astra P1 finding on 341f57f and verifies the complete
single-lock reservation, pre-write validation, consent model, slot exclusivity,
ambiguous-commit defense, and deterministic zero-schema recovery protocol using
ONLY synthetic fixtures inside `$TMPDIR`.
"""

from __future__ import annotations

from contextlib import contextmanager
import fcntl
import inspect
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

_THIS_DIR = Path(__file__).resolve().parent
_TOOLS_DIR = _THIS_DIR.parent
for _p in (str(_THIS_DIR), str(_TOOLS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from agent_actions import (  # noqa: E402
    BroxyActions,
    StepOutcome,
    VerificationVerdict as Verdict,
)
from fact_ledger import FactArmLedger, FactStepLease, FactTrialAdapter  # noqa: E402
from fact_predicates import FactCondition  # noqa: E402
import fact_reservation as fr  # noqa: E402
from fact_reservation import (  # noqa: E402
    AmbiguousReservation,
    IncompleteReservation,
    ReservationStatus,
    abort_pending_reservation,
    classify_reservation,
    inspect_reservation,
)
from fact_schema import (  # noqa: E402
    Busy,
    FACT_FILE,
    Refusal,
    apply_fact_begin,
    fresh_fact_state,
    validate_fact_state,
)
import scenario  # noqa: E402
import step_ledger  # noqa: E402
from step_ledger import ArmLedger, StepLease, TrialStore  # noqa: E402
import step_schema  # noqa: E402


class _TestCancel(BaseException):
    """Non-Exception BaseException modeling interruption / cancellation."""


def _require_ram_tmpdir() -> str:
    tmp = os.environ.get("TMPDIR", "")
    if not tmp or not os.path.isabs(tmp) or not os.path.isdir(tmp):
        raise RuntimeError("tests require an absolute TMPDIR (run inside vint-ramshift)")
    return tmp


def _try_nonblocking_flock(directory: Path) -> bool:
    """Return True if an independent OS OFD acquired LOCK_EX|LOCK_NB, else False."""
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        fcntl.flock(fd, fcntl.LOCK_UN)
        return True
    finally:
        os.close(fd)


class FactReservationTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(dir=_require_ram_tmpdir())
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.cli = scenario.create_sim_broxy(self.base)

    def _new_trial(
        self,
        name: str,
        *,
        day: int = 1000,
        dyn_flags: dict[str, str] | None = None,
        day_box: list[int] | None = None,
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
        day_fn = (lambda: day_box[0]) if day_box is not None else (lambda: day)
        store = TrialStore.init(
            root,
            sample="lab",
            env=base_env,
            extended=True,
            env_provider=provider,
            day=day,
            day_provider=day_fn,
        )
        return root, base_env, store, FactTrialAdapter(store)

    def _arm_env(
        self,
        arm_root: Path,
        *,
        feedback: str = "1",
        efficiency: str = "1",
        day: int = 1000,
    ) -> dict[str, str]:
        return {
            "PATH": "/usr/bin:/bin",
            "XDG_STATE_HOME": str(arm_root),
            "BROXY_FEEDBACK": feedback,
            "BROXY_EFFICIENCY": efficiency,
            "SIM_UTC_DAY": str(day),
            "SIM_STDOUT": "value=cobalt\n",
            "SIM_IN_BYTES": "1000",
        }

    # ------------------------------------------------------------------
    # 1. Exact Astra P1 closure: ONE real OS flock guards BOTH ledgers
    # ------------------------------------------------------------------

    def test_single_real_directory_lock_blocks_contender_between_writes_and_acquires_once(self) -> None:
        _, _, store, facts = self._new_trial("single-lock")
        arm = facts.arm("variant")
        trial_arm = store.arm("variant")
        profile = step_schema.TaskProfile(
            difficulty="standard", work_units=3, input_scope_bytes=512, task_kind="diagnose"
        )

        # Spy on _locked_dir and probe real OS flock strictly between Write 1 and Write 2.
        orig_locked_dir = step_ledger._locked_dir
        orig_write = step_ledger._write_private_json
        arm_lock_entries: list[Path] = []
        write_names: list[str] = []
        contender_acquired_between_writes: list[bool] = []

        @contextmanager
        def _counting_locked_dir(path: Path):
            if path == arm.root:
                arm_lock_entries.append(path)
            with orig_locked_dir(path) as fd:
                yield fd

        def _probe_flock_between_writes(root: Path, directory: int, name: str, data: dict) -> None:
            orig_write(root, directory, name, data)
            if root == arm.root:
                write_names.append(name)
                if len(write_names) == 1:
                    # Attempt to seize the directory lock right after Write 1 (exact Astra scenario).
                    contender_acquired_between_writes.append(_try_nonblocking_flock(arm.root))

        with (
            patch.object(step_ledger, "_locked_dir", side_effect=_counting_locked_dir),
            patch.object(step_ledger, "_write_private_json", side_effect=_probe_flock_between_writes),
        ):
            lease = arm.begin_step(
                conditions=[FactCondition.literal("cobalt")],
                profile=profile,
                auto_finish=False,
                day=1000,
            )

        # Exactly ONE arm directory lock acquired; real contender FAILED to steal lock between writes!
        self.assertEqual(len(arm_lock_entries), 1)
        self.assertEqual(write_names, [FACT_FILE, step_schema.ARM_FILE])
        self.assertEqual(contender_acquired_between_writes, [False])
        # Lock is cleanly released after begin_step returns.
        self.assertTrue(_try_nonblocking_flock(arm.root))
        self.assertEqual(lease.step_seq, 1)
        self.assertEqual(lease.trial_step_seq, 1)
        self.assertEqual(inspect_reservation(arm).status, ReservationStatus.PAIRED_ACTIVE)

        # Profile was durably preserved in pilot-steps-v1.json!
        t_state = trial_arm.load()
        self.assertEqual(t_state["active_step"]["difficulty"], "standard")
        self.assertEqual(t_state["active_step"]["work_units"], 3)
        self.assertEqual(t_state["active_step"]["input_scope_bytes"], 512)
        self.assertEqual(t_state["active_step"]["task_kind"], "diagnose")

        lease.finish(verification=Verdict.VERIFIED_CORRECT, day=1000)
        self.assertEqual(inspect_reservation(arm).status, ReservationStatus.IDLE)

        # Second step (with pre-existing FACT_FILE) also acquires arm_root lock EXACTLY ONCE!
        arm_lock_entries.clear()
        write_names.clear()
        contender_acquired_between_writes.clear()
        with (
            patch.object(step_ledger, "_locked_dir", side_effect=_counting_locked_dir),
            patch.object(step_ledger, "_write_private_json", side_effect=_probe_flock_between_writes),
        ):
            lease2 = arm.begin_step(conditions=[], auto_finish=False, day=1000)
        self.assertEqual(len(arm_lock_entries), 1)
        self.assertEqual(write_names, [FACT_FILE, step_schema.ARM_FILE])
        self.assertEqual(contender_acquired_between_writes, [False])
        lease2.finish(verification=Verdict.VERIFIED_CORRECT, day=1000)

        # Also verify arm.step() context manager works seamlessly with single-lock reservation + profile.
        actions = BroxyActions(self.cli, env=self._arm_env(arm.root))
        arm_lock_entries.clear()
        with patch.object(step_ledger, "_locked_dir", side_effect=_counting_locked_dir):
            with arm.step(actions, conditions=[FactCondition.literal("cobalt")], profile=profile, day=1000) as sess:
                self.assertEqual(len(arm_lock_entries), 1)
                sess.observe_source("value=cobalt\n")
                sess.call(["run", "--", "task"])
                sess.observe_client_visible("value=cobalt\n")
                sess.confirm_solved()
        sess.observe_final_answer("value=cobalt")
        sess.lease.finish(verification=Verdict.VERIFIED_CORRECT, day=1000)
        self.assertEqual(trial_arm.load()["steps"]["finished"], 3)
        self.assertEqual(arm.load(required=True)["steps"]["finished"], 3)

    def test_preexisting_real_os_flock_busy_touches_zero_files_and_retry_succeeds(self) -> None:
        _, _, store, facts = self._new_trial("pre-busy")
        arm = facts.arm("control")
        trial_arm = store.arm("control")
        steps_before = (arm.root / step_schema.ARM_FILE).read_bytes()

        fd = os.open(arm.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(Busy):
                arm.begin_step(conditions=[FactCondition.literal("x")], auto_finish=False, day=1000)
        finally:
            os.close(fd)

        # Zero bytes changed; pilot-facts-v1.json was never created; retry works cleanly!
        self.assertEqual((arm.root / step_schema.ARM_FILE).read_bytes(), steps_before)
        self.assertFalse((arm.root / FACT_FILE).exists())
        self.assertEqual(inspect_reservation(arm).status, ReservationStatus.IDLE)

        lease = arm.begin_step(conditions=[FactCondition.literal("x")], auto_finish=False, day=1000)
        lease.finish(verification=Verdict.VERIFIED_CORRECT, day=1000)
        self.assertEqual(trial_arm.load()["steps"]["finished"], 1)
        self.assertEqual(arm.load(required=True)["steps"]["finished"], 1)

    def test_concurrent_threads_and_cross_process_flock_never_double_start_or_orphan(self) -> None:
        # Part A: 8 threads racing begin_step on the same arm across 5 rounds.
        _, _, store, facts = self._new_trial("race-threads")
        arm = facts.arm("variant")
        trial_arm = store.arm("variant")

        for round_idx in range(5):
            barrier = threading.Barrier(8)
            winners: list[FactStepLease] = []
            errors: list[BaseException] = []
            guard = threading.Lock()

            def _worker() -> None:
                barrier.wait()
                try:
                    l = arm.begin_step(
                        conditions=[FactCondition.literal("ok")],
                        auto_finish=False,
                        day=1000,
                    )
                    with guard:
                        winners.append(l)
                except BaseException as exc:
                    with guard:
                        errors.append(exc)

            threads = [threading.Thread(target=_worker) for _ in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=5.0)
                self.assertFalse(t.is_alive())

            self.assertEqual(len(winners), 1, f"round {round_idx}: expected strictly 1 winner")
            self.assertEqual(len(errors), 7)
            for err in errors:
                self.assertTrue(
                    isinstance(err, Busy) or (isinstance(err, Refusal) and str(err) == "step_already_active"),
                    f"unexpected error: {err!r}",
                )
            self.assertEqual(inspect_reservation(arm).status, ReservationStatus.PAIRED_ACTIVE)
            t_st = trial_arm.load()
            f_st = arm.load(required=True)
            assert f_st is not None
            self.assertEqual(t_st["steps"]["started"], round_idx + 1)
            self.assertEqual(f_st["steps"]["started"], round_idx + 1)
            self.assertEqual(f_st["active_step"]["trial_step_seq"], round_idx + 1)
            winners[0].finish(verification=Verdict.VERIFIED_CORRECT, day=1000)

        # Part B: Real separate OS child process hammering flock(arm.root) while parent runs begin_step!
        stop_file = self.base / "hammer.stop"
        ready_file = self.base / "hammer.ready"
        hammer_code = (
            "import fcntl, os, pathlib, sys, time\n"
            "arm_dir, ready, stop = sys.argv[1], pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3])\n"
            "ready.write_text('1')\n"
            "while not stop.exists():\n"
            "    fd = os.open(arm_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)\n"
            "    try:\n"
            "        try:\n"
            "            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
            "        except BlockingIOError:\n"
            "            pass\n"
            "        else:\n"
            "            time.sleep(0.0005)\n"
            "            fcntl.flock(fd, fcntl.LOCK_UN)\n"
            "    finally:\n"
            "        os.close(fd)\n"
        )
        proc = subprocess.Popen(
            [sys.executable, "-I", "-B", "-c", hammer_code, str(arm.root), str(ready_file), str(stop_file)],
        )
        try:
            deadline = time.monotonic() + 5.0
            while not ready_file.exists() and time.monotonic() < deadline:
                time.sleep(0.005)
            self.assertTrue(ready_file.exists())

            completed = 0
            busy_hits = 0
            for _ in range(40):
                try:
                    lease = arm.begin_step(conditions=[FactCondition.literal("ok")], auto_finish=False, day=1000)
                except Busy:
                    busy_hits += 1
                    # On Busy, NEVER leave an orphaned step!
                    t_cur = None
                    while t_cur is None:
                        try:
                            t_cur = trial_arm.load()
                        except Busy:
                            time.sleep(0.001)
                    self.assertEqual(t_cur["steps"]["in_flight"], 0)
                    continue
                # Wait out brief Busy on finish under hammer.
                while True:
                    try:
                        lease.finish(verification=Verdict.VERIFIED_CORRECT, day=1000)
                        break
                    except Busy:
                        time.sleep(0.001)
                completed += 1
                if completed >= 8:
                    break
            self.assertGreaterEqual(completed, 1)
        finally:
            stop_file.write_text("stop", encoding="utf-8")
            proc.wait(timeout=5.0)

        t_final = trial_arm.load()
        f_final = arm.load(required=True)
        assert f_final is not None
        step_schema.validate_arm_state(t_final, "lab", "variant")
        validate_fact_state(f_final, "lab", "variant")
        self.assertEqual(t_final["steps"]["in_flight"], 0)
        self.assertEqual(f_final["steps"]["in_flight"], 0)
        self.assertEqual(t_final["steps"]["finished"], f_final["steps"]["finished"])

    # ------------------------------------------------------------------
    # 2. Pre-write validation catches EVERY error before touching disk
    # ------------------------------------------------------------------

    def test_prewrite_validation_blocks_invalid_profile_legacy_overflow_window_slots_and_unsafe_files(self) -> None:
        _, base_env, store, facts = self._new_trial("prewrite-val")
        arm = facts.arm("variant")
        trial_arm = store.arm("variant")
        steps_orig = (arm.root / step_schema.ARM_FILE).read_bytes()

        # Invalid profile type, bad conditions, bad auto_finish, bad day.
        for label, code, kwargs in (
            ("bad_profile_type", "invalid_config", {"profile": "hard"}),
            ("bad_auto_finish", "invalid_config", {"auto_finish": "yes"}),
            ("bad_condition", "invalid_condition", {"conditions": ["nope"]}),
            ("bad_day_bool", "invalid_number", {"day": True}),
            ("bad_day_neg", "invalid_number", {"day": -1}),
            ("day_before_start", "outside_window", {"day": 999}),
            ("day_past_window", "outside_window", {"day": 1030}),
        ):
            with self.subTest(case=label):
                with self.assertRaisesRegex(Refusal, code):
                    arm.begin_step(**kwargs)  # type: ignore[arg-type]
                self.assertEqual((arm.root / step_schema.ARM_FILE).read_bytes(), steps_orig)
                self.assertFalse((arm.root / FACT_FILE).exists())

        # Standalone ledger rejects non-None profile before touching disk.
        st_dir = self.base / "standalone-prof"
        st_dir.mkdir(mode=0o700)
        st_arm = FactArmLedger(st_dir, sample="lab", arm="standalone", env=base_env, day_provider=lambda: 1000)
        with self.assertRaisesRegex(Refusal, "invalid_config"):
            st_arm.begin_step(profile=step_schema.TaskProfile(difficulty="easy"), day=1000)
        self.assertFalse((st_dir / FACT_FILE).exists())

        # Legacy pilot-steps-v1.json + non-default profile -> refused BEFORE creating FACT_FILE!
        leg_dir = self.base / "legacy-arm"
        leg_dir.mkdir(mode=0o700)
        full = step_schema.fresh_arm_state("lab", "control", 1000)
        legacy_state = {k: full[k] for k in step_schema.LEGACY_ARM_TOP_KEYS}
        with step_ledger._locked_dir(leg_dir) as fd:
            step_ledger._write_private_json(leg_dir, fd, step_schema.ARM_FILE, legacy_state)
        leg_steps_orig = (leg_dir / step_schema.ARM_FILE).read_bytes()
        leg_trial = ArmLedger(leg_dir, sample="lab", arm="control", env=base_env, day_provider=lambda: 1000)
        leg_fact = FactArmLedger.from_arm(leg_trial)
        with self.assertRaisesRegex(Refusal, "legacy_schema_unsupported"):
            leg_fact.begin_step(
                profile=step_schema.TaskProfile(difficulty="hard"),
                conditions=[FactCondition.literal("a")],
                day=1000,
            )
        self.assertEqual((leg_dir / step_schema.ARM_FILE).read_bytes(), leg_steps_orig)
        self.assertFalse((leg_dir / FACT_FILE).exists())

        # Unsafe symlink pilot-facts-v1.json -> refused BEFORE touching pilot-steps-v1.json!
        decoy = self.base / "decoy.json"
        decoy.write_text("{}", encoding="utf-8")
        (arm.root / FACT_FILE).symlink_to(decoy)
        with self.assertRaises(OSError):
            arm.begin_step(conditions=[FactCondition.literal("ok")], day=1000)
        self.assertEqual((arm.root / step_schema.ARM_FILE).read_bytes(), steps_orig)
        (arm.root / FACT_FILE).unlink()

        # Trial meta last_day > requested day -> refused BEFORE touching arm files!
        c_arm = facts.arm("control")
        c_lease = c_arm.begin_step(auto_finish=False, day=1005)
        c_lease.finish(verification=Verdict.VERIFIED_CORRECT, day=1005)
        with self.assertRaisesRegex(Refusal, "outside_window"):
            arm.begin_step(auto_finish=False, day=1002)
        self.assertEqual((arm.root / step_schema.ARM_FILE).read_bytes(), steps_orig)
        self.assertFalse((arm.root / FACT_FILE).exists())

        # Foreign trial active, standalone fact active, partial finish active -> all refused with 0 writes!
        open_trial = trial_arm.begin_step(auto_finish=False, day=1005)
        self.assertEqual(inspect_reservation(arm).status, ReservationStatus.FOREIGN_TRIAL_ACTIVE)
        with self.assertRaisesRegex(Refusal, "step_already_active"):
            arm.begin_step(day=1005)
        self.assertFalse((arm.root / FACT_FILE).exists())
        open_trial.finish(outcome=StepOutcome.FIRST_PASS, verification=Verdict.VERIFIED_CORRECT, day=1005)

        standalone_same = FactArmLedger(
            arm.root, sample="lab", arm="variant", env=base_env, day_provider=lambda: 1005
        )
        orphan_standalone = standalone_same.begin_step(auto_finish=False, day=1005)
        self.assertEqual(inspect_reservation(arm).status, ReservationStatus.FOREIGN_FACT_ACTIVE)
        steps_before_standalone = (arm.root / step_schema.ARM_FILE).read_bytes()
        with self.assertRaisesRegex(Refusal, "step_already_active"):
            arm.begin_step(day=1005)
        self.assertEqual((arm.root / step_schema.ARM_FILE).read_bytes(), steps_before_standalone)
        orphan_standalone.finish(day=1005)

    # ------------------------------------------------------------------
    # 3. Write-2 failure + Same-lock rollback (new & pre-existing FACT_FILE)
    #    and _advance_trial_day Busy/OSError rollback
    # ------------------------------------------------------------------

    def test_write2_failure_rolls_back_under_same_lock_for_new_and_existing_fact_file(self) -> None:
        _, _, store, facts = self._new_trial("write2-rollback")
        arm = facts.arm("variant")
        trial_arm = store.arm("variant")
        orig_write = step_ledger._write_private_json

        # Case A: FACT_FILE does NOT exist yet; ARM_FILE write fails -> FACT_FILE unlinked under same lock!
        steps_initial = (arm.root / step_schema.ARM_FILE).read_bytes()

        def _fail_arm_write(root: Path, directory: int, name: str, data: dict) -> None:
            if name == step_schema.ARM_FILE:
                # Directory lock MUST still be held right here!
                self.assertFalse(_try_nonblocking_flock(arm.root))
                raise OSError("simulated ENOSPC on ARM_FILE")
            orig_write(root, directory, name, data)

        with patch.object(step_ledger, "_write_private_json", side_effect=_fail_arm_write):
            with self.assertRaisesRegex(OSError, "ENOSPC"):
                arm.begin_step(conditions=[FactCondition.literal("a")], auto_finish=False, day=1000)

        self.assertFalse((arm.root / FACT_FILE).exists())
        self.assertEqual((arm.root / step_schema.ARM_FILE).read_bytes(), steps_initial)
        self.assertEqual(inspect_reservation(arm).status, ReservationStatus.IDLE)

        # Retry succeeds cleanly as step #1 (no orphan, no wasted sequence number)!
        l1 = arm.begin_step(conditions=[FactCondition.literal("a")], auto_finish=False, day=1000)
        self.assertEqual(l1.step_seq, 1)
        self.assertEqual(l1.trial_step_seq, 1)
        l1.finish(verification=Verdict.VERIFIED_CORRECT, day=1000)

        # Case B: FACT_FILE ALREADY exists; ARM_FILE write fails -> exact pre-call FACT_FILE restored!
        steps_after_1 = (arm.root / step_schema.ARM_FILE).read_bytes()
        facts_after_1 = (arm.root / FACT_FILE).read_bytes()

        with patch.object(step_ledger, "_write_private_json", side_effect=_fail_arm_write):
            with self.assertRaisesRegex(OSError, "ENOSPC"):
                arm.begin_step(conditions=[FactCondition.literal("b")], auto_finish=False, day=1000)

        self.assertEqual((arm.root / step_schema.ARM_FILE).read_bytes(), steps_after_1)
        self.assertEqual((arm.root / FACT_FILE).read_bytes(), facts_after_1)
        self.assertEqual(inspect_reservation(arm).status, ReservationStatus.IDLE)

        # Retry succeeds cleanly as step #2!
        l2 = arm.begin_step(conditions=[FactCondition.literal("b")], auto_finish=False, day=1000)
        self.assertEqual(l2.step_seq, 2)
        self.assertEqual(l2.trial_step_seq, 2)
        l2.finish(verification=Verdict.VERIFIED_CORRECT, day=1000)
        self.assertEqual(trial_arm.load()["steps"]["finished"], 2)
        self.assertEqual(arm.load(required=True)["steps"]["finished"], 2)

    def test_advance_trial_day_busy_rolls_back_both_files_under_same_lock(self) -> None:
        trial_root, _, store, facts = self._new_trial("adv-day-busy")
        arm = facts.arm("control")
        trial_arm = store.arm("control")
        steps_before = (arm.root / step_schema.ARM_FILE).read_bytes()
        trial_meta_before = (trial_root / step_schema.TRIAL_FILE).read_bytes()

        # Acquire real OS flock on trial_root strictly right after ARM_FILE is written!
        orig_write = step_ledger._write_private_json
        lock_fd: int | None = None

        def _lock_trial_root_after_arm(root: Path, directory: int, name: str, data: dict) -> None:
            nonlocal lock_fd
            orig_write(root, directory, name, data)
            if name == step_schema.ARM_FILE and lock_fd is None:
                lock_fd = os.open(trial_root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

        try:
            with patch.object(step_ledger, "_write_private_json", side_effect=_lock_trial_root_after_arm):
                with self.assertRaises(Busy):
                    arm.begin_step(conditions=[FactCondition.literal("ok")], auto_finish=False, day=1001)
        finally:
            if lock_fd is not None:
                os.close(lock_fd)

        # BOTH ARM_FILE and FACT_FILE were cleanly rolled back under the still-held arm lock!
        self.assertEqual((arm.root / step_schema.ARM_FILE).read_bytes(), steps_before)
        self.assertFalse((arm.root / FACT_FILE).exists())
        self.assertEqual((trial_root / step_schema.TRIAL_FILE).read_bytes(), trial_meta_before)
        self.assertEqual(inspect_reservation(arm).status, ReservationStatus.IDLE)

        # Retry succeeds cleanly!
        lease = arm.begin_step(conditions=[FactCondition.literal("ok")], auto_finish=False, day=1001)
        self.assertEqual(lease.step_seq, 1)
        self.assertEqual(lease.trial_step_seq, 1)
        lease.finish(verification=Verdict.VERIFIED_CORRECT, day=1001)
        self.assertEqual(store.load_meta()["last_day"], 1001)

    # ------------------------------------------------------------------
    # 4. Persistent Write-2 + Rollback failure / Crash: explicit
    #    IncompleteReservation & deterministic recovery without repeat work
    # ------------------------------------------------------------------

    def test_incomplete_reservation_explicit_resume_and_mismatched_retry_guard(self) -> None:
        _, _, store, facts = self._new_trial("pending-resume")
        arm = facts.arm("variant")
        trial_arm = store.arm("variant")

        # Seed 1 uninstrumented trial step so fact_step_seq (1) != trial_step_seq (2)!
        raw_t = trial_arm.begin_step(auto_finish=False, day=1000)
        raw_t.finish(outcome=StepOutcome.FIRST_PASS, verification=Verdict.VERIFIED_CORRECT, day=1000)

        # Pre-create pilot-facts-v1.json via FactArmLedger.init (so rollback uses _write_private_json).
        FactArmLedger.init(
            arm.root,
            sample="lab",
            arm="variant",
            env=self._arm_env(arm.root),
            day=1000,
            trial_arm=trial_arm,
        )

        # Fault: Write 1 (FACT_FILE) succeeds; Write 2 (ARM_FILE) AND Rollback (FACT_FILE) BOTH fail!
        orig_write = step_ledger._write_private_json
        calls = [0]

        def _succeed_first_then_fail_all(root: Path, directory: int, name: str, data: dict) -> None:
            calls[0] += 1
            if calls[0] == 1:
                self.assertEqual(name, FACT_FILE)
                orig_write(root, directory, name, data)
                return
            raise OSError(f"persistent EIO on write #{calls[0]} ({name})")

        conds = [FactCondition.literal("alpha"), FactCondition.literal("beta")]
        prof = step_schema.TaskProfile(difficulty="hard", work_units=7, input_scope_bytes=2048, task_kind="recover")

        with patch.object(step_ledger, "_write_private_json", side_effect=_succeed_first_then_fail_all):
            with self.assertRaises(IncompleteReservation) as ctx:
                arm.begin_step(conditions=conds, profile=prof, auto_finish=False, day=1000)

        exc = ctx.exception
        self.assertIsInstance(exc, Refusal)
        self.assertEqual(str(exc), "incomplete_reservation")
        self.assertEqual(exc.fact_step_seq, 1)
        self.assertEqual(exc.trial_step_seq, 2)
        self.assertEqual(exc.declared_conditions, 2)
        self.assertEqual(exc.day, 1000)
        self.assertIsInstance(exc.__cause__, OSError)
        self.assertIsInstance(exc.rollback_error, OSError)
        # Inner StepLease MUST NEVER be leaked on the exception!
        for attr_val in vars(exc).values():
            self.assertNotIsInstance(attr_val, StepLease)

        # Explicit disk state inspection: PENDING_TRIAL_COMMIT, trial is IDLE (in_flight=0).
        snap = inspect_reservation(arm)
        self.assertEqual(snap.status, ReservationStatus.PENDING_TRIAL_COMMIT)
        self.assertEqual(snap.fact_step_seq, 1)
        self.assertEqual(snap.expected_trial_step_seq, 2)
        self.assertEqual(snap.declared_conditions, 2)
        self.assertEqual(trial_arm.load()["steps"]["in_flight"], 0)
        self.assertEqual(trial_arm.load()["steps"]["started"], 1)

        # Mismatched condition count or backward day or invalid profile MUST fail closed with ZERO writes!
        facts_snap = (arm.root / FACT_FILE).read_bytes()
        steps_snap = (arm.root / step_schema.ARM_FILE).read_bytes()
        with self.assertRaisesRegex(Refusal, "inconsistent_begin_retry"):
            arm.begin_step(conditions=[FactCondition.literal("only_one")], profile=prof, day=1000)
        with self.assertRaisesRegex(Refusal, "outside_window"):
            arm.begin_step(conditions=conds, profile=prof, day=999)
        with self.assertRaisesRegex(Refusal, "outside_window"):
            arm.begin_step(conditions=conds, profile=prof, day=1030)
        with self.assertRaisesRegex(Refusal, "invalid_config"):
            arm.begin_step(conditions=conds, profile="bad", day=1000)  # type: ignore[arg-type]
        self.assertEqual((arm.root / FACT_FILE).read_bytes(), facts_snap)
        self.assertEqual((arm.root / step_schema.ARM_FILE).read_bytes(), steps_snap)

        # Retry with matching condition count (even across day rollover 1000 -> 1001):
        # writes ONLY ARM_FILE (ZERO rewrite of FACT_FILE, ZERO duplicate fact step!).
        resume_writes: list[str] = []

        def _record_writes(root: Path, directory: int, name: str, data: dict) -> None:
            if root == arm.root:
                resume_writes.append(name)
            orig_write(root, directory, name, data)

        with patch.object(step_ledger, "_write_private_json", side_effect=_record_writes):
            lease = arm.begin_step(conditions=conds, profile=prof, auto_finish=False, day=1001)

        self.assertEqual(resume_writes, [step_schema.ARM_FILE])
        self.assertEqual(lease.step_seq, 1)
        self.assertEqual(lease.trial_step_seq, 2)
        self.assertEqual(inspect_reservation(arm).status, ReservationStatus.PAIRED_ACTIVE)

        # Complete full lifecycle and verify exact counts & profile!
        lease.observe_source("alpha beta")
        lease.observe_broxy_first("alpha beta")
        lease.observe_client_visible("alpha beta")
        lease.observe_final_answer("alpha beta")
        f_done = lease.finish(verification=Verdict.VERIFIED_CORRECT, day=1001)
        t_done = trial_arm.load()
        validate_fact_state(f_done, "lab", "variant")
        step_schema.validate_arm_state(t_done, "lab", "variant")
        self.assertEqual(f_done["steps"]["started"], 1)
        self.assertEqual(f_done["steps"]["finished"], 1)
        self.assertEqual(t_done["steps"]["started"], 2)
        self.assertEqual(t_done["steps"]["finished"], 2)
        self.assertEqual(t_done["strata"]["hard"]["finished"], 1)

    def test_concurrent_double_recovery_from_pending_allows_strictly_one_winner(self) -> None:
        _, _, store, facts = self._new_trial("race-recovery")
        arm = facts.arm("control")
        trial_arm = store.arm("control")

        # Simulate hard crash right after Write 1 (FACT_FILE written, ARM_FILE untouched).
        pending_fact = fresh_fact_state("lab", "control", 1000)
        apply_fact_begin(pending_fact, 1000, owner="controller", trial_step_seq=1, declared_conditions=1)
        with step_ledger._locked_dir(arm.root) as fd:
            step_ledger._write_private_json(arm.root, fd, FACT_FILE, pending_fact)
        self.assertEqual(inspect_reservation(arm).status, ReservationStatus.PENDING_TRIAL_COMMIT)

        barrier = threading.Barrier(6)
        winners: list[FactStepLease] = []
        errors: list[BaseException] = []
        guard = threading.Lock()

        def _recover() -> None:
            barrier.wait()
            try:
                l = arm.begin_step(conditions=[FactCondition.literal("ok")], auto_finish=False, day=1000)
                with guard:
                    winners.append(l)
            except BaseException as exc:
                with guard:
                    errors.append(exc)

        threads = [threading.Thread(target=_recover) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5.0)
            self.assertFalse(t.is_alive())

        self.assertEqual(len(winners), 1)
        self.assertEqual(len(errors), 5)
        for err in errors:
            self.assertTrue(
                isinstance(err, Busy) or (isinstance(err, Refusal) and str(err) == "step_already_active")
            )
        self.assertEqual(trial_arm.load()["steps"]["started"], 1)
        self.assertEqual(arm.load(required=True)["steps"]["started"], 1)
        winners[0].finish(verification=Verdict.VERIFIED_CORRECT, day=1000)

    def test_abort_pending_reservation_inverts_cleanly_and_protects_all_non_pending_states(self) -> None:
        live_flags: dict[str, str] = {}
        _, base_env, store, facts = self._new_trial("abort-pending", dyn_flags=live_flags)
        arm = facts.arm("control")
        trial_arm = store.arm("control")

        # Idempotent False on IDLE.
        self.assertFalse(abort_pending_reservation(arm))

        # Seed 1 finished step, then create PENDING_TRIAL_COMMIT for step #2.
        l1 = arm.begin_step(conditions=[FactCondition.literal("a")], auto_finish=False, day=1000)
        l1.finish(verification=Verdict.VERIFIED_CORRECT, day=1000)

        f_state = arm.load(required=True)
        assert f_state is not None
        apply_fact_begin(f_state, 1002, owner="controller", trial_step_seq=2, declared_conditions=3)
        with step_ledger._locked_dir(arm.root) as fd:
            step_ledger._write_private_json(arm.root, fd, FACT_FILE, f_state)
        self.assertEqual(inspect_reservation(arm).status, ReservationStatus.PENDING_TRIAL_COMMIT)

        # Works even with flags OFF (cleanup records zero measurements) and is idempotent.
        live_flags["BROXY_FEEDBACK"] = "0"
        self.assertTrue(abort_pending_reservation(arm))
        self.assertEqual(inspect_reservation(arm).status, ReservationStatus.IDLE)
        self.assertFalse(abort_pending_reservation(arm))
        reverted = arm.load(required=True)
        assert reverted is not None
        validate_fact_state(reverted, "lab", "control")
        self.assertEqual(reverted["steps"]["started"], 1)
        self.assertEqual(reverted["steps"]["finished"], 1)
        self.assertEqual(reverted["steps"]["in_flight"], 0)

        # Turn flags back ON: can now start step #2 with DIFFERENT condition count (1 instead of 3)!
        live_flags["BROXY_FEEDBACK"] = "1"
        l2 = arm.begin_step(conditions=[FactCondition.literal("new")], auto_finish=False, day=1002)
        self.assertEqual(l2.step_seq, 2)
        self.assertEqual(l2.trial_step_seq, 2)

        # Refuses on PAIRED_ACTIVE!
        with self.assertRaisesRegex(Refusal, "step_already_active"):
            abort_pending_reservation(arm)

        # Simulate partial finish (trial finished step 2, fact still in_flight with trial_step_seq=2):
        # status MUST be FOREIGN_FACT_ACTIVE (NOT PENDING_TRIAL_COMMIT) and abort/begin MUST refuse!
        orig_trial_finish = step_ledger.StepLease.finish
        lock_fd: int | None = None

        def _finish_trial_then_lock(tl, *args, **kwargs):
            nonlocal lock_fd
            res = orig_trial_finish(tl, *args, **kwargs)
            lock_fd = os.open(arm.root, os.O_RDONLY)
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return res

        try:
            with patch.object(step_ledger.StepLease, "finish", new=_finish_trial_then_lock):
                with self.assertRaises(Busy):
                    l2.finish(verification=Verdict.VERIFIED_CORRECT, day=1002)
        finally:
            if lock_fd is not None:
                os.close(lock_fd)

        self.assertEqual(inspect_reservation(arm).status, ReservationStatus.FOREIGN_FACT_ACTIVE)
        with self.assertRaisesRegex(Refusal, "step_already_active"):
            abort_pending_reservation(arm)
        with self.assertRaisesRegex(Refusal, "step_already_active"):
            arm.begin_step(conditions=[FactCondition.literal("new")], day=1002)
        l2.finish(verification=Verdict.VERIFIED_CORRECT, day=1002)

        # Refuses on standalone active fact step too!
        st_dir = self.base / "standalone-abort"
        st_dir.mkdir(mode=0o700)
        st_arm = FactArmLedger(st_dir, sample="lab", arm="standalone", env=base_env, day_provider=lambda: 1000)
        self.assertFalse(abort_pending_reservation(st_arm))
        st_lease = st_arm.begin_step(auto_finish=False, day=1000)
        self.assertEqual(inspect_reservation(st_arm).status, ReservationStatus.STANDALONE_ACTIVE)
        with self.assertRaisesRegex(Refusal, "step_already_active"):
            abort_pending_reservation(st_arm)
        st_lease.finish(day=1000)

    def test_external_trial_step_during_pending_invalidates_pending_and_prevents_mispair(self) -> None:
        _, _, store, facts = self._new_trial("ext-interleave")
        arm = facts.arm("variant")
        trial_arm = store.arm("variant")

        pending_fact = fresh_fact_state("lab", "variant", 1000)
        apply_fact_begin(pending_fact, 1000, owner="controller", trial_step_seq=1, declared_conditions=1)
        with step_ledger._locked_dir(arm.root) as fd:
            step_ledger._write_private_json(arm.root, fd, FACT_FILE, pending_fact)
        self.assertEqual(inspect_reservation(arm).status, ReservationStatus.PENDING_TRIAL_COMMIT)

        # External actor runs trial step #1 directly without FactArmLedger!
        ext_lease = trial_arm.begin_step(auto_finish=False, day=1000)
        self.assertEqual(inspect_reservation(arm).status, ReservationStatus.PAIRED_ACTIVE)
        with self.assertRaisesRegex(Refusal, "step_already_active"):
            arm.begin_step(conditions=[FactCondition.literal("a")], day=1000)
        ext_lease.finish(outcome=StepOutcome.FIRST_PASS, verification=Verdict.VERIFIED_CORRECT, day=1000)

        # Now trial.steps.started == 1 == fact.active_step.trial_step_seq (NOT +1)!
        # Pending reservation is invalidated -> FOREIGN_FACT_ACTIVE -> NEVER mis-pairs onto trial step #2!
        self.assertEqual(inspect_reservation(arm).status, ReservationStatus.FOREIGN_FACT_ACTIVE)
        steps_before = (arm.root / step_schema.ARM_FILE).read_bytes()
        with self.assertRaisesRegex(Refusal, "step_already_active"):
            arm.begin_step(conditions=[FactCondition.literal("a")], day=1000)
        self.assertEqual((arm.root / step_schema.ARM_FILE).read_bytes(), steps_before)

    # ------------------------------------------------------------------
    # 5. Ambiguous post-replace fsync failures: reverse rollback & alignment
    # ------------------------------------------------------------------

    def test_post_replace_fsync_failures_never_desync_ledgers_and_are_explicit(self) -> None:
        # Subcase A: Write 2 (ARM_FILE) replaces file, THEN raises OSError (simulated fsync fail),
        # AND reverse rollback succeeds -> BOTH ledgers restored cleanly to IDLE!
        _, base_env, store, facts = self._new_trial("post-replace-ok-rb")
        arm = facts.arm("variant")
        steps_orig = (arm.root / step_schema.ARM_FILE).read_bytes()
        orig_write = step_ledger._write_private_json
        arm_writes = [0]

        def _replace_arm_then_fail_once(root: Path, directory: int, name: str, data: dict) -> None:
            orig_write(root, directory, name, data)
            if name == step_schema.ARM_FILE:
                arm_writes[0] += 1
                if arm_writes[0] == 1:
                    raise OSError("simulated post-replace dir fsync failure")

        with patch.object(step_ledger, "_write_private_json", side_effect=_replace_arm_then_fail_once):
            with self.assertRaisesRegex(OSError, "fsync failure"):
                arm.begin_step(conditions=[FactCondition.literal("x")], auto_finish=False, day=1000)

        self.assertEqual((arm.root / step_schema.ARM_FILE).read_bytes(), steps_orig)
        self.assertFalse((arm.root / FACT_FILE).exists())
        self.assertEqual(inspect_reservation(arm).status, ReservationStatus.IDLE)

        # Subcase B: Write 2 (ARM_FILE) replaces file, raises OSError, AND ARM_FILE rollback FAILS:
        # FACT_FILE MUST NOT be rolled back! Both remain aligned PAIRED_ACTIVE and raise AmbiguousReservation!
        _, _, store2, facts2 = self._new_trial("post-replace-fail-rb")
        arm2 = facts2.arm("variant")
        trial2 = store2.arm("variant")
        writes2 = [0]

        def _replace_arm_then_fail_and_block_rb(root: Path, directory: int, name: str, data: dict) -> None:
            writes2[0] += 1
            if writes2[0] == 1:
                orig_write(root, directory, name, data)
                return
            if writes2[0] == 2:
                self.assertEqual(name, step_schema.ARM_FILE)
                orig_write(root, directory, name, data)
                raise OSError("post-replace fsync failed")
            raise OSError("rollback write also failed")

        with patch.object(step_ledger, "_write_private_json", side_effect=_replace_arm_then_fail_and_block_rb):
            with self.assertRaises(AmbiguousReservation) as ctx_amb:
                arm2.begin_step(conditions=[FactCondition.literal("x")], auto_finish=False, day=1000)

        self.assertEqual(str(ctx_amb.exception), "ambiguous_reservation")
        self.assertEqual(ctx_amb.exception.fact_step_seq, 1)
        self.assertEqual(ctx_amb.exception.trial_step_seq, 1)
        self.assertIsInstance(ctx_amb.exception.__cause__, OSError)
        self.assertIsInstance(ctx_amb.exception.rollback_error, OSError)
        # Critical alignment invariant: BOTH ledgers are PAIRED_ACTIVE (NEVER desynced into orphan S1)!
        self.assertEqual(inspect_reservation(arm2).status, ReservationStatus.PAIRED_ACTIVE)
        self.assertEqual(trial2.load()["steps"]["in_flight"], 1)
        self.assertEqual(arm2.load(required=True)["steps"]["in_flight"], 1)
        # Subsequent begin_step refuses step_already_active (no double start)!
        with self.assertRaisesRegex(Refusal, "step_already_active"):
            arm2.begin_step(conditions=[FactCondition.literal("x")], day=1000)

        # Subcase C: Write 1 (FACT_FILE) replaces file then raises OSError + rollback fails -> IncompleteReservation.
        _, _, store3, facts3 = self._new_trial("post-replace-w1")
        arm3 = facts3.arm("control")
        FactArmLedger.init(
            arm3.root, sample="lab", arm="control", env=self._arm_env(arm3.root), day=1000, trial_arm=store3.arm("control")
        )
        w3 = [0]

        def _replace_fact_then_fail_all(root: Path, directory: int, name: str, data: dict) -> None:
            w3[0] += 1
            if w3[0] == 1:
                orig_write(root, directory, name, data)
                raise OSError("w1 post-replace fsync fail")
            raise OSError("w1 rollback fail")

        with patch.object(step_ledger, "_write_private_json", side_effect=_replace_fact_then_fail_all):
            with self.assertRaises(IncompleteReservation):
                arm3.begin_step(conditions=[FactCondition.literal("ok")], auto_finish=False, day=1000)
        self.assertEqual(inspect_reservation(arm3).status, ReservationStatus.PENDING_TRIAL_COMMIT)
        resumed = arm3.begin_step(conditions=[FactCondition.literal("ok")], auto_finish=False, day=1000)
        resumed.finish(verification=Verdict.VERIFIED_CORRECT, day=1000)

        # Subcase D: Newly created FACT_FILE unlinked on rollback, then dir fsync fails -> AmbiguousReservation
        # (never falsely claims IncompleteReservation when FACT_FILE is already unlinked!).
        _, _, _, facts4 = self._new_trial("unlink-fsync-fail")
        arm4 = facts4.arm("control")
        orig_fsync = os.fsync
        fail_fsync = [False]

        def _fail_arm_and_dir_fsync(root: Path, directory: int, name: str, data: dict) -> None:
            if name == step_schema.ARM_FILE:
                fail_fsync[0] = True
                raise OSError("arm write fail")
            orig_write(root, directory, name, data)

        def _fail_dir_fsync(fd: int) -> None:
            if fail_fsync[0]:
                raise OSError("dir fsync fail after unlink")
            orig_fsync(fd)

        with (
            patch.object(step_ledger, "_write_private_json", side_effect=_fail_arm_and_dir_fsync),
            patch.object(fr.os, "fsync", side_effect=_fail_dir_fsync),
        ):
            with self.assertRaises(AmbiguousReservation):
                arm4.begin_step(conditions=[FactCondition.literal("ok")], auto_finish=False, day=1000)
        self.assertFalse((arm4.root / FACT_FILE).exists())
        self.assertEqual(inspect_reservation(arm4).status, ReservationStatus.IDLE)

        # Subcase E: Standalone post-replace fsync failure + rollback failure -> AmbiguousReservation!
        st_dir = self.base / "standalone-ambig"
        st_dir.mkdir(mode=0o700)
        st_arm = FactArmLedger.init(st_dir, sample="lab", arm="standalone", env=base_env, day=1000, day_provider=lambda: 1000)
        ws = [0]

        def _standalone_fail(root: Path, directory: int, name: str, data: dict) -> None:
            ws[0] += 1
            if ws[0] == 1:
                orig_write(root, directory, name, data)
                raise OSError("standalone post-replace fail")
            raise OSError("standalone rollback fail")

        with patch.object(step_ledger, "_write_private_json", side_effect=_standalone_fail):
            with self.assertRaises(AmbiguousReservation) as ctx_s:
                st_arm.begin_step(conditions=[FactCondition.literal("ok")], auto_finish=False, day=1000)
        self.assertIsNone(ctx_s.exception.trial_step_seq)
        self.assertEqual(ctx_s.exception.fact_step_seq, 1)

    # ------------------------------------------------------------------
    # 6. Consent model & BaseException cancellation across EVERY cutpoint
    # ------------------------------------------------------------------

    def test_consent_revocation_at_every_begin_step_cutpoint_and_cancellation_honesty(self) -> None:
        # Cutpoint 1: inside day_provider -> 0 files touched.
        live1: dict[str, str] = {}
        _, _, store1, _ = self._new_trial("consent-day-cb", dyn_flags=live1)
        t1 = store1.arm("variant")

        def _day_flips_off() -> int:
            live1["BROXY_EFFICIENCY"] = "0"
            return 1000

        f1 = FactArmLedger.from_arm(t1, day_provider=_day_flips_off)
        steps1 = (f1.root / step_schema.ARM_FILE).read_bytes()
        with self.assertRaisesRegex(Refusal, "flags_off"):
            f1.begin_step(conditions=[FactCondition.literal("a")])
        self.assertEqual((f1.root / step_schema.ARM_FILE).read_bytes(), steps1)
        self.assertFalse((f1.root / FACT_FILE).exists())

        # Cutpoint 2: inside _read_private_json under _locked_dir -> 0 files touched!
        live2: dict[str, str] = {}
        _, _, _, facts2 = self._new_trial("consent-under-lock-read", dyn_flags=live2)
        arm2 = facts2.arm("variant")
        steps2 = (arm2.root / step_schema.ARM_FILE).read_bytes()
        orig_read = step_ledger._read_private_json

        def _flip_on_read(path: Path):
            data = orig_read(path)
            if path == arm2.root / step_schema.ARM_FILE:
                live2["BROXY_FEEDBACK"] = "0"
            return data

        with patch.object(step_ledger, "_read_private_json", side_effect=_flip_on_read):
            with self.assertRaisesRegex(Refusal, "flags_off"):
                arm2.begin_step(conditions=[FactCondition.literal("a")], day=1000)
        self.assertEqual((arm2.root / step_schema.ARM_FILE).read_bytes(), steps2)
        self.assertFalse((arm2.root / FACT_FILE).exists())

        # Cutpoint 3a: after Write 1 (brand-new FACT_FILE), before Write 2 -> ARM_FILE NOT written,
        # brand-new FACT_FILE unlinked, ZERO post-opt-out _write_private_json calls!
        live3: dict[str, str] = {}
        _, _, _, facts3 = self._new_trial("consent-between-writes-new", dyn_flags=live3)
        arm3 = facts3.arm("variant")
        steps3 = (arm3.root / step_schema.ARM_FILE).read_bytes()
        orig_write = step_ledger._write_private_json
        writes_after_off: list[str] = []

        def _flip_after_w1(root: Path, directory: int, name: str, data: dict) -> None:
            if live3["BROXY_EFFICIENCY"] == "0":
                writes_after_off.append(name)
            orig_write(root, directory, name, data)
            if name == FACT_FILE:
                live3["BROXY_EFFICIENCY"] = "0"

        with patch.object(step_ledger, "_write_private_json", side_effect=_flip_after_w1):
            with self.assertRaisesRegex(Refusal, "flags_off"):
                arm3.begin_step(conditions=[FactCondition.literal("a")], day=1000)
        self.assertEqual(writes_after_off, [])
        self.assertEqual((arm3.root / step_schema.ARM_FILE).read_bytes(), steps3)
        self.assertFalse((arm3.root / FACT_FILE).exists())

        # Cutpoint 3b: after Write 1 (pre-existing FACT_FILE), before Write 2 -> ZERO post-opt-out
        # _write_private_json calls, ARM_FILE untouched, FACT_FILE explicitly recoverable once re-enabled!
        live4: dict[str, str] = {}
        _, _, store4, facts4 = self._new_trial("consent-between-writes-existing", dyn_flags=live4)
        arm4 = facts4.arm("control")
        FactArmLedger.init(
            arm4.root, sample="lab", arm="control", env=self._arm_env(arm4.root), day=1000, trial_arm=store4.arm("control")
        )
        steps4 = (arm4.root / step_schema.ARM_FILE).read_bytes()
        writes_after_off4: list[str] = []

        def _flip_after_w1_existing(root: Path, directory: int, name: str, data: dict) -> None:
            if live4["BROXY_FEEDBACK"] == "0":
                writes_after_off4.append(name)
            orig_write(root, directory, name, data)
            if name == FACT_FILE:
                live4["BROXY_FEEDBACK"] = "0"

        with patch.object(step_ledger, "_write_private_json", side_effect=_flip_after_w1_existing):
            with self.assertRaisesRegex(Refusal, "flags_off"):
                arm4.begin_step(conditions=[FactCondition.literal("a")], day=1000)
        self.assertEqual(writes_after_off4, [])
        self.assertEqual((arm4.root / step_schema.ARM_FILE).read_bytes(), steps4)
        self.assertEqual(inspect_reservation(arm4).status, ReservationStatus.PENDING_TRIAL_COMMIT)
        # Re-enabling consent cleanly completes Write 2 without double-starting!
        live4["BROXY_FEEDBACK"] = "1"
        l4 = arm4.begin_step(conditions=[FactCondition.literal("a")], auto_finish=False, day=1000)
        self.assertEqual(l4.step_seq, 1)
        self.assertEqual(l4.trial_step_seq, 1)
        l4.finish(verification=Verdict.VERIFIED_CORRECT, day=1000)

        # Cutpoint 4: after Write 2, before _advance_trial_day -> TRIAL_FILE NOT modified!
        live5: dict[str, str] = {}
        troot5, _, _, facts5 = self._new_trial("consent-before-adv-day", dyn_flags=live5)
        arm5 = facts5.arm("variant")
        trial_meta_before = (troot5 / step_schema.TRIAL_FILE).read_bytes()

        def _flip_after_w2(root: Path, directory: int, name: str, data: dict) -> None:
            orig_write(root, directory, name, data)
            if name == step_schema.ARM_FILE:
                live5["BROXY_FEEDBACK"] = "0"

        with patch.object(step_ledger, "_write_private_json", side_effect=_flip_after_w2):
            with self.assertRaisesRegex(Refusal, "flags_off"):
                arm5.begin_step(conditions=[FactCondition.literal("a")], day=1003)
        self.assertEqual((troot5 / step_schema.TRIAL_FILE).read_bytes(), trial_meta_before)

        # Cutpoint 5: BaseException cancellation on Write 2 rolls back FACT_FILE and ALWAYS re-raises!
        _, _, _, facts6 = self._new_trial("cancel-write2")
        arm6 = facts6.arm("variant")
        steps6 = (arm6.root / step_schema.ARM_FILE).read_bytes()

        def _cancel_on_arm(root: Path, directory: int, name: str, data: dict) -> None:
            if name == step_schema.ARM_FILE:
                raise _TestCancel("interrupt during ARM_FILE write")
            orig_write(root, directory, name, data)

        with patch.object(step_ledger, "_write_private_json", side_effect=_cancel_on_arm):
            with self.assertRaises(_TestCancel):
                arm6.begin_step(conditions=[FactCondition.literal("a")], day=1000)
        self.assertEqual((arm6.root / step_schema.ARM_FILE).read_bytes(), steps6)
        self.assertFalse((arm6.root / FACT_FILE).exists())
        self.assertEqual(inspect_reservation(arm6).status, ReservationStatus.IDLE)

        # Cutpoint 6: observer_factory returns None cleanly on flags_off and propagates Busy!
        live7: dict[str, str] = {}
        _, _, _, facts7 = self._new_trial("factory-consent-busy", dyn_flags=live7)
        arm7 = facts7.arm("control")
        factory = arm7.observer_factory(conditions_factory=lambda: [FactCondition.literal("a")])
        live7["BROXY_EFFICIENCY"] = "0"
        self.assertIsNone(factory.try_begin_step())
        live7["BROXY_EFFICIENCY"] = "1"
        fd = os.open(arm7.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(Busy):
                factory.try_begin_step()
        finally:
            os.close(fd)
        self.assertFalse((arm7.root / FACT_FILE).exists())

    # ------------------------------------------------------------------
    # 7. Randomized stateful property oracle for slot + consent + recovery
    # ------------------------------------------------------------------

    def test_stateful_property_oracle_invariants_across_faults_and_interleavings(self) -> None:
        rng = random.Random(20261226)
        orig_write = step_ledger._write_private_json

        for trial_idx in range(6):
            live_flags: dict[str, str] = {}
            day_box = [1000]
            _, base_env, store, facts = self._new_trial(
                f"oracle-{trial_idx}", day=1000, dyn_flags=live_flags, day_box=day_box
            )
            arm = facts.arm("variant")
            trial_arm = store.arm("variant")
            standalone_arm = FactArmLedger(
                arm.root, sample="lab", arm="variant", env_provider=lambda: live_flags, day_provider=lambda: day_box[0]
            )

            # Shadow model state.
            active_fact_lease: FactStepLease | None = None
            active_ext_trial_lease: StepLease | None = None
            active_standalone_lease: FactStepLease | None = None
            pending_decl: int | None = None

            for op_idx in range(45):
                # Advance day occasionally within the 30-day window.
                if rng.random() < 0.08 and day_box[0] < 1028:
                    day_box[0] += 1

                # Randomly toggle consent ON/OFF (biased toward ON so real transitions happen).
                consent_on = rng.random() < 0.85
                live_flags["BROXY_FEEDBACK"] = "1" if consent_on else "0"
                live_flags["BROXY_EFFICIENCY"] = "1"

                op = rng.choice((
                    "begin_ok",
                    "begin_w2_fail_rb_ok",
                    "begin_w2_fail_rb_fail",
                    "begin_busy",
                    "begin_mismatch_retry",
                    "abort_pending",
                    "ext_trial_begin",
                    "standalone_begin",
                    "finish_active",
                ))
                n_conds = rng.randint(0, 3)
                conds = [FactCondition.literal(f"k{i}") for i in range(n_conds)]
                prof = (
                    step_schema.TaskProfile(
                        difficulty=rng.choice(("easy", "standard", "hard")),
                        work_units=rng.randint(1, 5),
                        input_scope_bytes=rng.randint(64, 1024),
                        task_kind=rng.choice(("inspect", "diagnose", "recover")),
                    )
                    if rng.random() < 0.5
                    else None
                )

                slot_busy = (
                    active_fact_lease is not None
                    or active_ext_trial_lease is not None
                    or active_standalone_lease is not None
                )

                if op == "begin_ok":
                    use_conds = (
                        [FactCondition.literal(f"r{i}") for i in range(pending_decl)]
                        if pending_decl is not None
                        else conds
                    )
                    if not consent_on:
                        with self.assertRaisesRegex(Refusal, "flags_off"):
                            arm.begin_step(conditions=use_conds, profile=prof, auto_finish=False)
                    elif slot_busy:
                        with self.assertRaisesRegex(Refusal, "step_already_active"):
                            arm.begin_step(conditions=use_conds, profile=prof, auto_finish=False)
                    else:
                        active_fact_lease = arm.begin_step(conditions=use_conds, profile=prof, auto_finish=False)
                        pending_decl = None

                elif op == "begin_mismatch_retry" and pending_decl is not None:
                    wrong_n = (pending_decl + 1) % 4
                    wrong_conds = [FactCondition.literal(f"w{i}") for i in range(wrong_n)]
                    expected = "flags_off" if not consent_on else "inconsistent_begin_retry"
                    with self.assertRaisesRegex(Refusal, expected):
                        arm.begin_step(conditions=wrong_conds, profile=prof, auto_finish=False)

                elif op == "begin_w2_fail_rb_ok":
                    use_conds = (
                        [FactCondition.literal(f"r{i}") for i in range(pending_decl)]
                        if pending_decl is not None
                        else conds
                    )

                    def _fail_arm_once(root: Path, directory: int, name: str, data: dict) -> None:
                        if name == step_schema.ARM_FILE:
                            raise OSError("w2 fail")
                        orig_write(root, directory, name, data)

                    with patch.object(step_ledger, "_write_private_json", side_effect=_fail_arm_once):
                        if not consent_on:
                            with self.assertRaisesRegex(Refusal, "flags_off"):
                                arm.begin_step(conditions=use_conds, profile=prof, auto_finish=False)
                        elif slot_busy:
                            with self.assertRaisesRegex(Refusal, "step_already_active"):
                                arm.begin_step(conditions=use_conds, profile=prof, auto_finish=False)
                        elif pending_decl is not None:
                            with self.assertRaises(IncompleteReservation):
                                arm.begin_step(conditions=use_conds, profile=prof, auto_finish=False)
                        else:
                            with self.assertRaises(OSError):
                                arm.begin_step(conditions=use_conds, profile=prof, auto_finish=False)

                elif op == "begin_w2_fail_rb_fail":
                    if consent_on and not slot_busy and pending_decl is None:
                        w_cnt = [0]

                        def _w1_ok_rest_fail(root: Path, directory: int, name: str, data: dict) -> None:
                            w_cnt[0] += 1
                            if w_cnt[0] == 1:
                                orig_write(root, directory, name, data)
                                return
                            raise OSError("persistent write fail")

                        def _fail_unlink(self_path: Path, missing_ok: bool = False) -> None:
                            if self_path.name == FACT_FILE:
                                raise OSError("persistent unlink fail")
                            return orig_unlink(self_path, missing_ok=missing_ok)

                        orig_unlink = Path.unlink
                        with (
                            patch.object(step_ledger, "_write_private_json", side_effect=_w1_ok_rest_fail),
                            patch.object(Path, "unlink", new=_fail_unlink),
                        ):
                            with self.assertRaises(IncompleteReservation):
                                arm.begin_step(conditions=conds, profile=prof, auto_finish=False)
                        pending_decl = n_conds

                elif op == "begin_busy":
                    fd = os.open(arm.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        if not consent_on:
                            with self.assertRaisesRegex(Refusal, "flags_off"):
                                arm.begin_step(conditions=conds, auto_finish=False)
                        else:
                            with self.assertRaises(Busy):
                                arm.begin_step(conditions=conds, auto_finish=False)
                    finally:
                        os.close(fd)

                elif op == "abort_pending":
                    if slot_busy:
                        with self.assertRaisesRegex(Refusal, "step_already_active"):
                            abort_pending_reservation(arm)
                    elif pending_decl is not None:
                        self.assertTrue(abort_pending_reservation(arm))
                        pending_decl = None
                    else:
                        self.assertFalse(abort_pending_reservation(arm))

                elif op == "ext_trial_begin":
                    if consent_on and not slot_busy and pending_decl is None:
                        active_ext_trial_lease = trial_arm.begin_step(auto_finish=False)

                elif op == "standalone_begin":
                    if consent_on and not slot_busy and pending_decl is None:
                        active_standalone_lease = standalone_arm.begin_step(auto_finish=False)

                elif op == "finish_active":
                    live_flags["BROXY_FEEDBACK"] = "1"
                    if active_fact_lease is not None:
                        active_fact_lease.finish(verification=Verdict.VERIFIED_CORRECT)
                        active_fact_lease = None
                    elif active_ext_trial_lease is not None:
                        active_ext_trial_lease.finish(
                            outcome=StepOutcome.FIRST_PASS, verification=Verdict.VERIFIED_CORRECT
                        )
                        active_ext_trial_lease = None
                    elif active_standalone_lease is not None:
                        active_standalone_lease.finish()
                        active_standalone_lease = None

                # Assert universal invariants after EVERY single transition!
                t_state = trial_arm.load()
                step_schema.validate_arm_state(t_state, "lab", "variant")
                f_state = arm.load(required=False)
                if f_state is not None:
                    validate_fact_state(f_state, "lab", "variant")
                snap = inspect_reservation(arm)
                self.assertEqual(snap, classify_reservation(t_state, f_state))

                if active_fact_lease is not None:
                    self.assertEqual(snap.status, ReservationStatus.PAIRED_ACTIVE)
                elif active_ext_trial_lease is not None:
                    self.assertEqual(snap.status, ReservationStatus.FOREIGN_TRIAL_ACTIVE)
                elif active_standalone_lease is not None:
                    self.assertEqual(snap.status, ReservationStatus.FOREIGN_FACT_ACTIVE)
                elif pending_decl is not None:
                    self.assertEqual(snap.status, ReservationStatus.PENDING_TRIAL_COMMIT)
                    self.assertEqual(snap.declared_conditions, pending_decl)
                    self.assertEqual(t_state["steps"]["in_flight"], 0)
                else:
                    self.assertEqual(snap.status, ReservationStatus.IDLE)
                    self.assertEqual(t_state["steps"]["in_flight"], 0)
                    if f_state is not None:
                        self.assertEqual(f_state["steps"]["in_flight"], 0)

    # ------------------------------------------------------------------
    # 8. Public API & package import compatibility
    # ------------------------------------------------------------------

    def test_public_api_unchanged_and_package_import_works(self) -> None:
        sig = inspect.signature(FactArmLedger.begin_step)
        self.assertEqual(
            list(sig.parameters.keys()),
            ["self", "conditions", "profile", "auto_finish", "day", "env"],
        )
        self.assertFalse(hasattr(FactArmLedger, "observe_step"))
        self.assertFalse(hasattr(FactStepLease, "trial_lease"))

        from efficiency_pilot import fact_ledger as pkg_led
        from efficiency_pilot import fact_reservation as pkg_res

        self.assertEqual(pkg_res.ReservationStatus.IDLE.value, "idle")
        self.assertTrue(hasattr(pkg_led, "FactArmLedger"))
        self.assertTrue(hasattr(pkg_res, "IncompleteReservation"))
        self.assertTrue(hasattr(pkg_res, "AmbiguousReservation"))


if __name__ == "__main__":
    unittest.main()
