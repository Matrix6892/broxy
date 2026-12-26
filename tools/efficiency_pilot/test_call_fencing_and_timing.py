"""Empirical proofs for per-call monotonic fencing and causal occupancy timing.

Closes both Astra findings on dd8aed1 across disk schema, manual CLI,
ArmLedger, StepLease callbacks (with and without explicit call_seq), and
parallel BroxyActions/Step execution:

1. Stale duplicate within the same step and group (`external-before/after`,
   `call-before/after` on `other` and all efficiency groups) can NEVER close
   another call or hide a 10,000 B call behind a 100 B duplicate to fabricate
   a `full_observed_win` (200 B vs 2,000 B control when real variant is 10,100 B).
   Out-of-order parallel completion stays intact in both CLI and Python.
2. On-disk causal critical-path / disjoint occupancy lower bound
   (`min_wall_duration_ms`) rejects 10 sequential 1,000 ms actions claiming
   1,000 ms (or 9,999 ms), takes `max` for truly overlapping calls without
   summing concurrent work, catches 10x sequential chains even when overlapped
   by a background call (where naive busy-period-only collapses to 1x), never
   fabricates missing (`None`) durations, satisfies exact floor-rounding
   soundness, and enforces Dilworth/Helly tamper detection on disk.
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
import subprocess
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
    ActionSpec,
    BroxyActions,
    BroxyGroup,
    CallDeliveryOutcome,
    Reason,
    StepDelivery,
    StepOutcome,
    Switch,
    VerificationVerdict,
)
import pilot  # noqa: E402
import scenario  # noqa: E402
from step_ledger import TrialStore  # noqa: E402
import step_schema  # noqa: E402


def _require_ram_tmpdir() -> str:
    tmp = os.environ.get("TMPDIR", "")
    if not tmp or not os.path.isabs(tmp) or not os.path.isdir(tmp):
        raise RuntimeError("tests require an absolute RAM TMPDIR (run inside vint-ramshift)")
    return tmp


def _exact_dag_longest_path(intervals: list[tuple[int, int, int | None]]) -> int:
    """Independent reference oracle: longest weighted chain in the happens-before DAG.

    Each element is (before_event_idx, after_event_idx, duration_ms_or_none).
    Edge u -> v exists iff after_event_idx(u) < before_event_idx(v).
    Missing durations contribute 0 and are never invented.
    """
    n = len(intervals)
    ordered = sorted(range(n), key=lambda i: intervals[i][1])
    dp = [0] * n
    best = 0
    for i in ordered:
        b_i, _, d_i = intervals[i]
        w_i = 0 if d_i is None else d_i
        prior = 0
        for j in ordered:
            if intervals[j][1] < b_i and dp[j] > prior:
                prior = dp[j]
        dp[i] = prior + w_i
        if dp[i] > best:
            best = dp[i]
    return best


class CallFencingAndOccupancyTimingTests(unittest.TestCase):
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

    def confirm_control(self) -> None:
        subprocess.run(
            [self.cli, "feedback", "step", "--case", "first_pass"],
            env=dict(self.env, XDG_STATE_HOME=str(self.trial_root / "control")),
            check=True, capture_output=True, timeout=10,
        )

    def _init_store(
        self,
        *,
        bypass: str = "controller_observed",
        tokens: str = "api_usage",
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
    # (1A) Astra finding #1: Manual CLI external-before/after stale duplicate
    #      cannot turn 100 + 10,000 B (vs 1,000 + 1,000 B) into full_observed_win
    # ------------------------------------------------------------------

    def test_cli_external_stale_duplicate_after_busy_blocks_200_vs_2000_false_win(self) -> None:
        self.assertEqual(
            self.cli_call("init", "--bypass", "controller_observed", "--tokens", "api_usage")[0],
            0,
        )

        # Control: 2 external calls of 1,000 B each (total 2,000 B).
        self.assertEqual(self.cli_call("begin", "control")[0], 0)
        for expected_call in (1, 2):
            code, out, _ = self.cli_call("external-before", "control", "--step", "1")
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["active_call_seq"], expected_call)
            self.assertEqual(
                self.cli_call(
                    "external-after", "control", "--step", "1", "--call", str(expected_call),
                    "--bytes", "1000", "--ms", "10",
                )[0],
                0,
            )
        self.assertEqual(
            self.cli_call(
                "finish", "control", "first_pass", "verified_correct", "skipped_empty",
                "--step", "1", "--ms", "100", "--tokens", "500,0,100",
            )[0],
            0,
        )

        # Variant: Call 1 = 100 B (clean); Call 2 = 10,000 B hits real flock Busy!
        self.assertEqual(self.cli_call("begin", "variant")[0], 0)
        code, out1, _ = self.cli_call("external-before", "variant", "--step", "1")
        self.assertEqual(code, 0)
        call1 = str(json.loads(out1)["active_call_seq"])
        self.assertEqual(call1, "1")
        self.assertEqual(
            self.cli_call(
                "external-after", "variant", "--step", "1", "--call", call1,
                "--bytes", "100", "--ms", "10",
            )[0],
            0,
        )

        code, out2, _ = self.cli_call("external-before", "variant", "--step", "1")
        self.assertEqual(code, 0)
        call2 = str(json.loads(out2)["active_call_seq"])
        self.assertEqual(call2, "2")

        # Hold real OS flock on variant arm directory to inject Busy on Call 2's after.
        var_dir = self.trial_root / "variant"
        fd = os.open(var_dir, os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            code_busy, _, err_busy = self.cli_call(
                "external-after", "variant", "--step", "1", "--call", call2,
                "--bytes", "10000", "--ms", "10",
            )
        finally:
            os.close(fd)
        self.assertEqual((code_busy, err_busy.strip()), (75, "busy"))

        # Stale duplicate from Call 1 (100 B, --call 1) arrives after lock clears -> REFUSED!
        code_dup, _, err_dup = self.cli_call(
            "external-after", "variant", "--step", "1", "--call", call1,
            "--bytes", "100", "--ms", "10",
        )
        self.assertEqual((code_dup, err_dup.strip()), (2, "stale_call_lease"))

        # Omitting --call is ALSO refused!
        code_omit, _, err_omit = self.cli_call(
            "external-after", "variant", "--step", "1", "--bytes", "100", "--ms", "10",
        )
        self.assertEqual((code_omit, err_omit.strip()), (2, "missing_call_seq"))

        # Call 2 remains durably in flight on disk; finish is refused!
        code_fin, _, err_fin = self.cli_call(
            "finish", "variant", "first_pass", "verified_correct", "skipped_empty",
            "--step", "1", "--ms", "100", "--tokens", "100,0,20",
        )
        self.assertEqual((code_fin, err_fin.strip()), (2, "call_in_flight"))

        # Compare refuses any win (no fake 200 B vs 2,000 B full_observed_win!).
        code_cmp, out_cmp, _ = self.cli_call("compare", "--expected-steps", "1")
        self.assertEqual(code_cmp, 3)
        cmp_data = json.loads(out_cmp)
        self.assertEqual(cmp_data["verdict"]["proven_scope"], "none")
        self.assertNotIn(cmp_data["verdict"]["status"], ("broxy_scoped_win", "full_observed_win"))
        self.assertIsNone(cmp_data["arms"]["variant"]["metrics"]["total_output_bytes"]["conservative_upper"])

    # ------------------------------------------------------------------
    # (1B) Astra finding #1: Manual CLI call-before/after on `other` and all
    #      Broxy groups, plus cross-group & purpose spoofing and out-of-order CLI
    # ------------------------------------------------------------------

    def test_cli_call_other_stale_duplicate_after_busy_blocks_200_vs_2000_false_win(self) -> None:
        self.assertEqual(
            self.cli_call("init", "--bypass", "controller_observed", "--tokens", "api_usage")[0],
            0,
        )

        # Control: 2 `other` Broxy calls of 1,000 B each (total 2,000 B).
        self.assertEqual(self.cli_call("begin", "control")[0], 0)
        for expected_call in (1, 2):
            code, out, _ = self.cli_call("call-before", "control", "other", "--step", "1")
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["active_call_seq"], expected_call)
            self.assertEqual(
                self.cli_call(
                    "call-after", "control", "other", "complete",
                    "--step", "1", "--call", str(expected_call),
                    "--bytes", "1000", "--ms", "10",
                )[0],
                0,
            )
        self.confirm_control()
        self.assertEqual(
            self.cli_call(
                "finish", "control", "first_pass", "verified_correct", "confirmed",
                "--step", "1", "--ms", "100", "--tokens", "500,0,100",
            )[0],
            0,
        )

        # Variant: Call 1 `other` = 100 B; Call 2 `other` = 10,000 B hits Busy!
        self.assertEqual(self.cli_call("begin", "variant")[0], 0)
        code, out1, _ = self.cli_call("call-before", "variant", "other", "--step", "1")
        self.assertEqual(code, 0)
        call1 = str(json.loads(out1)["active_call_seq"])
        self.assertEqual(
            self.cli_call(
                "call-after", "variant", "other", "complete", "--step", "1", "--call", call1,
                "--bytes", "100", "--ms", "10",
            )[0],
            0,
        )

        code, out2, _ = self.cli_call("call-before", "variant", "other", "--step", "1")
        self.assertEqual(code, 0)
        call2 = str(json.loads(out2)["active_call_seq"])

        var_dir = self.trial_root / "variant"
        fd = os.open(var_dir, os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            code_busy, _, err_busy = self.cli_call(
                "call-after", "variant", "other", "complete", "--step", "1", "--call", call2,
                "--bytes", "10000", "--ms", "10",
            )
        finally:
            os.close(fd)
        self.assertEqual((code_busy, err_busy.strip()), (75, "busy"))

        # Stale Call 1 duplicate (--call 1) is REFUSED; omitting --call is REFUSED;
        # cross-channel external-after --call 2 is REFUSED!
        code_dup, _, err_dup = self.cli_call(
            "call-after", "variant", "other", "complete", "--step", "1", "--call", call1,
            "--bytes", "100", "--ms", "10",
        )
        self.assertEqual((code_dup, err_dup.strip()), (2, "stale_call_lease"))

        code_omit, _, err_omit = self.cli_call(
            "call-after", "variant", "other", "complete", "--step", "1",
            "--bytes", "100", "--ms", "10",
        )
        self.assertEqual((code_omit, err_omit.strip()), (2, "missing_call_seq"))

        code_xgrp, _, err_xgrp = self.cli_call(
            "external-after", "variant", "--step", "1", "--call", call2,
            "--bytes", "100", "--ms", "10",
        )
        self.assertEqual((code_xgrp, err_xgrp.strip()), (2, "call_group_mismatch"))

        code_fin, _, err_fin = self.cli_call(
            "finish", "variant", "first_pass", "verified_correct", "confirmed",
            "--step", "1", "--ms", "100", "--tokens", "100,0,20",
        )
        self.assertEqual((code_fin, err_fin.strip()), (2, "call_in_flight"))

        code_cmp, out_cmp, _ = self.cli_call("compare", "--expected-steps", "1")
        self.assertEqual(code_cmp, 3)
        cmp_data = json.loads(out_cmp)
        self.assertEqual(cmp_data["verdict"]["proven_scope"], "none")
        self.assertNotIn(cmp_data["verdict"]["status"], ("broxy_scoped_win", "full_observed_win"))

    def test_cli_parallel_out_of_order_and_purpose_spoofing_rejection(self) -> None:
        self.assertEqual(
            self.cli_call("init", "--bypass", "controller_observed", "--tokens", "api_usage")[0],
            0,
        )
        self.assertEqual(self.cli_call("begin", "control")[0], 0)

        init_env = {**self.env, "BROXY_EFFICIENCY_ACTION": "start", "BROXY_EFFICIENCY_SWITCH": "unchanged"}
        retry_env = {**self.env, "BROXY_EFFICIENCY_ACTION": "repeat:missing_detail", "BROXY_EFFICIENCY_SWITCH": "unchanged"}

        # Reserve two concurrent `pairs` calls with different purposes (initial vs retry).
        _, out1, _ = self.cli_call("call-before", "control", "pairs", "--step", "1", env=init_env)
        _, out2, _ = self.cli_call("call-before", "control", "pairs", "--step", "1", env=retry_env)
        c1 = str(json.loads(out1)["active_call_seq"])
        c2 = str(json.loads(out2)["active_call_seq"])
        self.assertEqual((c1, c2), ("1", "2"))

        # Trying to misattribute call 2 (retry) bytes to `initial` is refused!
        code_bad_p, _, err_bad_p = self.cli_call(
            "call-after", "control", "pairs", "complete", "--step", "1", "--call", c2,
            "--purpose", "initial", "--bytes", "10000", "--ms", "50",
        )
        self.assertEqual((code_bad_p, err_bad_p.strip()), (2, "invalid_labels"))

        # Out-of-order completion: call 2 settles BEFORE call 1, with matching purposes!
        self.assertEqual(
            self.cli_call(
                "call-after", "control", "pairs", "complete", "--step", "1", "--call", c2,
                "--purpose", "retry", "--bytes", "500", "--ms", "50",
            )[0],
            0,
        )
        # Replaying call 2 cannot close call 1!
        code_dup, _, err_dup = self.cli_call(
            "call-after", "control", "pairs", "complete", "--step", "1", "--call", c2,
            "--purpose", "retry", "--bytes", "10", "--ms", "5",
        )
        self.assertEqual((code_dup, err_dup.strip()), (2, "stale_call_lease"))

        # Call 1 closes cleanly; parallel peak=2 so wall_ms=50 (max of 50, 30) succeeds!
        self.assertEqual(
            self.cli_call(
                "call-after", "control", "pairs", "complete", "--step", "1", "--call", c1,
                "--purpose", "initial", "--bytes", "200", "--ms", "30",
            )[0],
            0,
        )
        self.assertEqual(
            self.cli_call(
                "finish", "control", "recovered", "verified_correct", "confirmed",
                "--step", "1", "--cause", "broxy_forced", "--ms", "50", "--tokens", "100,0,20",
            )[0],
            0,
        )
        disk = json.loads((self.trial_root / "control" / step_schema.ARM_FILE).read_text(encoding="utf-8"))
        self.assertEqual(disk["purpose"]["initial"]["observed_output_bytes"], 200)
        self.assertEqual(disk["purpose"]["retry"]["observed_output_bytes"], 500)

    # ------------------------------------------------------------------
    # (1C) Public Python APIs (`ArmLedger`, `StepLease` callbacks with &
    #      without `call_seq`, `StepLease.external_call`, and `BroxyActions`)
    # ------------------------------------------------------------------

    def test_python_callbacks_with_and_without_call_seq_block_duplicates_and_keep_parallel_ooo(self) -> None:
        store = self._init_store()
        var = store.arm("variant")

        # 1. Explicit call_seq on StepLease callbacks: blocks duplicate on both `other` & `external`.
        lease = var.begin_step(auto_finish=False)
        c1 = lease.on_external_call_before()
        self.assertEqual(c1, 1)
        lease.on_external_call_after(output_bytes=100, duration_ms=10, call_seq=c1)

        c2 = lease.on_external_call_before()
        self.assertEqual(c2, 2)
        fd = os.open(var.root, os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(step_schema.Busy):
                lease.on_external_call_after(output_bytes=10_000, duration_ms=10, call_seq=c2)
        finally:
            os.close(fd)

        # Stale c1 duplicate AND replay of failed c2 refused as stale_call_lease;
        # untokened duplicate refused as missing_call_seq without thread-ID guessing!
        for fn in (
            lambda: lease.on_external_call_after(output_bytes=100, duration_ms=10, call_seq=c1),
            lambda: lease.on_external_call_after(output_bytes=100, duration_ms=10, call_seq=c2),
        ):
            with self.assertRaisesRegex(step_schema.Refusal, "stale_call_lease"):
                fn()
        with self.assertRaisesRegex(step_schema.Refusal, "missing_call_seq"):
            lease.on_external_call_after(output_bytes=100, duration_ms=10)
        # Disk STILL has external_in_flight == 1 (slot "2" untouched)!
        disk = var.load()
        self.assertEqual(disk["active_step"]["external_in_flight"], 1)
        self.assertEqual(list(disk["active_step"]["in_flight_slots"]), ["2"])

        # Same check on ArmLedger direct API: stale expected_call_seq=1 and cross-group refused!
        with self.assertRaisesRegex(step_schema.Refusal, "stale_call_lease"):
            var.record_external_call_after(
                output_bytes=100, duration_ms=10,
                expected_step_seq=1, expected_call_seq=1, expected_owner="controller",
            )
        with self.assertRaisesRegex(step_schema.Refusal, "call_group_mismatch"):
            var.record_call_after(
                group="other", outcome="complete", output_bytes=100, duration_ms=10,
                expected_step_seq=1, expected_call_seq=2, expected_owner="controller",
            )

        # 2. Untokened same-thread ambiguity (`before`, `before`, untokened `after`) refused!
        ctrl = store.arm("control")
        c_lease = ctrl.begin_step(auto_finish=False)
        o1 = c_lease.on_call_before(BroxyGroup.OTHER, ActionSpec.start(), collected=True)
        o2 = c_lease.on_call_before(BroxyGroup.OTHER, ActionSpec.start(), collected=True)
        self.assertEqual((o1, o2), (1, 2))
        with self.assertRaisesRegex(step_schema.Refusal, "missing_call_seq"):
            c_lease.on_call_after(
                BroxyGroup.OTHER, ActionSpec.start(), CallDeliveryOutcome.COMPLETE,
                output_bytes=100, duration_ms=5, collected=True,
            )
        # Explicit out-of-order completion (o2 before o1) succeeds cleanly!
        c_lease.on_call_after(
            BroxyGroup.OTHER, ActionSpec.start(), CallDeliveryOutcome.COMPLETE,
            output_bytes=500, duration_ms=20, collected=True, call_seq=o2,
        )
        with self.assertRaisesRegex(step_schema.Refusal, "stale_call_lease"):
            c_lease.on_call_after(
                BroxyGroup.OTHER, ActionSpec.start(), CallDeliveryOutcome.COMPLETE,
                output_bytes=500, duration_ms=20, collected=True, call_seq=o2,
            )
        c_lease.on_call_after(
            BroxyGroup.OTHER, ActionSpec.start(), CallDeliveryOutcome.COMPLETE,
            output_bytes=300, duration_ms=15, collected=True, call_seq=o1,
        )
        c_lease.finish(
            outcome=StepOutcome.FIRST_PASS,
            verification=VerificationVerdict.VERIFIED_CORRECT,
            ack=StepDelivery.CONFIRMED,
            wall_duration_ms=20,
            tokens=(50, 0, 10),
        )
        self.assertEqual(ctrl.load()["other_broxy"]["observed_output_bytes"], 800)

    def test_old_duplicate_and_unissued_number_cannot_consume_pending_call(self) -> None:
        arm = self._init_store().arm("variant")
        lease = arm.begin_step(auto_finish=False)
        pending = lease.on_external_call_before()
        for _ in range(32):
            last = lease.on_external_call_before()
            lease.on_external_call_after(output_bytes=10, duration_ms=1, call_seq=last)
        for seq, reason in ((2, "stale_call_lease"), (34, "no_external_call_in_flight")):
            with self.assertRaisesRegex(step_schema.Refusal, reason):
                lease.on_external_call_after(output_bytes=500, duration_ms=1, call_seq=seq)
        lease.on_external_call_after(output_bytes=25, duration_ms=1, call_seq=pending)
        self.assertEqual(arm.load()["active_step"]["external_in_flight"], 0)

    def test_parallel_python_same_group_out_of_order_and_cross_thread_duplicate_blocked(self) -> None:
        store = self._init_store()
        ctrl = store.arm("control")

        # Part A: Standard unmodified BroxyActions/Step running TWO parallel threads in the
        # SAME group (`other` || `other`, and `external` || `external`) completing in reverse order!
        lease = ctrl.begin_step(auto_finish=False)
        both_started = threading.Barrier(2)
        t2_done = threading.Event()
        errors: list[BaseException] = []

        with BroxyActions(self.cli, env=scenario._arm_env(ctrl)).step(observer=lease) as step:
            def run_ext(idx: int) -> None:
                try:
                    with step.external_call() as ext:
                        both_started.wait(timeout=5)
                        if idx == 1:
                            t2_done.wait(timeout=5)
                            ext.record(output_bytes=100, duration_ms=40)
                        else:
                            ext.record(output_bytes=250, duration_ms=15)
                    if idx == 2:
                        t2_done.set()
                except BaseException as exc:
                    errors.append(exc)

            th1 = threading.Thread(target=run_ext, args=(1,))
            th2 = threading.Thread(target=run_ext, args=(2,))
            th1.start()
            th2.start()
            th1.join(timeout=10)
            th2.join(timeout=10)
            self.assertEqual(errors, [])

            # Also run TWO parallel `pairs` Broxy calls on unmodified Step!
            p_barrier = threading.Barrier(2)
            def run_pair(out_b: int) -> None:
                try:
                    p_barrier.wait(timeout=5)
                    result = step.call(
                        ["run", "--", "task"],
                        env=scenario._sim_env(ctrl, in_bytes=1000, out_bytes=out_b),
                    )
                    self.assertEqual(result.returncode, 0)
                    self.assertEqual(result.stdout, b"x" * out_b)
                    self.assertFalse(result.stderr)
                except BaseException as exc:
                    errors.append(exc)

            p1 = threading.Thread(target=run_pair, args=(120,))
            p2 = threading.Thread(target=run_pair, args=(340,))
            p1.start()
            p2.start()
            p1.join(timeout=10)
            p2.join(timeout=10)
            self.assertEqual(errors, [])
            step.confirm_solved()

        # Also run TWO parallel `lease.external_call()` blocks completing out of order!
        l_barrier = threading.Barrier(2)
        l_t2_done = threading.Event()
        def run_lease_ext(idx: int) -> None:
            try:
                with lease.external_call() as ext:
                    l_barrier.wait(timeout=5)
                    if idx == 1:
                        l_t2_done.wait(timeout=5)
                        ext.record(output_bytes=70, duration_ms=30)
                    else:
                        ext.record(output_bytes=80, duration_ms=10)
                if idx == 2:
                    l_t2_done.set()
            except BaseException as exc:
                errors.append(exc)

        le1 = threading.Thread(target=run_lease_ext, args=(1,))
        le2 = threading.Thread(target=run_lease_ext, args=(2,))
        le1.start()
        le2.start()
        le1.join(timeout=10)
        le2.join(timeout=10)
        self.assertEqual(errors, [])

        # Min wall lower bound: wave1(40) + wave2(broxy) + wave3(30) >= 70 ms!
        disk_pre = ctrl.load()
        self.assertGreaterEqual(disk_pre["active_step"]["min_wall_duration_ms"], 70)
        # The two simulated verifications run after the real subprocesses.
        # A slow machine can spend more than 200 ms on the step alone.
        closed_ms = step.accounting.wall_duration_ms
        self.assertIsNotNone(closed_ms)
        lease.finish(
            verification=VerificationVerdict.VERIFIED_CORRECT,
            wall_duration_ms=max(closed_ms + 30, disk_pre["active_step"]["min_wall_duration_ms"]),
            tokens=(100, 0, 20),
        )
        final = ctrl.load()
        self.assertEqual(final["external_calls"]["calls"], 4)
        self.assertEqual(final["external_calls"]["observed_output_bytes"], 100 + 250 + 70 + 80)
        self.assertEqual(final["groups"]["pairs"]["calls"], 2)
        self.assertEqual(final["groups"]["pairs"]["observed_output_bytes"], 120 + 340)
        simulated = json.loads((ctrl.root / "sim-efficiency1.json").read_text())
        self.assertEqual(sorted(event[-1] for event in simulated["events"]), [120, 340])

        # Part B: Cross-thread untokened & stale duplicates from Thread 1 CANNOT close Thread 2's open call!
        var = store.arm("variant")
        v_lease = var.begin_step(auto_finish=False)
        t2_reserved = threading.Event()
        t1_attack_done = threading.Event()
        t1_errs: list[BaseException] = []

        def worker2() -> None:
            c2 = v_lease.on_external_call_before()
            t2_reserved.set()
            t1_attack_done.wait(timeout=5)
            # Worker 2 finishes cleanly with its own call_seq after Worker 1's duplicates were rejected!
            v_lease.on_external_call_after(output_bytes=10_000, duration_ms=25, call_seq=c2)

        def worker1() -> None:
            c1 = v_lease.on_external_call_before()
            v_lease.on_external_call_after(output_bytes=100, duration_ms=10, call_seq=c1)
            t2_reserved.wait(timeout=5)
            try:
                # 1. Stale untokened duplicate from worker1 while worker2 is still open -> missing_call_seq!
                try:
                    v_lease.on_external_call_after(output_bytes=100, duration_ms=10)
                except BaseException as exc:
                    t1_errs.append(exc)
                # 2. Stale tokenized duplicate (c1) while worker2 is still open -> stale_call_lease!
                try:
                    v_lease.on_external_call_after(output_bytes=100, duration_ms=10, call_seq=c1)
                except BaseException as exc:
                    t1_errs.append(exc)
            finally:
                t1_attack_done.set()

        w2 = threading.Thread(target=worker2)
        w1 = threading.Thread(target=worker1)
        w2.start()
        w1.start()
        w1.join(timeout=10)
        w2.join(timeout=10)
        self.assertEqual(len(t1_errs), 2)
        self.assertTrue(all(isinstance(e, step_schema.Refusal) for e in t1_errs))
        self.assertEqual([str(e) for e in t1_errs], ["missing_call_seq", "stale_call_lease"])
        self.assertEqual(var.load()["external_calls"]["observed_output_bytes"], 10_100)

    # ------------------------------------------------------------------
    # (2A) Astra finding #2: 10 sequential 1,000 ms actions CANNOT fit in
    #      1,000 ms (or 9,999 ms); overlapping calls take max, NOT sum;
    #      staircase/background overlap still proves 10,000 ms!
    # ------------------------------------------------------------------

    def test_10_sequential_1000ms_actions_rejected_under_10000ms_both_arms_and_blocks_false_win(self) -> None:
        self.assertEqual(
            self.cli_call("init", "--bypass", "controller_observed", "--tokens", "api_usage")[0],
            0,
        )
        start_env = {**self.env, "BROXY_EFFICIENCY_ACTION": "start", "BROXY_EFFICIENCY_SWITCH": "unchanged"}

        # Control: 1 clean 5,000 ms step (2,000 B output).
        self.assertEqual(self.cli_call("begin", "control")[0], 0)
        _, out_c = self.cli_call("call-before", "control", "other", "--step", "1")[:2]
        self.assertEqual(
            self.cli_call(
                "call-after", "control", "other", "complete", "--step", "1",
                "--call", str(json.loads(out_c)["active_call_seq"]),
                "--bytes", "2000", "--ms", "5000",
            )[0],
            0,
        )
        self.confirm_control()
        self.assertEqual(
            self.cli_call(
                "finish", "control", "first_pass", "verified_correct", "confirmed",
                "--step", "1", "--ms", "5000", "--tokens", "500,0,100",
            )[0],
            0,
        )

        # Variant: 10 sequential actions of 1,000 ms each (mix of `other`, `pairs`, `external`).
        # Old max-only check allowed claiming 1,000 ms! New causal occupancy requires >= 10,000 ms!
        self.assertEqual(self.cli_call("begin", "variant")[0], 0)
        for i in range(10):
            if i % 3 == 0:
                code_b, out_b, _ = self.cli_call("external-before", "variant", "--step", "1")
                self.assertEqual(code_b, 0)
                cseq = str(json.loads(out_b)["active_call_seq"])
                self.assertEqual(
                    self.cli_call(
                        "external-after", "variant", "--step", "1", "--call", cseq,
                        "--bytes", "20", "--ms", "1000",
                    )[0],
                    0,
                )
            elif i % 3 == 1:
                code_b, out_b, _ = self.cli_call("call-before", "variant", "other", "--step", "1")
                self.assertEqual(code_b, 0)
                cseq = str(json.loads(out_b)["active_call_seq"])
                self.assertEqual(
                    self.cli_call(
                        "call-after", "variant", "other", "complete", "--step", "1", "--call", cseq,
                        "--bytes", "20", "--ms", "1000",
                    )[0],
                    0,
                )
            else:
                code_b, out_b, _ = self.cli_call("call-before", "variant", "pairs", "--step", "1", env=start_env)
                self.assertEqual(code_b, 0)
                cseq = str(json.loads(out_b)["active_call_seq"])
                self.assertEqual(
                    self.cli_call(
                        "call-after", "variant", "pairs", "complete", "--step", "1", "--call", cseq,
                        "--purpose", "initial", "--bytes", "20", "--ms", "1000",
                    )[0],
                    0,
                )

        disk = json.loads((self.trial_root / "variant" / step_schema.ARM_FILE).read_text(encoding="utf-8"))
        self.assertEqual(disk["active_step"]["max_call_duration_ms"], 1000)
        self.assertEqual(disk["active_step"]["min_wall_duration_ms"], 10_000)
        self.assertEqual(disk["active_step"]["peak_in_flight_calls"], 1)

        # Claiming 1,000 ms (old bypass!) OR 9,999 ms is REFUSED!
        for fake_ms in ("1000", "4999", "9999"):
            code_f, _, err_f = self.cli_call(
                "finish", "variant", "first_pass", "verified_correct", "confirmed",
                "--step", "1", "--ms", fake_ms, "--tokens", "200,0,50",
            )
            self.assertEqual((code_f, err_f.strip()), (2, "inconsistent_step_duration"), fake_ms)

        # Honest 10,000 ms succeeds!
        self.assertEqual(
            self.cli_call(
                "finish", "variant", "first_pass", "verified_correct", "confirmed",
                "--step", "1", "--ms", "10000", "--tokens", "200,0,50",
            )[0],
            0,
        )

        # Symmetry check on `control` arm: 10 sequential 1,000 ms calls also require >= 10,000 ms!
        self.assertEqual(self.cli_call("begin", "control")[0], 0)
        for _ in range(10):
            code_b, out_b, _ = self.cli_call("external-before", "control", "--step", "2")
            self.assertEqual(code_b, 0)
            cseq = str(json.loads(out_b)["active_call_seq"])
            self.assertEqual(
                self.cli_call(
                    "external-after", "control", "--step", "2", "--call", cseq,
                    "--bytes", "200", "--ms", "1000",
                )[0],
                0,
            )
        code_cf, _, err_cf = self.cli_call(
            "finish", "control", "first_pass", "verified_correct", "skipped_empty",
            "--step", "2", "--ms", "1000", "--tokens", "500,0,100",
        )
        self.assertEqual((code_cf, err_cf.strip()), (2, "inconsistent_step_duration"))
        self.assertEqual(
            self.cli_call(
                "finish", "control", "first_pass", "verified_correct", "skipped_empty",
                "--step", "2", "--ms", "10000", "--tokens", "500,0,100",
            )[0],
            0,
        )

    def test_controller_step_10_sequential_1000ms_broxy_calls_blocks_false_latency_win(self) -> None:
        store = self._init_store()
        ctrl = store.arm("control")
        var = store.arm("variant")

        # Control: 1 clean 5,000 ms step with 2,000 B output.
        c_lease = ctrl.begin_step(auto_finish=False)
        with BroxyActions(self.cli, env=scenario._arm_env(ctrl)).step(observer=c_lease) as c_step:
            c_step.call(["run", "--", "task"], env=scenario._sim_env(ctrl, in_bytes=2000, out_bytes=2000))
            c_step.confirm_solved()
        c_lease.finish(
            verification=VerificationVerdict.VERIFIED_CORRECT,
            wall_duration_ms=5000,
            tokens=(500, 0, 100),
        )

        # Variant: 10 sequential Broxy calls of 1,000 ms each (only 20 B each -> 200 B total!)
        # via unmodified `BroxyActions`/`Step`. Even though StepSummarySnapshot only tracks
        # max_call_duration_ms=1000, disk active_step proves min_wall_duration_ms=10,000!
        now_ns = 0

        def fake_adapter_clock() -> int:
            return now_ns

        orig_run = scenario.pilot  # keep reference intact
        del orig_run
        v_lease = var.begin_step(auto_finish=False)
        orig_popen = __import__("agent_actions.adapter", fromlist=["_spawn_process"])._spawn_process

        def timed_spawn(*args, **kwargs):
            nonlocal now_ns
            proc = orig_popen(*args, **kwargs)
            now_ns += 1_000_000_000  # 1,000 ms elapsed per sequential Broxy call
            return proc

        with patch("agent_actions.adapter.time.monotonic_ns", side_effect=fake_adapter_clock), patch(
            "agent_actions.adapter._spawn_process", side_effect=timed_spawn
        ):
            with BroxyActions(self.cli, env=scenario._arm_env(var)).step(observer=v_lease) as v_step:
                for _ in range(10):
                    v_step.call(
                        ["run", "--", "task"],
                        env=scenario._sim_env(var, in_bytes=200, out_bytes=20),
                    )
                v_step.confirm_solved()

        disk = var.load()
        self.assertEqual(disk["active_step"]["max_call_duration_ms"], 1000)
        self.assertEqual(disk["active_step"]["min_wall_duration_ms"], 10_000)
        self.assertEqual(disk["active_step"]["peak_in_flight_calls"], 1)

        for too_short in (1000, 4999, 9999):
            with self.assertRaisesRegex(step_schema.Refusal, "inconsistent_step_duration"):
                v_lease.finish(
                    verification=VerificationVerdict.VERIFIED_CORRECT,
                    wall_duration_ms=too_short,
                    tokens=(200, 0, 40),
                )

        v_lease.finish(
            verification=VerificationVerdict.VERIFIED_CORRECT,
            wall_duration_ms=10_000,
            tokens=(200, 0, 40),
        )
        code_c, out_c, _ = self.cli_call("compare", "--expected-steps", "1")
        self.assertEqual(code_c, 3)
        cmp_data = json.loads(out_c)
        self.assertEqual(cmp_data["verdict"]["status"], "regression_hidden_as_log_win")
        self.assertIn(
            "naive_log_savings_hides_latency_regression",
            cmp_data["verdict"]["false_win_flags"],
        )

    def test_separate_os_processes_manual_cli_call_fencing_and_help_usage(self) -> None:
        pilot_script = str(_THIS_DIR / "pilot.py")
        today = str(int(__import__("time").time()) // 86400)
        today_cli = self.base / "sim-broxy-today"
        script = scenario.SIM_BROXY_PY.replace("{python}", sys.executable).replace(
            'os.environ.get("SIM_UTC_DAY", "1000")',
            f'os.environ.get("SIM_UTC_DAY", "{today}")',
        )
        with os.fdopen(os.open(today_cli, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o700), "w", encoding="utf-8") as f:
            f.write(script)
        day_env = {**self.env, "PILOT_BROXY": str(today_cli), "SIM_UTC_DAY": today}

        def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [sys.executable, "-I", "-B", pilot_script, *args],
                cwd=self.base,
                env=day_env,
                capture_output=True,
                text=True,
                timeout=15,
            )

        help_res = run_cli("--help")
        self.assertEqual(help_res.returncode, 0)
        self.assertIn("--call M", help_res.stdout)

        self.assertEqual(
            run_cli("lab", "trial", "init", "--bypass", "controller_observed", "--tokens", "api_usage").returncode,
            0,
        )
        # Separate OS processes for Control (1000 + 1000 B) and Variant (100 + 10,000 B with Busy + stale replay).
        self.assertEqual(run_cli("lab", "trial", "begin", "control").returncode, 0)
        for idx in (1, 2):
            res_b = run_cli("lab", "trial", "external-before", "control", "--step", "1")
            self.assertEqual(res_b.returncode, 0, res_b.stderr)
            cseq = str(json.loads(res_b.stdout)["active_call_seq"])
            self.assertEqual(cseq, str(idx))
            res_a = run_cli(
                "lab", "trial", "external-after", "control", "--step", "1", "--call", cseq,
                "--bytes", "1000", "--ms", "10",
            )
            self.assertEqual(res_a.returncode, 0, res_a.stderr)
        self.assertEqual(
            run_cli(
                "lab", "trial", "finish", "control", "first_pass", "verified_correct", "skipped_empty",
                "--step", "1", "--ms", "50", "--tokens", "500,0,100",
            ).returncode,
            0,
        )

        self.assertEqual(run_cli("lab", "trial", "begin", "variant").returncode, 0)
        b1 = run_cli("lab", "trial", "external-before", "variant", "--step", "1")
        self.assertEqual(b1.returncode, 0)
        c1 = str(json.loads(b1.stdout)["active_call_seq"])
        self.assertEqual(
            run_cli(
                "lab", "trial", "external-after", "variant", "--step", "1", "--call", c1,
                "--bytes", "100", "--ms", "10",
            ).returncode,
            0,
        )
        b2 = run_cli("lab", "trial", "external-before", "variant", "--step", "1")
        self.assertEqual(b2.returncode, 0)
        c2 = str(json.loads(b2.stdout)["active_call_seq"])

        fd = os.open(self.trial_root / "variant", os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            busy = run_cli(
                "lab", "trial", "external-after", "variant", "--step", "1", "--call", c2,
                "--bytes", "10000", "--ms", "10",
            )
        finally:
            os.close(fd)
        self.assertEqual((busy.returncode, busy.stderr.strip()), (75, "busy"))

        stale = run_cli(
            "lab", "trial", "external-after", "variant", "--step", "1", "--call", c1,
            "--bytes", "100", "--ms", "10",
        )
        self.assertEqual((stale.returncode, stale.stderr.strip()), (2, "stale_call_lease"))
        fin = run_cli(
            "lab", "trial", "finish", "variant", "first_pass", "verified_correct", "skipped_empty",
            "--step", "1", "--ms", "50", "--tokens", "100,0,20",
        )
        self.assertEqual((fin.returncode, fin.stderr.strip()), (2, "call_in_flight"))
        cmp_res = run_cli("lab", "trial", "compare", "--expected-steps", "1")
        self.assertEqual(cmp_res.returncode, 3)
        self.assertEqual(json.loads(cmp_res.stdout)["verdict"]["proven_scope"], "none")

    def test_disjoint_busy_periods_parallel_waves_and_background_staircase_dominance(self) -> None:
        state = step_schema.fresh_arm_state(
            "lab", "variant", 1000, bypass_observability="controller_observed"
        )
        step_schema.apply_begin_step(state, 1000)

        # Wave 1: 3 parallel calls (2,000, 6,000, 4,000 ms) -> max = 6,000 ms (NOT sum 12,000 ms!).
        w1_a = step_schema.apply_external_call_before(state, expected_step_seq=1, day=1000)
        w1_b = step_schema.apply_call_before(
            state, "other", "unknown", "unknown", "unknown",
            collected=True, expected_step_seq=1, day=1000,
        )
        w1_c = step_schema.apply_external_call_before(state, expected_step_seq=1, day=1000)
        step_schema.apply_external_call_after(
            state, output_bytes=10, duration_ms=4000, expected_step_seq=1, expected_call_seq=w1_c, day=1000
        )
        step_schema.apply_call_after(
            state, "other", "complete", output_bytes=10, duration_ms=6000,
            expected_step_seq=1, expected_call_seq=w1_b, day=1000,
        )
        step_schema.apply_external_call_after(
            state, output_bytes=10, duration_ms=2000, expected_step_seq=1, expected_call_seq=w1_a, day=1000
        )
        self.assertEqual(state["active_step"]["min_wall_duration_ms"], 6000)
        self.assertEqual(state["active_step"]["peak_in_flight_calls"], 3)

        # Wave 2 (disjoint after Wave 1): 2 parallel calls (3,000, 5,000 ms) -> +5,000 = 11,000 ms!
        w2_a = step_schema.apply_external_call_before(state, expected_step_seq=1, day=1000)
        w2_b = step_schema.apply_external_call_before(state, expected_step_seq=1, day=1000)
        step_schema.apply_external_call_after(
            state, output_bytes=10, duration_ms=3000, expected_step_seq=1, expected_call_seq=w2_a, day=1000
        )
        step_schema.apply_external_call_after(
            state, output_bytes=10, duration_ms=5000, expected_step_seq=1, expected_call_seq=w2_b, day=1000
        )
        self.assertEqual(state["active_step"]["min_wall_duration_ms"], 11_000)
        step_schema.validate_arm_state(state, "lab", "variant")

        with self.assertRaisesRegex(step_schema.Refusal, "inconsistent_step_duration"):
            step_schema.apply_finish_step(
                copy.deepcopy(state),
                outcome="first_pass", verification="verified_correct", ack="confirmed",
                wall_duration_ms=10_999, expected_step_seq=1, day=1000,
            )
        step_schema.apply_finish_step(
            state,
            outcome="first_pass", verification="verified_correct", ack="confirmed",
            wall_duration_ms=11_000, expected_step_seq=1, day=1000,
        )

        # Step 2 — Background-call staircase proof:
        # 1 long-lived background call stays open while 10 sequential 1,000 ms calls execute!
        # Naive busy-period-only (reset only when in_flight==0) collapses to max=1,000 ms (10x blind).
        # Exact happens-before critical path proves min_wall_duration_ms == 10,000 ms!
        step_schema.apply_begin_step(state, 1000)
        bg = step_schema.apply_external_call_before(state, expected_step_seq=2, day=1000)
        for _ in range(10):
            seq = step_schema.apply_call_before(
                state, "other", "unknown", "unknown", "unknown",
                collected=True, expected_step_seq=2, day=1000,
            )
            step_schema.apply_call_after(
                state, "other", "complete", output_bytes=10, duration_ms=1000,
                expected_step_seq=2, expected_call_seq=seq, day=1000,
            )
        # Background call finishes with unmeasured duration (None) -> must not invent or erase!
        step_schema.apply_external_call_after(
            state, output_bytes=10, duration_ms=None, expected_step_seq=2, expected_call_seq=bg, day=1000
        )
        self.assertEqual(state["active_step"]["max_call_duration_ms"], 1000)
        self.assertEqual(state["active_step"]["min_wall_duration_ms"], 10_000)
        step_schema.validate_arm_state(state, "lab", "variant")
        with self.assertRaisesRegex(step_schema.Refusal, "inconsistent_step_duration"):
            step_schema.apply_finish_step(
                copy.deepcopy(state),
                outcome="first_pass", verification="verified_correct", ack="confirmed",
                wall_duration_ms=9999, expected_step_seq=2, day=1000,
            )
        step_schema.apply_finish_step(
            state,
            outcome="first_pass", verification="verified_correct", ack="confirmed",
            wall_duration_ms=10_000, expected_step_seq=2, day=1000,
        )

    # ------------------------------------------------------------------
    # (2B) Missing durations (never invent) & real floor-rounding soundness
    # ------------------------------------------------------------------

    def test_missing_durations_never_invented_and_floor_rounding_never_false_rejects(self) -> None:
        state = step_schema.fresh_arm_state(
            "lab", "control", 1000, bypass_observability="controller_observed"
        )
        # Step 1: 1,000 ms -> None -> 1,000 ms => exact min_wall = 2,000 ms (never invents missing).
        step_schema.apply_begin_step(state, 1000)
        for dur in (1000, None, 1000):
            seq = step_schema.apply_external_call_before(state, expected_step_seq=1, day=1000)
            step_schema.apply_external_call_after(
                state, output_bytes=10, duration_ms=dur, expected_step_seq=1, expected_call_seq=seq, day=1000
            )
        self.assertEqual(state["active_step"]["min_wall_duration_ms"], 2000)
        step_schema.apply_finish_step(
            state, outcome="first_pass", verification="verified_correct", ack="skipped_empty",
            wall_duration_ms=2000, expected_step_seq=1, day=1000,
        )

        # Step 2: all missing durations -> min_wall == 0 -> wall_duration_ms == 0 accepted!
        step_schema.apply_begin_step(state, 1000)
        for _ in range(5):
            seq = step_schema.apply_external_call_before(state, expected_step_seq=2, day=1000)
            step_schema.apply_external_call_after(
                state, output_bytes=10, duration_ms=None, expected_step_seq=2, expected_call_seq=seq, day=1000
            )
        self.assertEqual(state["active_step"]["min_wall_duration_ms"], 0)
        self.assertEqual(state["active_step"]["max_call_duration_ms"], 0)
        step_schema.apply_finish_step(
            state, outcome="first_pass", verification="verified_correct", ack="skipped_empty",
            wall_duration_ms=0, expected_step_seq=2, day=1000,
        )

        # Floor truncation soundness with fractional-ms monotonic_ns ticks:
        # 10 sequential calls of 10.9 ms + 10 sequential calls of 0.9 ms = 118.0 ms total.
        # Floor per call: 10*10 + 10*0 = 100 ms <= floor(118.0) = 118 ms!
        store = self._init_store()
        arm = store.arm("control")
        now_ns = 1_000_000_000

        def fake_clock() -> int:
            return now_ns

        with patch("step_ledger.time.monotonic_ns", side_effect=fake_clock), patch(
            "agent_actions.adapter.time.monotonic_ns", side_effect=fake_clock
        ):
            lease = arm.begin_step(auto_finish=False)
            for delta_ns in ([10_900_000] * 10) + ([900_000] * 10):
                with lease.external_call() as ext:
                    now_ns += delta_ns
                    ext.record(output_bytes=10)
            disk = arm.load()
            self.assertEqual(disk["active_step"]["min_wall_duration_ms"], 100)
            # Automatic wall_duration_ms = 118 ms >= 100 ms -> accepted without false refusal!
            lease.finish(
                outcome=StepOutcome.FIRST_PASS,
                verification=VerificationVerdict.VERIFIED_CORRECT,
                ack=StepDelivery.SKIPPED_EMPTY,
                tokens=(10, 0, 5),
            )
        self.assertEqual(arm.load()["timing"]["step_wall_ms_sum"], 118)

        # Real live wall-clock test: 10 sequential real sim-broxy calls + external call with auto finish!
        var = store.arm("variant")
        v_lease = var.begin_step(auto_finish=False)
        with BroxyActions(self.cli, env=scenario._arm_env(var)).step(observer=v_lease) as step:
            for _ in range(10):
                step.call(["run", "--", "task"], env=scenario._sim_env(var, in_bytes=100, out_bytes=50))
            with step.external_call() as ext:
                ext.record(output_bytes=20)
            step.confirm_solved()
        v_lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, tokens=(10, 0, 5))
        self.assertEqual(var.load()["steps"]["finished"], 1)

    # ------------------------------------------------------------------
    # (2C) Privacy, Dilworth/Helly tamper rejection, and randomized
    #      200-schedule DAG & duplicate-attack property oracle
    # ------------------------------------------------------------------

    def test_privacy_and_dilworth_helly_tamper_detection_on_disk(self) -> None:
        state = step_schema.fresh_arm_state(
            "lab", "variant", 1000, bypass_observability="controller_observed"
        )
        step_schema.apply_begin_step(state, 1000)

        # 5 sequential calls of 1,000 ms (peak == 1, min_wall == 5,000 ms).
        for _ in range(5):
            seq = step_schema.apply_external_call_before(state, expected_step_seq=1, day=1000)
            step_schema.apply_external_call_after(
                state, output_bytes=10, duration_ms=1000, expected_step_seq=1, expected_call_seq=seq, day=1000
            )
        # Keep 1 call in flight to verify active_step slot schema & privacy.
        open_seq = step_schema.apply_call_before(
            state, "pairs", "initial", "planned", "unchanged",
            collected=True, expected_step_seq=1, day=1000,
        )
        self.assertEqual(open_seq, 6)
        step_schema.validate_arm_state(state, "lab", "variant")

        # Privacy check: serialized JSON contains only closed categories & ints.
        raw = json.dumps(state, sort_keys=True)
        for forbidden in ("thread", "pid", "uuid", "timestamp", str(os.getpid()), str(threading.get_ident())):
            self.assertNotIn(forbidden, raw)

        # Tamper 1: lower min_wall_duration_ms from 5000 to 1000 -> violates Dilworth (1 * 1000 < 5000)!
        bad_min_low = copy.deepcopy(state)
        bad_min_low["active_step"]["min_wall_duration_ms"] = 1000
        with self.assertRaises(step_schema.Refusal):
            step_schema.validate_arm_state(bad_min_low, "lab", "variant")

        # Tamper 2: raise min_wall_duration_ms above total duration -> rejected!
        bad_min_high = copy.deepcopy(state)
        bad_min_high["active_step"]["min_wall_duration_ms"] = 6000
        with self.assertRaises(step_schema.Refusal):
            step_schema.validate_arm_state(bad_min_high, "lab", "variant")

        # Tamper 3: forge peak_in_flight_calls = 2 and lower min_wall = 2000 -> still violates 2 * 2000 < 5000!
        bad_peak_dilworth = copy.deepcopy(state)
        bad_peak_dilworth["active_step"]["peak_in_flight_calls"] = 2
        bad_peak_dilworth["active_step"]["min_wall_duration_ms"] = 2000
        with self.assertRaises(step_schema.Refusal):
            step_schema.validate_arm_state(bad_peak_dilworth, "lab", "variant")

        # Tamper 4: forge peak_in_flight_calls > call_seq -> rejected!
        bad_peak_high = copy.deepcopy(state)
        bad_peak_high["active_step"]["peak_in_flight_calls"] = 99
        with self.assertRaises(step_schema.Refusal):
            step_schema.validate_arm_state(bad_peak_high, "lab", "variant")

        # Tamper 5: malformed in_flight_slots keys ("0", "06", "99" > call_seq, wrong group, prior_ms > min_wall)
        for mutator in (
            lambda s: s["active_step"]["in_flight_slots"].__setitem__("0", s["active_step"]["in_flight_slots"].pop("6")),
            lambda s: s["active_step"]["in_flight_slots"].__setitem__("06", s["active_step"]["in_flight_slots"].pop("6")),
            lambda s: s["active_step"]["in_flight_slots"].__setitem__("99", s["active_step"]["in_flight_slots"].pop("6")),
            lambda s: s["active_step"]["in_flight_slots"]["6"].__setitem__("group", "other"),
            lambda s: s["active_step"]["in_flight_slots"]["6"].__setitem__("purpose", "none"),
            lambda s: s["active_step"]["in_flight_slots"]["6"].__setitem__("prior_ms", 5001),
            lambda s: s["active_step"].__setitem__("call_seq", 99),
        ):
            bad = copy.deepcopy(state)
            mutator(bad)
            with self.assertRaises(step_schema.Refusal):
                step_schema.validate_arm_state(bad, "lab", "variant")

    def test_randomized_200_schedule_dag_oracle_floor_soundness_and_zero_duplicate_leaks(self) -> None:
        rng = random.Random(2026122604)
        stale_leaks = 0
        schedules_checked = 0
        duplicate_attacks = 0

        for _ in range(200):
            schedules_checked += 1
            state = step_schema.fresh_arm_state(
                "lab", "variant", 1000, bypass_observability="controller_observed"
            )
            step_schema.apply_begin_step(state, 1000)

            n_calls = rng.randint(1, 14)
            # Generate realistic nanosecond intervals [start_ns, end_ns] inside a step,
            # mixing sequential, parallel, out-of-order, staircase, and missing durations.
            sim_intervals: list[tuple[int, int, str, str, bool]] = []
            cursor_ns = rng.randint(0, 2_000_000)
            for _ in range(n_calls):
                if rng.random() < 0.45 and sim_intervals:
                    # Overlap with an earlier call (parallel or staircase).
                    base = rng.choice(sim_intervals)
                    start_ns = rng.randint(base[0], base[1])
                else:
                    # Strictly sequential after current cursor.
                    start_ns = cursor_ns + rng.randint(0, 500_000)
                dur_ns = rng.randint(0, 25_999_999)
                end_ns = start_ns + dur_ns
                if end_ns > cursor_ns:
                    cursor_ns = end_ns
                channel = rng.choice(step_schema.ALL_CALL_CHANNELS)
                purpose = rng.choice(step_schema.PURPOSE) if channel in step_schema.GROUPS else "none"
                missing_dur = rng.random() < 0.2
                sim_intervals.append((start_ns, end_ns, channel, purpose, missing_dur))

            # Build ordered event stream (before strictly before after on ties).
            events: list[tuple[int, int, int]] = []
            for idx, (s_ns, e_ns, _, _, _) in enumerate(sim_intervals):
                events.append((s_ns, 0, idx))
                events.append((e_ns, 1, idx))
            events.sort()

            step_start_ns = min(s for s, _, _, _, _ in sim_intervals)
            step_end_ns = max(e for _, e, _, _, _ in sim_intervals)
            step_wall_ms = (step_end_ns - step_start_ns) // 1_000_000

            call_seq_of: dict[int, int] = {}
            before_pos: dict[int, int] = {}
            finished_dag: list[tuple[int, int, int | None]] = []
            settled_seqs: list[tuple[int, str, str]] = []

            for ev_pos, (_, kind, idx) in enumerate(events):
                s_ns, e_ns, channel, purpose, missing_dur = sim_intervals[idx]
                if kind == 0:
                    if channel == "external":
                        seq = step_schema.apply_external_call_before(state, expected_step_seq=1, day=1000)
                    else:
                        seq = step_schema.apply_call_before(
                            state, channel, purpose if channel != "other" else "unknown",
                            "unknown", "unchanged", collected=True, expected_step_seq=1, day=1000,
                        )
                    call_seq_of[idx] = seq
                    before_pos[idx] = ev_pos
                else:
                    seq = call_seq_of[idx]
                    dur_ms = None if missing_dur else (e_ns - s_ns) // 1_000_000
                    if channel == "external":
                        step_schema.apply_external_call_after(
                            state, output_bytes=100, duration_ms=dur_ms,
                            expected_step_seq=1, expected_call_seq=seq, day=1000,
                        )
                    else:
                        step_schema.apply_call_after(
                            state, channel, "complete",
                            purpose=None if channel == "other" else purpose,
                            output_bytes=100, duration_ms=dur_ms,
                            expected_step_seq=1, expected_call_seq=seq, day=1000,
                        )
                    finished_dag.append((before_pos[idx], ev_pos, dur_ms))
                    settled_seqs.append((seq, channel, purpose))

                    # Attack: replay a random settled call_seq right now!
                    dup_seq, dup_chan, dup_purp = rng.choice(settled_seqs)
                    duplicate_attacks += 1
                    try:
                        if dup_chan == "external":
                            step_schema.apply_external_call_after(
                                state, output_bytes=1, duration_ms=1,
                                expected_step_seq=1, expected_call_seq=dup_seq, day=1000,
                            )
                        else:
                            step_schema.apply_call_after(
                                state, dup_chan, "complete",
                                purpose=None if dup_chan == "other" else dup_purp,
                                output_bytes=1, duration_ms=1,
                                expected_step_seq=1, expected_call_seq=dup_seq, day=1000,
                            )
                    except step_schema.Refusal as exc:
                        self.assertEqual(str(exc), "stale_call_lease")
                    else:
                        stale_leaks += 1

                # Every intermediate state matches the exact DAG longest-path oracle AND passes schema validation!
                expected_min = _exact_dag_longest_path(finished_dag)
                self.assertEqual(state["active_step"]["min_wall_duration_ms"], expected_min)
                step_schema.validate_arm_state(state, "lab", "variant")

            # Floor-rounded true step wall time MUST ALWAYS satisfy >= min_wall_duration_ms,
            # under BOTH elapsed-floor `(e - s) // 1e6` AND timestamp-difference `e//1e6 - s//1e6`!
            final_min = state["active_step"]["min_wall_duration_ms"]
            self.assertLessEqual(final_min, step_wall_ms)
            ts_step_wall_ms = (step_end_ns // 1_000_000) - (step_start_ns // 1_000_000)
            ts_dag = [
                (
                    b_pos,
                    a_pos,
                    None if d_ms is None else (sim_intervals[i][1] // 1_000_000) - (sim_intervals[i][0] // 1_000_000),
                )
                for i, (b_pos, a_pos, d_ms) in zip(
                    [idx for _, kind, idx in events if kind == 1],
                    finished_dag,
                )
            ]
            self.assertLessEqual(_exact_dag_longest_path(ts_dag), ts_step_wall_ms)
            if final_min > 0:
                with self.assertRaisesRegex(step_schema.Refusal, "inconsistent_step_duration"):
                    step_schema.apply_finish_step(
                        copy.deepcopy(state),
                        outcome="first_pass", verification="verified_correct", ack="confirmed",
                        wall_duration_ms=final_min - 1, expected_step_seq=1, day=1000,
                    )
            step_schema.apply_finish_step(
                state,
                outcome="first_pass", verification="verified_correct", ack="confirmed",
                wall_duration_ms=step_wall_ms, expected_step_seq=1, day=1000,
            )
            step_schema.validate_arm_state(state, "lab", "variant")

        self.assertEqual(schedules_checked, 200)
        self.assertGreater(duplicate_attacks, 1000)
        self.assertEqual(stale_leaks, 0)

    # ------------------------------------------------------------------
    # (3) Astra review 2dd39f0 finding #1: Mandatory call_seq on StepLease
    #     (no Busy, no thread-ID guessing) & adapter token forwarding
    # ------------------------------------------------------------------

    def test_astra_no_busy_untokened_duplicate_cannot_fabricate_full_observed_win(self) -> None:
        # Even WITHOUT Busy, before1 -> after1(100) -> before2 -> stale untokened after1(100)
        # -> skipped after2(10_000) must NEVER close call 2 or fabricate full_observed_win
        # against a 2x1000 control with expected_steps=1 (tested on both external and other).
        for channel in ("external", "other"):
            with self.subTest(channel=channel):
                tdir = self.base / f"astra_nobusy_{channel}"
                tdir.mkdir(mode=0o700)
                env = {**self.env, "XDG_STATE_HOME": str(tdir)}
                store = TrialStore.init(
                    tdir,
                    sample="lab",
                    env=env,
                    bypass_observability="controller_observed",
                    token_truth="api_usage",
                    day=1000,
                    day_provider=lambda: 1000,
                )
                ctrl = store.arm("control")
                var = store.arm("variant")

                # Control: 1 step with 2 calls x 1,000 B (2,000 B total).
                c_lease = ctrl.begin_step(auto_finish=False)
                for _ in range(2):
                    if channel == "external":
                        cs = c_lease.on_external_call_before()
                        c_lease.on_external_call_after(output_bytes=1000, duration_ms=10, call_seq=cs)
                    else:
                        cs = c_lease.on_call_before(BroxyGroup.OTHER, ActionSpec.start(), collected=True)
                        c_lease.on_call_after(
                            BroxyGroup.OTHER, ActionSpec.start(), CallDeliveryOutcome.COMPLETE,
                            output_bytes=1000, duration_ms=10, collected=True, call_seq=cs,
                        )
                if channel == "other":
                    subprocess.run(
                        [self.cli, "feedback", "step", "--case", "first_pass"],
                        env={**env, "XDG_STATE_HOME": str(ctrl.root)},
                        check=True, capture_output=True, timeout=10,
                    )
                c_lease.finish(
                    outcome=StepOutcome.FIRST_PASS,
                    verification=VerificationVerdict.VERIFIED_CORRECT,
                    ack=StepDelivery.SKIPPED_EMPTY if channel == "external" else StepDelivery.CONFIRMED,
                    wall_duration_ms=100,
                    tokens=(500, 0, 100),
                )

                # Variant: before1 -> after1(100) -> before2 -> stale untokened after1(100) -> skip after2(10_000)!
                v_lease = var.begin_step(auto_finish=False)
                if channel == "external":
                    c1 = v_lease.on_external_call_before()
                    self.assertEqual(c1, 1)
                    v_lease.on_external_call_after(output_bytes=100, duration_ms=10, call_seq=c1)
                    c2 = v_lease.on_external_call_before()
                    self.assertEqual(c2, 2)
                    # Untokened duplicate MUST refuse missing_call_seq without rebinding to call 2!
                    with self.assertRaisesRegex(step_schema.Refusal, "missing_call_seq"):
                        v_lease.on_external_call_after(output_bytes=100, duration_ms=10)
                    # Stale c1 duplicate MUST refuse stale_call_lease without rebinding to call 2!
                    with self.assertRaisesRegex(step_schema.Refusal, "stale_call_lease"):
                        v_lease.on_external_call_after(output_bytes=100, duration_ms=10, call_seq=c1)
                    # Invalid call_seq values refused!
                    for bad in (0, -1, True, "2"):
                        with self.assertRaises(step_schema.Refusal):
                            v_lease.on_external_call_after(output_bytes=100, duration_ms=10, call_seq=bad)  # type: ignore[arg-type]
                else:
                    c1 = v_lease.on_call_before(BroxyGroup.OTHER, ActionSpec.start(), collected=True)
                    self.assertEqual(c1, 1)
                    v_lease.on_call_after(
                        BroxyGroup.OTHER, ActionSpec.start(), CallDeliveryOutcome.COMPLETE,
                        output_bytes=100, duration_ms=10, collected=True, call_seq=c1,
                    )
                    c2 = v_lease.on_call_before(BroxyGroup.OTHER, ActionSpec.start(), collected=True)
                    self.assertEqual(c2, 2)
                    with self.assertRaisesRegex(step_schema.Refusal, "missing_call_seq"):
                        v_lease.on_call_after(
                            BroxyGroup.OTHER, ActionSpec.start(), CallDeliveryOutcome.COMPLETE,
                            output_bytes=100, duration_ms=10, collected=True,
                        )
                    with self.assertRaisesRegex(step_schema.Refusal, "stale_call_lease"):
                        v_lease.on_call_after(
                            BroxyGroup.OTHER, ActionSpec.start(), CallDeliveryOutcome.COMPLETE,
                            output_bytes=100, duration_ms=10, collected=True, call_seq=c1,
                        )
                    for bad in (0, -1, True, "2"):
                        with self.assertRaises(step_schema.Refusal):
                            v_lease.on_call_after(
                                BroxyGroup.OTHER, ActionSpec.start(), CallDeliveryOutcome.COMPLETE,
                                output_bytes=100, duration_ms=10, collected=True, call_seq=bad,  # type: ignore[arg-type]
                            )

                # Slot "2" MUST remain in flight on disk; finish() MUST refuse!
                disk = var.load()
                self.assertEqual(list(disk["active_step"]["in_flight_slots"]), ["2"])
                with self.assertRaisesRegex(step_schema.Refusal, "call_in_flight"):
                    v_lease.finish(
                        outcome=StepOutcome.FIRST_PASS,
                        verification=VerificationVerdict.VERIFIED_CORRECT,
                        ack=StepDelivery.SKIPPED_EMPTY if channel == "external" else StepDelivery.CONFIRMED,
                        wall_duration_ms=100,
                        tokens=(100, 0, 20),
                    )
                code_cmp, out_cmp, _ = self.cli_call("compare", "--expected-steps", "1", env=env)
                self.assertEqual(code_cmp, 3)
                cmp_data = json.loads(out_cmp)
                self.assertEqual(cmp_data["verdict"]["proven_scope"], "none")
                self.assertNotIn(cmp_data["verdict"]["status"], ("broxy_scoped_win", "full_observed_win"))
                self.assertIsNone(cmp_data["arms"]["variant"]["metrics"]["total_output_bytes"]["conservative_upper"])

    def test_adapter_forwards_call_seq_across_nested_parallel_timeout_and_exception_paths(self) -> None:
        from agent_actions import StepClosedError

        store = self._init_store()
        ctrl = store.arm("control")
        var = store.arm("variant")

        # 1. Nested same-thread `step.external_call()` + inner `step.call()` + parallel threads!
        c_lease = ctrl.begin_step(auto_finish=False)
        errors: list[BaseException] = []
        with BroxyActions(self.cli, env=scenario._arm_env(ctrl)).step(observer=c_lease) as step:
            with step.external_call() as outer:
                with step.external_call() as inner:
                    inner.record(output_bytes=120, duration_ms=15)
                res_in = step.call(
                    ["run", "--", "nested_broxy"],
                    env=scenario._sim_env(ctrl, in_bytes=500, out_bytes=80),
                )
                self.assertEqual(res_in.returncode, 0)
                outer.record(output_bytes=450, duration_ms=40)

            # Exception inside nested `step.external_call()` still forwards BOTH call_seq tokens!
            with self.assertRaisesRegex(ValueError, "nested_boom"):
                with step.external_call() as exc_outer:
                    with step.external_call() as exc_inner:
                        exc_inner.record(output_bytes=30, duration_ms=5)
                        raise ValueError("nested_boom")

            # Parallel threads doing mixed external_call and Broxy calls simultaneously!
            barrier = threading.Barrier(2)

            def par_worker(idx: int) -> None:
                try:
                    with step.external_call() as ext:
                        barrier.wait(timeout=5)
                        ext.record(output_bytes=100 * idx, duration_ms=10 * idx)
                    step.call(
                        ["run", "--", f"par_{idx}"],
                        env=scenario._sim_env(ctrl, in_bytes=200, out_bytes=50 * idx),
                    )
                except BaseException as exc:
                    errors.append(exc)

            t1 = threading.Thread(target=par_worker, args=(1,))
            t2 = threading.Thread(target=par_worker, args=(2,))
            t1.start()
            t2.start()
            t1.join(timeout=10)
            t2.join(timeout=10)
            self.assertEqual(errors, [])
            step.confirm_solved()

        self.assertFalse(step.observer_failed)
        disk_c = ctrl.load()
        self.assertEqual(disk_c["active_step"]["in_flight_calls"], 0)
        self.assertEqual(disk_c["active_step"]["external_in_flight"], 0)
        self.assertEqual(disk_c["active_step"]["external_calls"], 6)
        self.assertGreaterEqual(disk_c["active_step"]["peak_in_flight_calls"], 2)
        self.assertEqual(
            disk_c["active_step"]["external_output_bytes"],
            120 + 450 + 30 + 100 + 200,
        )
        self.assertEqual(disk_c["active_step"]["external_unmeasured_output_calls"], 1)  # exc_outer unrecorded
        closed_ms = step.accounting.wall_duration_ms
        self.assertIsNotNone(closed_ms)
        c_lease.finish(
            verification=VerificationVerdict.VERIFIED_CORRECT,
            wall_duration_ms=max(closed_ms, disk_c["active_step"]["min_wall_duration_ms"]),
            tokens=(100, 0, 20),
        )

        # 2. TimeoutExpired, pre-spawn OSError, and _enter_external StepClosedError all forward call_seq!
        v_lease = var.begin_step(auto_finish=False)
        sleep_cli = self.base / "sleep-broxy"
        with os.fdopen(
            os.open(sleep_cli, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o700),
            "w",
            encoding="utf-8",
        ) as f:
            f.write("#!/bin/sh\nsleep 2\n")

        with BroxyActions(sleep_cli, env=scenario._arm_env(var)).step(observer=v_lease) as v_step:
            with self.assertRaises(subprocess.TimeoutExpired):
                v_step.call(["run", "--", "slow"], timeout=0.05)
            # Timeout path forwarded call_seq cleanly -> in_flight_calls == 0 on disk!
            self.assertEqual(var.load()["active_step"]["in_flight_calls"], 0)
            self.assertEqual(var.load()["groups"]["pairs"]["partial"], 1)
            self.assertFalse(v_step.observer_failed)

            with patch("agent_actions.adapter._spawn_process", side_effect=OSError("spawn_boom")):
                with self.assertRaisesRegex(OSError, "spawn_boom"):
                    v_step.call(["run", "--", "spawn_fail"])
            # Pre-spawn OSError path forwarded call_seq cleanly -> in_flight_calls == 0 on disk!
            self.assertEqual(var.load()["active_step"]["in_flight_calls"], 0)
            self.assertEqual(var.load()["groups"]["pairs"]["failed"], 1)
            self.assertTrue(v_step.observer_failed)

        # 3. _enter_external failure path (step closed right after on_external_call_before):
        tdir3 = self.base / "enter_ext_fail"
        tdir3.mkdir(mode=0o700)
        env3 = {**self.env, "XDG_STATE_HOME": str(tdir3)}
        store3 = TrialStore.init(
            tdir3, sample="lab", env=env3, bypass_observability="controller_observed",
            day=1000, day_provider=lambda: 1000,
        )
        arm3 = store3.arm("control")
        lease3 = arm3.begin_step(auto_finish=False)
        step3 = BroxyActions(self.cli, env=scenario._arm_env(arm3)).step(observer=lease3)
        orig_ext_before = lease3.on_external_call_before

        def close_during_before(*a, **kw):
            seq = orig_ext_before(*a, **kw)
            # Simulate concurrent close before _enter_external runs!
            step3._machine.plan_close(aborted_by_exception=False, feedback_enabled=False, scope_consistent=True)
            return seq

        with patch.object(lease3, "on_external_call_before", side_effect=close_during_before):
            with self.assertRaises(StepClosedError):
                with step3.external_call():
                    pass
        # Even on _enter_external failure, call_seq was forwarded so slot closed cleanly on disk!
        self.assertEqual(arm3.load()["active_step"]["external_in_flight"], 0)


if __name__ == "__main__":
    unittest.main()
