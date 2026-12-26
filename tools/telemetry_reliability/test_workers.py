"""Adversarial worker-supervision, manifest-reconciliation, and contention tests.

Empirically verifies:
1. Closed-manifest worker supervision (`WorkerCohort`): every planned worker role
   across Scenarios 2, 3, 4, and 5 reports exceptions and missing results without
   raw text, tracebacks, deadlocks, or privacy leaks.
2. Exact Astra #3 counterexamples:
   - `storage.status=[]` killing concurrent readers never produces a passing report.
   - `OSError` on one convoy writer (7/8 writes) fails both exception and manifest checks.
3. Exact Astra #4 counterexamples:
   - All concurrent reads returning `lock_timeout` with only final `reader_id=999`
     returning `read_ok` fails strict concurrent-read and write-overlap checks.
   - Concurrent reads succeeding only during idle/non-write phases (zero overlap with
     confirmed writes) fail the real write-contention criterion.
4. Speed-independent stability of compliant targets under asymmetric read/write latency.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock


_TOOLS_DIR = Path(__file__).resolve().parent.parent
if str(_TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(_TOOLS_DIR))

from telemetry_reliability import scenarios, test_reliability, verify  # noqa: E402
from telemetry_reliability.model import (  # noqa: E402
    CheckRecorder,
    ReadOutcomeClass,
    ReadTraceEntry,
    STEP_CODES,
    StepLedgerEntry,
    StepOutcomeClass,
    audit_no_leaks,
    zero_steps,
)
from telemetry_reliability.sandbox import PRIVACY_CANARY_MARKER, Sandbox, run_cli  # noqa: E402
from telemetry_reliability.scenarios import (  # noqa: E402
    FINAL_QUIESCENT_READER_ID,
    PROFILES,
    WorkerCohort,
    WorkerExceptionClass,
    WorkerRole,
    WorkerSlot,
    WorkerState,
    _classify_exception,
    _reconcile_write_plan,
    _record_cohort_audit,
    evaluate_concurrent_read_contention,
)


def _write_custom_mock_cli(directory: Path, name: str, script_body: str) -> str:
    py_script = directory / f"mock_{name}.py"
    py_script.write_text(script_body, encoding="utf-8")
    os.chmod(py_script, stat.S_IRUSR | stat.S_IWUSR)
    launcher = directory / f"mock_{name}.sh"
    launcher.write_text(
        f"#!/bin/sh\nexec {sys.executable!r} -I -B {str(py_script)!r} \"$@\"\n",
        encoding="utf-8",
    )
    os.chmod(launcher, stat.S_IRWXU)
    return str(launcher)


def _write_reference_mock_with_hook(
    directory: Path,
    name: str,
    *,
    efficiency_patch: str = "",
    step_patch: str = "",
) -> str:
    base = test_reliability.MOCK_CLI_TEMPLATE.format(mode="reference")
    if efficiency_patch:
        marker = "def emit_report(now, p_days, o_days, h_days):\n"
        assert marker in base
        base = base.replace(marker, marker + efficiency_patch, 1)
    if step_patch:
        marker = "def cmd_step(code):\n"
        assert marker in base
        base = base.replace(marker, marker + step_patch, 1)
    return _write_custom_mock_cli(directory, name, base)


class PureWorkerSupervisionTests(unittest.TestCase):
    def test_exception_classifier_closed_vocabulary_never_leaks_canary(self) -> None:
        secret_cls = type(f"Leak_{PRIVACY_CANARY_MARKER}_Err", (Exception,), {})
        secret_base = type(f"BaseLeak_{PRIVACY_CANARY_MARKER}", (BaseException,), {})

        cases: tuple[tuple[BaseException, WorkerExceptionClass], ...] = (
            (threading.BrokenBarrierError("b"), WorkerExceptionClass.BROKEN_BARRIER),
            (TimeoutError("t"), WorkerExceptionClass.TIMEOUT_ERROR),
            (OSError(f"io {PRIVACY_CANARY_MARKER}"), WorkerExceptionClass.OS_ERROR),
            (TypeError("unhashable type: 'list'"), WorkerExceptionClass.TYPE_ERROR),
            (ValueError("bad"), WorkerExceptionClass.VALUE_ERROR),
            (KeyError("k"), WorkerExceptionClass.KEY_ERROR),
            (IndexError("i"), WorkerExceptionClass.INDEX_ERROR),
            (AttributeError("a"), WorkerExceptionClass.ATTRIBUTE_ERROR),
            (AssertionError("x"), WorkerExceptionClass.ASSERTION_ERROR),
            (RuntimeError("r"), WorkerExceptionClass.RUNTIME_ERROR),
            (ZeroDivisionError("0"), WorkerExceptionClass.ARITHMETIC_ERROR),
            (SystemExit(0), WorkerExceptionClass.SYSTEM_EXIT),
            (secret_cls(f"raw {PRIVACY_CANARY_MARKER}"), WorkerExceptionClass.UNEXPECTED_EXCEPTION),
            (secret_base(f"raw {PRIVACY_CANARY_MARKER}"), WorkerExceptionClass.BASE_EXCEPTION),
        )
        for exc, expected in cases:
            classified = _classify_exception(exc)
            self.assertEqual(classified, expected)
            self.assertNotIn(PRIVACY_CANARY_MARKER, classified.value)

    def test_worker_cohort_aborts_barrier_peers_immediately_without_leaks(self) -> None:
        cohort = WorkerCohort("test_barrier_abort", use_barrier=True)

        def _failing_worker(_slot: WorkerSlot) -> WorkerState | None:
            raise OSError(f"disk error {PRIVACY_CANARY_MARKER} /secret/path")

        def _peer_worker(_slot: WorkerSlot) -> WorkerState | None:
            cohort.wait_barrier(timeout=5.0)
            return WorkerState.COMPLETED

        cohort.add_worker(WorkerRole.WRITER, "writer_0", _failing_worker, planned_writes=1)
        for idx in range(1, 5):
            cohort.add_worker(WorkerRole.WRITER, f"writer_{idx}", _peer_worker, planned_writes=1)

        t0 = time.monotonic()
        audit = cohort.run(join_timeout_s=5.0)
        elapsed = time.monotonic() - t0

        self.assertLess(elapsed, 1.5, "barrier peers must abort immediately instead of stalling 5s")
        self.assertFalse(audit.ok)
        self.assertEqual(audit.planned_workers, 5)
        self.assertEqual(audit.failed_workers, 1)
        self.assertEqual(audit.aborted_workers, 4)
        self.assertEqual(audit.completed_workers, 0)
        self.assertEqual(audit.exceptions_by_role, {"writer": 1})
        self.assertEqual(audit.exceptions_by_class, {"os_error": 1})
        self.assertEqual(audit.missing_worker_writes, 5)

        rec = CheckRecorder()
        summary = _record_cohort_audit(rec, "wave", audit)
        serialized = json.dumps({"summary": summary, "failures": rec.failure_counts}, sort_keys=True)
        self.assertEqual(audit_no_leaks(serialized, [PRIVACY_CANARY_MARKER, "/secret/path"]), 0)
        self.assertIn("wave_worker_exception_writer", rec.failure_counts)
        self.assertIn("wave_worker_exception_class_os_error", rec.failure_counts)

    def test_worker_cohort_catches_system_exit_and_silent_missing_results(self) -> None:
        # 1) SystemExit inherits from BaseException, not Exception.
        c_exit = WorkerCohort("test_sysexit")
        c_exit.add_worker(
            WorkerRole.READER,
            "reader_0",
            lambda _slot: (_ for _ in ()).throw(SystemExit(0)),
            planned_reads=1,
        )
        a_exit = c_exit.run(join_timeout_s=2.0)
        self.assertFalse(a_exit.ok)
        self.assertEqual(a_exit.exceptions_by_class, {"system_exit": 1})

        # 2) Silent early return with missing writes, reads, auto runs, and incomplete stages.
        c_silent = WorkerCohort("test_silent_drop")
        c_silent.add_worker(
            WorkerRole.WRITER,
            "writer_0",
            lambda _slot: WorkerState.COMPLETED,
            planned_writes=3,
        )
        c_silent.add_worker(
            WorkerRole.READER,
            "reader_0",
            lambda _slot: WorkerState.COMPLETED,
            min_reads=1,
        )
        c_silent.add_worker(
            WorkerRole.AUTO_HAMMER,
            "auto_0",
            lambda _slot: WorkerState.COMPLETED,
            min_auto_runs=1,
        )
        c_silent.add_worker(
            WorkerRole.CHURNER,
            "churner_0",
            lambda _slot: WorkerState.COMPLETED,
            require_all_stages=True,
        )
        a_silent = c_silent.run(join_timeout_s=2.0)
        self.assertFalse(a_silent.ok)
        self.assertEqual(a_silent.missing_worker_writes, 3)
        self.assertEqual(a_silent.under_min_read_workers, 1)
        self.assertEqual(a_silent.under_min_auto_workers, 1)
        self.assertEqual(a_silent.incomplete_stage_workers, 1)

    def test_worker_cohort_detects_hung_worker_timeout(self) -> None:
        release = threading.Event()
        cohort = WorkerCohort("test_hang")

        def _hung(_slot: WorkerSlot) -> WorkerState | None:
            release.wait(timeout=5.0)
            return WorkerState.COMPLETED

        cohort.add_worker(WorkerRole.READER, "reader_0", _hung, min_reads=1)
        try:
            t0 = time.monotonic()
            audit = cohort.run(join_timeout_s=0.15)
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 1.5)
            self.assertFalse(audit.ok)
            self.assertEqual(audit.timed_out_workers, 1)
            self.assertEqual(audit.completed_workers, 0)
        finally:
            release.set()

    def test_reaped_failure_cannot_become_success_in_sandbox(self) -> None:
        spawn = subprocess.Popen

        def consumed(*args, **kwargs):
            child = spawn(*args, **kwargs)
            pid, status = os.waitpid(child.pid, 0)
            self.assertEqual(pid, child.pid)
            self.assertEqual(os.waitstatus_to_exitcode(status), 7)
            return child

        with tempfile.TemporaryDirectory() as root:
            sandbox = Sandbox.create(Path(root), "consumed")
            with mock.patch.object(subprocess, "Popen", side_effect=consumed):
                result = run_cli(
                    "/bin/sh", ["-c", "echo recorded locally; exit 7"],
                    sandbox=sandbox, feedback="1", efficiency="1",
                )
        self.assertIsNone(result.returncode)
        self.assertFalse(result.timed_out)
        self.assertEqual(result.stdout, b"")

    def test_sandbox_discards_oversized_reply_instead_of_parsing_prefix(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            result = run_cli(
                "/bin/sh", ["-c", "printf '{}'; head -c 1048576 /dev/zero"],
                sandbox=Sandbox.create(Path(root), "oversize"),
                feedback="0", efficiency="0",
            )
        self.assertIsNone(result.returncode)
        self.assertEqual(result.stdout, b"")

    def test_timeout_survives_finish_between_is_alive_and_lock(self) -> None:
        cohort = WorkerCohort("late")
        release = threading.Event()
        is_alive = threading.Thread.is_alive
        observed = []

        def finish(_slot: WorkerSlot) -> WorkerState:
            release.wait(timeout=3.0)
            return WorkerState.COMPLETED

        def observed_alive(thread):
            alive = is_alive(thread)
            if alive and not release.is_set():
                observed.append(True)
                release.set()
                thread.join(timeout=2.0)
                self.assertFalse(is_alive(thread))
            return alive

        cohort.add_worker(WorkerRole.WRITER, "writer", finish)
        with mock.patch.object(threading.Thread, "is_alive", observed_alive):
            audit = cohort.run(join_timeout_s=0.05)
        self.assertTrue(observed)
        self.assertFalse(audit.ok)
        self.assertEqual(audit.timed_out_workers, 1)
        self.assertEqual(audit.completed_workers, 0)

    def test_cleanup_after_timeout_is_not_a_completed_run(self) -> None:
        cohort = WorkerCohort("expired")

        def finish_on_cancel(_slot: WorkerSlot) -> WorkerState:
            cohort.abort_event.wait(timeout=2.0)
            return WorkerState.COMPLETED

        cohort.add_worker(WorkerRole.READER, "reader", finish_on_cancel)
        audit = cohort.run(join_timeout_s=0.1)
        self.assertFalse(audit.ok)
        self.assertEqual(audit.timed_out_workers, 1)
        self.assertEqual(cohort.audit().completed_workers, 0)

    def test_worker_must_report_completion_explicitly(self) -> None:
        for outcome in (None, WorkerState.RUNNING, WorkerState.TIMED_OUT):
            with self.subTest(outcome=outcome):
                cohort = WorkerCohort("no_completion")
                cohort.add_worker(WorkerRole.READER, "reader", lambda _slot: outcome)
                self.assertFalse(cohort.run().ok)

    def test_worker_cohort_handles_thread_start_failure_cleanly(self) -> None:
        cohort = WorkerCohort("test_start_fail", use_barrier=True)
        for i in range(4):
            cohort.add_worker(
                WorkerRole.WRITER,
                f"writer_{i}",
                lambda _slot: (cohort.wait_barrier(timeout=5.0), WorkerState.COMPLETED)[1],
                planned_writes=1,
            )

        real_start = threading.Thread.start
        calls = 0

        def _flaky_start(th: threading.Thread) -> None:
            nonlocal calls
            calls += 1
            if calls == 3:
                raise RuntimeError("can't start new thread")
            real_start(th)

        with mock.patch.object(threading.Thread, "start", _flaky_start):
            audit = cohort.run(join_timeout_s=3.0)

        self.assertFalse(audit.ok)
        self.assertEqual(audit.failed_workers, 1)
        self.assertEqual(audit.exceptions_by_class, {"runtime_error": 1})
        self.assertEqual(audit.completed_workers, 0)

    def test_write_plan_reconciliation_catches_missing_duplicate_and_wrong_code(self) -> None:
        planned = [(i, STEP_CODES[i % len(STEP_CODES)]) for i in range(8)]
        exact = [
            StepLedgerEntry(seq=s, code=c, t_start_ns=10, t_end_ns=20, outcome=StepOutcomeClass.CONFIRMED)
            for s, c in planned
        ]
        self.assertTrue(_reconcile_write_plan(planned, exact).ok)

        # Missing 1 of 8 (convoy 7/8).
        missing_one = _reconcile_write_plan(planned, exact[:-1])
        self.assertFalse(missing_one.ok)
        self.assertEqual(missing_one.missing_count, 1)
        self.assertEqual(missing_one.unexpected_or_duplicate_count, 0)

        # Spoofed 8/8 by duplicating entry 0 and dropping entry 7.
        dup_spoof = _reconcile_write_plan(planned, [*exact[:-1], exact[0]])
        self.assertFalse(dup_spoof.ok)
        self.assertEqual(dup_spoof.missing_count, 1)
        self.assertEqual(dup_spoof.unexpected_or_duplicate_count, 1)

        # Wrong step code for seq 7.
        wrong_code_entry = StepLedgerEntry(
            seq=7, code="unknown", t_start_ns=10, t_end_ns=20, outcome=StepOutcomeClass.CONFIRMED
        )
        wrong_code = _reconcile_write_plan(planned, [*exact[:-1], wrong_code_entry])
        self.assertFalse(wrong_code.ok)
        self.assertEqual(wrong_code.missing_count, 1)
        self.assertEqual(wrong_code.unexpected_or_duplicate_count, 1)

    def test_concurrent_read_contention_excludes_final_999_and_requires_overlap(self) -> None:
        base = zero_steps()
        ledger = [
            StepLedgerEntry(0, "first_pass", 100, 200, StepOutcomeClass.CONFIRMED),
            StepLedgerEntry(1, "recovered", 300, 400, StepOutcomeClass.CONFIRMED),
        ]

        # Exact Astra #4: 84 concurrent reads all lock_timeout + final 999 READ_OK.
        timeouts_84 = [
            ReadTraceEntry(i, i % 2, 100 + i, 120 + i, ReadOutcomeClass.READ_LOCK_TIMEOUT, None, None)
            for i in range(84)
        ]
        final_999 = ReadTraceEntry(
            84,
            FINAL_QUIESCENT_READER_ID,
            500,
            520,
            ReadOutcomeClass.READ_OK,
            {**base, "first_pass": 1, "recovered": 1},
            {**base, "first_pass": 1, "recovered": 1},
        )
        audit_clean = evaluate_concurrent_read_contention(base, ledger, timeouts_84)
        self.assertTrue(audit_clean.final_read_excluded)
        self.assertEqual(audit_clean.concurrent_read_ok_total, 0)
        self.assertEqual(audit_clean.concurrent_read_lock_timeout_total, 84)
        self.assertEqual(audit_clean.write_overlapping_read_ok, 0)
        self.assertEqual(audit_clean.midstream_read_ok, 0)

        # Even if final 999 is accidentally passed into concurrent_reads, it is never counted!
        audit_mixed = evaluate_concurrent_read_contention(base, ledger, [*timeouts_84, final_999])
        self.assertFalse(audit_mixed.final_read_excluded)
        self.assertEqual(audit_mixed.concurrent_read_ok_total, 0)
        self.assertEqual(audit_mixed.write_overlapping_read_ok, 0)

        # Idle-gap read (midstream, but zero overlap with any confirmed write).
        idle_read = ReadTraceEntry(
            0,
            0,
            220,
            280,
            ReadOutcomeClass.READ_OK,
            {**base, "first_pass": 1},
            {**base, "first_pass": 1},
        )
        audit_idle = evaluate_concurrent_read_contention(base, ledger, [idle_read])
        self.assertEqual(audit_idle.concurrent_read_ok_total, 1)
        self.assertEqual(audit_idle.midstream_read_ok, 1)
        self.assertEqual(audit_idle.write_overlapping_read_ok, 0)

        # Stalled read (overlaps write interval, but only sees final post-storm total).
        stalled_read = ReadTraceEntry(
            0,
            0,
            150,
            500,
            ReadOutcomeClass.READ_OK,
            {**base, "first_pass": 1, "recovered": 1},
            {**base, "first_pass": 1, "recovered": 1},
        )
        audit_stalled = evaluate_concurrent_read_contention(base, ledger, [stalled_read])
        self.assertEqual(audit_stalled.write_overlapping_read_ok, 1)
        self.assertEqual(audit_stalled.midstream_read_ok, 0)

        split = evaluate_concurrent_read_contention(base, ledger, [idle_read, stalled_read])
        self.assertEqual(split.write_overlapping_read_ok, 1)
        self.assertEqual(split.midstream_read_ok, 1)
        self.assertEqual(split.overlapping_midstream_read_ok, 0)

        # Real write-contending midstream read satisfies all criteria.
        real_read = ReadTraceEntry(
            0,
            0,
            150,
            260,
            ReadOutcomeClass.READ_OK,
            {**base, "first_pass": 1},
            {**base, "first_pass": 1},
        )
        audit_real = evaluate_concurrent_read_contention(base, ledger, [real_read])
        self.assertTrue(audit_real.final_read_excluded)
        self.assertEqual(audit_real.concurrent_read_ok_total, 1)
        self.assertEqual(audit_real.write_overlapping_read_ok, 1)
        self.assertEqual(audit_real.midstream_read_ok, 1)
        self.assertEqual(audit_real.overlapping_midstream_read_ok, 1)


class ControlledRoleFailureTests(unittest.TestCase):
    """Inject controlled crashes into EVERY worker role across Scenarios 2, 3, 4, and 5."""

    def setUp(self) -> None:
        tmp_root = os.environ.get("TMPDIR", "")
        if not tmp_root or not os.path.isdir(tmp_root):
            self.skipTest("TMPDIR must be set (run via vint-ramshift)")
        self._tmp = tempfile.TemporaryDirectory(prefix="bxtel_wk_", dir=tmp_root)
        self.tmp_dir = Path(self._tmp.name)
        os.chmod(self.tmp_dir, 0o700)
        self.tmp_root = tmp_root
        self.ref_cli = test_reliability._write_mock_cli(self.tmp_dir, "reference")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _subroot(self, slug: str) -> Path:
        path = self.tmp_dir / slug
        path.mkdir(mode=0o700)
        os.chmod(path, 0o700)
        return path

    def _assert_no_leaks(self, payload: object) -> None:
        serialized = json.dumps(payload, sort_keys=True)
        self.assertEqual(
            audit_no_leaks(
                serialized,
                [PRIVACY_CANARY_MARKER, self.ref_cli, self.tmp_root, str(self.tmp_dir)],
            ),
            0,
        )

    def test_scenario2_matrix_dual_writer_oserror_returns_closed_failure_not_assertion(self) -> None:
        real_submit = scenarios._submit_step
        siblings_done = threading.Event()
        done_lock = threading.Lock()
        done_count = 0

        def _fault_submit(cli_path, sandbox, code, *, seq, extra_env=None):
            nonlocal done_count
            if seq == 11:
                siblings_done.wait(timeout=5.0)
                raise OSError(f"matrix dual boom {PRIVACY_CANARY_MARKER} {self.tmp_root}")
            res = real_submit(cli_path, sandbox, code, seq=seq, extra_env=extra_env)
            if seq in (9, 10, 12, 13):
                with done_lock:
                    done_count += 1
                    if done_count == 4:
                        siblings_done.set()
            return res

        with mock.patch.object(scenarios, "_submit_step", side_effect=_fault_submit):
            res = scenarios.scenario_lock_mode_matrix_3x3(
                self.ref_cli, self._subroot("s2_fault"), self.tmp_root
            )

        self.assertFalse(res["ok"])
        self.assertIn("matrix_dual_zero_worker_exceptions", res["failure_counts"])
        self.assertIn("matrix_dual_worker_exception_dual_writer", res["failure_counts"])
        self.assertIn("matrix_dual_worker_exception_class_os_error", res["failure_counts"])
        self.assertIn("matrix_planned_writes_reconciled", res["failure_counts"])
        self.assertEqual(res["aggregates"]["plan"]["planned_writes"], 14)
        self.assertEqual(res["aggregates"]["plan"]["observed_writes"], 13)
        self.assertEqual(res["aggregates"]["plan"]["missing_writes"], 1)
        self._assert_no_leaks(res)

    def test_scenario3_convoy_writer_oserror_7_of_8_always_fails(self) -> None:
        """Exact Astra #3: OSError on 1 of 5 Wave B writers (exact 7/8 writes) MUST fail."""
        real_submit = scenarios._submit_step
        siblings_done = threading.Event()
        done_lock = threading.Lock()
        done_count = 0

        def _fault_submit(cli_path, sandbox, code, *, seq, extra_env=None):
            nonlocal done_count
            if seq == 5:
                siblings_done.wait(timeout=5.0)
                raise OSError(f"convoy writer io {PRIVACY_CANARY_MARKER} {self.tmp_root}")
            res = real_submit(cli_path, sandbox, code, seq=seq, extra_env=extra_env)
            if seq in (3, 4, 6, 7):
                with done_lock:
                    done_count += 1
                    if done_count == 4:
                        siblings_done.set()
            return res

        with mock.patch.object(scenarios, "_submit_step", side_effect=_fault_submit):
            res = scenarios.scenario_ab_ba_no_deadlock_and_convoy_resistance(
                self.ref_cli, self._subroot("s3_writer_b"), self.tmp_root
            )

        self.assertFalse(res["ok"])
        self.assertEqual(res["aggregates"]["plan"]["planned_writes"], 8)
        self.assertEqual(res["aggregates"]["plan"]["observed_writes"], 7)
        self.assertEqual(res["aggregates"]["plan"]["missing_writes"], 1)
        self.assertEqual(res["aggregates"]["confirmed_total"], 7)
        self.assertIn("convoy_wave_b_zero_worker_exceptions", res["failure_counts"])
        self.assertIn("convoy_wave_b_worker_exception_writer", res["failure_counts"])
        self.assertIn("convoy_wave_b_worker_exception_class_os_error", res["failure_counts"])
        self.assertIn("convoy_planned_writes_reconciled", res["failure_counts"])
        self._assert_no_leaks(res)

    def test_scenario3_convoy_serial_writer_and_reader_faults_fail_closed(self) -> None:
        # 1) Serial writer crashes on 2nd of 3 steps in Wave A.
        real_submit = scenarios._submit_step

        def _fault_serial(cli_path, sandbox, code, *, seq, extra_env=None):
            if seq == 1:
                raise OSError(f"serial boom {PRIVACY_CANARY_MARKER}")
            return real_submit(cli_path, sandbox, code, seq=seq, extra_env=extra_env)

        with mock.patch.object(scenarios, "_submit_step", side_effect=_fault_serial):
            res_serial = scenarios.scenario_ab_ba_no_deadlock_and_convoy_resistance(
                self.ref_cli, self._subroot("s3_serial"), self.tmp_root
            )
        self.assertFalse(res_serial["ok"])
        self.assertIn("convoy_wave_a_worker_exception_serial_writer", res_serial["failure_counts"])
        self.assertIn("convoy_wave_a_worker_exception_class_os_error", res_serial["failure_counts"])
        self.assertIn("convoy_serial_all_3_observed", res_serial["failure_counts"])
        self.assertIn("convoy_planned_writes_reconciled", res_serial["failure_counts"])
        self._assert_no_leaks(res_serial)

        # 2) Reader in Wave A crashes with TypeError.
        real_read = scenarios._read_snapshot
        lock = threading.Lock()
        reads_seen = 0

        def _fault_reader(cli_path, sandbox):
            nonlocal reads_seen
            with lock:
                reads_seen += 1
                idx = reads_seen
            # Reads 1 & 2 are empty + post-seed in _probe_and_seed; read 3 is Wave A reader.
            if idx == 3:
                raise TypeError(f"unhashable list {PRIVACY_CANARY_MARKER}")
            return real_read(cli_path, sandbox)

        with mock.patch.object(scenarios, "_read_snapshot", side_effect=_fault_reader):
            res_reader = scenarios.scenario_ab_ba_no_deadlock_and_convoy_resistance(
                self.ref_cli, self._subroot("s3_reader"), self.tmp_root
            )
        self.assertFalse(res_reader["ok"])
        self.assertIn("convoy_wave_a_worker_exception_reader", res_reader["failure_counts"])
        self.assertIn("convoy_wave_a_worker_exception_class_type_error", res_reader["failure_counts"])
        self._assert_no_leaks(res_reader)

    def test_scenario4_rollover_dual_writer_oserror_fails_closed(self) -> None:
        real_submit = scenarios._submit_step
        siblings_done = threading.Event()
        done_lock = threading.Lock()
        done_count = 0

        def _fault_submit(cli_path, sandbox, code, *, seq, extra_env=None):
            nonlocal done_count
            if seq == 13:
                siblings_done.wait(timeout=5.0)
                raise OSError(f"rollover dual fail {PRIVACY_CANARY_MARKER}")
            res = real_submit(cli_path, sandbox, code, seq=seq, extra_env=extra_env)
            if seq in (11, 12, 14, 15):
                with done_lock:
                    done_count += 1
                    if done_count == 4:
                        siblings_done.set()
            return res

        with mock.patch.object(scenarios, "_submit_step", side_effect=_fault_submit):
            res = scenarios.scenario_multiday_window_rollover_under_lock(
                self.ref_cli, self._subroot("s4_dual"), self.tmp_root
            )

        self.assertFalse(res["ok"])
        self.assertIn("rollover_dual_zero_worker_exceptions", res["failure_counts"])
        self.assertIn("rollover_dual_worker_exception_dual_writer", res["failure_counts"])
        self.assertIn("rollover_dual_worker_exception_class_os_error", res["failure_counts"])
        self.assertIn("rollover_planned_writes_reconciled", res["failure_counts"])
        self.assertEqual(res["aggregates"]["plan"]["planned_writes"], 15)
        self.assertEqual(res["aggregates"]["plan"]["observed_writes"], 14)
        self._assert_no_leaks(res)

    def test_scenario5_storm_every_role_crash_detected_and_aborts_without_deadlock(self) -> None:
        profile = PROFILES["quick"]

        # Role 1: reader crashes with TypeError (e.g. unhashable storage.status=[]).
        real_read = scenarios._read_snapshot
        read_lock = threading.Lock()
        read_calls = 0

        def _fault_storm_reader(cli_path, sandbox):
            nonlocal read_calls
            with read_lock:
                read_calls += 1
                idx = read_calls
            if idx == 3:  # First concurrent reader call after _probe_and_seed (calls 1 & 2).
                raise TypeError(f"unhashable type: 'list' {PRIVACY_CANARY_MARKER}")
            return real_read(cli_path, sandbox)

        t0 = time.monotonic()
        with mock.patch.object(scenarios, "_read_snapshot", side_effect=_fault_storm_reader):
            res_reader = scenarios.scenario_week_compressed_collision_storm(
                self.ref_cli, self._subroot("s5_reader"), self.tmp_root, profile=profile, seed=11
            )
        self.assertLess(time.monotonic() - t0, 10.0)
        self.assertFalse(res_reader["ok"])
        self.assertIn("storm_zero_worker_exceptions", res_reader["failure_counts"])
        self.assertIn("storm_worker_exception_reader", res_reader["failure_counts"])
        self.assertIn("storm_worker_exception_class_type_error", res_reader["failure_counts"])
        self._assert_no_leaks(res_reader)

        # Role 2: writer crashes with OSError mid-storm (previously deadlocked readers forever!).
        real_submit = scenarios._submit_step

        def _fault_storm_writer(cli_path, sandbox, code, *, seq, extra_env=None):
            if seq == 2:
                raise OSError(f"writer io {PRIVACY_CANARY_MARKER}")
            return real_submit(cli_path, sandbox, code, seq=seq, extra_env=extra_env)

        t0 = time.monotonic()
        with mock.patch.object(scenarios, "_submit_step", side_effect=_fault_storm_writer):
            res_writer = scenarios.scenario_week_compressed_collision_storm(
                self.ref_cli, self._subroot("s5_writer"), self.tmp_root, profile=profile, seed=12
            )
        self.assertLess(time.monotonic() - t0, 10.0, "writer crash must abort readers without deadlock")
        self.assertFalse(res_writer["ok"])
        self.assertIn("storm_zero_worker_exceptions", res_writer["failure_counts"])
        self.assertIn("storm_worker_exception_writer", res_writer["failure_counts"])
        self.assertIn("storm_worker_exception_class_os_error", res_writer["failure_counts"])
        self.assertIn("storm_planned_writes_reconciled", res_writer["failure_counts"])
        self._assert_no_leaks(res_writer)

        # Role 3: auto_hammer crashes with OSError on first storm auto-run.
        real_run_cli = scenarios.run_cli
        run_lock = threading.Lock()
        auto_run_calls = 0

        def _fault_auto_hammer(cli_path, args, **kwargs):
            nonlocal auto_run_calls
            if list(args)[:2] == ["run", "--"]:
                with run_lock:
                    auto_run_calls += 1
                    idx = auto_run_calls
                if idx == 2:  # Call 1 is seed in _probe_and_seed; call 2 is storm auto_hammer.
                    raise OSError(f"auto hammer io {PRIVACY_CANARY_MARKER}")
            return real_run_cli(cli_path, args, **kwargs)

        t0 = time.monotonic()
        with mock.patch.object(scenarios, "run_cli", side_effect=_fault_auto_hammer):
            res_auto = scenarios.scenario_week_compressed_collision_storm(
                self.ref_cli, self._subroot("s5_auto"), self.tmp_root, profile=profile, seed=13
            )
        self.assertLess(time.monotonic() - t0, 10.0)
        self.assertFalse(res_auto["ok"])
        self.assertIn("storm_zero_worker_exceptions", res_auto["failure_counts"])
        self.assertIn("storm_worker_exception_auto_hammer", res_auto["failure_counts"])
        self.assertIn("storm_worker_exception_class_os_error", res_auto["failure_counts"])
        self._assert_no_leaks(res_auto)

        # Role 4: churner crashes with RuntimeError inside LockController.set_state.
        real_set_state = scenarios.LockController.set_state
        churn_calls = 0

        def _fault_churner(ctrl, primary, fallback, *, nonblocking=False):
            nonlocal churn_calls
            churn_calls += 1
            if churn_calls == 2:
                raise RuntimeError(f"churner boom {PRIVACY_CANARY_MARKER}")
            return real_set_state(ctrl, primary, fallback, nonblocking=nonblocking)

        t0 = time.monotonic()
        with mock.patch.object(scenarios.LockController, "set_state", _fault_churner):
            res_churn = scenarios.scenario_week_compressed_collision_storm(
                self.ref_cli, self._subroot("s5_churn"), self.tmp_root, profile=profile, seed=14
            )
        self.assertLess(time.monotonic() - t0, 10.0)
        self.assertFalse(res_churn["ok"])
        self.assertIn("storm_zero_worker_exceptions", res_churn["failure_counts"])
        self.assertIn("storm_worker_exception_churner", res_churn["failure_counts"])
        self.assertIn("storm_worker_exception_class_runtime_error", res_churn["failure_counts"])
        self.assertIn("storm_churner_completed_all_stages", res_churn["failure_counts"])
        # Final read after churner crash must succeed (locks released cleanly in finally!).
        self.assertEqual(res_churn["aggregates"]["final_read_outcome"], ReadOutcomeClass.READ_OK.value)
        self._assert_no_leaks(res_churn)


class AdversarialEndToEndCounterexampleTests(unittest.TestCase):
    """End-to-end synthetic mock CLI tests for Astra #3, Astra #4, and speed asymmetry."""

    def setUp(self) -> None:
        tmp_root = os.environ.get("TMPDIR", "")
        if not tmp_root or not os.path.isdir(tmp_root):
            self.skipTest("TMPDIR must be set (run via vint-ramshift)")
        self._tmp = tempfile.TemporaryDirectory(prefix="bxtel_e2e_", dir=tmp_root)
        self.tmp_dir = Path(self._tmp.name)
        os.chmod(self.tmp_dir, 0o700)
        self.tmp_root = tmp_root

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _subroot(self, slug: str) -> Path:
        path = self.tmp_dir / slug
        path.mkdir(mode=0o700)
        os.chmod(path, 0o700)
        return path

    def test_storage_status_list_never_passes_storm_or_full_verify(self) -> None:
        """Exact Astra #3 E2E: a single storage.status=[] concurrent read fails full verify."""
        # Atomically count emit_report calls in XDG_RUNTIME_DIR (outside feedback_dir):
        # call 1 is post_seed_read_ok ("best_effort"), call 2 (first concurrent READ_OK in
        # Stage 3) emits storage.status=[], subsequent calls (including final 999) emit "best_effort".
        base = test_reliability.MOCK_CLI_TEMPLATE.format(mode="reference")
        target = '            "status": "best_effort",\n'
        replacement = (
            '            "status": [] if globals().get("_BAD_STATUS") else "best_effort",\n'
        )
        assert target in base
        base = base.replace(target, replacement, 1)
        emit_marker = "def emit_report(now, p_days, o_days, h_days):\n"
        assert emit_marker in base
        base = base.replace(
            emit_marker,
            emit_marker
            + "    rt_dir = Path(os.environ['XDG_RUNTIME_DIR'])\n"
            + "    lf = os.open(str(rt_dir / 'eff.lock'), os.O_RDWR | os.O_CREAT, 0o600)\n"
            + "    try:\n"
            + "        fcntl.flock(lf, fcntl.LOCK_EX)\n"
            + "        rt = rt_dir / 'eff_count'\n"
            + "        cnt = int(rt.read_text()) + 1 if rt.exists() else 1\n"
            + "        rt.write_text(str(cnt))\n"
            + "    finally:\n"
            + "        os.close(lf)\n"
            + "    globals()['_BAD_STATUS'] = (cnt == 2)\n",
            1,
        )
        bad_cli = _write_custom_mock_cli(self.tmp_dir, "bad_status_list", base)

        code, report = verify.run_single_trial(bad_cli, self.tmp_root, profile="quick", seed=21)
        self.assertEqual(code, 1)
        self.assertFalse(report["ok"])
        storm = report["scenarios"]["week_compressed_collision_storm"]
        self.assertFalse(storm["ok"])
        self.assertGreater(storm["checks_failed"], 0)
        self.assertEqual(storm["aggregates"]["final_read_outcome"], ReadOutcomeClass.READ_OK.value)
        # Works BOTH with current model.py (TypeError in reader worker) AND after model.py
        # adds type checking for storage.status (INVALID_JSON_OR_SCHEMA unexpected read outcome).
        caught_via_worker = "storm_worker_exception_reader" in storm["failure_counts"]
        caught_via_schema = "storm_zero_unexpected_read_outcomes" in storm["failure_counts"]
        self.assertTrue(
            caught_via_worker or caught_via_schema,
            f"expected worker exception or unexpected read failure, got {storm['failure_counts']}",
        )
        serialized = json.dumps(report, sort_keys=True)
        self.assertEqual(
            audit_no_leaks(serialized, [PRIVACY_CANARY_MARKER, bad_cli, self.tmp_root]),
            0,
        )

    def test_main_thread_exception_fails_closed_without_leaking_canary(self) -> None:
        """Unexpected exceptions on the main scenario thread or final read fail closed safely."""
        ref_cli = test_reliability._write_mock_cli(self.tmp_dir, "reference_main_exc")

        # 1) Main-thread TypeError in Scenario 1 returns ok=False JSON without traceback or leak.
        with mock.patch.object(
            scenarios,
            "_read_snapshot",
            side_effect=TypeError(f"main boom {PRIVACY_CANARY_MARKER} {self.tmp_root}"),
        ):
            res_s1 = scenarios.scenario_cold_start_primary_lock_overflow(
                ref_cli, self._subroot("s1_main_exc"), self.tmp_root
            )
        self.assertFalse(res_s1["ok"])
        self.assertIn("cold_no_unhandled_exception", res_s1["failure_counts"])
        self.assertIn("cold_exception_class_type_error", res_s1["failure_counts"])
        self.assertEqual(
            audit_no_leaks(
                json.dumps(res_s1, sort_keys=True),
                [PRIVACY_CANARY_MARKER, ref_cli, self.tmp_root],
            ),
            0,
        )

        # 2) Exception on post-storm final read (reader_id=999) preserves workers summary and fails closed.
        real_read = scenarios._read_snapshot
        main_ident = threading.get_ident()
        main_calls = 0

        def _fail_final_read(cli_path, sandbox):
            nonlocal main_calls
            if threading.get_ident() == main_ident:
                main_calls += 1
                if main_calls == 3:  # Calls 1 & 2 are _probe_and_seed; call 3 is post-storm final read.
                    raise OSError(f"final read io {PRIVACY_CANARY_MARKER} {self.tmp_root}")
            return real_read(cli_path, sandbox)

        with mock.patch.object(scenarios, "_read_snapshot", side_effect=_fail_final_read):
            res_s5 = scenarios.scenario_week_compressed_collision_storm(
                ref_cli,
                self._subroot("s5_final_exc"),
                self.tmp_root,
                profile=PROFILES["quick"],
                seed=44,
            )
        self.assertFalse(res_s5["ok"])
        self.assertIn("storm_final_read_no_exception", res_s5["failure_counts"])
        self.assertIn("storm_final_read_exception_class_os_error", res_s5["failure_counts"])
        self.assertTrue(res_s5["aggregates"]["workers"]["ok"])
        self.assertEqual(
            audit_no_leaks(
                json.dumps(res_s5, sort_keys=True),
                [PRIVACY_CANARY_MARKER, ref_cli, self.tmp_root],
            ),
            0,
        )

    def test_all_concurrent_reads_lock_timeout_with_ok_final_999_fails_storm(self) -> None:
        """Exact Astra #4 E2E: all concurrent reads timeout, only post-storm final 999 succeeds."""
        ref_cli = test_reliability._write_mock_cli(self.tmp_dir, "reference_for_timeout")
        real_read = scenarios._read_snapshot
        main_ident = threading.get_ident()

        def _timeout_worker_reads(cli_path, sandbox):
            if threading.get_ident() != main_ident:
                t0 = time.monotonic_ns()
                time.sleep(0.005)
                t1 = time.monotonic_ns()
                return ReadOutcomeClass.READ_LOCK_TIMEOUT, None, t0, t1
            return real_read(cli_path, sandbox)

        with mock.patch.object(scenarios, "_read_snapshot", side_effect=_timeout_worker_reads):
            res = scenarios.scenario_week_compressed_collision_storm(
                ref_cli,
                self._subroot("s5_all_timeout"),
                self.tmp_root,
                profile=PROFILES["quick"],
                seed=31,
            )

        self.assertFalse(res["ok"])
        agg = res["aggregates"]
        self.assertEqual(agg["final_read_outcome"], ReadOutcomeClass.READ_OK.value)
        self.assertEqual(agg["concurrent_read_ok_total"], 0)
        self.assertGreater(agg["concurrent_read_lock_timeout_total"], 0)
        self.assertEqual(agg["concurrent_read_write_overlapping_ok"], 0)
        self.assertEqual(agg["concurrent_read_midstream_ok"], 0)
        self.assertIn("storm_nonvacuous_concurrent_read_ok", res["failure_counts"])
        self.assertIn("storm_nonvacuous_concurrent_read_write_overlap", res["failure_counts"])
        self.assertIn("storm_nonvacuous_midstream_concurrent_read_ok", res["failure_counts"])

    def test_concurrent_reads_only_outside_active_writes_fail_overlap_criterion(self) -> None:
        """Reads succeed in Stage 4 (SHARED, SHARED) + final 999, but NEVER overlap a write."""
        ref_cli = test_reliability._write_mock_cli(self.tmp_dir, "reference_for_no_overlap")
        real_read = scenarios._read_snapshot
        real_submit = scenarios._submit_step
        main_ident = threading.get_ident()
        gate_lock = threading.Lock()
        active_writes = 0
        write_epoch = 0

        def _tracked_submit(cli_path, sandbox, code, *, seq, extra_env=None):
            nonlocal active_writes, write_epoch
            with gate_lock:
                active_writes += 1
                write_epoch += 1
            try:
                return real_submit(cli_path, sandbox, code, seq=seq, extra_env=extra_env)
            finally:
                with gate_lock:
                    active_writes -= 1
                    write_epoch += 1

        def _non_overlapping_read(cli_path, sandbox):
            if threading.get_ident() == main_ident:
                return real_read(cli_path, sandbox)
            with gate_lock:
                if active_writes > 0:
                    t0 = time.monotonic_ns()
                    t1 = time.monotonic_ns()
                    return ReadOutcomeClass.READ_LOCK_TIMEOUT, None, t0, t1
                epoch_before = write_epoch
            res = real_read(cli_path, sandbox)
            with gate_lock:
                if active_writes > 0 or write_epoch != epoch_before:
                    return ReadOutcomeClass.READ_LOCK_TIMEOUT, None, res[2], res[3]
            return res

        with (
            mock.patch.object(scenarios, "_submit_step", side_effect=_tracked_submit),
            mock.patch.object(scenarios, "_read_snapshot", side_effect=_non_overlapping_read),
        ):
            res = scenarios.scenario_week_compressed_collision_storm(
                ref_cli,
                self._subroot("s5_idle_reads_only"),
                self.tmp_root,
                profile=PROFILES["quick"],
                seed=32,
            )

        self.assertFalse(res["ok"])
        agg = res["aggregates"]
        # Concurrent reads DID succeed in Stage 4 (SHARED, SHARED), yet NEVER overlapped a write!
        self.assertGreater(agg["concurrent_read_ok_total"], 0)
        self.assertEqual(agg["concurrent_read_write_overlapping_ok"], 0)
        self.assertIn("storm_nonvacuous_concurrent_read_write_overlap", res["failure_counts"])
        self.assertNotIn("storm_nonvacuous_concurrent_read_ok", res["failure_counts"])

    def test_asymmetric_slow_writer_and_slow_reader_pass_deterministically(self) -> None:
        """Compliant CLI passes real write-contention criterion under both speed asymmetries."""
        slow_writer_cli = _write_reference_mock_with_hook(
            self.tmp_dir,
            "slow_writer",
            step_patch="    time.sleep(0.015)\n",
        )
        slow_reader_cli = _write_reference_mock_with_hook(
            self.tmp_dir,
            "slow_reader",
            efficiency_patch="    time.sleep(0.015)\n",
        )
        for label, cli_path, seed in (
            ("slow_writer", slow_writer_cli, 101),
            ("slow_reader", slow_reader_cli, 102),
        ):
            with self.subTest(asymmetry=label):
                res = scenarios.scenario_week_compressed_collision_storm(
                    cli_path,
                    self._subroot(f"s5_{label}"),
                    self.tmp_root,
                    profile=PROFILES["quick"],
                    seed=seed,
                )
                self.assertTrue(res["ok"], json.dumps(res, indent=2))
                agg = res["aggregates"]
                self.assertGreater(agg["concurrent_read_ok_total"], 0)
                self.assertGreater(agg["concurrent_read_write_overlapping_ok"], 0)
                self.assertGreater(agg["concurrent_read_midstream_ok"], 0)
                self.assertGreater(agg["concurrent_read_overlapping_midstream_ok"], 0)
                self.assertTrue(agg["workers"]["ok"])
                self.assertEqual(agg["plan"]["missing_writes"], 0)


if __name__ == "__main__":
    unittest.main()
