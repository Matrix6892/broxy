"""Adversarial lock-reliability scenarios for Broxy telemetry verification.

Every scenario runs in a fresh isolated sandbox inside `$TMPDIR`, never retries
a failed or ambiguous `feedback step`, supervises every planned worker cohort
with fail-fast abort and closed-vocabulary exception accounting, reconciles
planned vs observed writes/reads, and emits strictly closed aggregate counts.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import os
from pathlib import Path
import random
import threading
import time
from typing import Any, Callable, Mapping, Sequence

from .model import (
    CheckRecorder,
    EfficiencySnapshot,
    LockMode,
    ReadOutcomeClass,
    ReadTraceEntry,
    STEP_CODES,
    StepLedgerEntry,
    StepOutcomeClass,
    add_steps,
    check_conservation,
    check_linearizability,
    classify_efficiency_response,
    classify_step_response,
    expected_read_for_lock_state,
    expected_step_for_lock_state,
    expected_window_steps,
    parse_json_unique,
    total_steps,
    zero_steps,
)
from .sandbox import (
    LockController,
    PRIVACY_CANARY_MARKER,
    Sandbox,
    audit_feedback_dir_hygiene,
    file_sha256,
    hold_locks,
    read_shard_step_totals,
    run_cli,
    write_private_json,
)


ALL_9_LOCK_STATES: tuple[tuple[LockMode, LockMode], ...] = (
    (LockMode.FREE, LockMode.FREE),
    (LockMode.FREE, LockMode.SHARED),
    (LockMode.FREE, LockMode.EXCLUSIVE),
    (LockMode.SHARED, LockMode.FREE),
    (LockMode.SHARED, LockMode.SHARED),
    (LockMode.SHARED, LockMode.EXCLUSIVE),
    (LockMode.EXCLUSIVE, LockMode.FREE),
    (LockMode.EXCLUSIVE, LockMode.SHARED),
    (LockMode.EXCLUSIVE, LockMode.EXCLUSIVE),
)

STRUCTURED_STORM_PHASES: tuple[tuple[LockMode, LockMode], ...] = (
    (LockMode.EXCLUSIVE, LockMode.FREE),       # Cold overflow creation + reader timeout
    (LockMode.EXCLUSIVE, LockMode.EXCLUSIVE),  # Dual lock step + reader timeout
    (LockMode.FREE, LockMode.EXCLUSIVE),       # Primary writes + reader drop-L1/timeout
    (LockMode.SHARED, LockMode.FREE),          # Shared primary -> step overflow + reader ok
    (LockMode.SHARED, LockMode.SHARED),        # Shared both -> step timeout + reader ok
)

FINAL_QUIESCENT_READER_ID = 999
WAVE_JOIN_TIMEOUT_S = 30.0
STORM_JOIN_TIMEOUT_S = 60.0


class WorkerRole(str, Enum):
    CHURNER = "churner"
    WRITER = "writer"
    READER = "reader"
    AUTO_HAMMER = "auto_hammer"
    SERIAL_WRITER = "serial_writer"
    DUAL_WRITER = "dual_writer"


class WorkerState(str, Enum):
    NOT_STARTED = "not_started"
    RUNNING = "running"
    COMPLETED = "completed"
    ABORTED = "aborted"
    FAILED = "failed_exception"
    TIMED_OUT = "timed_out"


class WorkerExceptionClass(str, Enum):
    BROKEN_BARRIER = "broken_barrier"
    TIMEOUT_ERROR = "timeout_error"
    OS_ERROR = "os_error"
    TYPE_ERROR = "type_error"
    VALUE_ERROR = "value_error"
    KEY_ERROR = "key_error"
    INDEX_ERROR = "index_error"
    ATTRIBUTE_ERROR = "attribute_error"
    ASSERTION_ERROR = "assertion_error"
    RUNTIME_ERROR = "runtime_error"
    ARITHMETIC_ERROR = "arithmetic_error"
    SYSTEM_EXIT = "system_exit"
    UNEXPECTED_EXCEPTION = "unexpected_exception"
    BASE_EXCEPTION = "base_exception"


def _classify_exception(exc: BaseException) -> WorkerExceptionClass:
    """Map any exception into a strictly closed vocabulary without touching raw text."""
    if isinstance(exc, threading.BrokenBarrierError):
        return WorkerExceptionClass.BROKEN_BARRIER
    if isinstance(exc, TimeoutError):
        return WorkerExceptionClass.TIMEOUT_ERROR
    if isinstance(exc, OSError):
        return WorkerExceptionClass.OS_ERROR
    if isinstance(exc, TypeError):
        return WorkerExceptionClass.TYPE_ERROR
    if isinstance(exc, ValueError):
        return WorkerExceptionClass.VALUE_ERROR
    if isinstance(exc, KeyError):
        return WorkerExceptionClass.KEY_ERROR
    if isinstance(exc, IndexError):
        return WorkerExceptionClass.INDEX_ERROR
    if isinstance(exc, AttributeError):
        return WorkerExceptionClass.ATTRIBUTE_ERROR
    if isinstance(exc, AssertionError):
        return WorkerExceptionClass.ASSERTION_ERROR
    if isinstance(exc, RuntimeError):
        return WorkerExceptionClass.RUNTIME_ERROR
    if isinstance(exc, ArithmeticError):
        return WorkerExceptionClass.ARITHMETIC_ERROR
    if isinstance(exc, SystemExit):
        return WorkerExceptionClass.SYSTEM_EXIT
    if isinstance(exc, Exception):
        return WorkerExceptionClass.UNEXPECTED_EXCEPTION
    return WorkerExceptionClass.BASE_EXCEPTION


@dataclass
class WorkerSlot:
    """Pre-allocated per-worker manifest slot owning lifecycle state and results."""

    worker_id: str
    role: WorkerRole
    planned_writes: int = 0
    planned_reads: int = 0
    min_reads: int = 0
    min_auto_runs: int = 0
    require_all_stages: bool = False
    state: WorkerState = WorkerState.NOT_STARTED
    exception_class: WorkerExceptionClass | None = None
    writes: list[StepLedgerEntry] = field(default_factory=list)
    reads: list[ReadTraceEntry] = field(default_factory=list)
    read_outcomes: list[ReadOutcomeClass] = field(default_factory=list)
    auto_runs: int = 0
    auto_failures: int = 0
    completed_all_stages: bool = True
    finished_at: float | None = None


@dataclass(frozen=True)
class CohortAudit:
    ok: bool
    planned_workers: int
    completed_workers: int
    aborted_workers: int
    failed_workers: int
    timed_out_workers: int
    not_started_workers: int
    worker_exceptions_total: int
    exceptions_by_role: dict[str, int]
    exceptions_by_class: dict[str, int]
    missing_worker_writes: int
    missing_worker_reads: int
    under_min_read_workers: int
    under_min_auto_workers: int
    incomplete_stage_workers: int


class WorkerCohort:
    """Closed-manifest thread supervisor with fail-fast abort and zero silent losses."""

    def __init__(
        self,
        name: str,
        *,
        use_barrier: bool = False,
        wake_cond: threading.Condition | None = None,
    ) -> None:
        self.name = name
        self.abort_event = threading.Event()
        self._use_barrier = use_barrier
        self._wake_cond = wake_cond
        self._lock = threading.Lock()
        self._barrier: threading.Barrier | None = None
        self._slots: list[WorkerSlot] = []
        self._targets: list[Callable[[WorkerSlot], WorkerState | None]] = []

    def add_worker(
        self,
        role: WorkerRole,
        worker_id: str,
        target: Callable[[WorkerSlot], WorkerState | None],
        *,
        planned_writes: int = 0,
        planned_reads: int = 0,
        min_reads: int = 0,
        min_auto_runs: int = 0,
        require_all_stages: bool = False,
    ) -> WorkerSlot:
        slot = WorkerSlot(
            worker_id=worker_id,
            role=role,
            planned_writes=planned_writes,
            planned_reads=planned_reads,
            min_reads=min_reads,
            min_auto_runs=min_auto_runs,
            require_all_stages=require_all_stages,
            completed_all_stages=not require_all_stages,
        )
        self._slots.append(slot)
        self._targets.append(target)
        return slot

    @property
    def slots(self) -> tuple[WorkerSlot, ...]:
        return tuple(self._slots)

    def trigger_abort(self) -> None:
        self.abort_event.set()
        barrier = self._barrier
        if barrier is not None:
            barrier.abort()
        wake_cond = self._wake_cond
        if wake_cond is not None:
            with wake_cond:
                wake_cond.notify_all()

    def wait_barrier(self, *, timeout: float = 5.0) -> None:
        barrier = self._barrier
        if barrier is None:
            return
        if self.abort_event.is_set():
            raise threading.BrokenBarrierError
        barrier.wait(timeout=timeout)

    def run(self, *, join_timeout_s: float = WAVE_JOIN_TIMEOUT_S) -> CohortAudit:
        if self._use_barrier and self._slots:
            self._barrier = threading.Barrier(len(self._slots))

        def _run_slot(
            slot: WorkerSlot,
            target: Callable[[WorkerSlot], WorkerState | None],
        ) -> None:
            with self._lock:
                if slot.state is not WorkerState.NOT_STARTED:
                    return
                slot.state = WorkerState.RUNNING
            error = None
            try:
                outcome = target(slot)
                if outcome is not WorkerState.COMPLETED and outcome is not WorkerState.ABORTED:
                    raise RuntimeError("worker did not report a final result")
            except BaseException as exc:
                if isinstance(exc, threading.BrokenBarrierError) and self.abort_event.is_set():
                    outcome = WorkerState.ABORTED
                else:
                    outcome = WorkerState.FAILED
                    error = _classify_exception(exc)
            with self._lock:
                # Cancellation may unblock the target. A late return cannot
                # overwrite a timeout or a previously recorded launch failure.
                if slot.state is not WorkerState.RUNNING:
                    return
                slot.finished_at = time.monotonic()
                slot.state = outcome
                slot.exception_class = error
            if outcome is not WorkerState.COMPLETED:
                self.trigger_abort()

        threads: list[tuple[WorkerSlot, threading.Thread]] = [
            (slot, threading.Thread(target=_run_slot, args=(slot, target), daemon=True))
            for slot, target in zip(self._slots, self._targets)
        ]
        started: list[tuple[WorkerSlot, threading.Thread]] = []
        for slot, th in threads:
            if self.abort_event.is_set():
                with self._lock:
                    if slot.state == WorkerState.NOT_STARTED:
                        slot.state = WorkerState.ABORTED
                continue
            try:
                th.start()
            except BaseException as exc:
                with self._lock:
                    slot.state = WorkerState.FAILED
                    slot.exception_class = _classify_exception(exc)
                self.trigger_abort()
                continue
            started.append((slot, th))

        deadline = time.monotonic() + join_timeout_s
        for watched, th in started:
            remaining = max(0.0, deadline - time.monotonic())
            th.join(timeout=remaining)
            alive = th.is_alive()
            with self._lock:
                # The target may finish after the deadline but before is_alive,
                # or after a positive observation but before we acquire the lock.
                if not alive and watched.finished_at is not None and watched.finished_at <= deadline:
                    continue
                for pending, _ in started:
                    if (pending is watched or pending.finished_at is None
                            or pending.finished_at > deadline):
                        pending.state = WorkerState.TIMED_OUT
            self.trigger_abort()
            grace = time.monotonic() + min(1.0, max(0.05, join_timeout_s * 0.1))
            for _, peer in started:
                peer.join(timeout=max(0.0, grace - time.monotonic()))
            break

        return self.audit()

    def audit(self) -> CohortAudit:
        completed = 0
        aborted = 0
        failed = 0
        timed_out = 0
        not_started = 0
        exceptions_by_role: dict[str, int] = {}
        exceptions_by_class: dict[str, int] = {}
        missing_writes = 0
        missing_reads = 0
        under_min_read_workers = 0
        under_min_auto_workers = 0
        incomplete_stage_workers = 0

        with self._lock:
            for slot in self._slots:
                if slot.state == WorkerState.COMPLETED:
                    completed += 1
                elif slot.state == WorkerState.ABORTED:
                    aborted += 1
                elif slot.state == WorkerState.FAILED:
                    failed += 1
                    role_key = slot.role.value
                    exceptions_by_role[role_key] = exceptions_by_role.get(role_key, 0) + 1
                    exc_key = (
                        slot.exception_class.value
                        if slot.exception_class is not None
                        else WorkerExceptionClass.UNEXPECTED_EXCEPTION.value
                    )
                    exceptions_by_class[exc_key] = exceptions_by_class.get(exc_key, 0) + 1
                elif slot.state == WorkerState.TIMED_OUT:
                    timed_out += 1
                else:
                    not_started += 1

                if slot.planned_writes > 0:
                    missing_writes += max(0, slot.planned_writes - len(slot.writes))
                observed_reads = max(len(slot.reads), len(slot.read_outcomes))
                if slot.planned_reads > 0:
                    missing_reads += max(0, slot.planned_reads - observed_reads)
                if slot.min_reads > 0 and observed_reads < slot.min_reads:
                    under_min_read_workers += 1
                if slot.min_auto_runs > 0 and slot.auto_runs < slot.min_auto_runs:
                    under_min_auto_workers += 1
                if slot.require_all_stages and not slot.completed_all_stages:
                    incomplete_stage_workers += 1

        planned = len(self._slots)
        ok = (
            completed == planned
            and aborted == 0
            and failed == 0
            and timed_out == 0
            and not_started == 0
            and missing_writes == 0
            and missing_reads == 0
            and under_min_read_workers == 0
            and under_min_auto_workers == 0
            and incomplete_stage_workers == 0
        )
        return CohortAudit(
            ok=ok,
            planned_workers=planned,
            completed_workers=completed,
            aborted_workers=aborted,
            failed_workers=failed,
            timed_out_workers=timed_out,
            not_started_workers=not_started,
            worker_exceptions_total=failed,
            exceptions_by_role=dict(sorted(exceptions_by_role.items())),
            exceptions_by_class=dict(sorted(exceptions_by_class.items())),
            missing_worker_writes=missing_writes,
            missing_worker_reads=missing_reads,
            under_min_read_workers=under_min_read_workers,
            under_min_auto_workers=under_min_auto_workers,
            incomplete_stage_workers=incomplete_stage_workers,
        )


def _pack_cohort_audit(audit: CohortAudit) -> dict[str, Any]:
    return {
        "ok": audit.ok,
        "planned_workers": audit.planned_workers,
        "completed_workers": audit.completed_workers,
        "aborted_workers": audit.aborted_workers,
        "failed_workers": audit.failed_workers,
        "timed_out_workers": audit.timed_out_workers,
        "not_started_workers": audit.not_started_workers,
        "worker_exceptions_total": audit.worker_exceptions_total,
        "exceptions_by_role": audit.exceptions_by_role,
        "exceptions_by_class": audit.exceptions_by_class,
        "missing_worker_writes": audit.missing_worker_writes,
        "missing_worker_reads": audit.missing_worker_reads,
        "under_min_read_workers": audit.under_min_read_workers,
        "under_min_auto_workers": audit.under_min_auto_workers,
        "incomplete_stage_workers": audit.incomplete_stage_workers,
    }


def _record_cohort_audit(
    rec: CheckRecorder,
    prefix: str,
    audit: CohortAudit,
    *,
    check_min_reads: bool = False,
    check_min_auto: bool = False,
    check_all_stages: bool = False,
) -> dict[str, Any]:
    rec.expect_eq(f"{prefix}_all_workers_completed", audit.completed_workers, audit.planned_workers)
    rec.expect_eq(f"{prefix}_zero_worker_exceptions", audit.worker_exceptions_total, 0)
    rec.expect_eq(f"{prefix}_zero_timed_out_workers", audit.timed_out_workers, 0)
    rec.expect_eq(f"{prefix}_zero_aborted_workers", audit.aborted_workers, 0)
    rec.expect_eq(f"{prefix}_zero_missing_worker_writes", audit.missing_worker_writes, 0)
    rec.expect_eq(f"{prefix}_zero_missing_worker_reads", audit.missing_worker_reads, 0)
    if check_min_reads:
        rec.expect_eq(f"{prefix}_all_readers_executed", audit.under_min_read_workers, 0)
    if check_min_auto:
        rec.expect_eq(f"{prefix}_all_auto_hammers_executed", audit.under_min_auto_workers, 0)
    if check_all_stages:
        rec.expect_eq(f"{prefix}_churner_completed_all_stages", audit.incomplete_stage_workers, 0)
    for role, count in audit.exceptions_by_role.items():
        if count > 0:
            rec.expect_eq(f"{prefix}_worker_exception_{role}", count, 0)
    for exc_cls, count in audit.exceptions_by_class.items():
        if count > 0:
            rec.expect_eq(f"{prefix}_worker_exception_class_{exc_cls}", count, 0)
    return _pack_cohort_audit(audit)


@dataclass(frozen=True)
class WritePlanAudit:
    ok: bool
    planned_total: int
    observed_total: int
    missing_count: int
    unexpected_or_duplicate_count: int


def _reconcile_write_plan(
    planned: Sequence[tuple[int, str]],
    observed: Sequence[StepLedgerEntry],
) -> WritePlanAudit:
    """Verify exact 1-to-1 correspondence between planned (seq, code) and observed writes."""
    planned_counts: dict[tuple[int, str], int] = {}
    for item in planned:
        planned_counts[item] = planned_counts.get(item, 0) + 1

    observed_counts: dict[tuple[int, str], int] = {}
    for entry in observed:
        key = (entry.seq, entry.code)
        observed_counts[key] = observed_counts.get(key, 0) + 1

    missing = 0
    unexpected = 0
    for key in set(planned_counts) | set(observed_counts):
        p_cnt = planned_counts.get(key, 0)
        o_cnt = observed_counts.get(key, 0)
        if o_cnt < p_cnt:
            missing += p_cnt - o_cnt
        elif o_cnt > p_cnt:
            unexpected += o_cnt - p_cnt

    return WritePlanAudit(
        ok=(missing == 0 and unexpected == 0 and len(observed) == len(planned)),
        planned_total=len(planned),
        observed_total=len(observed),
        missing_count=missing,
        unexpected_or_duplicate_count=unexpected,
    )


def _pack_plan_audit(
    write_plan: WritePlanAudit,
    *,
    planned_reads: int | None = None,
    observed_reads: int | None = None,
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "planned_writes": write_plan.planned_total,
        "observed_writes": write_plan.observed_total,
        "missing_writes": write_plan.missing_count,
        "unexpected_or_duplicate_writes": write_plan.unexpected_or_duplicate_count,
    }
    if planned_reads is not None:
        out["planned_reads"] = planned_reads
    if observed_reads is not None:
        out["observed_reads"] = observed_reads
    return out


@dataclass(frozen=True)
class ConcurrentReadContentionAudit:
    concurrent_reads_total: int
    concurrent_read_ok_total: int
    concurrent_read_lock_timeout_total: int
    concurrent_unexpected_reads: int
    write_overlapping_read_ok: int
    midstream_read_ok: int
    overlapping_midstream_read_ok: int
    final_read_excluded: bool


def evaluate_concurrent_read_contention(
    base_steps: Mapping[str, int],
    ledger: Sequence[StepLedgerEntry],
    concurrent_reads: Sequence[ReadTraceEntry],
    *,
    final_reader_id: int = FINAL_QUIESCENT_READER_ID,
) -> ConcurrentReadContentionAudit:
    """Measure real read-write concurrency strictly excluding any quiescent final read."""
    confirmed_writes = [entry for entry in ledger if entry.outcome == StepOutcomeClass.CONFIRMED]
    confirmed_total = len(confirmed_writes)
    base_total = total_steps(base_steps)

    filtered = [read for read in concurrent_reads if read.reader_id != final_reader_id]
    final_excluded = len(filtered) == len(concurrent_reads)

    ok_count = 0
    timeout_count = 0
    unexpected_count = 0
    overlap_ok = 0
    midstream_ok = 0
    overlapping_midstream_ok = 0

    for read in filtered:
        if read.outcome == ReadOutcomeClass.READ_OK:
            ok_count += 1
            overlaps = any(
                read.r_start_ns < w.t_end_ns and w.t_start_ns < read.r_end_ns
                for w in confirmed_writes
            )
            if overlaps:
                overlap_ok += 1
            if read.steps_7d is not None:
                delta = total_steps(read.steps_7d) - base_total
                if 0 < delta < confirmed_total:
                    midstream_ok += 1
                    if overlaps:
                        overlapping_midstream_ok += 1
        elif read.outcome == ReadOutcomeClass.READ_LOCK_TIMEOUT:
            timeout_count += 1
        else:
            unexpected_count += 1

    return ConcurrentReadContentionAudit(
        concurrent_reads_total=len(filtered),
        concurrent_read_ok_total=ok_count,
        concurrent_read_lock_timeout_total=timeout_count,
        concurrent_unexpected_reads=unexpected_count,
        write_overlapping_read_ok=overlap_ok,
        midstream_read_ok=midstream_ok,
        overlapping_midstream_read_ok=overlapping_midstream_ok,
        final_read_excluded=final_excluded,
    )


@dataclass(frozen=True)
class StormProfile:
    name: str
    writer_threads: int
    steps_per_structured_phase: int
    churn_steps_per_writer: int
    drain_steps_per_writer: int
    reader_threads: int
    auto_hammer_threads: int
    max_auto_runs_per_thread: int
    phase_read_target: int
    max_churn_transitions: int


PROFILES: dict[str, StormProfile] = {
    "standard": StormProfile(
        name="standard",
        writer_threads=6,
        steps_per_structured_phase=2,
        churn_steps_per_writer=5,
        drain_steps_per_writer=2,
        reader_threads=2,
        auto_hammer_threads=2,
        max_auto_runs_per_thread=30,
        phase_read_target=2,
        max_churn_transitions=30,
    ),
    "quick": StormProfile(
        name="quick",
        writer_threads=4,
        steps_per_structured_phase=1,
        churn_steps_per_writer=3,
        drain_steps_per_writer=1,
        reader_threads=2,
        auto_hammer_threads=1,
        max_auto_runs_per_thread=15,
        phase_read_target=2,
        max_churn_transitions=16,
    ),
}


def _forbidden_tokens(sandbox: Sandbox, cli_path: str, tmp_root: str) -> list[str]:
    tokens = [
        PRIVACY_CANARY_MARKER,
        cli_path,
        tmp_root,
        str(sandbox.root),
        sandbox.root.name,
    ]
    real_home = os.environ.get("HOME", "")
    if real_home and len(real_home) > 1:
        tokens.append(real_home)
    return tokens


def _read_snapshot(
    cli_path: str,
    sandbox: Sandbox,
) -> tuple[ReadOutcomeClass, EfficiencySnapshot | None, int, int]:
    res = run_cli(
        cli_path,
        ["feedback", "efficiency"],
        sandbox=sandbox,
        feedback="0",
        efficiency="0",
    )
    outcome, snap = classify_efficiency_response(
        res.returncode, res.stdout, res.stderr, timed_out=res.timed_out
    )
    return outcome, snap, res.t_start_ns, res.t_end_ns


def _submit_step(
    cli_path: str,
    sandbox: Sandbox,
    code: str,
    *,
    seq: int,
    extra_env: Mapping[str, str] | None = None,
) -> StepLedgerEntry:
    res = run_cli(
        cli_path,
        ["feedback", "step", "--case", code],
        sandbox=sandbox,
        feedback="1",
        efficiency="1",
        extra_env=extra_env,
    )
    outcome = classify_step_response(
        res.returncode, res.stdout, res.stderr, timed_out=res.timed_out
    )
    return StepLedgerEntry(
        seq=seq,
        code=code,
        t_start_ns=res.t_start_ns,
        t_end_ns=res.t_end_ns,
        outcome=outcome,
    )


def _probe_and_seed(
    cli_path: str,
    sandbox: Sandbox,
    rec: CheckRecorder,
) -> tuple[str | None, EfficiencySnapshot | None]:
    """Verify empty state read (without creating dir) then seed primary feedback_dir."""
    outcome0, snap0, _, _ = _read_snapshot(cli_path, sandbox)
    rec.expect_eq("empty_read_ok", outcome0.value, ReadOutcomeClass.READ_OK.value)
    rec.expect("empty_read_does_not_create_dir", not sandbox.feedback_dir.exists())
    if snap0 is None:
        return None, None

    rec.expect_eq("empty_steps_7d_zero", total_steps(snap0.last_7_days.steps), 0)
    rec.expect_eq("empty_steps_30d_zero", total_steps(snap0.last_30_days.steps), 0)

    seed_res = run_cli(
        cli_path,
        ["run", "--", "/usr/bin/printf", "ok"],
        sandbox=sandbox,
        feedback="1",
        efficiency="1",
    )
    rec.expect_eq("seed_run_exit_zero", seed_res.returncode, 0)
    rec.expect("seed_created_feedback_dir", sandbox.feedback_dir.is_dir())
    if not sandbox.feedback_dir.is_dir():
        return None, None

    outcome1, snap1, _, _ = _read_snapshot(cli_path, sandbox)
    rec.expect_eq("post_seed_read_ok", outcome1.value, ReadOutcomeClass.READ_OK.value)
    return snap0.build_version, snap1


def _audit_hygiene_and_shards(
    sandbox: Sandbox,
    build_version: str,
    snap: EfficiencySnapshot,
    rec: CheckRecorder,
    *,
    cli_path: str,
    tmp_root: str,
) -> dict[str, Any]:
    hygiene = audit_feedback_dir_hygiene(
        sandbox,
        forbidden_tokens=_forbidden_tokens(sandbox, cli_path, tmp_root),
        require_exists=True,
    )
    rec.expect("hygiene_dir_mode_0700", hygiene.dir_mode_ok)
    rec.expect_eq("hygiene_permissions_violations", hygiene.permissions_violations, 0)
    rec.expect_eq("hygiene_symlink_or_nlink_violations", hygiene.symlink_or_nlink_violations, 0)
    rec.expect_eq("hygiene_stray_tmp_or_delta_files", hygiene.stray_tmp_or_delta_files, 0)
    rec.expect("hygiene_file_count_bounded", hygiene.file_count_within_bound)
    rec.expect_eq("hygiene_json_parse_violations", hygiene.json_parse_violations, 0)
    rec.expect_eq("hygiene_privacy_leaks", hygiene.privacy_leaks, 0)

    shard_reconciled_7d = False
    shard_reconciled_30d = False
    primary_steps_7d = zero_steps()
    overflow_steps_7d = zero_steps()
    try:
        primary_steps_7d, overflow_steps_7d = read_shard_step_totals(
            sandbox.feedback_dir, build_version, snap.utc_day, 7
        )
        primary_steps_30d, overflow_steps_30d = read_shard_step_totals(
            sandbox.feedback_dir, build_version, snap.utc_day, 30
        )
        shard_reconciled_7d = (
            add_steps(primary_steps_7d, overflow_steps_7d) == snap.last_7_days.steps
        )
        shard_reconciled_30d = (
            add_steps(primary_steps_30d, overflow_steps_30d) == snap.last_30_days.steps
        )
    except (OSError, ValueError):
        shard_reconciled_7d = False
        shard_reconciled_30d = False

    rec.expect("disk_shards_match_report_7d", shard_reconciled_7d)
    rec.expect("disk_shards_match_report_30d", shard_reconciled_30d)

    return {
        "files_checked": hygiene.files_checked,
        "hygiene_ok": hygiene.ok,
        "privacy_leaks": hygiene.privacy_leaks,
        "primary_steps_7d": total_steps(primary_steps_7d),
        "overflow_steps_7d": total_steps(overflow_steps_7d),
        "disk_shards_match_report": shard_reconciled_7d and shard_reconciled_30d,
    }


def _pack_scenario(rec: CheckRecorder, aggregates: dict[str, Any]) -> dict[str, Any]:
    return {
        "ok": rec.failed == 0 and rec.passed > 0,
        "checks_passed": rec.passed,
        "checks_failed": rec.failed,
        "failure_counts": dict(sorted(rec.failure_counts.items())),
        "aggregates": aggregates,
    }


def _run_scenario_guarded(
    rec: CheckRecorder,
    prefix: str,
    body: Callable[[], dict[str, Any]],
) -> dict[str, Any]:
    """Ensure even a main-thread exception converts to a closed, leak-free failure."""
    try:
        return body()
    except Exception as exc:
        exc_cls = _classify_exception(exc)
        rec.expect(f"{prefix}_no_unhandled_exception", False)
        rec.expect(f"{prefix}_exception_class_{exc_cls.value}", False)
        return _pack_scenario(rec, {"exception_class": exc_cls.value})


def scenario_cold_start_primary_lock_overflow(
    cli_path: str,
    root: Path,
    tmp_root: str,
) -> dict[str, Any]:
    """Hold primary dir lock BEFORE storage1.lock exists; all 5 step codes must route to overflow."""
    rec = CheckRecorder()
    sb = Sandbox.create(root, "s1_cold_overflow")

    def _body() -> dict[str, Any]:
        version, before = _probe_and_seed(cli_path, sb, rec)
        if version is None or before is None:
            return _pack_scenario(rec, {})

        lock_file = sb.feedback_dir / f"{version}-storage1.lock"
        primary_file = sb.feedback_dir / f"{version}-efficiency1.json"
        overflow_file = sb.feedback_dir / f"{version}-efficiency1-overflow.json"

        rec.expect("cold_start_lock2_absent_initially", not lock_file.exists())
        rec.expect("cold_start_overflow_absent_initially", not overflow_file.exists())
        primary_hash_before = file_sha256(primary_file)

        planned_writes = [(idx, code) for idx, code in enumerate(STEP_CODES)]
        planned_reads = 2
        ledger: list[StepLedgerEntry] = []
        read_outcomes: dict[str, int] = {item.value: 0 for item in ReadOutcomeClass}

        with hold_locks(sb.feedback_dir, version, LockMode.EXCLUSIVE, LockMode.FREE):
            r_out, _, _, _ = _read_snapshot(cli_path, sb)
            read_outcomes[r_out.value] += 1
            rec.expect_eq(
                "cold_read_under_primary_lock",
                r_out.value,
                ReadOutcomeClass.READ_LOCK_TIMEOUT.value,
            )

            for idx, code in planned_writes:
                entry = _submit_step(
                    cli_path,
                    sb,
                    code,
                    seq=idx,
                    extra_env={"BROXY_TEST_CANARY": PRIVACY_CANARY_MARKER},
                )
                ledger.append(entry)
                rec.expect_eq(
                    f"cold_step_overflow_{code}",
                    entry.outcome.value,
                    StepOutcomeClass.CONFIRMED.value,
                )

            rec.expect(
                "primary_file_immutable_under_dir_lock",
                file_sha256(primary_file) == primary_hash_before,
            )
            rec.expect("overflow_file_created_under_dir_lock", overflow_file.is_file())
            rec.expect("fallback_lock_created_under_dir_lock", lock_file.is_file())

        r_after, after, _, _ = _read_snapshot(cli_path, sb)
        read_outcomes[r_after.value] += 1
        rec.expect_eq("post_release_read_ok", r_after.value, ReadOutcomeClass.READ_OK.value)

        write_plan = _reconcile_write_plan(planned_writes, ledger)
        observed_reads = sum(read_outcomes.values())
        rec.expect("cold_planned_writes_reconciled", write_plan.ok)
        rec.expect_eq("cold_planned_reads_total", observed_reads, planned_reads)

        if after is None:
            return _pack_scenario(
                rec,
                {
                    "read_outcomes": read_outcomes,
                    "plan": _pack_plan_audit(
                        write_plan, planned_reads=planned_reads, observed_reads=observed_reads
                    ),
                },
            )

        cons = check_conservation(
            before.last_7_days.steps,
            before.last_30_days.steps,
            after.last_7_days.steps,
            after.last_30_days.steps,
            ledger,
        )
        rec.expect("conservation_ok", cons.ok)
        rec.expect_eq("conservation_silent_losses", cons.silent_losses, 0)
        rec.expect_eq("conservation_phantom_writes", cons.phantom_or_double_writes, 0)
        rec.expect_eq(
            "conservation_confirmed_all_5", total_steps(cons.confirmed_by_code), len(STEP_CODES)
        )
        rec.expect_eq("storage_dropped_zero_7d", after.last_7_days.efficiency_health.dropped, 0)
        rec.expect_eq("storage_dropped_zero_30d", after.last_30_days.efficiency_health.dropped, 0)

        audit = _audit_hygiene_and_shards(
            sb, version, after, rec, cli_path=cli_path, tmp_root=tmp_root
        )
        rec.expect_eq(
            "all_5_steps_routed_to_overflow_shard", audit["overflow_steps_7d"], len(STEP_CODES)
        )
        rec.expect_eq("zero_steps_written_to_primary_shard", audit["primary_steps_7d"], 0)

        return _pack_scenario(
            rec,
            {
                "submitted_total": total_steps(cons.submitted_by_code),
                "confirmed_total": total_steps(cons.confirmed_by_code),
                "step_outcomes": cons.outcome_counts,
                "read_outcomes": read_outcomes,
                "silent_losses": cons.silent_losses,
                "phantom_or_double_writes": cons.phantom_or_double_writes,
                "fallback_writes_7d": after.last_7_days.efficiency_health.fallback_writes,
                "plan": _pack_plan_audit(
                    write_plan, planned_reads=planned_reads, observed_reads=observed_reads
                ),
                "disk": audit,
            },
        )

    return _run_scenario_guarded(rec, "cold", _body)


def scenario_lock_mode_matrix_3x3(
    cli_path: str,
    root: Path,
    tmp_root: str,
) -> dict[str, Any]:
    """Exhaustively verify all 9 (Primary x Fallback) flock states for step + efficiency."""
    rec = CheckRecorder()
    sb = Sandbox.create(root, "s2_matrix_3x3")

    def _body() -> dict[str, Any]:
        version, before = _probe_and_seed(cli_path, sb, rec)
        if version is None or before is None:
            return _pack_scenario(rec, {})

        primary_file = sb.feedback_dir / f"{version}-efficiency1.json"
        overflow_file = sb.feedback_dir / f"{version}-efficiency1-overflow.json"

        planned_writes: list[tuple[int, str]] = []
        planned_reads = len(ALL_9_LOCK_STATES) + 1
        ledger: list[StepLedgerEntry] = []
        read_outcomes: dict[str, int] = {item.value: 0 for item in ReadOutcomeClass}
        cells_passed = 0
        seq = 0
        confirm_idx = 0
        timeout_idx = 0

        for p_mode, f_mode in ALL_9_LOCK_STATES:
            cell_name = f"{p_mode.value}_{f_mode.value}"
            exp_step = expected_step_for_lock_state(p_mode, f_mode)
            exp_read = expected_read_for_lock_state(p_mode, f_mode)
            if exp_step == StepOutcomeClass.CONFIRMED:
                code = STEP_CODES[confirm_idx % len(STEP_CODES)]
                confirm_idx += 1
            else:
                code = STEP_CODES[timeout_idx % len(STEP_CODES)]
                timeout_idx += 1

            primary_hash_pre = file_sha256(primary_file)
            overflow_hash_pre = file_sha256(overflow_file)

            cell_ok = True
            with hold_locks(sb.feedback_dir, version, p_mode, f_mode):
                planned_writes.append((seq, code))
                entry = _submit_step(cli_path, sb, code, seq=seq)
                seq += 1
                ledger.append(entry)
                cell_ok &= rec.expect_eq(
                    f"matrix_step_{cell_name}", entry.outcome.value, exp_step.value
                )

                if p_mode != LockMode.FREE:
                    cell_ok &= rec.expect(
                        f"matrix_primary_immutable_{cell_name}",
                        file_sha256(primary_file) == primary_hash_pre,
                    )
                if p_mode != LockMode.FREE and f_mode == LockMode.FREE:
                    cell_ok &= rec.expect(
                        f"matrix_overflow_mutated_{cell_name}",
                        file_sha256(overflow_file) != overflow_hash_pre,
                    )
                if f_mode != LockMode.FREE or p_mode == LockMode.FREE:
                    cell_ok &= rec.expect(
                        f"matrix_overflow_immutable_{cell_name}",
                        file_sha256(overflow_file) == overflow_hash_pre,
                    )

                r_out, r_snap, _, _ = _read_snapshot(cli_path, sb)
                read_outcomes[r_out.value] += 1
                cell_ok &= rec.expect_eq(f"matrix_read_{cell_name}", r_out.value, exp_read.value)
                if exp_read == ReadOutcomeClass.READ_OK and r_snap is not None:
                    confirmed_so_far = zero_steps()
                    for prev in ledger:
                        if prev.outcome == StepOutcomeClass.CONFIRMED:
                            confirmed_so_far[prev.code] += 1
                    expected_so_far = add_steps(before.last_7_days.steps, confirmed_so_far)
                    cell_ok &= rec.expect_eq(
                        f"matrix_read_exact_steps_7d_{cell_name}",
                        r_snap.last_7_days.steps,
                        expected_so_far,
                    )
                    cell_ok &= rec.expect_eq(
                        f"matrix_read_exact_steps_30d_{cell_name}",
                        r_snap.last_30_days.steps,
                        expected_so_far,
                    )

            if cell_ok:
                cells_passed += 1

        # Parallel all-5-codes dual-exclusive rejection wave (supervised cohort).
        dual_cohort = WorkerCohort("matrix_dual", use_barrier=True)
        for i, code in enumerate(STEP_CODES):
            call_seq = seq + i
            planned_writes.append((call_seq, code))

            def _make_dual_target(
                step_code: str, step_seq: int
            ) -> Callable[[WorkerSlot], WorkerState | None]:
                def _target(slot: WorkerSlot) -> WorkerState | None:
                    dual_cohort.wait_barrier(timeout=5.0)
                    if dual_cohort.abort_event.is_set():
                        return WorkerState.ABORTED
                    entry = _submit_step(cli_path, sb, step_code, seq=step_seq)
                    slot.writes.append(entry)
                    return WorkerState.COMPLETED

                return _target

            dual_cohort.add_worker(
                WorkerRole.DUAL_WRITER,
                f"dual_writer_{i}",
                _make_dual_target(code, call_seq),
                planned_writes=1,
            )

        with hold_locks(sb.feedback_dir, version, LockMode.EXCLUSIVE, LockMode.EXCLUSIVE):
            primary_hash_dual = file_sha256(primary_file)
            overflow_hash_dual = file_sha256(overflow_file)
            dual_audit = dual_cohort.run(join_timeout_s=WAVE_JOIN_TIMEOUT_S)
            seq += len(STEP_CODES)
            rec.expect(
                "dual_parallel_primary_immutable", file_sha256(primary_file) == primary_hash_dual
            )
            rec.expect(
                "dual_parallel_overflow_immutable",
                file_sha256(overflow_file) == overflow_hash_dual,
            )

        dual_workers_summary = _record_cohort_audit(rec, "matrix_dual", dual_audit)
        for slot in dual_cohort.slots:
            for entry in slot.writes:
                ledger.append(entry)
                rec.expect_eq(
                    f"dual_lock_reject_{entry.code}",
                    entry.outcome.value,
                    StepOutcomeClass.LOCK_TIMEOUT.value,
                )

        r_after, after, _, _ = _read_snapshot(cli_path, sb)
        read_outcomes[r_after.value] += 1
        rec.expect_eq("matrix_final_read_ok", r_after.value, ReadOutcomeClass.READ_OK.value)

        write_plan = _reconcile_write_plan(planned_writes, ledger)
        observed_reads = sum(read_outcomes.values())
        rec.expect("matrix_planned_writes_reconciled", write_plan.ok)
        rec.expect_eq("matrix_planned_reads_total", observed_reads, planned_reads)

        if after is None:
            return _pack_scenario(
                rec,
                {
                    "cells_passed": cells_passed,
                    "read_outcomes": read_outcomes,
                    "workers": dual_workers_summary,
                    "plan": _pack_plan_audit(
                        write_plan, planned_reads=planned_reads, observed_reads=observed_reads
                    ),
                },
            )

        cons = check_conservation(
            before.last_7_days.steps,
            before.last_30_days.steps,
            after.last_7_days.steps,
            after.last_30_days.steps,
            ledger,
        )
        rec.expect("matrix_conservation_ok", cons.ok)
        rec.expect_eq("matrix_confirmed_count", total_steps(cons.confirmed_by_code), 5)
        rec.expect_eq("matrix_timeout_count", total_steps(cons.lock_timeout_by_code), 9)

        audit = _audit_hygiene_and_shards(
            sb, version, after, rec, cli_path=cli_path, tmp_root=tmp_root
        )
        rec.expect_eq("matrix_primary_shard_steps", audit["primary_steps_7d"], 3)
        rec.expect_eq("matrix_overflow_shard_steps", audit["overflow_steps_7d"], 2)

        return _pack_scenario(
            rec,
            {
                "matrix_cells_total": len(ALL_9_LOCK_STATES),
                "matrix_cells_passed": cells_passed,
                "submitted_total": total_steps(cons.submitted_by_code),
                "confirmed_total": total_steps(cons.confirmed_by_code),
                "lock_timeout_total": total_steps(cons.lock_timeout_by_code),
                "step_outcomes": cons.outcome_counts,
                "read_outcomes": read_outcomes,
                "silent_losses": cons.silent_losses,
                "phantom_or_double_writes": cons.phantom_or_double_writes,
                "workers": dual_workers_summary,
                "plan": _pack_plan_audit(
                    write_plan, planned_reads=planned_reads, observed_reads=observed_reads
                ),
                "disk": audit,
            },
        )

    return _run_scenario_guarded(rec, "matrix", _body)


def scenario_ab_ba_no_deadlock_and_convoy_resistance(
    cli_path: str,
    root: Path,
    tmp_root: str,
) -> dict[str, Any]:
    """Hold Lock 2 only: blocked readers must release Lock 1 so primary writers make full progress."""
    rec = CheckRecorder()
    sb = Sandbox.create(root, "s3_convoy")

    def _body() -> dict[str, Any]:
        version, before = _probe_and_seed(cli_path, sb, rec)
        if version is None or before is None:
            return _pack_scenario(rec, {})

        overflow_file = sb.feedback_dir / f"{version}-efficiency1-overflow.json"
        serial_codes = STEP_CODES[:3]
        wave_a_readers = 3
        wave_b_readers = 2
        total_blocked_readers = wave_a_readers + wave_b_readers
        planned_reads = total_blocked_readers + 1

        planned_writes: list[tuple[int, str]] = [
            *[(idx, code) for idx, code in enumerate(serial_codes)],
            *[(len(serial_codes) + i, code) for i, code in enumerate(STEP_CODES)],
        ]

        ledger: list[StepLedgerEntry] = []
        read_outcomes: dict[str, int] = {item.value: 0 for item in ReadOutcomeClass}

        # Wave A: 3 blocked readers + 1 serial writer (zero writer-vs-writer contention).
        wave_a = WorkerCohort("convoy_wave_a", use_barrier=True)
        for r_idx in range(wave_a_readers):
            def _reader_a(slot: WorkerSlot) -> WorkerState | None:
                wave_a.wait_barrier(timeout=5.0)
                if wave_a.abort_event.is_set():
                    return WorkerState.ABORTED
                r_out, _, _, _ = _read_snapshot(cli_path, sb)
                slot.read_outcomes.append(r_out)
                return WorkerState.COMPLETED

            wave_a.add_worker(
                WorkerRole.READER,
                f"reader_a_{r_idx}",
                _reader_a,
                planned_reads=1,
            )

        def _serial_writer(slot: WorkerSlot) -> WorkerState | None:
            wave_a.wait_barrier(timeout=5.0)
            for idx, code in enumerate(serial_codes):
                if wave_a.abort_event.is_set():
                    return WorkerState.ABORTED
                entry = _submit_step(cli_path, sb, code, seq=idx)
                slot.writes.append(entry)
            return WorkerState.COMPLETED

        serial_slot = wave_a.add_worker(
            WorkerRole.SERIAL_WRITER,
            "serial_writer_0",
            _serial_writer,
            planned_writes=len(serial_codes),
        )

        # Wave B: 2 blocked readers + 5 concurrent primary writers.
        wave_b = WorkerCohort("convoy_wave_b", use_barrier=True)
        for r_idx in range(wave_b_readers):
            def _reader_b(slot: WorkerSlot) -> WorkerState | None:
                wave_b.wait_barrier(timeout=5.0)
                if wave_b.abort_event.is_set():
                    return WorkerState.ABORTED
                r_out, _, _, _ = _read_snapshot(cli_path, sb)
                slot.read_outcomes.append(r_out)
                return WorkerState.COMPLETED

            wave_b.add_worker(
                WorkerRole.READER,
                f"reader_b_{r_idx}",
                _reader_b,
                planned_reads=1,
            )

        for i, code in enumerate(STEP_CODES):
            call_seq = len(serial_codes) + i

            def _make_writer_b(
                step_seq: int, step_code: str
            ) -> Callable[[WorkerSlot], WorkerState | None]:
                def _writer_b(slot: WorkerSlot) -> WorkerState | None:
                    wave_b.wait_barrier(timeout=5.0)
                    if wave_b.abort_event.is_set():
                        return WorkerState.ABORTED
                    entry = _submit_step(cli_path, sb, step_code, seq=step_seq)
                    slot.writes.append(entry)
                    return WorkerState.COMPLETED

                return _writer_b

            wave_b.add_worker(
                WorkerRole.WRITER,
                f"writer_b_{i}",
                _make_writer_b(call_seq, code),
                planned_writes=1,
            )

        with hold_locks(sb.feedback_dir, version, LockMode.FREE, LockMode.EXCLUSIVE):
            overflow_hash_before = file_sha256(overflow_file)
            audit_a = wave_a.run(join_timeout_s=WAVE_JOIN_TIMEOUT_S)
            audit_b = wave_b.run(join_timeout_s=WAVE_JOIN_TIMEOUT_S)
            rec.expect(
                "convoy_overflow_immutable_under_lock2",
                file_sha256(overflow_file) == overflow_hash_before,
            )

        workers_a = _record_cohort_audit(rec, "convoy_wave_a", audit_a)
        workers_b = _record_cohort_audit(rec, "convoy_wave_b", audit_b)

        for slot in wave_a.slots:
            for r_out in slot.read_outcomes:
                read_outcomes[r_out.value] += 1
        for entry in serial_slot.writes:
            ledger.append(entry)
            rec.expect_eq(
                f"convoy_serial_primary_{entry.code}",
                entry.outcome.value,
                StepOutcomeClass.CONFIRMED.value,
            )
        rec.expect_eq(
            "convoy_serial_all_3_observed",
            len(serial_slot.writes),
            len(serial_codes),
        )

        for slot in wave_b.slots:
            for r_out in slot.read_outcomes:
                read_outcomes[r_out.value] += 1
            for entry in slot.writes:
                ledger.append(entry)

        rec.expect_eq(
            "convoy_all_readers_lock_timeout",
            read_outcomes[ReadOutcomeClass.READ_LOCK_TIMEOUT.value],
            total_blocked_readers,
        )
        rec.expect_eq(
            "convoy_zero_reader_ok_under_lock2", read_outcomes[ReadOutcomeClass.READ_OK.value], 0
        )
        rec.expect_eq(
            "convoy_zero_reader_process_timeouts",
            read_outcomes[ReadOutcomeClass.PROCESS_TIMEOUT.value],
            0,
        )

        r_after, after, _, _ = _read_snapshot(cli_path, sb)
        read_outcomes[r_after.value] += 1
        rec.expect_eq("convoy_final_read_ok", r_after.value, ReadOutcomeClass.READ_OK.value)

        write_plan = _reconcile_write_plan(planned_writes, ledger)
        observed_reads = sum(read_outcomes.values())
        rec.expect("convoy_planned_writes_reconciled", write_plan.ok)
        rec.expect_eq("convoy_planned_reads_total", observed_reads, planned_reads)

        workers_summary = {"wave_a": workers_a, "wave_b": workers_b}
        plan_summary = _pack_plan_audit(
            write_plan, planned_reads=planned_reads, observed_reads=observed_reads
        )
        if after is None:
            return _pack_scenario(
                rec,
                {
                    "read_outcomes": read_outcomes,
                    "workers": workers_summary,
                    "plan": plan_summary,
                },
            )

        cons = check_conservation(
            before.last_7_days.steps,
            before.last_30_days.steps,
            after.last_7_days.steps,
            after.last_30_days.steps,
            ledger,
        )
        rec.expect("convoy_conservation_ok", cons.ok)
        rec.expect_eq(
            "convoy_zero_writer_process_timeouts",
            cons.outcome_counts[StepOutcomeClass.PROCESS_TIMEOUT.value],
            0,
        )
        rec.expect(
            "convoy_concurrent_writers_made_progress",
            total_steps(cons.confirmed_by_code) >= len(serial_codes) + 1,
        )

        audit = _audit_hygiene_and_shards(
            sb, version, after, rec, cli_path=cli_path, tmp_root=tmp_root
        )
        rec.expect_eq("convoy_zero_overflow_steps", audit["overflow_steps_7d"], 0)

        return _pack_scenario(
            rec,
            {
                "submitted_total": total_steps(cons.submitted_by_code),
                "confirmed_total": total_steps(cons.confirmed_by_code),
                "lock_timeout_total": total_steps(cons.lock_timeout_by_code),
                "step_outcomes": cons.outcome_counts,
                "read_outcomes": read_outcomes,
                "silent_losses": cons.silent_losses,
                "phantom_or_double_writes": cons.phantom_or_double_writes,
                "workers": workers_summary,
                "plan": plan_summary,
                "disk": audit,
            },
        )

    return _run_scenario_guarded(rec, "convoy", _body)


def scenario_multiday_window_rollover_under_lock(
    cli_path: str,
    root: Path,
    tmp_root: str,
) -> dict[str, Any]:
    """Seed multi-day active shards; force primary + overflow archive rollover under lock states."""
    rec = CheckRecorder()
    sb = Sandbox.create(root, "s4_rollover")

    def _body() -> dict[str, Any]:
        version, seed_snap = _probe_and_seed(cli_path, sb, rec)
        if version is None or seed_snap is None:
            return _pack_scenario(rec, {})

        prim_entry = _submit_step(cli_path, sb, "first_pass", seq=0)
        rec.expect_eq(
            "rollover_template_seed_ok", prim_entry.outcome.value, StepOutcomeClass.CONFIRMED.value
        )
        primary_file = sb.feedback_dir / f"{version}-efficiency1.json"
        overflow_file = sb.feedback_dir / f"{version}-efficiency1-overflow.json"
        primary_archive = sb.feedback_dir / f"{version}-efficiency1.archive.json"
        overflow_archive = sb.feedback_dir / f"{version}-efficiency1-overflow.archive.json"

        try:
            raw_doc = parse_json_unique(primary_file.read_bytes())
            template_day = dict(next(iter(raw_doc.values())))
            template_day["operations"] = {}
            template_day["retry_reasons"] = {}
            template_day["drill_reasons"] = {}
            template_day["child"] = {}
            template_day["stage"] = {}
            template_day["delivery"] = {}
            template_day["measurement"] = {}
            template_day["purpose"] = {}
            template_day["reason"] = {}
            template_day["mode_switch"] = {}
            template_day["log_purpose"] = {}
            template_day["log_drill"] = {}
            template_day["steps"] = {}
            template_day["raw_input"] = {"stdout": 0, "stderr": 0}
            template_day["raw_output"] = {"stdout": 0, "stderr": 0}
            template_day["failed_before_spawn"] = 0
            template_day["failed_after_spawn"] = 0
            template_day["child_zero_and_output_failed"] = 0
            template_day["capture_abort_requested"] = 0
            template_day["late_flush_failed"] = 0
        except (OSError, ValueError, StopIteration):
            rec.expect("rollover_template_extracted", False)
            return _pack_scenario(rec, {})

        def _day_with_steps(counts: Mapping[str, int]) -> dict[str, Any]:
            day = dict(template_day)
            day["steps"] = {k: v for k, v in counts.items() if v > 0}
            return day

        today = seed_snap.utc_day
        primary_seed_days: dict[int, dict[str, int]] = {
            today - 2: {"first_pass": 3, "recovered": 1, "unresolved": 0, "abandoned": 0, "unknown": 0},
            today - 10: {"first_pass": 5, "recovered": 2, "unresolved": 1, "abandoned": 0, "unknown": 0},
            today - 35: {"first_pass": 99, "recovered": 0, "unresolved": 0, "abandoned": 0, "unknown": 0},
        }
        overflow_seed_days: dict[int, dict[str, int]] = {
            today - 1: {"first_pass": 0, "recovered": 2, "unresolved": 1, "abandoned": 1, "unknown": 0},
            today - 12: {"first_pass": 0, "recovered": 0, "unresolved": 3, "abandoned": 2, "unknown": 4},
            today - 40: {"first_pass": 0, "recovered": 77, "unresolved": 0, "abandoned": 0, "unknown": 0},
        }

        combined_seed_days: dict[int, dict[str, int]] = {}
        for d, counts in (*primary_seed_days.items(), *overflow_seed_days.items()):
            combined_seed_days[d] = add_steps(combined_seed_days.get(d, zero_steps()), counts)

        write_private_json(
            primary_file,
            {str(day): _day_with_steps(counts) for day, counts in sorted(primary_seed_days.items())},
        )
        write_private_json(
            overflow_file,
            {str(day): _day_with_steps(counts) for day, counts in sorted(overflow_seed_days.items())},
        )
        ctrl = LockController(sb.feedback_dir, version)
        ctrl.set_state(LockMode.FREE, LockMode.EXCLUSIVE)
        ctrl.release_all()

        planned_reads = 4
        read_outcomes: dict[str, int] = {item.value: 0 for item in ReadOutcomeClass}
        r_pre, pre_snap, _, _ = _read_snapshot(cli_path, sb)
        read_outcomes[r_pre.value] += 1
        rec.expect_eq("rollover_pre_read_ok", r_pre.value, ReadOutcomeClass.READ_OK.value)
        if pre_snap is None:
            return _pack_scenario(rec, {"read_outcomes": read_outcomes})

        exp_pre_7 = expected_window_steps(combined_seed_days, zero_steps(), pre_snap.utc_day, 7)
        exp_pre_30 = expected_window_steps(combined_seed_days, zero_steps(), pre_snap.utc_day, 30)
        rec.expect_eq("rollover_pre_7d_exact", pre_snap.last_7_days.steps, exp_pre_7)
        rec.expect_eq("rollover_pre_30d_exact", pre_snap.last_30_days.steps, exp_pre_30)
        rec.expect(
            "rollover_windows_distinct_before",
            pre_snap.last_7_days.steps != pre_snap.last_30_days.steps,
        )

        planned_writes: list[tuple[int, str]] = []
        ledger: list[StepLedgerEntry] = []
        seq = 1

        # 1) Primary locked -> overflow archive rollover across all 5 codes.
        primary_hash_before = file_sha256(primary_file)
        with hold_locks(sb.feedback_dir, version, LockMode.EXCLUSIVE, LockMode.FREE):
            r_mid, _, _, _ = _read_snapshot(cli_path, sb)
            read_outcomes[r_mid.value] += 1
            rec.expect_eq(
                "rollover_read_blocked_primary",
                r_mid.value,
                ReadOutcomeClass.READ_LOCK_TIMEOUT.value,
            )
            for code in STEP_CODES:
                planned_writes.append((seq, code))
                entry = _submit_step(cli_path, sb, code, seq=seq)
                seq += 1
                ledger.append(entry)
                rec.expect_eq(
                    f"rollover_overflow_step_{code}",
                    entry.outcome.value,
                    StepOutcomeClass.CONFIRMED.value,
                )
            rec.expect(
                "rollover_primary_immutable_during_overflow",
                file_sha256(primary_file) == primary_hash_before,
            )

        # 2) Uncontended -> primary archive rollover across all 5 codes.
        for code in STEP_CODES:
            planned_writes.append((seq, code))
            entry = _submit_step(cli_path, sb, code, seq=seq)
            seq += 1
            ledger.append(entry)
            rec.expect_eq(
                f"rollover_primary_step_{code}",
                entry.outcome.value,
                StepOutcomeClass.CONFIRMED.value,
            )

        # 3) Dual lock -> all 5 parallel steps fail closed with lock_timeout (supervised cohort).
        dual_cohort = WorkerCohort("rollover_dual", use_barrier=True)
        for i, code in enumerate(STEP_CODES):
            call_seq = seq + i
            planned_writes.append((call_seq, code))

            def _make_dual_target(
                step_code: str, step_seq: int
            ) -> Callable[[WorkerSlot], WorkerState | None]:
                def _target(slot: WorkerSlot) -> WorkerState | None:
                    dual_cohort.wait_barrier(timeout=5.0)
                    if dual_cohort.abort_event.is_set():
                        return WorkerState.ABORTED
                    entry = _submit_step(cli_path, sb, step_code, seq=step_seq)
                    slot.writes.append(entry)
                    return WorkerState.COMPLETED

                return _target

            dual_cohort.add_worker(
                WorkerRole.DUAL_WRITER,
                f"dual_writer_{i}",
                _make_dual_target(code, call_seq),
                planned_writes=1,
            )

        with hold_locks(sb.feedback_dir, version, LockMode.EXCLUSIVE, LockMode.EXCLUSIVE):
            r_dual, _, _, _ = _read_snapshot(cli_path, sb)
            read_outcomes[r_dual.value] += 1
            rec.expect_eq(
                "rollover_read_blocked_dual",
                r_dual.value,
                ReadOutcomeClass.READ_LOCK_TIMEOUT.value,
            )
            dual_audit = dual_cohort.run(join_timeout_s=WAVE_JOIN_TIMEOUT_S)
            seq += len(STEP_CODES)

        dual_workers_summary = _record_cohort_audit(rec, "rollover_dual", dual_audit)
        for slot in dual_cohort.slots:
            for entry in slot.writes:
                ledger.append(entry)
                rec.expect_eq(
                    f"rollover_dual_reject_{entry.code}",
                    entry.outcome.value,
                    StepOutcomeClass.LOCK_TIMEOUT.value,
                )

        r_after, after, _, _ = _read_snapshot(cli_path, sb)
        read_outcomes[r_after.value] += 1
        rec.expect_eq("rollover_final_read_ok", r_after.value, ReadOutcomeClass.READ_OK.value)

        write_plan = _reconcile_write_plan(planned_writes, ledger)
        observed_reads = sum(read_outcomes.values())
        rec.expect("rollover_planned_writes_reconciled", write_plan.ok)
        rec.expect_eq("rollover_planned_reads_total", observed_reads, planned_reads)

        plan_summary = _pack_plan_audit(
            write_plan, planned_reads=planned_reads, observed_reads=observed_reads
        )
        if after is None:
            return _pack_scenario(
                rec,
                {
                    "read_outcomes": read_outcomes,
                    "workers": dual_workers_summary,
                    "plan": plan_summary,
                },
            )

        confirmed = zero_steps()
        for entry in ledger:
            if entry.outcome == StepOutcomeClass.CONFIRMED:
                confirmed[entry.code] += 1

        exp_after_7 = expected_window_steps(combined_seed_days, confirmed, after.utc_day, 7)
        exp_after_30 = expected_window_steps(combined_seed_days, confirmed, after.utc_day, 30)

        cons = check_conservation(
            expected_window_steps(combined_seed_days, zero_steps(), after.utc_day, 7),
            expected_window_steps(combined_seed_days, zero_steps(), after.utc_day, 30),
            after.last_7_days.steps,
            after.last_30_days.steps,
            ledger,
        )
        rec.expect("rollover_conservation_ok", cons.ok)
        rec.expect_eq("rollover_final_7d_exact", after.last_7_days.steps, exp_after_7)
        rec.expect_eq("rollover_final_30d_exact", after.last_30_days.steps, exp_after_30)
        rec.expect(
            "rollover_windows_distinct_after",
            after.last_7_days.steps != after.last_30_days.steps,
        )
        rec.expect("rollover_primary_archive_created", primary_archive.is_file())
        rec.expect("rollover_overflow_archive_created", overflow_archive.is_file())

        audit = _audit_hygiene_and_shards(
            sb, version, after, rec, cli_path=cli_path, tmp_root=tmp_root
        )

        return _pack_scenario(
            rec,
            {
                "submitted_total": total_steps(cons.submitted_by_code),
                "confirmed_total": total_steps(cons.confirmed_by_code),
                "lock_timeout_total": total_steps(cons.lock_timeout_by_code),
                "final_7d_total": total_steps(after.last_7_days.steps),
                "final_30d_total": total_steps(after.last_30_days.steps),
                "windows_distinct": after.last_7_days.steps != after.last_30_days.steps,
                "step_outcomes": cons.outcome_counts,
                "read_outcomes": read_outcomes,
                "silent_losses": cons.silent_losses,
                "phantom_or_double_writes": cons.phantom_or_double_writes,
                "workers": dual_workers_summary,
                "plan": plan_summary,
                "disk": audit,
            },
        )

    return _run_scenario_guarded(rec, "rollover", _body)


def scenario_week_compressed_collision_storm(
    cli_path: str,
    root: Path,
    tmp_root: str,
    *,
    profile: StormProfile,
    seed: int,
    join_timeout_s: float = STORM_JOIN_TIMEOUT_S,
) -> dict[str, Any]:
    """Compress a week of multi-agent lock collisions into seconds with a linearizability oracle."""
    rec = CheckRecorder()
    sb = Sandbox.create(root, "s5_storm")

    def _body() -> dict[str, Any]:
        version, before = _probe_and_seed(cli_path, sb, rec)
        if version is None or before is None:
            return _pack_scenario(rec, {})

        rng = random.Random(seed)
        base_steps = dict(before.last_7_days.steps)

        total_writers = profile.writer_threads
        num_structured = len(STRUCTURED_STORM_PHASES)
        churn_stage_id = num_structured
        drain_stage_id = num_structured + 1
        total_stages = num_structured + 2  # structured phases + rapid churn + uncontended drain

        # Synchronize writers and readers at the start of write-active read-allowed stages
        # (Stage 3 = (SHARED, FREE) overflow writes, Stage 6 = (FREE, FREE) primary drain)
        # so real read-write overlap happens deterministically without speed dependence.
        sync_stages = (
            frozenset({3, drain_stage_id}) if profile.reader_threads > 0 else frozenset()
        )
        write_active_read_stages = frozenset({3, churn_stage_id, drain_stage_id})

        stage_counts = [
            *[profile.steps_per_structured_phase for _ in range(num_structured)],
            profile.churn_steps_per_writer,
            profile.drain_steps_per_writer,
        ]
        planned_per_writer = sum(stage_counts)
        writer_stage_plan: list[list[list[tuple[int, str]]]] = [
            [[] for _ in range(total_stages)] for _ in range(total_writers)
        ]
        planned_writes: list[tuple[int, str]] = []
        seq_counter = 0
        for stage_idx, per_writer in enumerate(stage_counts):
            for _ in range(per_writer):
                for w_idx in range(total_writers):
                    code = STEP_CODES[(seq_counter + seed) % len(STEP_CODES)]
                    writer_stage_plan[w_idx][stage_idx].append((seq_counter, code))
                    planned_writes.append((seq_counter, code))
                    seq_counter += 1

        phase_cond = threading.Condition()
        cohort = WorkerCohort("storm", wake_cond=phase_cond)
        storm_abort_event = cohort.abort_event

        current_stage = -1
        stage_go = [idx not in sync_stages for idx in range(total_stages)]
        stage_readers_ready = [0] * total_stages
        stage_writers_finished = [0] * total_stages
        stage_reads_completed = [0] * total_stages
        participants_expected = (
            total_writers + profile.reader_threads + profile.auto_hammer_threads
        )
        participants_ready = 0
        writers_done_event = threading.Event()

        ledger_lock = threading.Lock()
        ledger: list[StepLedgerEntry] = []
        concurrent_reads: list[ReadTraceEntry] = []
        read_seq = 0
        auto_runs_completed = 0
        auto_runs_nonzero = 0
        churn_transitions_done = 0

        def _mark_participant_ready() -> None:
            nonlocal participants_ready
            with phase_cond:
                participants_ready += 1
                phase_cond.notify_all()

        def _make_writer(w_idx: int) -> Callable[[WorkerSlot], WorkerState | None]:
            def _writer_worker(slot: WorkerSlot) -> WorkerState | None:
                _mark_participant_ready()
                for stage_idx in range(total_stages):
                    with phase_cond:
                        while (
                            not storm_abort_event.is_set()
                            and not (
                                current_stage > stage_idx
                                or (current_stage == stage_idx and stage_go[stage_idx])
                            )
                        ):
                            phase_cond.wait(timeout=0.5)
                        if storm_abort_event.is_set():
                            return WorkerState.ABORTED
                    for call_seq, code in writer_stage_plan[w_idx][stage_idx]:
                        if storm_abort_event.is_set():
                            return WorkerState.ABORTED
                        entry = _submit_step(cli_path, sb, code, seq=call_seq)
                        slot.writes.append(entry)
                        with ledger_lock:
                            ledger.append(entry)
                    with phase_cond:
                        stage_writers_finished[stage_idx] += 1
                        if (
                            stage_idx == drain_stage_id
                            and stage_writers_finished[stage_idx] == total_writers
                        ):
                            writers_done_event.set()
                        phase_cond.notify_all()
                return WorkerState.COMPLETED

            return _writer_worker

        def _make_reader(reader_id: int) -> Callable[[WorkerSlot], WorkerState | None]:
            def _reader_worker(slot: WorkerSlot) -> WorkerState | None:
                nonlocal read_seq
                _mark_participant_ready()
                with phase_cond:
                    while current_stage < 0 and not storm_abort_event.is_set():
                        phase_cond.wait(timeout=0.5)
                synced_stages: set[int] = set()
                while not writers_done_event.is_set() and not storm_abort_event.is_set():
                    with phase_cond:
                        stg = current_stage
                        if stg in sync_stages and stg not in synced_stages:
                            synced_stages.add(stg)
                            stage_readers_ready[stg] += 1
                            if stage_readers_ready[stg] >= profile.reader_threads:
                                stage_go[stg] = True
                                phase_cond.notify_all()
                            while (
                                not stage_go[stg]
                                and current_stage == stg
                                and not writers_done_event.is_set()
                                and not storm_abort_event.is_set()
                            ):
                                phase_cond.wait(timeout=0.5)
                            if writers_done_event.is_set() or storm_abort_event.is_set():
                                break
                        stage_at_start = current_stage

                    r_out, r_snap, r_start, r_end = _read_snapshot(cli_path, sb)
                    with ledger_lock:
                        my_seq = read_seq
                        read_seq += 1
                        trace = ReadTraceEntry(
                            seq=my_seq,
                            reader_id=reader_id,
                            r_start_ns=r_start,
                            r_end_ns=r_end,
                            outcome=r_out,
                            steps_7d=None if r_snap is None else dict(r_snap.last_7_days.steps),
                            steps_30d=None if r_snap is None else dict(r_snap.last_30_days.steps),
                        )
                        concurrent_reads.append(trace)
                    slot.reads.append(trace)

                    with phase_cond:
                        if 0 <= stage_at_start < total_stages and current_stage == stage_at_start:
                            stage_reads_completed[stage_at_start] += 1
                            phase_cond.notify_all()
                        writers_active_here = (
                            0 <= current_stage < total_stages
                            and current_stage in write_active_read_stages
                            and stage_writers_finished[current_stage] < total_writers
                        )
                        if (
                            r_out == ReadOutcomeClass.READ_OK
                            and not writers_active_here
                            and not writers_done_event.is_set()
                            and not storm_abort_event.is_set()
                        ):
                            phase_cond.wait(timeout=0.015)

                if storm_abort_event.is_set():
                    return WorkerState.ABORTED
                return WorkerState.COMPLETED

            return _reader_worker

        def _auto_hammer_worker(slot: WorkerSlot) -> WorkerState | None:
            nonlocal auto_runs_completed, auto_runs_nonzero
            _mark_participant_ready()
            with phase_cond:
                while current_stage < 0 and not storm_abort_event.is_set():
                    phase_cond.wait(timeout=0.5)
            for run_idx in range(profile.max_auto_runs_per_thread):
                if storm_abort_event.is_set():
                    return WorkerState.ABORTED
                if run_idx > 0 and writers_done_event.is_set():
                    break
                res = run_cli(
                    cli_path,
                    ["run", "--", "/usr/bin/printf", "ok"],
                    sandbox=sb,
                    feedback="1",
                    efficiency="1",
                )
                failed_run = res.timed_out or res.returncode != 0 or res.stdout != b"ok"
                slot.auto_runs += 1
                if failed_run:
                    slot.auto_failures += 1
                with ledger_lock:
                    auto_runs_completed += 1
                    if failed_run:
                        auto_runs_nonzero += 1
                with phase_cond:
                    if not writers_done_event.is_set() and not storm_abort_event.is_set():
                        phase_cond.wait(timeout=0.025)
            if storm_abort_event.is_set():
                return WorkerState.ABORTED
            return WorkerState.COMPLETED

        def _churner_worker(slot: WorkerSlot) -> WorkerState | None:
            nonlocal current_stage, churn_transitions_done
            ctrl = LockController(sb.feedback_dir, version)
            try:
                # Wait briefly for all cohort peers to enter their loops before Stage 0.
                ready_deadline = time.monotonic() + 2.0
                with phase_cond:
                    while (
                        participants_ready < participants_expected
                        and not storm_abort_event.is_set()
                    ):
                        remaining = ready_deadline - time.monotonic()
                        if remaining <= 0:
                            break
                        phase_cond.wait(timeout=remaining)
                if storm_abort_event.is_set():
                    return WorkerState.ABORTED

                # Structured lock phases.
                for stage_idx, (p_mode, f_mode) in enumerate(STRUCTURED_STORM_PHASES):
                    if storm_abort_event.is_set():
                        return WorkerState.ABORTED
                    ctrl.set_state(p_mode, f_mode)
                    churn_transitions_done += 1
                    with phase_cond:
                        current_stage = stage_idx
                        phase_cond.notify_all()
                    if stage_idx in sync_stages:
                        sync_deadline = time.monotonic() + 2.0
                        with phase_cond:
                            while not stage_go[stage_idx] and not storm_abort_event.is_set():
                                rem = sync_deadline - time.monotonic()
                                if rem <= 0:
                                    stage_go[stage_idx] = True
                                    phase_cond.notify_all()
                                    break
                                phase_cond.wait(timeout=rem)
                    deadline = time.monotonic() + 4.0
                    with phase_cond:
                        while (
                            not storm_abort_event.is_set()
                            and (
                                stage_writers_finished[stage_idx] < total_writers
                                or stage_reads_completed[stage_idx] < profile.phase_read_target
                            )
                        ):
                            remaining = deadline - time.monotonic()
                            if remaining <= 0:
                                break
                            phase_cond.wait(timeout=remaining)
                    if storm_abort_event.is_set():
                        return WorkerState.ABORTED

                # Rapid adversarial lock-handoff churn across all 9 lock states.
                with phase_cond:
                    current_stage = churn_stage_id
                    phase_cond.notify_all()
                for _ in range(profile.max_churn_transitions):
                    with phase_cond:
                        if (
                            storm_abort_event.is_set()
                            or stage_writers_finished[churn_stage_id] >= total_writers
                        ):
                            break
                    p_mode, f_mode = ALL_9_LOCK_STATES[rng.randrange(len(ALL_9_LOCK_STATES))]
                    ctrl.set_state(p_mode, f_mode)
                    churn_transitions_done += 1
                    hold_s = rng.uniform(0.015, 0.055)
                    with phase_cond:
                        if (
                            not storm_abort_event.is_set()
                            and stage_writers_finished[churn_stage_id] < total_writers
                        ):
                            phase_cond.wait(timeout=hold_s)
                if storm_abort_event.is_set():
                    return WorkerState.ABORTED

                # Release all locks for uncontended churn tail + synchronized final drain stage.
                ctrl.release_all()
                churn_transitions_done += 1
                with phase_cond:
                    current_stage = drain_stage_id
                    phase_cond.notify_all()
                if drain_stage_id in sync_stages:
                    sync_deadline = time.monotonic() + 2.0
                    with phase_cond:
                        while (
                            not stage_go[drain_stage_id]
                            and not writers_done_event.is_set()
                            and not storm_abort_event.is_set()
                        ):
                            rem = sync_deadline - time.monotonic()
                            if rem <= 0:
                                stage_go[drain_stage_id] = True
                                phase_cond.notify_all()
                                break
                            phase_cond.wait(timeout=rem)
                if storm_abort_event.is_set():
                    return WorkerState.ABORTED
                slot.completed_all_stages = True
                return WorkerState.COMPLETED
            finally:
                ctrl.release_all()
                with phase_cond:
                    for idx in range(total_stages):
                        stage_go[idx] = True
                    phase_cond.notify_all()

        cohort.add_worker(
            WorkerRole.CHURNER,
            "churner_0",
            _churner_worker,
            require_all_stages=True,
        )
        for w_idx in range(total_writers):
            cohort.add_worker(
                WorkerRole.WRITER,
                f"writer_{w_idx}",
                _make_writer(w_idx),
                planned_writes=planned_per_writer,
            )
        for r_idx in range(profile.reader_threads):
            cohort.add_worker(
                WorkerRole.READER,
                f"reader_{r_idx}",
                _make_reader(r_idx),
                min_reads=1,
            )
        for a_idx in range(profile.auto_hammer_threads):
            cohort.add_worker(
                WorkerRole.AUTO_HAMMER,
                f"auto_hammer_{a_idx}",
                _auto_hammer_worker,
                min_auto_runs=1,
            )

        cohort_audit = cohort.run(join_timeout_s=join_timeout_s)
        workers_summary = _record_cohort_audit(
            rec,
            "storm",
            cohort_audit,
            check_min_reads=profile.reader_threads > 0,
            check_min_auto=profile.auto_hammer_threads > 0,
            check_all_stages=True,
        )
        rec.expect_eq("storm_auto_hammer_zero_failures", auto_runs_nonzero, 0)

        write_plan = _reconcile_write_plan(planned_writes, ledger)
        rec.expect("storm_planned_writes_reconciled", write_plan.ok)

        # Post-storm quiescent final read (strictly separated from concurrent read metrics).
        try:
            r_final, after, r_start, r_end = _read_snapshot(cli_path, sb)
        except Exception as exc:
            exc_cls = _classify_exception(exc)
            rec.expect("storm_final_read_no_exception", False)
            rec.expect(f"storm_final_read_exception_class_{exc_cls.value}", False)
            concurrent_outcomes: dict[str, int] = {item.value: 0 for item in ReadOutcomeClass}
            for r_entry in concurrent_reads:
                concurrent_outcomes[r_entry.outcome.value] += 1
            return _pack_scenario(
                rec,
                {
                    "concurrent_read_outcomes": concurrent_outcomes,
                    "read_outcomes": dict(concurrent_outcomes),
                    "workers": workers_summary,
                    "plan": _pack_plan_audit(write_plan, observed_reads=len(concurrent_reads)),
                    "final_read_exception_class": exc_cls.value,
                },
            )

        final_read = ReadTraceEntry(
            seq=read_seq,
            reader_id=FINAL_QUIESCENT_READER_ID,
            r_start_ns=r_start,
            r_end_ns=r_end,
            outcome=r_final,
            steps_7d=None if after is None else dict(after.last_7_days.steps),
            steps_30d=None if after is None else dict(after.last_30_days.steps),
        )
        rec.expect_eq("storm_final_read_ok", r_final.value, ReadOutcomeClass.READ_OK.value)

        concurrent_read_outcomes: dict[str, int] = {item.value: 0 for item in ReadOutcomeClass}
        for r_entry in concurrent_reads:
            concurrent_read_outcomes[r_entry.outcome.value] += 1

        read_outcomes: dict[str, int] = dict(concurrent_read_outcomes)
        read_outcomes[final_read.outcome.value] += 1

        unexpected_reads = sum(
            count
            for name, count in read_outcomes.items()
            if name not in (ReadOutcomeClass.READ_OK.value, ReadOutcomeClass.READ_LOCK_TIMEOUT.value)
        )
        rec.expect_eq("storm_zero_unexpected_read_outcomes", unexpected_reads, 0)

        contention = evaluate_concurrent_read_contention(
            base_steps,
            ledger,
            concurrent_reads,
            final_reader_id=FINAL_QUIESCENT_READER_ID,
        )
        rec.expect("storm_final_read_excluded_from_concurrent", contention.final_read_excluded)
        rec.expect_eq(
            "storm_zero_unexpected_concurrent_read_outcomes",
            contention.concurrent_unexpected_reads,
            0,
        )
        rec.expect(
            "storm_nonvacuous_concurrent_read_ok",
            contention.concurrent_read_ok_total > 0,
        )
        rec.expect(
            "storm_nonvacuous_concurrent_read_lock_timeouts",
            contention.concurrent_read_lock_timeout_total > 0,
        )
        rec.expect(
            "storm_nonvacuous_concurrent_read_write_overlap",
            contention.write_overlapping_read_ok > 0,
        )
        rec.expect(
            "storm_nonvacuous_midstream_concurrent_read_ok",
            contention.midstream_read_ok > 0,
        )
        rec.expect(
            "storm_midstream_read_overlaps_confirmed_write",
            contention.overlapping_midstream_read_ok > 0,
        )

        if after is None:
            return _pack_scenario(
                rec,
                {
                    "concurrent_read_outcomes": concurrent_read_outcomes,
                    "final_read_outcome": final_read.outcome.value,
                    "read_outcomes": read_outcomes,
                    "workers": workers_summary,
                    "plan": _pack_plan_audit(
                        write_plan, observed_reads=len(concurrent_reads) + 1
                    ),
                },
            )

        all_reads = [*concurrent_reads, final_read]
        cons = check_conservation(
            before.last_7_days.steps,
            before.last_30_days.steps,
            after.last_7_days.steps,
            after.last_30_days.steps,
            ledger,
        )
        lin = check_linearizability(base_steps, ledger, all_reads)

        rec.expect("storm_conservation_ok", cons.ok)
        rec.expect_eq("storm_silent_losses", cons.silent_losses, 0)
        rec.expect_eq("storm_phantom_or_double_writes", cons.phantom_or_double_writes, 0)
        rec.expect_eq("storm_window_discrepancies", cons.window_discrepancies, 0)
        rec.expect_eq("storm_unexpected_step_outcomes", total_steps(cons.unexpected_by_code), 0)

        rec.expect("storm_linearizability_ok", lin.ok)
        rec.expect_eq("storm_lin_lower_violations", lin.lower_bound_violations, 0)
        rec.expect_eq("storm_lin_upper_violations", lin.upper_bound_violations, 0)
        rec.expect_eq("storm_monotonicity_violations", lin.monotonicity_violations, 0)
        rec.expect_eq("storm_cross_window_violations", lin.cross_window_violations, 0)

        audit = _audit_hygiene_and_shards(
            sb, version, after, rec, cli_path=cli_path, tmp_root=tmp_root
        )
        rec.expect("storm_nonvacuous_confirmed_steps", total_steps(cons.confirmed_by_code) > 0)
        rec.expect("storm_nonvacuous_step_lock_timeouts", total_steps(cons.lock_timeout_by_code) > 0)
        rec.expect("storm_nonvacuous_primary_shard_used", audit["primary_steps_7d"] > 0)
        rec.expect("storm_nonvacuous_overflow_shard_used", audit["overflow_steps_7d"] > 0)

        return _pack_scenario(
            rec,
            {
                "submitted_total": total_steps(cons.submitted_by_code),
                "confirmed_total": total_steps(cons.confirmed_by_code),
                "lock_timeout_total": total_steps(cons.lock_timeout_by_code),
                "unexpected_step_total": total_steps(cons.unexpected_by_code),
                "submitted_by_code": cons.submitted_by_code,
                "confirmed_by_code": cons.confirmed_by_code,
                "lock_timeout_by_code": cons.lock_timeout_by_code,
                "delta_7d_by_code": cons.delta_7d_by_code,
                "delta_30d_by_code": cons.delta_30d_by_code,
                "step_outcomes": cons.outcome_counts,
                "read_outcomes": read_outcomes,
                "concurrent_read_outcomes": concurrent_read_outcomes,
                "final_read_outcome": final_read.outcome.value,
                "concurrent_reads_total": contention.concurrent_reads_total,
                "concurrent_read_ok_total": contention.concurrent_read_ok_total,
                "concurrent_read_lock_timeout_total": contention.concurrent_read_lock_timeout_total,
                "concurrent_read_write_overlapping_ok": contention.write_overlapping_read_ok,
                "concurrent_read_midstream_ok": contention.midstream_read_ok,
                "concurrent_read_overlapping_midstream_ok": contention.overlapping_midstream_read_ok,
                "reads_linearizability_checked": lin.reads_checked,
                "linearizability_violations": (
                    lin.lower_bound_violations
                    + lin.upper_bound_violations
                    + lin.monotonicity_violations
                    + lin.cross_window_violations
                ),
                "silent_losses": cons.silent_losses,
                "phantom_or_double_writes": cons.phantom_or_double_writes,
                "auto_runs_completed": auto_runs_completed,
                "churn_transitions": churn_transitions_done,
                "fallback_writes_7d": after.last_7_days.efficiency_health.fallback_writes,
                "workers": workers_summary,
                "plan": _pack_plan_audit(write_plan, observed_reads=len(all_reads)),
                "disk": audit,
            },
        )

    return _run_scenario_guarded(rec, "storm", _body)


def run_all_scenarios(
    cli_path: str,
    root: Path,
    tmp_root: str,
    *,
    profile_name: str,
    seed: int,
) -> dict[str, dict[str, Any]]:
    profile = PROFILES[profile_name]
    return {
        "cold_start_primary_lock_overflow": scenario_cold_start_primary_lock_overflow(
            cli_path, root, tmp_root
        ),
        "lock_mode_matrix_3x3": scenario_lock_mode_matrix_3x3(cli_path, root, tmp_root),
        "ab_ba_no_deadlock_and_convoy_resistance": scenario_ab_ba_no_deadlock_and_convoy_resistance(
            cli_path, root, tmp_root
        ),
        "multiday_window_rollover_under_lock": scenario_multiday_window_rollover_under_lock(
            cli_path, root, tmp_root
        ),
        "week_compressed_collision_storm": scenario_week_compressed_collision_storm(
            cli_path, root, tmp_root, profile=profile, seed=seed
        ),
    }
