"""Adversarial lock-reliability scenarios for Broxy telemetry verification.

Every scenario runs in a fresh isolated sandbox inside `$TMPDIR`, never retries
a failed or ambiguous `feedback step`, and emits strictly closed aggregate counts.
"""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import random
import threading
import time
from typing import Any, Mapping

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


def scenario_cold_start_primary_lock_overflow(
    cli_path: str,
    root: Path,
    tmp_root: str,
) -> dict[str, Any]:
    """Hold primary dir lock BEFORE storage1.lock exists; all 5 step codes must route to overflow."""
    rec = CheckRecorder()
    sb = Sandbox.create(root, "s1_cold_overflow")
    version, before = _probe_and_seed(cli_path, sb, rec)
    if version is None or before is None:
        return _pack_scenario(rec, {})

    lock_file = sb.feedback_dir / f"{version}-storage1.lock"
    primary_file = sb.feedback_dir / f"{version}-efficiency1.json"
    overflow_file = sb.feedback_dir / f"{version}-efficiency1-overflow.json"

    rec.expect("cold_start_lock2_absent_initially", not lock_file.exists())
    rec.expect("cold_start_overflow_absent_initially", not overflow_file.exists())
    primary_hash_before = file_sha256(primary_file)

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

        for idx, code in enumerate(STEP_CODES):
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
    if after is None:
        return _pack_scenario(rec, {"read_outcomes": read_outcomes})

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

    audit = _audit_hygiene_and_shards(sb, version, after, rec, cli_path=cli_path, tmp_root=tmp_root)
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
            "disk": audit,
        },
    )


def scenario_lock_mode_matrix_3x3(
    cli_path: str,
    root: Path,
    tmp_root: str,
) -> dict[str, Any]:
    """Exhaustively verify all 9 (Primary x Fallback) flock states for step + efficiency."""
    rec = CheckRecorder()
    sb = Sandbox.create(root, "s2_matrix_3x3")
    version, before = _probe_and_seed(cli_path, sb, rec)
    if version is None or before is None:
        return _pack_scenario(rec, {})

    primary_file = sb.feedback_dir / f"{version}-efficiency1.json"
    overflow_file = sb.feedback_dir / f"{version}-efficiency1-overflow.json"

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
            entry = _submit_step(cli_path, sb, code, seq=seq)
            seq += 1
            ledger.append(entry)
            cell_ok &= rec.expect_eq(f"matrix_step_{cell_name}", entry.outcome.value, exp_step.value)

            # Structural lock compliance: locked shard bytes MUST stay immutable, routed shard MUST mutate.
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

    # Parallel all-5-codes dual-exclusive rejection wave (verifies every step code under dual lock).
    dual_results: list[StepLedgerEntry | None] = [None] * len(STEP_CODES)
    with hold_locks(sb.feedback_dir, version, LockMode.EXCLUSIVE, LockMode.EXCLUSIVE):
        primary_hash_dual = file_sha256(primary_file)
        overflow_hash_dual = file_sha256(overflow_file)
        barrier = threading.Barrier(len(STEP_CODES))

        def _worker(slot: int, step_code: str, call_seq: int) -> None:
            barrier.wait(timeout=5.0)
            dual_results[slot] = _submit_step(cli_path, sb, step_code, seq=call_seq)

        threads = [
            threading.Thread(target=_worker, args=(i, c, seq + i))
            for i, c in enumerate(STEP_CODES)
        ]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
        seq += len(STEP_CODES)
        rec.expect(
            "dual_parallel_primary_immutable", file_sha256(primary_file) == primary_hash_dual
        )
        rec.expect(
            "dual_parallel_overflow_immutable", file_sha256(overflow_file) == overflow_hash_dual
        )

    for entry in dual_results:
        assert entry is not None
        ledger.append(entry)
        rec.expect_eq(
            f"dual_lock_reject_{entry.code}",
            entry.outcome.value,
            StepOutcomeClass.LOCK_TIMEOUT.value,
        )

    r_after, after, _, _ = _read_snapshot(cli_path, sb)
    read_outcomes[r_after.value] += 1
    rec.expect_eq("matrix_final_read_ok", r_after.value, ReadOutcomeClass.READ_OK.value)
    if after is None:
        return _pack_scenario(rec, {"cells_passed": cells_passed, "read_outcomes": read_outcomes})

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

    audit = _audit_hygiene_and_shards(sb, version, after, rec, cli_path=cli_path, tmp_root=tmp_root)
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
            "disk": audit,
        },
    )


def scenario_ab_ba_no_deadlock_and_convoy_resistance(
    cli_path: str,
    root: Path,
    tmp_root: str,
) -> dict[str, Any]:
    """Hold Lock 2 only: blocked readers must release Lock 1 so primary writers make full progress."""
    rec = CheckRecorder()
    sb = Sandbox.create(root, "s3_convoy")
    version, before = _probe_and_seed(cli_path, sb, rec)
    if version is None or before is None:
        return _pack_scenario(rec, {})

    overflow_file = sb.feedback_dir / f"{version}-efficiency1-overflow.json"
    ledger: list[StepLedgerEntry] = []
    read_outcomes: dict[str, int] = {item.value: 0 for item in ReadOutcomeClass}
    lock = threading.Lock()
    seq = 0

    with hold_locks(sb.feedback_dir, version, LockMode.FREE, LockMode.EXCLUSIVE):
        overflow_hash_before = file_sha256(overflow_file)

        # Wave A: 3 blocked readers + 1 serial writer (zero writer-vs-writer contention!).
        # Proves blocked readers release Lock 1 before waiting on Lock 2.
        serial_codes = STEP_CODES[:3]
        wave_a_readers = 3
        barrier_a = threading.Barrier(wave_a_readers + 1)
        serial_entries: list[StepLedgerEntry] = []

        def _reader_a() -> None:
            barrier_a.wait(timeout=5.0)
            r_out, _, _, _ = _read_snapshot(cli_path, sb)
            with lock:
                read_outcomes[r_out.value] += 1

        def _serial_writer() -> None:
            barrier_a.wait(timeout=5.0)
            for idx, code in enumerate(serial_codes):
                entry = _submit_step(cli_path, sb, code, seq=idx)
                serial_entries.append(entry)

        threads_a = [threading.Thread(target=_reader_a) for _ in range(wave_a_readers)]
        threads_a.append(threading.Thread(target=_serial_writer))
        for th in threads_a:
            th.start()
        for th in threads_a:
            th.join()

        seq += len(serial_codes)
        for entry in serial_entries:
            ledger.append(entry)
            rec.expect_eq(
                f"convoy_serial_primary_{entry.code}",
                entry.outcome.value,
                StepOutcomeClass.CONFIRMED.value,
            )

        # Wave B: 2 blocked readers + 5 concurrent primary writers (legitimate contention allowed).
        wave_b_readers = 2
        barrier_b = threading.Barrier(wave_b_readers + len(STEP_CODES))

        def _reader_b() -> None:
            barrier_b.wait(timeout=5.0)
            r_out, _, _, _ = _read_snapshot(cli_path, sb)
            with lock:
                read_outcomes[r_out.value] += 1

        def _writer_b(call_seq: int, step_code: str) -> None:
            barrier_b.wait(timeout=5.0)
            entry = _submit_step(cli_path, sb, step_code, seq=call_seq)
            with lock:
                ledger.append(entry)

        threads_b = [threading.Thread(target=_reader_b) for _ in range(wave_b_readers)]
        for i, code in enumerate(STEP_CODES):
            threads_b.append(threading.Thread(target=_writer_b, args=(seq + i, code)))
        for th in threads_b:
            th.start()
        for th in threads_b:
            th.join()
        seq += len(STEP_CODES)

        rec.expect(
            "convoy_overflow_immutable_under_lock2",
            file_sha256(overflow_file) == overflow_hash_before,
        )

    total_blocked_readers = 5
    rec.expect_eq(
        "convoy_all_readers_lock_timeout",
        read_outcomes[ReadOutcomeClass.READ_LOCK_TIMEOUT.value],
        total_blocked_readers,
    )
    rec.expect_eq("convoy_zero_reader_ok_under_lock2", read_outcomes[ReadOutcomeClass.READ_OK.value], 0)
    rec.expect_eq(
        "convoy_zero_reader_process_timeouts",
        read_outcomes[ReadOutcomeClass.PROCESS_TIMEOUT.value],
        0,
    )

    r_after, after, _, _ = _read_snapshot(cli_path, sb)
    read_outcomes[r_after.value] += 1
    rec.expect_eq("convoy_final_read_ok", r_after.value, ReadOutcomeClass.READ_OK.value)
    if after is None:
        return _pack_scenario(rec, {"read_outcomes": read_outcomes})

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

    audit = _audit_hygiene_and_shards(sb, version, after, rec, cli_path=cli_path, tmp_root=tmp_root)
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
            "disk": audit,
        },
    )


def scenario_multiday_window_rollover_under_lock(
    cli_path: str,
    root: Path,
    tmp_root: str,
) -> dict[str, Any]:
    """Seed multi-day active shards; force primary + overflow archive rollover under lock states."""
    rec = CheckRecorder()
    sb = Sandbox.create(root, "s4_rollover")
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
    rec.expect("rollover_windows_distinct_before", pre_snap.last_7_days.steps != pre_snap.last_30_days.steps)

    ledger: list[StepLedgerEntry] = []
    seq = 1

    # 1) Primary locked -> overflow archive rollover across all 5 codes.
    primary_hash_before = file_sha256(primary_file)
    with hold_locks(sb.feedback_dir, version, LockMode.EXCLUSIVE, LockMode.FREE):
        r_mid, _, _, _ = _read_snapshot(cli_path, sb)
        read_outcomes[r_mid.value] += 1
        rec.expect_eq(
            "rollover_read_blocked_primary", r_mid.value, ReadOutcomeClass.READ_LOCK_TIMEOUT.value
        )
        for code in STEP_CODES:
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
        entry = _submit_step(cli_path, sb, code, seq=seq)
        seq += 1
        ledger.append(entry)
        rec.expect_eq(
            f"rollover_primary_step_{code}", entry.outcome.value, StepOutcomeClass.CONFIRMED.value
        )

    # 3) Dual lock -> all 5 parallel steps fail closed with lock_timeout.
    dual_entries: list[StepLedgerEntry | None] = [None] * len(STEP_CODES)
    with hold_locks(sb.feedback_dir, version, LockMode.EXCLUSIVE, LockMode.EXCLUSIVE):
        r_dual, _, _, _ = _read_snapshot(cli_path, sb)
        read_outcomes[r_dual.value] += 1
        rec.expect_eq(
            "rollover_read_blocked_dual", r_dual.value, ReadOutcomeClass.READ_LOCK_TIMEOUT.value
        )
        barrier = threading.Barrier(len(STEP_CODES))

        def _dual_worker(slot: int, step_code: str, call_seq: int) -> None:
            barrier.wait(timeout=5.0)
            dual_entries[slot] = _submit_step(cli_path, sb, step_code, seq=call_seq)

        threads = [
            threading.Thread(target=_dual_worker, args=(i, c, seq + i))
            for i, c in enumerate(STEP_CODES)
        ]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
        seq += len(STEP_CODES)

    for entry in dual_entries:
        assert entry is not None
        ledger.append(entry)
        rec.expect_eq(
            f"rollover_dual_reject_{entry.code}",
            entry.outcome.value,
            StepOutcomeClass.LOCK_TIMEOUT.value,
        )

    r_after, after, _, _ = _read_snapshot(cli_path, sb)
    read_outcomes[r_after.value] += 1
    rec.expect_eq("rollover_final_read_ok", r_after.value, ReadOutcomeClass.READ_OK.value)
    if after is None:
        return _pack_scenario(rec, {"read_outcomes": read_outcomes})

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
        "rollover_windows_distinct_after", after.last_7_days.steps != after.last_30_days.steps
    )
    rec.expect("rollover_primary_archive_created", primary_archive.is_file())
    rec.expect("rollover_overflow_archive_created", overflow_archive.is_file())

    audit = _audit_hygiene_and_shards(sb, version, after, rec, cli_path=cli_path, tmp_root=tmp_root)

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
            "disk": audit,
        },
    )


def scenario_week_compressed_collision_storm(
    cli_path: str,
    root: Path,
    tmp_root: str,
    *,
    profile: StormProfile,
    seed: int,
) -> dict[str, Any]:
    """Compress a week of multi-agent lock collisions into seconds with a linearizability oracle."""
    rec = CheckRecorder()
    sb = Sandbox.create(root, "s5_storm")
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

    # Per-writer deterministic step slices per stage so no stage can starve later stages.
    stage_counts = [
        *[profile.steps_per_structured_phase for _ in range(num_structured)],
        profile.churn_steps_per_writer,
        profile.drain_steps_per_writer,
    ]
    writer_stage_plan: list[list[list[tuple[int, str]]]] = [
        [[] for _ in range(total_stages)] for _ in range(total_writers)
    ]
    seq_counter = 0
    for stage_idx, per_writer in enumerate(stage_counts):
        for step_idx in range(per_writer):
            for w_idx in range(total_writers):
                code = STEP_CODES[(seq_counter + seed) % len(STEP_CODES)]
                writer_stage_plan[w_idx][stage_idx].append((seq_counter, code))
                seq_counter += 1

    phase_cond = threading.Condition()
    current_stage = -1
    stage_writers_finished = [0] * total_stages
    stage_reads_completed = [0] * total_stages
    writers_done_event = threading.Event()
    storm_abort_event = threading.Event()

    ledger_lock = threading.Lock()
    ledger: list[StepLedgerEntry] = []
    reads: list[ReadTraceEntry] = []
    read_seq = 0
    auto_runs_completed = 0
    auto_runs_nonzero = 0
    churn_transitions_done = 0
    churner_error: list[str] = []

    def _writer_worker(w_idx: int) -> None:
        for stage_idx in range(total_stages):
            with phase_cond:
                while current_stage < stage_idx and not storm_abort_event.is_set():
                    phase_cond.wait(timeout=0.5)
                if storm_abort_event.is_set():
                    return
            for call_seq, code in writer_stage_plan[w_idx][stage_idx]:
                entry = _submit_step(cli_path, sb, code, seq=call_seq)
                with ledger_lock:
                    ledger.append(entry)
            with phase_cond:
                stage_writers_finished[stage_idx] += 1
                if stage_idx == drain_stage_id and stage_writers_finished[stage_idx] == total_writers:
                    writers_done_event.set()
                phase_cond.notify_all()

    def _reader_worker(reader_id: int) -> None:
        nonlocal read_seq
        with phase_cond:
            while current_stage < 0 and not storm_abort_event.is_set():
                phase_cond.wait(timeout=0.5)
        while not writers_done_event.is_set() and not storm_abort_event.is_set():
            with phase_cond:
                stage_at_start = current_stage
            r_out, r_snap, r_start, r_end = _read_snapshot(cli_path, sb)
            with ledger_lock:
                my_seq = read_seq
                read_seq += 1
                reads.append(
                    ReadTraceEntry(
                        seq=my_seq,
                        reader_id=reader_id,
                        r_start_ns=r_start,
                        r_end_ns=r_end,
                        outcome=r_out,
                        steps_7d=None if r_snap is None else dict(r_snap.last_7_days.steps),
                        steps_30d=None if r_snap is None else dict(r_snap.last_30_days.steps),
                    )
                )
            with phase_cond:
                if 0 <= stage_at_start < total_stages and current_stage == stage_at_start:
                    stage_reads_completed[stage_at_start] += 1
                    phase_cond.notify_all()
            if r_out == ReadOutcomeClass.READ_OK:
                writers_done_event.wait(timeout=0.02)

    def _auto_hammer_worker() -> None:
        nonlocal auto_runs_completed, auto_runs_nonzero
        with phase_cond:
            while current_stage < 0 and not storm_abort_event.is_set():
                phase_cond.wait(timeout=0.5)
        for _ in range(profile.max_auto_runs_per_thread):
            if writers_done_event.is_set() or storm_abort_event.is_set():
                break
            res = run_cli(
                cli_path,
                ["run", "--", "/usr/bin/printf", "ok"],
                sandbox=sb,
                feedback="1",
                efficiency="1",
            )
            with ledger_lock:
                auto_runs_completed += 1
                if res.timed_out or res.returncode != 0 or res.stdout != b"ok":
                    auto_runs_nonzero += 1
            writers_done_event.wait(timeout=0.025)

    def _churner_worker() -> None:
        nonlocal current_stage, churn_transitions_done
        ctrl = LockController(sb.feedback_dir, version)
        try:
            # Structured lock phases: wait until all writers finish their phase slice + >=2 reads.
            for stage_idx, (p_mode, f_mode) in enumerate(STRUCTURED_STORM_PHASES):
                ctrl.set_state(p_mode, f_mode)
                churn_transitions_done += 1
                with phase_cond:
                    current_stage = stage_idx
                    phase_cond.notify_all()
                deadline = time.monotonic() + 4.0
                with phase_cond:
                    while (
                        stage_writers_finished[stage_idx] < total_writers
                        or stage_reads_completed[stage_idx] < profile.phase_read_target
                    ):
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            break
                        phase_cond.wait(timeout=remaining)

            # Rapid adversarial lock-handoff churn across all 9 lock states while writers execute churn slice.
            with phase_cond:
                current_stage = churn_stage_id
                phase_cond.notify_all()
            for _ in range(profile.max_churn_transitions):
                with phase_cond:
                    if stage_writers_finished[churn_stage_id] >= total_writers:
                        break
                p_mode, f_mode = ALL_9_LOCK_STATES[rng.randrange(len(ALL_9_LOCK_STATES))]
                ctrl.set_state(p_mode, f_mode)
                churn_transitions_done += 1
                hold_s = rng.uniform(0.015, 0.055)
                with phase_cond:
                    if stage_writers_finished[churn_stage_id] < total_writers:
                        phase_cond.wait(timeout=hold_s)

            # Release all locks for uncontended churn tail + final drain stage.
            ctrl.release_all()
            churn_transitions_done += 1
            with phase_cond:
                current_stage = drain_stage_id
                phase_cond.notify_all()
        except BaseException as exc:
            churner_error.append(type(exc).__name__)
            storm_abort_event.set()
            with phase_cond:
                phase_cond.notify_all()
        finally:
            ctrl.release_all()

    threads: list[threading.Thread] = [threading.Thread(target=_churner_worker)]
    for w_idx in range(total_writers):
        threads.append(threading.Thread(target=_writer_worker, args=(w_idx,)))
    for r_idx in range(profile.reader_threads):
        threads.append(threading.Thread(target=_reader_worker, args=(r_idx,)))
    for _ in range(profile.auto_hammer_threads):
        threads.append(threading.Thread(target=_auto_hammer_worker))

    for th in threads:
        th.start()
    for th in threads:
        th.join()

    rec.expect_eq("storm_churner_no_error", len(churner_error), 0)
    rec.expect_eq("storm_auto_hammer_zero_failures", auto_runs_nonzero, 0)

    r_final, after, r_start, r_end = _read_snapshot(cli_path, sb)
    reads.append(
        ReadTraceEntry(
            seq=read_seq,
            reader_id=999,
            r_start_ns=r_start,
            r_end_ns=r_end,
            outcome=r_final,
            steps_7d=None if after is None else dict(after.last_7_days.steps),
            steps_30d=None if after is None else dict(after.last_30_days.steps),
        )
    )
    rec.expect_eq("storm_final_read_ok", r_final.value, ReadOutcomeClass.READ_OK.value)

    read_outcomes: dict[str, int] = {item.value: 0 for item in ReadOutcomeClass}
    for r_entry in reads:
        read_outcomes[r_entry.outcome.value] += 1

    unexpected_reads = sum(
        count
        for name, count in read_outcomes.items()
        if name not in (ReadOutcomeClass.READ_OK.value, ReadOutcomeClass.READ_LOCK_TIMEOUT.value)
    )
    rec.expect_eq("storm_zero_unexpected_read_outcomes", unexpected_reads, 0)

    if after is None:
        return _pack_scenario(rec, {"read_outcomes": read_outcomes})

    cons = check_conservation(
        before.last_7_days.steps,
        before.last_30_days.steps,
        after.last_7_days.steps,
        after.last_30_days.steps,
        ledger,
    )
    lin = check_linearizability(base_steps, ledger, reads)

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

    audit = _audit_hygiene_and_shards(sb, version, after, rec, cli_path=cli_path, tmp_root=tmp_root)
    rec.expect("storm_nonvacuous_confirmed_steps", total_steps(cons.confirmed_by_code) > 0)
    rec.expect("storm_nonvacuous_step_lock_timeouts", total_steps(cons.lock_timeout_by_code) > 0)
    rec.expect("storm_nonvacuous_read_ok", read_outcomes[ReadOutcomeClass.READ_OK.value] > 0)
    rec.expect(
        "storm_nonvacuous_read_lock_timeouts",
        read_outcomes[ReadOutcomeClass.READ_LOCK_TIMEOUT.value] > 0,
    )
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
            "disk": audit,
        },
    )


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
