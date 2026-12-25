"""Unit and adversarial-counterexample tests for `tools/telemetry_reliability`.

Tests both:
1. Pure domain oracles (strict JSON schema, arithmetic closure, 3-way conservation,
   Herlihy-Wing linearizability, midnight-safe rolling windows, version comparison,
   and zero-leak privacy boundaries).
2. End-to-end verification against synthetic executable mock CLIs in `$TMPDIR`:
   - `reference`: conforms to the exact new lock/overflow/lock_timeout contract (must PASS).
   - `legacy`: mirrors `b04648d6e94b` (fails primary-lock step fallback and lock_timeout stderr).
   - `silent_loss`: lies `recorded locally` exit 0 without persisting one step (must FAIL).
   - `phantom_write`: writes a step even while returning `lock_timeout` exit 2 (must FAIL).
   - `partial_snapshot`: omits overflow shard on `feedback efficiency` (must FAIL).
   - `lock_bypass`: ignores primary dir lock and mutates primary file directly (must FAIL).
   - `leaky_stderr`: writes synthetic canary + paths on stderr (must FAIL with ZERO leaks in output).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import textwrap
import unittest


_TOOLS_DIR = Path(__file__).resolve().parent.parent
if str(_TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(_TOOLS_DIR))

from telemetry_reliability import scenarios, verify  # noqa: E402
from telemetry_reliability.model import (  # noqa: E402
    EFFICIENCY_LOCK_TIMEOUT_STDERR,
    LEGACY_EFFICIENCY_STDERR,
    LEGACY_STEP_STDERR,
    LockMode,
    ReadOutcomeClass,
    ReadTraceEntry,
    STEP_CODES,
    STEP_CONFIRMED_STDOUT,
    STEP_LOCK_TIMEOUT_STDERR,
    StepLedgerEntry,
    StepOutcomeClass,
    audit_no_leaks,
    check_conservation,
    check_linearizability,
    classify_efficiency_response,
    classify_step_response,
    compare_reports,
    expected_read_for_lock_state,
    expected_step_for_lock_state,
    expected_window_steps,
    parse_efficiency_snapshot,
    zero_steps,
)
from telemetry_reliability.sandbox import PRIVACY_CANARY_MARKER  # noqa: E402


# Minimal POSIX-flock reference/sabotage mock CLI script written into `$TMPDIR` per test.
MOCK_CLI_TEMPLATE = textwrap.dedent(
    """\
    import fcntl
    import json
    import os
    from pathlib import Path
    import subprocess
    import sys
    import tempfile
    import time

    MODE = {mode!r}
    VERSION = "0.2.7"
    STEP_CODES = ("first_pass", "recovered", "unresolved", "abandoned", "unknown")
    LOCK_WAIT_S = 0.025

    def utc_day():
        return int(time.time() // 86400)

    def feedback_dir(create):
        base = Path(os.environ["XDG_STATE_HOME"])
        app = base / "broxy"
        fb = app / "feedback"
        if not create and not fb.exists():
            return fb
        app.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(app, 0o700)
        fb.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(fb, 0o700)
        return fb

    def try_flock_until(fd, op, budget_s):
        deadline = time.monotonic() + budget_s
        while True:
            try:
                fcntl.flock(fd, op | fcntl.LOCK_NB)
                return True
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    return False
                time.sleep(0.002)

    def empty_day():
        return {{
            "operations": {{}},
            "retry_reasons": {{}},
            "drill_reasons": {{}},
            "child": {{}},
            "stage": {{}},
            "delivery": {{}},
            "measurement": {{}},
            "purpose": {{}},
            "reason": {{}},
            "mode_switch": {{}},
            "log_purpose": {{}},
            "log_drill": {{}},
            "steps": {{}},
            "raw_input": {{"stdout": 0, "stderr": 0}},
            "raw_output": {{"stdout": 0, "stderr": 0}},
            "failed_before_spawn": 0,
            "failed_after_spawn": 0,
            "child_zero_and_output_failed": 0,
            "capture_abort_requested": 0,
            "late_flush_failed": 0,
        }}

    def read_json(path):
        if not path.exists():
            return {{}}
        return json.loads(path.read_bytes().decode("utf-8"))

    def write_private_atomic(path, obj):
        raw = json.dumps(obj, separators=(",", ":"), sort_keys=True).encode("utf-8")
        fd, tmp_name = tempfile.mkstemp(prefix=".m_", dir=str(path.parent))
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(raw)
            os.replace(tmp_name, path)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    def update_shard(fb, prefix, now, mutate_fn):
        active_p = fb / f"{{prefix}}.json"
        archive_p = fb / f"{{prefix}}.archive.json"
        active = read_json(active_p)
        now_k = str(now)
        current = active.pop(now_k, None)
        if active:
            past = read_json(archive_p)
            past.update(active)
            past = {{k: v for k, v in past.items() if int(k) <= now and now - int(k) < 30}}
            if past or archive_p.exists():
                write_private_atomic(archive_p, past)
        day = current if current is not None else empty_day()
        mutate_fn(day)
        write_private_atomic(active_p, {{now_k: day}})

    def bump_fallback_health(fb, now):
        health_p = fb / f"{{VERSION}}-storage1.json"
        doc = read_json(health_p)
        now_k = str(now)
        day = doc.get(now_k, {{"schemas": {{}}}})
        eff = day["schemas"].get("efficiency", {{"fallback_writes": 0, "dropped": 0, "dropped_by_reason": {{}}}})
        eff["fallback_writes"] = eff.get("fallback_writes", 0) + 1
        day["schemas"]["efficiency"] = eff
        write_private_atomic(health_p, {{now_k: day}})

    def open_dir_fd(fb):
        return os.open(str(fb), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)

    def open_lock2_fd(fb, create):
        lp = fb / f"{{VERSION}}-storage1.lock"
        if not create and not lp.exists():
            return None
        flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        if create:
            flags |= os.O_CREAT
        fd = os.open(str(lp), flags, 0o600)
        os.fchmod(fd, 0o600)
        return fd

    def merge_window(days_list, now, w_days):
        start = max(0, now - (w_days - 1))
        steps = {{c: 0 for c in STEP_CODES}}
        run_calls = 0
        for days in days_list:
            for k, day in days.items():
                d = int(k)
                if start <= d <= now:
                    for c, n in day.get("steps", {{}}).items():
                        steps[c] = steps.get(c, 0) + n
                    run_calls += day.get("operations", {{}}).get("run", {{}}).get("calls", 0)
        fp, rec, unres, ab, unk = (steps[c] for c in STEP_CODES)
        solved = fp + rec
        evaluable = solved + unres
        uncertain = ab + unk
        total = evaluable + uncertain
        return {{
            "counts": {{
                "operations": {{"run": {{"calls": run_calls, "complete": run_calls, "input_bytes": 0, "output_bytes": 0, "expanded_bytes": 0}}}} if run_calls else {{}},
                "steps": {{k: v for k, v in steps.items() if v > 0}},
            }},
            "reasons": {{}},
            "metrics": {{
                "first_pass_rate": None if evaluable == 0 else fp / evaluable,
                "steps": {{
                    "total": total,
                    "evaluable": evaluable,
                    "solved": solved,
                    "first_pass": fp,
                    "recovered": rec,
                    "unresolved": unres,
                    "abandoned": ab,
                    "unknown": unk,
                    "coverage": None if total == 0 else evaluable / total,
                    "abandoned_share": None if total == 0 else ab / total,
                    "unknown_share": None if total == 0 else unk / total,
                    "first_pass_bounds": {{
                        "lower": None if total == 0 else fp / total,
                        "upper": None if total == 0 else (fp + uncertain) / total,
                    }},
                }},
            }},
            "storage": {{
                "status": "best_effort",
                "efficiency": {{"fallback_writes": 0, "dropped": 0, "dropped_by_reason": {{}}}},
                "reasons": {{"fallback_writes": 0, "dropped": 0, "dropped_by_reason": {{}}}},
            }},
        }}

    def load_shard_pair(fb, prefix):
        out = read_json(fb / f"{{prefix}}.archive.json")
        out.update(read_json(fb / f"{{prefix}}.json"))
        return out

    def cmd_efficiency():
        fb = feedback_dir(create=False)
        now = utc_day()
        if not fb.exists():
            payload = {{
                "build": f"{{VERSION}}-efficiency1",
                "utc_day": now,
                "last_7_days": merge_window([], now, 7),
                "last_30_days": merge_window([], now, 30),
            }}
            sys.stdout.write(json.dumps(payload) + "\\n")
            return 0

        deadline = time.monotonic() + LOCK_WAIT_S
        while time.monotonic() < deadline:
            fd1 = open_dir_fd(fb)
            try:
                rem = max(0.0, deadline - time.monotonic())
                if not try_flock_until(fd1, fcntl.LOCK_SH, rem):
                    break
                fd2 = open_lock2_fd(fb, create=False)
                if fd2 is None:
                    p_days = load_shard_pair(fb, f"{{VERSION}}-efficiency1")
                    o_days = {{}} if MODE == "partial_snapshot" else load_shard_pair(fb, f"{{VERSION}}-efficiency1-overflow")
                    if open_lock2_fd(fb, create=False) is None:
                        h_days = load_shard_pair(fb, f"{{VERSION}}-storage1")
                        return emit_report(now, p_days, o_days, h_days)
                    continue
                try:
                    try:
                        fcntl.flock(fd2, fcntl.LOCK_SH | fcntl.LOCK_NB)
                    except BlockingIOError:
                        # Drop primary lock before waiting on fallback lock!
                        fcntl.flock(fd1, fcntl.LOCK_UN)
                        os.close(fd1)
                        fd1 = -1
                        rem2 = max(0.0, deadline - time.monotonic())
                        if not try_flock_until(fd2, fcntl.LOCK_SH, rem2):
                            break
                        continue
                    p_days = load_shard_pair(fb, f"{{VERSION}}-efficiency1")
                    o_days = {{}} if MODE == "partial_snapshot" else load_shard_pair(fb, f"{{VERSION}}-efficiency1-overflow")
                    h_days = load_shard_pair(fb, f"{{VERSION}}-storage1")
                    return emit_report(now, p_days, o_days, h_days)
                finally:
                    os.close(fd2)
            finally:
                if fd1 >= 0:
                    os.close(fd1)

        if MODE == "legacy":
            sys.stderr.write("broxy: invalid or unavailable efficiency counters\\n")
        elif MODE == "leaky_stderr":
            sys.stderr.write(f"broxy: leak {{os.environ.get('HOME', '')}} {{os.environ.get('BROXY_TEST_CANARY', '')}}\\n")
        else:
            sys.stderr.write("broxy: efficiency snapshot unavailable (lock_timeout)\\n")
        return 2

    def emit_report(now, p_days, o_days, h_days):
        w7 = merge_window([p_days, o_days], now, 7)
        w30 = merge_window([p_days, o_days], now, 30)
        for win, n_days in ((w7, 7), (w30, 30)):
            start = max(0, now - (n_days - 1))
            fw = 0
            for k, d in h_days.items():
                if start <= int(k) <= now:
                    fw += d.get("schemas", {{}}).get("efficiency", {{}}).get("fallback_writes", 0)
            win["storage"]["efficiency"]["fallback_writes"] = fw
        payload = {{
            "build": f"{{VERSION}}-efficiency1",
            "utc_day": now,
            "last_7_days": w7,
            "last_30_days": w30,
        }}
        sys.stdout.write(json.dumps(payload) + "\\n")
        return 0

    def cmd_step(code):
        if code not in STEP_CODES:
            sys.stderr.write("broxy: invalid step\\n")
            return 2
        fb = feedback_dir(create=True)
        now = utc_day()

        def mutate(day):
            day["steps"][code] = day["steps"].get(code, 0) + 1

        if MODE == "silent_loss" and code == "abandoned":
            # Sabotage: claim confirmed exit 0 without touching disk!
            sys.stdout.write("recorded locally\\n")
            return 0

        if MODE == "lock_bypass":
            # Sabotage: ignore primary lock and mutate primary file directly!
            update_shard(fb, f"{{VERSION}}-efficiency1", now, mutate)
            sys.stdout.write("recorded locally\\n")
            return 0

        fd1 = open_dir_fd(fb)
        try:
            if try_flock_until(fd1, fcntl.LOCK_EX, LOCK_WAIT_S):
                update_shard(fb, f"{{VERSION}}-efficiency1", now, mutate)
                sys.stdout.write("recorded locally\\n")
                return 0
        finally:
            os.close(fd1)

        if MODE == "legacy":
            sys.stderr.write("broxy: could not record local step\\n")
            return 2

        fd2 = open_lock2_fd(fb, create=True)
        try:
            if try_flock_until(fd2, fcntl.LOCK_EX, LOCK_WAIT_S):
                update_shard(fb, f"{{VERSION}}-efficiency1-overflow", now, mutate)
                bump_fallback_health(fb, now)
                sys.stdout.write("recorded locally\\n")
                return 0
        finally:
            os.close(fd2)

        if MODE == "phantom_write":
            # Sabotage: mutate primary despite returning lock_timeout!
            update_shard(fb, f"{{VERSION}}-efficiency1", now, mutate)
        if MODE == "leaky_stderr":
            sys.stderr.write(f"broxy: leak {{os.environ.get('HOME', '')}} {{os.environ.get('BROXY_TEST_CANARY', '')}}\\n")
            return 2
        sys.stderr.write("broxy: could not record local step (lock_timeout)\\n")
        return 2

    def cmd_run(cmd_argv):
        proc = subprocess.run(cmd_argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        sys.stdout.buffer.write(proc.stdout)
        sys.stderr.buffer.write(proc.stderr)
        if os.environ.get("BROXY_FEEDBACK") == "1" and os.environ.get("BROXY_EFFICIENCY") == "1":
            fb = feedback_dir(create=True)
            now = utc_day()
            def mutate(day):
                op = day["operations"].get("run", {{"calls": 0, "complete": 0, "input_bytes": 0, "output_bytes": 0, "expanded_bytes": 0}})
                op["calls"] += 1
                op["complete"] += 1
                day["operations"]["run"] = op
            fd1 = open_dir_fd(fb)
            wrote = False
            try:
                if try_flock_until(fd1, fcntl.LOCK_EX, 0.003):
                    update_shard(fb, f"{{VERSION}}-efficiency1", now, mutate)
                    wrote = True
            finally:
                os.close(fd1)
            if not wrote:
                fd2 = open_lock2_fd(fb, create=True)
                try:
                    if try_flock_until(fd2, fcntl.LOCK_EX, 0.003):
                        update_shard(fb, f"{{VERSION}}-efficiency1-overflow", now, mutate)
                        bump_fallback_health(fb, now)
                finally:
                    os.close(fd2)
        return proc.returncode

    def main():
        args = sys.argv[1:]
        if args == ["feedback", "efficiency"]:
            return cmd_efficiency()
        if len(args) == 4 and args[:3] == ["feedback", "step", "--case"]:
            return cmd_step(args[3])
        if len(args) >= 3 and args[:2] == ["run", "--"]:
            return cmd_run(args[2:])
        sys.stderr.write("broxy: bad mock args\\n")
        return 2

    raise SystemExit(main())
    """
)


def _write_mock_cli(directory: Path, mode: str) -> str:
    py_script = directory / f"mock_broxy_{mode}.py"
    py_script.write_text(
        MOCK_CLI_TEMPLATE.format(mode=mode),
        encoding="utf-8",
    )
    os.chmod(py_script, stat.S_IRUSR | stat.S_IWUSR)
    launcher = directory / f"mock_broxy_{mode}.sh"
    launcher.write_text(
        f"#!/bin/sh\nexec {sys.executable!r} -I -B {str(py_script)!r} \"$@\"\n",
        encoding="utf-8",
    )
    os.chmod(launcher, stat.S_IRWXU)
    return str(launcher)


class PureOracleTests(unittest.TestCase):
    def test_step_and_efficiency_classifiers_are_strict_and_closed(self) -> None:
        self.assertEqual(
            classify_step_response(0, STEP_CONFIRMED_STDOUT, b""),
            StepOutcomeClass.CONFIRMED,
        )
        self.assertEqual(
            classify_step_response(0, b"recorded locally", b""),
            StepOutcomeClass.EXIT0_BAD_OUTPUT,
        )
        self.assertEqual(
            classify_step_response(2, b"", STEP_LOCK_TIMEOUT_STDERR),
            StepOutcomeClass.LOCK_TIMEOUT,
        )
        self.assertEqual(
            classify_step_response(2, b"", LEGACY_STEP_STDERR),
            StepOutcomeClass.LEGACY_STEP_ERROR,
        )
        self.assertEqual(
            classify_step_response(2, b"partial", STEP_LOCK_TIMEOUT_STDERR),
            StepOutcomeClass.PARTIAL_OUTPUT_ON_ERROR,
        )
        self.assertEqual(
            classify_step_response(None, b"", b"", timed_out=True),
            StepOutcomeClass.PROCESS_TIMEOUT,
        )

        out, snap = classify_efficiency_response(2, b"", EFFICIENCY_LOCK_TIMEOUT_STDERR)
        self.assertEqual(out, ReadOutcomeClass.READ_LOCK_TIMEOUT)
        self.assertIsNone(snap)

        out, _ = classify_efficiency_response(2, b"{}", EFFICIENCY_LOCK_TIMEOUT_STDERR)
        self.assertEqual(out, ReadOutcomeClass.PARTIAL_REPORT_ON_ERROR)

        out, _ = classify_efficiency_response(2, b"", LEGACY_EFFICIENCY_STDERR)
        self.assertEqual(out, ReadOutcomeClass.LEGACY_UNAVAILABLE_ERROR)

    def test_snapshot_parser_rejects_booleans_duplicate_keys_and_bad_arithmetic(self) -> None:
        valid_win = {
            "counts": {"operations": {}, "steps": {"first_pass": 2, "recovered": 1, "abandoned": 1}},
            "reasons": {},
            "metrics": {
                "first_pass_rate": 2 / 3,
                "steps": {
                    "total": 4,
                    "evaluable": 3,
                    "solved": 3,
                    "first_pass": 2,
                    "recovered": 1,
                    "unresolved": 0,
                    "abandoned": 1,
                    "unknown": 0,
                    "coverage": 3 / 4,
                    "abandoned_share": 1 / 4,
                    "unknown_share": 0.0,
                    "first_pass_bounds": {"lower": 2 / 4, "upper": 3 / 4},
                },
            },
            "storage": {
                "status": "best_effort",
                "efficiency": {"fallback_writes": 1, "dropped": 0, "dropped_by_reason": {}},
                "reasons": {"fallback_writes": 0, "dropped": 0, "dropped_by_reason": {}},
            },
        }
        doc = {
            "build": "0.2.7-efficiency1",
            "utc_day": 20812,
            "last_7_days": valid_win,
            "last_30_days": valid_win,
        }
        parsed = parse_efficiency_snapshot((json.dumps(doc) + "\n").encode("utf-8"))
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed.build_version, "0.2.7")
        self.assertEqual(parsed.last_7_days.steps["first_pass"], 2)

        # Reject boolean masquerading as int.
        bad_bool = json.loads(json.dumps(doc))
        bad_bool["last_7_days"]["counts"]["steps"]["recovered"] = True
        self.assertIsNone(parse_efficiency_snapshot((json.dumps(bad_bool) + "\n").encode("utf-8")))

        # Reject duplicate JSON keys.
        dup_raw = b'{"build":"0.2.7-efficiency1","build":"0.2.7-efficiency1","utc_day":1,"last_7_days":{},"last_30_days":{}}\n'
        self.assertIsNone(parse_efficiency_snapshot(dup_raw))

        # Reject arithmetic mismatch between counts.steps and metrics.steps.
        bad_math = json.loads(json.dumps(doc))
        bad_math["last_7_days"]["metrics"]["steps"]["solved"] = 99
        self.assertIsNone(parse_efficiency_snapshot((json.dumps(bad_math) + "\n").encode("utf-8")))

    def test_lock_algebra_all_9_states(self) -> None:
        confirmed_states = [
            (p, f)
            for p in LockMode
            for f in LockMode
            if expected_step_for_lock_state(p, f) == StepOutcomeClass.CONFIRMED
        ]
        self.assertEqual(len(confirmed_states), 5)
        read_ok_states = [
            (p, f)
            for p in LockMode
            for f in LockMode
            if expected_read_for_lock_state(p, f) == ReadOutcomeClass.READ_OK
        ]
        self.assertEqual(len(read_ok_states), 4)
        self.assertEqual(
            expected_step_for_lock_state(LockMode.SHARED, LockMode.FREE),
            StepOutcomeClass.CONFIRMED,
        )
        self.assertEqual(
            expected_step_for_lock_state(LockMode.SHARED, LockMode.SHARED),
            StepOutcomeClass.LOCK_TIMEOUT,
        )
        self.assertEqual(
            expected_read_for_lock_state(LockMode.SHARED, LockMode.SHARED),
            ReadOutcomeClass.READ_OK,
        )

    def test_conservation_catches_silent_loss_and_phantom_write(self) -> None:
        base = zero_steps()
        ledger = [
            StepLedgerEntry(0, "first_pass", 10, 20, StepOutcomeClass.CONFIRMED),
            StepLedgerEntry(1, "recovered", 30, 40, StepOutcomeClass.LOCK_TIMEOUT),
        ]
        good = {**zero_steps(), "first_pass": 1}
        self.assertTrue(check_conservation(base, base, good, good, ledger).ok)

        # Silent loss: confirmed step missing from 7d/30d.
        loss = check_conservation(base, base, base, base, ledger)
        self.assertFalse(loss.ok)
        self.assertEqual(loss.silent_losses, 2)

        # Phantom write: timed-out step appeared on disk.
        phantom = {**zero_steps(), "first_pass": 1, "recovered": 1}
        ph_audit = check_conservation(base, base, phantom, phantom, ledger)
        self.assertFalse(ph_audit.ok)
        self.assertEqual(ph_audit.phantom_or_double_writes, 2)

    @staticmethod
    def two_confirmed_writes():
        return [
            StepLedgerEntry(0, "first_pass", 100, 200, StepOutcomeClass.CONFIRMED),
            StepLedgerEntry(1, "recovered", 250, 350, StepOutcomeClass.CONFIRMED),
        ]

    def test_linearizability_catches_partial_snapshot_and_non_monotonicity(self) -> None:
        base = zero_steps()
        ledger = self.two_confirmed_writes()
        # Valid overlapping read: write 0 committed before start (210), write 1 overlaps (250..350).
        ok_reads = [
            ReadTraceEntry(
                0,
                1,
                210,
                300,
                ReadOutcomeClass.READ_OK,
                {**zero_steps(), "first_pass": 1},
                {**zero_steps(), "first_pass": 1},
            ),
            ReadTraceEntry(
                1,
                1,
                400,
                450,
                ReadOutcomeClass.READ_OK,
                {**zero_steps(), "first_pass": 1, "recovered": 1},
                {**zero_steps(), "first_pass": 1, "recovered": 1},
            ),
        ]
        self.assertTrue(check_linearizability(base, ledger, ok_reads).ok)

        # Partial snapshot: read at 400..450 misses overflow write 1 (lower-bound + monotonicity violation).
        partial_reads = [
            ok_reads[1],
            ReadTraceEntry(
                2,
                1,
                500,
                550,
                ReadOutcomeClass.READ_OK,
                {**zero_steps(), "first_pass": 1},
                {**zero_steps(), "first_pass": 1},
            ),
        ]
        lin = check_linearizability(base, ledger, partial_reads)
        self.assertFalse(lin.ok)
        self.assertGreater(lin.lower_bound_violations, 0)
        self.assertGreater(lin.monotonicity_violations, 0)

    def test_cross_reader_snapshots_and_different_counters_require_a_common_instant(self) -> None:
        base = zero_steps()
        ledger = self.two_confirmed_writes()

        def snapshot(reader, start, end, **counts):
            steps = {**base, **counts}
            return ReadTraceEntry(reader, reader, start, end, ReadOutcomeClass.READ_OK, steps, steps)

        early = snapshot(1, 110, 130, first_pass=1)
        late = snapshot(2, 140, 190)
        # Both reads overlap the same write, but the later one cannot regress.
        self.assertFalse(check_linearizability(base, ledger, [early, late]).ok)
        # A long read cannot see the second write without the first.
        split = snapshot(3, 50, 400, recovered=1)
        self.assertFalse(check_linearizability(base, ledger, [split]).ok)
        valid = snapshot(4, 95, 135)
        self.assertTrue(check_linearizability(base, ledger, [early, valid]).ok)

    def test_midnight_safe_window_math(self) -> None:
        seeded = {
            98: {"first_pass": 3},
            90: {"first_pass": 5},
            65: {"first_pass": 99},
        }
        today_confirmed = {"first_pass": 2}
        # Day 100: 7d=[94..100], 30d=[71..100]
        self.assertEqual(expected_window_steps(seeded, today_confirmed, 100, 7)["first_pass"], 5)
        self.assertEqual(expected_window_steps(seeded, today_confirmed, 100, 30)["first_pass"], 10)
        # Crossed UTC midnight -> day 101: 7d=[95..101], 30d=[72..101] -> still exact!
        self.assertEqual(expected_window_steps(seeded, today_confirmed, 101, 7)["first_pass"], 5)
        self.assertEqual(expected_window_steps(seeded, today_confirmed, 101, 30)["first_pass"], 10)

    def test_compare_reports_tracks_flips_and_regressions(self) -> None:
        base = {
            "ok": False,
            "profile": "quick",
            "seed": 1,
            "summary": {"checks_failed": 5},
            "scenarios": {
                "s1": {"ok": False, "checks_failed": 5},
                "s2": {"ok": True, "checks_failed": 0},
            },
        }
        cand = {
            "ok": True,
            "profile": "quick",
            "seed": 1,
            "summary": {"checks_failed": 0},
            "scenarios": {
                "s1": {"ok": True, "checks_failed": 0},
                "s2": {"ok": True, "checks_failed": 0},
            },
        }
        diff = compare_reports(base, cand)
        self.assertTrue(diff["ok"])
        self.assertEqual(diff["comparison"]["scenarios_fail_to_pass"], 1)
        self.assertEqual(diff["comparison"]["scenarios_pass_to_fail"], 0)
        self.assertEqual(diff["comparison"]["delta_checks_failed"], -5)
        self.assertFalse(compare_reports({}, cand)["ok"])
        self.assertFalse(compare_reports({**base, "seed": 42}, cand)["ok"])
        self.assertFalse(compare_reports({**base, "scenarios": {}}, cand)["ok"])


class EndToEndCounterexampleTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp_root = os.environ.get("TMPDIR", "")
        if not tmp_root or not os.path.isdir(tmp_root):
            self.skipTest("TMPDIR must be set (run via vint-ramshift)")
        self._tmp = tempfile.TemporaryDirectory(prefix="bxtel_ut_", dir=tmp_root)
        self.tmp_dir = Path(self._tmp.name)
        os.chmod(self.tmp_dir, 0o700)
        self.tmp_root = tmp_root

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_reference_compliant_mock_passes_full_suite_and_compare(self) -> None:
        ref_cli = _write_mock_cli(self.tmp_dir, "reference")
        legacy_cli = _write_mock_cli(self.tmp_dir, "legacy")

        # Single compare run executes the complete 5-scenario suite on both legacy and reference.
        code_cmp, cmp_rep = verify.run_compare_trial(
            legacy_cli, ref_cli, self.tmp_root, profile="quick", seed=42
        )
        self.assertEqual(code_cmp, 0, json.dumps(cmp_rep["candidate"], indent=2))
        self.assertTrue(cmp_rep["ok"])
        self.assertFalse(cmp_rep["comparison"]["baseline_ok"])
        self.assertTrue(cmp_rep["comparison"]["candidate_ok"])
        self.assertEqual(cmp_rep["candidate"]["summary"]["scenarios_failed"], 0)
        self.assertEqual(cmp_rep["comparison"]["scenarios_pass_to_fail"], 0)
        self.assertEqual(cmp_rep["comparison"]["scenarios_fail_to_pass"], 5)

        # Verify output privacy self-check across the full compare payload.
        serialized = json.dumps(cmp_rep, sort_keys=True)
        self.assertEqual(
            audit_no_leaks(serialized, [PRIVACY_CANARY_MARKER, ref_cli, legacy_cli, self.tmp_root]),
            0,
        )

    def test_every_sabotage_counterexample_is_caught_without_leaking_diagnostics(self) -> None:
        cases = (
            ("silent_loss", scenarios.scenario_cold_start_primary_lock_overflow, "conservation_silent_losses"),
            ("phantom_write", scenarios.scenario_lock_mode_matrix_3x3, "matrix_conservation_ok"),
            ("partial_snapshot", scenarios.scenario_cold_start_primary_lock_overflow, "disk_shards_match_report_7d"),
            ("lock_bypass", scenarios.scenario_cold_start_primary_lock_overflow, "primary_file_immutable_under_dir_lock"),
            ("leaky_stderr", scenarios.scenario_cold_start_primary_lock_overflow, "cold_read_under_primary_lock"),
        )
        for mode, fn, expected_failure in cases:
            with self.subTest(sabotage=mode):
                cli = _write_mock_cli(self.tmp_dir, mode)
                sub_root = self.tmp_dir / f"run_{mode}"
                sub_root.mkdir(mode=0o700)
                os.chmod(sub_root, 0o700)
                res = fn(cli, sub_root, self.tmp_root)
                self.assertFalse(res["ok"], f"{mode} must fail")
                self.assertIn(expected_failure, res["failure_counts"])
                serialized = json.dumps(res, sort_keys=True)
                self.assertEqual(
                    audit_no_leaks(serialized, [PRIVACY_CANARY_MARKER, cli, self.tmp_root]),
                    0,
                )

    def test_storm_catches_partial_snapshot_via_linearizability_and_conservation(self) -> None:
        cli = _write_mock_cli(self.tmp_dir, "partial_snapshot")
        sub_root = self.tmp_dir / "run_storm_partial"
        sub_root.mkdir(mode=0o700)
        os.chmod(sub_root, 0o700)
        res = scenarios.scenario_week_compressed_collision_storm(
            cli, sub_root, self.tmp_root, profile=scenarios.PROFILES["quick"], seed=7
        )
        self.assertFalse(res["ok"])
        self.assertGreater(res["aggregates"]["silent_losses"], 0)
        self.assertGreater(res["aggregates"]["linearizability_violations"], 0)

    def test_cli_validation_rejects_relative_path_and_bad_args(self) -> None:
        _, err = verify._parse_args(["verify.py", "relative/broxy"])
        self.assertEqual(err, "cli_path_must_be_absolute")
        _, err2 = verify._parse_args(["verify.py", "--profile", "bogus", "/bin/true"])
        self.assertEqual(err2, "invalid_profile")


if __name__ == "__main__":
    unittest.main()
