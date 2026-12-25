"""Synthetic tests. No real CLI, daemon, command output or user state."""

from contextlib import redirect_stderr, redirect_stdout
import fcntl
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import pilot


def fixture(n=0):
    """An independent oracle for n batches of four lab reads and one original pair."""
    source = int(n > 0)

    def totals(calls=0, complete=0, inputs=0, output=0):
        return dict(calls=calls, complete=complete, input_bytes=inputs, output_bytes=output)

    def volumes(**entries):
        return {k: dict(calls=calls, output_bytes=size) for k, (calls, size) in entries.items() if calls}

    logs = volumes(verify=(n, n), drill=(2*n, 5*n), retry=(n, 0))
    counts = dict(
        purpose={**volumes(initial=(source, 12*source)), **logs}, log_purpose=logs,
        log_drill=volumes(forced=(n, 3*n), unknown=(n, 2*n), other=(2*n, n)),
        reason=volumes(planned=(n+source, n+12*source), missing_detail=(n, 3*n),
                       other=(n, 2*n), wrong_request=(n, 0)),
        mode_switch=volumes(unchanged=(n+source, n+12*source), to_triage=(n, 3*n),
                            to_raw=(n, 2*n), to_summary=(n, 0)),
        steps={"first_pass": 1, "recovered": n} if n else {},
    )
    metrics = dict(
        pairs=totals(source, source, 40*source, 12*source), raw=totals(), local=totals(),
        logs=totals(4*n, 3*n, 0, 6*n), log_call_coverage=0.75 if n else None,
        log_byte_coverage=2/3 if n else None, log_read_share=6*n/40 if n else None,
        forced_lower=3*n/40 if n else None, forced_upper=5*n/40 if n else None,
        first_pass_rate=1/(1+n) if n else None,
    )
    window = dict(counts=counts, metrics=metrics)
    return {"build": "0.2.7-efficiency1", "utc_day": 1000,
            "last_7_days": window, "last_30_days": window}


def recompute_metrics(window):
    metrics, counts = window["metrics"], window["counts"]
    logs, pairs = metrics["logs"], metrics["pairs"]
    forced = counts["log_drill"].get("forced", {}).get("output_bytes", 0)
    unknown_calls = counts["log_drill"].get("unknown", {}).get("calls", 0)
    unknown_bytes = counts["log_drill"].get("unknown", {}).get("output_bytes", 0)
    steps = counts["steps"]
    evaluable = sum(steps.get(k, 0) for k in ("first_pass", "recovered", "unresolved"))
    metrics.update(
        log_call_coverage=pilot.ratio(logs["calls"] - unknown_calls, logs["calls"]),
        log_byte_coverage=pilot.ratio(logs["output_bytes"] - unknown_bytes, logs["output_bytes"]),
        log_read_share=pilot.ratio(logs["output_bytes"], pairs["input_bytes"]),
        forced_lower=pilot.ratio(forced, pairs["input_bytes"]),
        forced_upper=pilot.ratio(forced + unknown_bytes, pairs["input_bytes"]),
        first_pass_rate=pilot.ratio(steps.get("first_pass", 0), evaluable),
    )
    return window


def report_from_events(events, steps=None, day=1000):
    """Build a synthetic efficiency1 report directly from synthetic event tuples."""
    metrics = {
        g: dict(calls=0, complete=0, input_bytes=0, output_bytes=0)
        for g in pilot.GROUPS
    }
    counts = {k: {} for k in pilot.LABELS}
    counts["steps"] = dict(steps or {})

    def add(table, key, size):
        entry = table.setdefault(key, dict(calls=0, output_bytes=0))
        entry["calls"] += 1
        entry["output_bytes"] += size

    for group, purpose, reason, switch, complete, inp, out in events:
        size = out if complete else 0
        row = metrics[group]
        row["calls"] += 1
        if complete:
            row["complete"] += 1
            row["input_bytes"] += inp
            row["output_bytes"] += size
        add(counts["purpose"], purpose, size)
        add(counts["reason"], reason, size)
        add(counts["mode_switch"], switch, size)
        if group == "logs":
            add(counts["log_purpose"], purpose, size)
            add(counts["log_drill"], pilot.drill(purpose, reason), size)

    window = recompute_metrics(dict(counts=counts, metrics=metrics))
    return {"build": pilot.BUILD, "utc_day": day,
            "last_7_days": window, "last_30_days": window}


class Pilot(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"])
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.root = self.base / "lab"
        self.root.mkdir(mode=0o700)
        self.report = self.base / "fixture"
        self.report.write_text(json.dumps(fixture()))
        cli = self.base / "reader"
        with os.fdopen(os.open(cli, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o700), "w") as f:
            f.write('''#!/bin/sh
set -eu
test "$#" = 2 && test "$1" = feedback && test "$2" = efficiency || exit 2
test "$PWD" = "$XDG_STATE_HOME"
test "$BROXY_FEEDBACK" = 0 && test "$BROXY_EFFICIENCY" = 0 || exit 2
test -z "${BROXY_EFFICIENCY_REASON+x}"
test -z "${BROXY_EFFICIENCY_ACTION+x}"
exec cat ../fixture
''')
        self.env = dict(XDG_STATE_HOME=str(self.root), PILOT_BROXY=str(cli),
                        BROXY_FEEDBACK="1", BROXY_EFFICIENCY="1")
        self.ledger = self.root / "pilot-v1.json"
        self.call("init")

    def call(self, *args, sample="lab", day=1000):
        return pilot.execute([sample, *args], self.env, day)

    def before(self, purpose="verify", reason="planned", switch="unchanged", group="logs", day=1000):
        self.env.update(BROXY_EFFICIENCY_PURPOSE=purpose, BROXY_EFFICIENCY_REASON=reason,
                        BROXY_EFFICIENCY_SWITCH=switch)
        return self.call("before", group, day=day)

    def cli(self, *args, day=1000):
        out, err = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, self.env, clear=True), patch("pilot.time.time", return_value=day * 86400):
            with redirect_stdout(out), redirect_stderr(err):
                code = pilot.main(["lab", *args])
        return code, out.getvalue(), err.getvalue()

    def test_one_action_per_reservation(self):
        self.call("open")
        for action in ("start", "check", "read", "read:capture_gap", "repeat", "repeat:child_failure"):
            self.env["BROXY_EFFICIENCY_ACTION"] = action
            self.call("before", "logs")
            self.call("after", "complete")
        self.before(switch="to_summary")  # The explicit pair overrides the repeat signal.
        self.call("after", "complete")
        state = json.loads(self.ledger.read_text())
        self.assertEqual(state["purpose"], dict(initial=1, verify=2, drill=2, retry=2, unknown=0))
        self.assertEqual(state["reason"]["unknown"], 3)
        self.assertEqual(state["reason"]["planned"], 2)
        self.assertEqual(state["reason"]["capture_gap"], 1)
        self.assertEqual(state["reason"]["child_failure"], 1)
        self.assertEqual(state["mode_switch"]["unknown"], 6)
        self.assertEqual(state["mode_switch"]["to_summary"], 1)
        # The fake reader has seen no calls. Reservations must remain visible as a gap.
        code, out, _ = self.cli("compare")
        self.assertEqual(code, 3)
        self.assertTrue(json.loads(out)["local_minus_efficiency1"])

    def test_bad_action_does_not_reserve_or_echo(self):
        self.call("open")
        previous = self.ledger.read_bytes()
        for signal in ("", "start:planned", "check:other", "repeat:", "read:planned:other",
                       "Read", "read:private_canary", "read:planned ", "x" * 33):
            self.env["BROXY_EFFICIENCY_ACTION"] = signal
            code, out, err = self.cli("before", "logs")
            self.assertEqual(code, 2)
            self.assertIn("invalid_labels", err)
            self.assertNotIn("private_canary", out + err)
            self.assertEqual(self.ledger.read_bytes(), previous)
        self.env.update(BROXY_EFFICIENCY_ACTION="repeat:planned", BROXY_EFFICIENCY_REASON="planned")
        self.assertEqual(self.cli("before", "logs")[0], 2)
        self.assertEqual(self.ledger.read_bytes(), previous)

    def test_hundred_reads_and_losses(self):
        self.call("open")
        self.before("initial", group="pairs")
        self.call("after", "complete")
        self.call("step", "first_pass")
        self.call("ack", "confirmed")
        for _ in range(25):
            self.call("open")
            for purpose, reason, switch, result in (
                ("verify", "planned", "unchanged", "complete"),
                ("drill", "missing_detail", "to_triage", "complete"),
                ("drill", "other", "to_raw", "complete"),
                ("retry", "wrong_request", "to_summary", "partial"),
            ):
                self.before(purpose, reason, switch)
                self.call("after", result)
            self.call("step", "recovered")
            self.call("ack", "confirmed")
        self.assertRaisesRegex(pilot.Refusal, "limit_reached", self.call, "open")
        self.assertRaisesRegex(pilot.Refusal, "limit_reached", self.before)
        self.report.write_text(json.dumps(fixture(25)))
        code, out, _ = self.cli("compare")
        self.assertEqual(code, 0)
        result = json.loads(out)
        self.assertEqual(result["counts"]["logs"]["partial"], 25)
        self.assertEqual(result["attempts"], 100)
        self.assertEqual(result["planned_share"], 0.25)
        self.assertEqual(result["log_call_coverage"], 0.75)
        self.assertEqual(result["counts"]["log_reason"]["planned"], 25)
        self.assertEqual(result["counts"]["log_mode_switch"]["unchanged"], 25)
        self.assertEqual(result["solved_steps"], 26)
        self.assertEqual(result["first_pass_rate"], 1/26)
        self.assertEqual(result["local_minus_efficiency1"], {})
        self.assertEqual(result["limits"], ["incomplete_measurements"])
        measured = result["efficiency1"]
        self.assertEqual([measured[k] for k in ("I", "D", "U")], [40, 75, 50])
        self.assertEqual(measured["log_byte_coverage"], 2/3)
        self.assertEqual(measured["forced_upper"], 3.125)
        changed = fixture(25)
        window = changed["last_30_days"]
        window["metrics"]["logs"]["complete"] = 74
        switches = window["counts"]["mode_switch"]
        switches["unknown"] = switches.pop("to_raw")
        self.report.write_text(json.dumps(changed))
        diff = self.call("compare")["local_minus_efficiency1"]
        self.assertEqual(diff, {"logs": {"complete": 1}, "mode_switch": {"to_raw": 25, "unknown": -25}})
        self.report.write_text(json.dumps(fixture(24)))
        code, out, _ = self.cli("compare")
        self.assertEqual(code, 3)
        diff = json.loads(out)["local_minus_efficiency1"]
        self.assertEqual(diff["logs"], {"calls": 4, "complete": 3})
        self.assertEqual(diff["steps"], {"recovered": 1})

    def test_empty_and_extra_counts(self):
        self.env["BROXY_FEEDBACK"] = "0"
        result = self.call("compare")
        self.assertIsNone(result["first_pass_rate"])
        self.assertEqual(result["limits"], ["no_pair_input", "no_log_bytes", "no_evaluable_steps"])
        for key in ("log_call_coverage", "log_byte_coverage", "forced_lower", "forced_upper"):
            self.assertIsNone(result["efficiency1"][key])
        self.report.write_text(json.dumps(fixture(1)))
        self.assertEqual(self.call("compare")["local_minus_efficiency1"]["logs"]["calls"], -4)
        self.env["BROXY_FEEDBACK"] = "1"
        self.ledger.unlink()
        self.assertRaisesRegex(pilot.Refusal, "nonempty_baseline", self.call, "init")

    def test_interruption_and_lost_confirmation(self):
        self.call("open")
        with patch("pilot.os.replace", side_effect=OSError):
            self.assertRaises(OSError, self.before)
        self.assertEqual(self.call("status")["attempts"], 0)
        with patch("pilot.os.fsync", side_effect=[None, OSError]):
            self.assertRaises(OSError, self.before)
        self.assertEqual(self.call("status")["phase"], "logs")
        for args in [("before", "logs"), ("init",), ("open",), ("step", "recovered")]:
            self.assertRaises(pilot.Refusal, self.call, *args)
        self.call("after", "unknown")
        self.assertRaises(pilot.Refusal, self.call, "after", "complete")
        self.call("step", "unresolved")
        self.assertRaises(pilot.Refusal, self.call, "step", "unresolved")
        self.assertRaises(pilot.Refusal, self.call, "open")
        self.call("ack", "lost")
        self.assertRaises(pilot.Refusal, self.call, "ack", "confirmed")
        self.assertIn("unconfirmed", self.call("compare")["issues"])
        self.assertEqual(self.call("status")["attempts"], 1)
        self.assertEqual(list(self.root.iterdir()), [self.ledger])

    def test_uncertain_commit_is_not_a_busy_lock(self):
        with patch("pilot.os.fsync", side_effect=[None, BlockingIOError()]):
            self.assertEqual(self.cli("open")[0], 2)
        self.assertEqual(self.call("status")["phase"], "open")
        with patch("pilot.os.fsync", side_effect=[None, KeyboardInterrupt()]):
            self.assertEqual(self.cli("step", "unknown")[0], 130)
        self.assertEqual(self.call("status")["phase"], "feedback")
        self.assertRaises(pilot.Refusal, self.call, "step", "unknown")
        self.call("ack", "lost")

    def test_isolation_lock_and_flags(self):
        original = self.ledger.read_bytes()
        self.assertEqual(self.ledger.stat().st_mode & 0o777, 0o600)
        self.assertRaisesRegex(pilot.Refusal, "wrong_sample", self.call, "open", sample="live")
        fd = os.open(self.root, os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            self.assertEqual(self.cli("open")[0], 75)
        finally:
            os.close(fd)
        for flag in ("BROXY_FEEDBACK", "BROXY_EFFICIENCY"):
            with patch.dict(self.env, {flag: "0"}):
                self.assertRaisesRegex(pilot.Refusal, "flags_off", self.call, "open")
        for day in (999, 1030):
            self.assertRaisesRegex(pilot.Refusal, "outside_window", self.call, "open", day=day)
        self.assertEqual(self.ledger.read_bytes(), original)
        self.call("open", day=1029)
        self.assertRaisesRegex(pilot.Refusal, "outside_window", self.before)

    def test_closed_categories_and_no_echo(self):
        self.call("open")
        marker = "synthetic-private-marker"
        self.assertRaises(pilot.Refusal, self.before, reason=marker)
        for args in (("before", "logs"), ("step", marker), (marker,)):
            code, out, err = self.cli(*args)
            self.assertEqual(code, 2)
            self.assertNotIn(marker, out + err + self.ledger.read_text())
        self.before("unknown", "planned")
        self.call("after", "failed")
        self.before("drill", "capture_gap")
        self.call("after", "complete")
        self.assertEqual(self.call("status")["counts"]["log_drill"],
                         {"unknown": 1, "other": 0, "forced": 1})

    def test_reject_corrupt_or_redirected_state(self):
        original = self.ledger.read_text()
        for invalid in ('{"version":1,"version":1}', original.replace('"calls": 0', '"calls": true'),
                        original.replace('"idle"', '"logs"'), original.replace('"idle"', '"leak"')):
            self.ledger.write_text(invalid)
            self.assertEqual(self.cli("status")[0], 2)
            self.assertEqual(self.ledger.read_text(), invalid)
        self.ledger.unlink()
        self.ledger.symlink_to(self.report)
        self.assertEqual(self.cli("status")[0], 2)
        self.assertEqual(self.cli("init")[0], 2)

    def test_nonempty_calls_need_both_a_byte_and_a_complete_event(self):
        for name, events in (
            ("one byte across three calls", [
                ("logs", "verify", "planned", "unchanged", True, 0, 1),
                ("logs", "verify", "changed_input", "unchanged", True, 0, 0),
                ("logs", "verify", "other", "unchanged", True, 0, 0),
                ("logs", "initial", "wrong_request", "unchanged", True, 0, 10),
            ]),
            ("partial calls cannot supply bytes", [
                ("raw", "initial", "wrong_request", "unchanged", True, 8, 10),
                ("raw", "initial", "changed_input", "unchanged", False, 0, 0),
                ("pairs", "initial", "planned", "unchanged", True, 4, 0),
            ]),
        ):
            with self.subTest(name):
                window = report_from_events(events)["last_30_days"]
                pilot.read_counts(window)
                reasons = window["counts"]["reason"]
                reasons["changed_input"]["output_bytes"] = 1
                reasons["wrong_request"]["output_bytes"] -= 1
                with self.assertRaisesRegex(pilot.Refusal, "inconsistent_report"):
                    pilot.read_counts(window)

    def test_bad_cli_reports_fail_closed(self):
        for changed in ('"utc_day": 999', '"utc_day": true', '"utc_day": 1000, "utc_day": 1000'):
            self.report.write_text(json.dumps(fixture()).replace('"utc_day": 1000', changed))
            self.assertEqual(self.cli("compare")[0], 2)
        self.report.write_text(json.dumps(dict(fixture(), synthetic_only=True)))
        self.assertRaisesRegex(pilot.Refusal, "wrong_schema", self.call, "compare")
        bad = fixture()
        bad["last_30_days"]["metrics"]["forced_upper"] = 0
        self.report.write_text(json.dumps(bad))
        self.assertRaisesRegex(pilot.Refusal, "inconsistent_report", self.call, "compare")
        self.report.unlink()
        self.assertRaisesRegex(pilot.Refusal, "report_unavailable", self.call, "compare")

    def test_full_limit_includes_pending_failed_and_unknown(self):
        self.call("open")
        for _ in range(99):
            self.before()
            self.call("after", "failed")
        self.assertEqual(self.before()["remaining"], 0)
        self.assertRaisesRegex(pilot.Refusal, "limit_reached", self.before)
        self.call("after", "unknown")
        for group in ("pairs", "logs", "raw", "local"):
            self.assertRaisesRegex(pilot.Refusal, "limit_reached", self.before, group=group)
        self.call("step", "abandoned")
        self.call("ack", "failed")
        result = self.call("compare")
        self.assertEqual(result["counts"]["logs"]["failed"], 99)
        self.assertEqual(result["local_minus_efficiency1"]["logs"], {"calls": 100})
        self.assertEqual(result["issues"], ["counter_difference", "unconfirmed"])
        self.assertIsNone(result["first_pass_rate"])

    def test_unsafe_roots_and_state_reuse(self):
        for root in ("", "relative", str(self.base / "missing")):
            with patch.dict(self.env, {"XDG_STATE_HOME": root}):
                self.assertEqual(self.cli("init")[0], 2)
        alias = self.base / "alias"
        alias.symlink_to(self.root)
        with patch.dict(self.env, {"XDG_STATE_HOME": str(alias)}):
            self.assertEqual(self.cli("status")[0], 2)
        (self.base / ".git").touch()
        self.assertEqual(self.cli("status")[0], 2)
        (self.base / ".git").unlink()
        os.link(self.ledger, self.base / "linked")
        self.assertEqual(self.cli("status")[0], 2)

    def test_purpose_and_reason_are_separate(self):
        for purpose in ("initial", "verify", "retry"):
            self.assertEqual(pilot.drill(purpose, "capture_gap"), "other")
        for reason in ("other", "unknown"):
            self.assertEqual(pilot.drill("drill", reason), "unknown")
        for reason in ("missing_detail", "capture_gap", "reference_unavailable"):
            self.assertEqual(pilot.drill("drill", reason), "forced")
        self.assertEqual(pilot.drill("unknown", "missing_detail"), "unknown")
        self.assertEqual(pilot.drill("drill", "child_failure"), "other")

    def test_reject_impossible_report_bytes_and_calls_without_publishing_shares(self):
        # 1. Exact P1 case on a matching 100-read ledger: fixture(25) has 150 log bytes (125 drill, 25 verify).
        # Valid fixture(25) succeeds with code 0; shifting log_drill bytes to forced=126, unknown=24, other=0
        # and fudging derived rates must fail closed with inconsistent_report and publish no shares.
        self.call("open")
        self.before("initial", group="pairs")
        self.call("after", "complete")
        self.call("step", "first_pass")
        self.call("ack", "confirmed")
        for _ in range(25):
            self.call("open")
            for purpose, reason, switch, result in (
                ("verify", "planned", "unchanged", "complete"),
                ("drill", "missing_detail", "to_triage", "complete"),
                ("drill", "other", "to_raw", "complete"),
                ("retry", "wrong_request", "to_summary", "partial"),
            ):
                self.before(purpose, reason, switch)
                self.call("after", result)
            self.call("step", "recovered")
            self.call("ack", "confirmed")
        self.report.write_text(json.dumps(fixture(25)))
        self.assertEqual(self.cli("compare")[0], 0)
        bad = fixture(25)
        drill_tbl = bad["last_30_days"]["counts"]["log_drill"]
        drill_tbl["forced"]["output_bytes"] = 126
        drill_tbl["unknown"]["output_bytes"] = 24
        drill_tbl["other"]["output_bytes"] = 0
        recompute_metrics(bad["last_30_days"])
        self.report.write_text(json.dumps(bad))
        self.assertRaisesRegex(pilot.Refusal, "inconsistent_report", self.call, "compare")
        code, out, err = self.cli("compare")
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertEqual(err.strip(), "inconsistent_report")

        # 2. Respects log_purpose bytes (125 drill = 100 forced + 25 unknown, 25 verify = 25 other),
        # but exceeds total reason bytes for forced reasons (75).
        bad_reason = fixture(25)
        drill_tbl = bad_reason["last_30_days"]["counts"]["log_drill"]
        drill_tbl["forced"]["output_bytes"] = 100
        drill_tbl["unknown"]["output_bytes"] = 25
        drill_tbl["other"]["output_bytes"] = 25
        recompute_metrics(bad_reason["last_30_days"])
        self.report.write_text(json.dumps(bad_reason))
        self.assertRaisesRegex(pilot.Refusal, "inconsistent_report", self.call, "compare")

        # 3. Respects separate linear byte and call bounds, but puts 10 drill_other bytes into 0 calls.
        bad_zero_drill = fixture(25)
        drill_tbl = bad_zero_drill["last_30_days"]["counts"]["log_drill"]
        drill_tbl["forced"]["output_bytes"] = 75
        drill_tbl["unknown"]["output_bytes"] = 40
        drill_tbl["other"]["output_bytes"] = 35
        recompute_metrics(bad_zero_drill["last_30_days"])
        self.report.write_text(json.dumps(bad_zero_drill))
        self.assertRaisesRegex(pilot.Refusal, "inconsistent_report", self.call, "compare")

        # 4. Violates log_purpose <= purpose bytes (purpose.drill=120 < log_purpose.drill=125).
        bad_purpose = fixture(25)
        bad_purpose["last_30_days"]["counts"]["purpose"]["drill"]["output_bytes"] = 120
        bad_purpose["last_30_days"]["counts"]["purpose"]["initial"]["output_bytes"] = 17
        self.report.write_text(json.dumps(bad_purpose))
        self.assertRaisesRegex(pilot.Refusal, "inconsistent_report", self.call, "compare")

        # 5. Respects log_purpose <= purpose, but puts 5 non-log bytes into 0 non-log drill calls.
        bad_nonlog = fixture(25)
        bad_nonlog["last_30_days"]["counts"]["purpose"]["drill"]["output_bytes"] = 130
        bad_nonlog["last_30_days"]["counts"]["purpose"]["initial"]["output_bytes"] = 7
        self.report.write_text(json.dumps(bad_nonlog))
        self.assertRaisesRegex(pilot.Refusal, "inconsistent_report", self.call, "compare")

        # 6. Violates zero-residual-calls => zero-residual-bytes for forced reason group.
        bad_residual = report_from_events([
            ("pairs", "initial", "other", "unchanged", True, 50, 100),
            ("logs", "drill", "missing_detail", "to_triage", True, 0, 75),
            ("logs", "drill", "other", "to_raw", True, 0, 50),
        ])
        bad_residual["last_30_days"]["counts"]["log_drill"]["forced"]["output_bytes"] = 65
        bad_residual["last_30_days"]["counts"]["log_drill"]["unknown"]["output_bytes"] = 60
        recompute_metrics(bad_residual["last_30_days"])
        self.report.write_text(json.dumps(bad_residual))
        self.assertRaisesRegex(pilot.Refusal, "inconsistent_report", self.call, "compare")

        # 7. Violates reason bound for calls (2 forced log_drill calls vs 1 forced reason call).
        bad_calls = report_from_events([
            ("logs", "drill", "missing_detail", "to_triage", True, 0, 10),
            ("logs", "drill", "planned", "unchanged", False, 0, 0),
        ])
        bad_calls["last_30_days"]["counts"]["log_drill"] = {"forced": {"calls": 2, "output_bytes": 10}}
        recompute_metrics(bad_calls["last_30_days"])
        self.report.write_text(json.dumps(bad_calls))
        self.assertRaisesRegex(pilot.Refusal, "inconsistent_report", self.call, "compare")

        # 8. Violates log_drill.unknown >= log_purpose.unknown for bytes.
        bad_unk = report_from_events([
            ("logs", "unknown", "missing_detail", "unchanged", True, 0, 30),
            ("logs", "drill", "missing_detail", "to_triage", True, 0, 20),
        ])
        bad_unk["last_30_days"]["counts"]["log_drill"]["unknown"]["output_bytes"] = 20
        bad_unk["last_30_days"]["counts"]["log_drill"]["forced"]["output_bytes"] = 30
        recompute_metrics(bad_unk["last_30_days"])
        self.report.write_text(json.dumps(bad_unk))
        self.assertRaisesRegex(pilot.Refusal, "inconsistent_report", self.call, "compare")

        # 9. Violates positive-byte bucket count vs complete call count (2 positive buckets, 1 complete).
        bad_complete = report_from_events([
            ("logs", "verify", "planned", "unchanged", True, 0, 4),
            ("logs", "drill", "missing_detail", "to_triage", True, 0, 6),
        ])
        bad_complete["last_30_days"]["metrics"]["logs"]["complete"] = 1
        self.report.write_text(json.dumps(bad_complete))
        self.assertRaisesRegex(pilot.Refusal, "inconsistent_report", self.call, "compare")

        # 10. Local ledger tamper violating log_reason vs log_drill calls must also fail validation.
        tamper_root = self.base / "tamper"
        tamper_root.mkdir(mode=0o700)
        with patch.dict(self.env, {"XDG_STATE_HOME": str(tamper_root)}):
            self.report.write_text(json.dumps(fixture()))
            self.call("init")
            self.call("open")
            self.before("drill", "missing_detail", "to_triage")
            self.call("after", "complete")
            tamper_ledger = tamper_root / "pilot-v1.json"
            tampered = json.loads(tamper_ledger.read_text())
            tampered["log_reason"]["missing_detail"] = 0
            tampered["log_reason"]["planned"] = 1
            tampered["reason"]["missing_detail"] = 0
            tampered["reason"]["planned"] = 1
            tamper_ledger.write_text(json.dumps(tampered))
            self.assertEqual(self.cli("status")[0], 2)

    def test_valid_nested_label_and_byte_combinations_have_no_false_refusals(self):
        events = [
            # Non-log drill with forced reason and non-log unknown with other reason
            ("pairs", "drill", "missing_detail", "to_raw", True, 100, 40),
            ("raw", "unknown", "other", "to_raw", True, 0, 15),
            # Log unknown with forced reason -> drill=unknown (not forced!)
            ("logs", "unknown", "missing_detail", "unchanged", True, 0, 20),
            # Log verify with forced reason -> drill=other
            ("logs", "verify", "capture_gap", "to_summary", True, 0, 10),
            # Complete log retry with 0 output bytes and unknown reason -> drill=other
            ("logs", "retry", "unknown", "to_triage", True, 0, 0),
            # Log drill with planned reason -> drill=other
            ("logs", "drill", "planned", "unchanged", True, 0, 30),
            # Log drill with other reason -> drill=unknown
            ("logs", "drill", "other", "to_raw", True, 0, 25),
            # Log drill with reference_unavailable -> drill=forced
            ("logs", "drill", "reference_unavailable", "to_triage", True, 0, 35),
            # Failed log drill with missing_detail (0 bytes) -> drill=forced
            ("logs", "drill", "missing_detail", "unchanged", False, 0, 0),
            # Log initial with child_failure -> drill=other
            ("logs", "initial", "child_failure", "other", True, 0, 5),
        ]
        self.call("open")
        for group, purpose, reason, switch, complete, _, _ in events:
            self.before(purpose, reason, switch, group=group)
            self.call("after", "complete" if complete else "failed")
        self.call("step", "recovered")
        self.call("ack", "confirmed")
        self.report.write_text(json.dumps(report_from_events(events, steps={"recovered": 1})))
        result = self.call("compare")
        self.assertEqual(result["local_minus_efficiency1"], {})
        measured = result["efficiency1"]
        self.assertEqual([measured[k] for k in ("I", "D", "U")], [100, 35, 45])
        self.assertAlmostEqual(measured["forced_lower"], 0.35)
        self.assertAlmostEqual(measured["forced_upper"], 0.80)
        self.assertAlmostEqual(measured["log_byte_coverage"], 80 / 125)

    def test_expire_open_step_after_window_boundary_1029_to_1030(self):
        # Start on day 1000 (setUp). Complete 1 pair + 24 batches (96 log reads, 25 steps).
        self.call("open", day=1000)
        self.before("initial", "planned", "unchanged", group="pairs", day=1000)
        self.call("after", "complete", day=1000)
        self.call("step", "first_pass", day=1000)
        self.call("ack", "confirmed", day=1000)
        events = [("pairs", "initial", "planned", "unchanged", True, 40, 12)]
        batch = [
            ("logs", "verify", "planned", "unchanged", True, 0, 1),
            ("logs", "drill", "missing_detail", "to_triage", True, 0, 3),
            ("logs", "drill", "other", "to_raw", True, 0, 2),
            ("logs", "retry", "wrong_request", "to_summary", False, 0, 0),
        ]
        for _ in range(24):
            self.call("open", day=1000)
            for group, purpose, reason, switch, complete, inp, out in batch:
                self.before(purpose, reason, switch, group=group, day=1000)
                self.call("after", "complete" if complete else "partial", day=1000)
                events.append((group, purpose, reason, switch, complete, inp, out))
            self.call("step", "recovered", day=1000)
            self.call("ack", "confirmed", day=1000)

        # Day 1029 (last valid day in [1000, 1029]): open final step and start 100th log read.
        self.call("open", day=1029)
        for group, purpose, reason, switch, complete, inp, out in batch[:3]:
            self.before(purpose, reason, switch, group=group, day=1029)
            self.call("after", "complete" if complete else "partial", day=1029)
            events.append((group, purpose, reason, switch, complete, inp, out))
        group, purpose, reason, switch, complete, inp, out = batch[3]
        self.assertEqual(self.before(purpose, reason, switch, group=group, day=1029)["remaining"], 0)
        events.append((group, purpose, reason, switch, complete, inp, out))

        # Cannot expire while still in-flight (phase == "logs"), even on day 1030.
        self.assertRaisesRegex(pilot.Refusal, "invalid_transition", self.call, "expire", day=1030)

        # Day 1030 (after midnight): record outcome of the 100th call -> phase becomes "open".
        self.call("after", "partial", day=1030)
        self.assertEqual(self.call("status", day=1030)["phase"], "open")

        # Normal step and new calls are permanently refused outside the window.
        snapshot = self.ledger.read_bytes()
        self.assertRaisesRegex(pilot.Refusal, "outside_window", self.call, "step", "recovered", day=1030)
        self.assertRaisesRegex(pilot.Refusal, "outside_window", self.before, day=1030)
        self.assertEqual(self.ledger.read_bytes(), snapshot)

        # Explicit expired-step close works without telemetry flags, leaves steps/ack untouched.
        with patch.dict(self.env, {"BROXY_FEEDBACK": "0", "BROXY_EFFICIENCY": "0"}):
            closed = self.call("expire", day=1030)
        self.assertEqual(closed, {"sample": "lab", "phase": "idle", "attempts": 100, "remaining": 0})
        status = self.call("status", day=1030)
        self.assertEqual(status["counts"]["steps"],
                         {"first_pass": 1, "recovered": 24, "unresolved": 0, "abandoned": 0, "unknown": 0})
        self.assertEqual(status["counts"]["ack"], {"confirmed": 25, "failed": 0, "lost": 0})

        # No repeat expire, no re-open even if clock jumps back to 1029.
        self.assertRaisesRegex(pilot.Refusal, "invalid_transition", self.call, "expire", day=1030)
        self.assertRaisesRegex(pilot.Refusal, "outside_window", self.call, "open", day=1030)
        self.assertRaisesRegex(pilot.Refusal, "outside_window", self.call, "open", day=1029)

        # Compare permanently reports outside_window (exit code 3), without unfinished or fake step diff.
        steps = {"first_pass": 1, "recovered": 24}
        self.report.write_text(json.dumps(report_from_events(events, steps=steps, day=1030)))
        code, out, err = self.cli("compare", day=1030)
        self.assertEqual(code, 3)
        self.assertEqual(err, "")
        compared = json.loads(out)
        self.assertEqual(compared["phase"], "idle")
        self.assertEqual(compared["local_minus_efficiency1"], {})
        self.assertEqual(compared["issues"], ["outside_window"])

        # Even if clock later reads day 1029, outside_window stays permanent because last == 1030.
        self.report.write_text(json.dumps(report_from_events(events, steps=steps, day=1029)))
        code, out, _ = self.cli("compare", day=1029)
        self.assertEqual(code, 3)
        self.assertEqual(json.loads(out)["issues"], ["outside_window"])

    def test_expire_and_window_boundary_across_other_phases_and_refusals(self):
        # Idle phase: expire is always invalid_transition.
        self.assertRaisesRegex(pilot.Refusal, "invalid_transition", self.call, "expire", day=1000)
        self.assertRaisesRegex(pilot.Refusal, "invalid_transition", self.call, "expire", day=1030)

        # Open phase inside window: expire refused with window_open, extra arg refused without echo.
        self.call("open", day=1029)
        self.assertRaisesRegex(pilot.Refusal, "window_open", self.call, "expire", day=1029)
        marker = "synthetic-expire-arg"
        code, out, err = self.cli("expire", marker, day=1030)
        self.assertEqual(code, 2)
        self.assertEqual(err.strip(), "invalid_transition")
        self.assertNotIn(marker, out + err + self.ledger.read_text())

        # Clock rollback during after is refused with outside_window.
        self.before("initial", group="pairs", day=1029)
        self.assertRaisesRegex(pilot.Refusal, "outside_window", self.call, "after", "complete", day=1028)
        self.assertRaisesRegex(pilot.Refusal, "invalid_transition", self.call, "expire", day=1030)
        self.call("after", "complete", day=1030)

        # Clock rollback during expire (day=1029 < last=1030) is refused with outside_window.
        self.assertRaisesRegex(pilot.Refusal, "outside_window", self.call, "expire", day=1029)
        self.call("expire", day=1030)

        # With <100 log reads, compare reports both unfinished and permanent outside_window.
        report = report_from_events([("pairs", "initial", "planned", "unchanged", True, 40, 12)], day=1030)
        self.report.write_text(json.dumps(report))
        self.assertEqual(self.call("compare", day=1030)["issues"], ["unfinished", "outside_window"])

        # Separate ledger for feedback phase crossing 1029 -> 1030: expire refused, ack completes.
        second = self.base / "lab2"
        second.mkdir(mode=0o700)
        with patch.dict(self.env, {"XDG_STATE_HOME": str(second)}):
            self.report.write_text(json.dumps(fixture()))
            self.call("init", day=1000)
            self.call("open", day=1029)
            self.call("step", "first_pass", day=1029)
            self.assertRaisesRegex(pilot.Refusal, "invalid_transition", self.call, "expire", day=1030)
            self.assertRaisesRegex(pilot.Refusal, "outside_window", self.call, "ack", "confirmed", day=1028)
            with patch.dict(self.env, {"BROXY_FEEDBACK": "0", "BROXY_EFFICIENCY": "0"}):
                self.assertEqual(self.call("ack", "failed", day=1030)["phase"], "idle")
            self.assertRaisesRegex(pilot.Refusal, "outside_window", self.call, "open", day=1029)
            self.report.write_text(json.dumps(report_from_events([], day=1030)))
            self.assertEqual(
                self.call("compare", day=1030)["issues"],
                ["counter_difference", "unfinished", "outside_window", "unconfirmed"],
            )

    def _full_report(self, events, steps=None, day=1000):
        """Build a new-format efficiency1 report including operation × reason tables and bounds."""
        op_for_group = {"pairs": "run", "logs": "slice", "raw": "raw", "local": "reconcile"}
        rep = report_from_events(events, steps=steps, day=day)
        window = rep["last_30_days"]
        counts = window["counts"]
        retry_reasons = {}
        drill_reasons = {}
        operations = {}
        for group, purpose, reason, _switch, complete, inp, out in events:
            op = op_for_group[group]
            row = operations.setdefault(
                op, dict(calls=0, complete=0, input_bytes=0, output_bytes=0, expanded_bytes=0)
            )
            row["calls"] += 1
            if complete:
                row["complete"] += 1
                row["input_bytes"] += inp
                row["output_bytes"] += out
            if purpose == "retry":
                bucket = retry_reasons.setdefault(op, {})
                bucket[reason] = bucket.get(reason, 0) + 1
            elif purpose == "drill":
                bucket = drill_reasons.setdefault(op, {})
                bucket[reason] = bucket.get(reason, 0) + 1
        counts["operations"] = operations
        counts["retry_reasons"] = retry_reasons
        counts["drill_reasons"] = drill_reasons
        known = sum(1 for event in events if event[1] != "unknown")
        retries = sum(1 for event in events if event[1] == "retry")
        window["metrics"]["retry_rate"] = retries / known if known else None
        # Derive new metrics directly through pilot's pure helpers once implemented.
        rows, _byte_rows = pilot.read_counts(window)
        rework = pilot.read_rework(window, rows)
        derived = pilot.compute_extended_metrics(rows, rework)
        window["metrics"].update(derived)
        rep["last_7_days"] = window
        rep["last_30_days"] = window
        return rep

    def test_rework_attribution_distinguishes_forced_planned_and_task_fix(self):
        events = [
            ("pairs", "initial", "planned", "unchanged", True, 100, 20),
            ("pairs", "verify", "planned", "unchanged", True, 50, 10),
            ("pairs", "retry", "filter_failure", "to_raw", False, 0, 0),
            ("pairs", "retry", "wrong_request", "unchanged", True, 20, 10),
            ("pairs", "retry", "child_failure", "unchanged", True, 20, 10),
            ("pairs", "retry", "planned", "unchanged", True, 20, 10),
            ("pairs", "retry", "other", "unchanged", True, 20, 10),
            ("pairs", "unknown", "planned", "unchanged", True, 20, 10),
            ("logs", "verify", "planned", "unchanged", True, 0, 5),
            ("logs", "drill", "missing_detail", "unchanged", True, 0, 10),
            ("logs", "drill", "capture_gap", "unchanged", True, 0, 10),
            ("logs", "drill", "reference_unavailable", "unchanged", True, 0, 10),
            ("logs", "drill", "filter_failure", "to_raw", True, 0, 10),
            ("logs", "drill", "changed_input", "unchanged", True, 0, 5),
            ("logs", "drill", "planned", "unchanged", True, 0, 5),
            ("logs", "drill", "unknown", "unchanged", True, 0, 5),
            ("logs", "retry", "reference_unavailable", "unchanged", False, 0, 0),
            ("logs", "unknown", "missing_detail", "unchanged", True, 0, 5),
        ]
        self.call("open")
        for group, purpose, reason, switch, complete, _, _ in events:
            self.before(purpose, reason, switch, group=group)
            self.call("after", "complete" if complete else "failed")
        self.call("step", "recovered")
        self.call("ack", "confirmed")
        self.report.write_text(json.dumps(self._full_report(events, steps={"recovered": 1})))
        res = self.call("compare")
        self.assertEqual(res["local_minus_efficiency1"], {})
        attr = res["attribution"]
        self.assertEqual(attr["status"], "complete")
        self.assertEqual(attr["all"]["total_calls"], 18)
        self.assertEqual(attr["all"]["retry"]["forced"], 2)
        self.assertEqual(attr["all"]["retry"]["planned"], 1)
        self.assertEqual(attr["all"]["retry"]["task_fix"], 2)
        self.assertEqual(attr["all"]["retry"]["unknown_reason"], 1)
        self.assertEqual(attr["all"]["drill"]["forced"], 4)
        self.assertEqual(attr["all"]["forced_rework_calls"], 6)
        self.assertEqual(attr["all"]["planned_check_calls"], 4)
        self.assertEqual(attr["all"]["task_fix_calls"], 3)
        self.assertEqual(attr["logs"]["total_calls"], 10)
        self.assertEqual(attr["logs"]["forced_rework_calls"], 5)
        self.assertAlmostEqual(res["reconciliation"]["rework"]["forced_rework_bounds"]["lower"], 6 / 18)
        self.assertAlmostEqual(res["reconciliation"]["rework"]["forced_rework_bounds"]["upper"], 10 / 18)
        self.assertAlmostEqual(res["reconciliation"]["rework"]["log_forced_rework_bounds"]["lower"], 5 / 10)
        self.assertAlmostEqual(res["reconciliation"]["rework"]["log_forced_rework_bounds"]["upper"], 7 / 10)
        # Legacy 3-reason byte bounds remain unchanged (30 forced bytes, 10 unknown bytes / 250 input).
        self.assertAlmostEqual(res["efficiency1"]["forced_lower"], 30 / 250)
        self.assertAlmostEqual(res["efficiency1"]["forced_upper"], 40 / 250)

    def test_reconciliation_prevents_dropped_failures_and_steps_from_looking_like_improvement(self):
        # 2 confirmed first_pass steps + 3 failed-ack recovered steps + 4 dropped failed retries.
        for _ in range(2):
            self.call("open")
            for _ in range(3):
                self.before("initial", "planned", "unchanged", group="pairs")
                self.call("after", "complete")
            self.call("step", "first_pass")
            self.call("ack", "confirmed")
        for idx in range(3):
            self.call("open")
            if idx < 2:
                for _ in range(2):
                    self.before("retry", "filter_failure", "to_raw", group="pairs")
                    self.call("after", "failed")
            self.call("step", "recovered")
            self.call("ack", "failed")
        # efficiency1 only saw the 6 complete initial calls and the 2 first_pass steps!
        seen_events = [("pairs", "initial", "planned", "unchanged", True, 50, 10)] * 6
        self.report.write_text(json.dumps(self._full_report(seen_events, steps={"first_pass": 2})))
        res = self.call("compare")
        # Raw efficiency1 looks like 100% first_pass and 0% retries!
        self.assertEqual(res["efficiency1"]["first_pass_rate"], 1.0)
        self.assertEqual(res["efficiency1"]["retry_bounds"], {"lower": 0.0, "upper": 0.0})
        # Reconciliation catches every dropped failure and prevents false optimism.
        rec = res["reconciliation"]
        self.assertTrue(rec["gaps_detected"])
        self.assertEqual(rec["calls"]["all"]["missing_calls"], 4)
        self.assertEqual(rec["calls"]["all"]["missing_incomplete"], 4)
        self.assertAlmostEqual(rec["calls"]["all"]["complete_rate_bounds"]["lower"], 0.6)
        self.assertAlmostEqual(rec["rework"]["retry_bounds"]["upper"], 0.4)
        self.assertAlmostEqual(rec["rework"]["forced_retry_bounds"]["upper"], 0.4)
        self.assertEqual(rec["steps"]["missing_steps"], 3)
        self.assertEqual(rec["steps"]["unconfirmed_acks"], 3)
        self.assertEqual(rec["steps"]["outcome_diffs"], {"recovered": 3})
        self.assertAlmostEqual(rec["steps"]["first_pass_bounds"]["lower"], 2 / 5)
        for warning in ("missing_calls", "incomplete_outcome_mismatch", "missing_steps", "unconfirmed_step_acks"):
            self.assertIn(warning, rec["warnings"])

        # Open unclosed step adds pending uncertainty too.
        self.call("open")
        res_open = self.call("compare")
        self.assertEqual(res_open["reconciliation"]["steps"]["local_pending_open"], 1)
        self.assertIn("open_unclosed_step", res_open["reconciliation"]["warnings"])
        self.assertAlmostEqual(res_open["reconciliation"]["steps"]["first_pass_bounds"]["lower"], 2 / 6)

        # Foreign step cancelling an ack_failed step is caught instead of claiming 100% first_pass.
        cancel_root = self.base / "cancel"
        cancel_root.mkdir(mode=0o700)
        with patch.dict(self.env, {"XDG_STATE_HOME": str(cancel_root)}):
            self.report.write_text(json.dumps(fixture()))
            self.call("init")
            for ack in ("confirmed", "confirmed", "failed"):
                self.call("open")
                self.call("step", "first_pass")
                self.call("ack", ack)
            self.report.write_text(json.dumps(self._full_report([], steps={"first_pass": 3})))
            c = self.call("compare")["reconciliation"]["steps"]
            self.assertEqual(c["extra_steps"], 1)
            self.assertAlmostEqual(c["first_pass_bounds"]["lower"], 2 / 4)
            self.assertAlmostEqual(c["first_pass_bounds"]["upper"], 1.0)

    def test_abandoned_unknown_expired_steps_and_zero_denominators(self):
        # Empty sample: zero denominators -> null bounds and no gaps.
        empty = self.call("compare")
        self.assertIsNone(empty["step_metrics"]["first_pass_bounds"]["lower"])
        self.assertIsNone(empty["step_metrics"]["first_pass_bounds"]["upper"])
        self.assertIsNone(empty["reconciliation"]["rework"]["retry_bounds"]["lower"])
        self.assertFalse(empty["reconciliation"]["gaps_detected"])

        # Only abandoned + unknown steps -> first_pass_rate is None, bounds are [0.0, 1.0].
        for outcome in ("abandoned", "abandoned", "unknown"):
            self.call("open")
            self.call("step", outcome)
            self.call("ack", "confirmed")
        self.report.write_text(
            json.dumps(self._full_report([], steps={"abandoned": 2, "unknown": 1}))
        )
        res = self.call("compare")
        self.assertIsNone(res["first_pass_rate"])
        self.assertEqual(res["step_metrics"]["coverage"], 0.0)
        self.assertEqual(res["reconciliation"]["steps"]["first_pass_bounds"], {"lower": 0.0, "upper": 1.0})
        self.assertIn("incomplete_or_unknown_steps", res["reconciliation"]["warnings"])

        # Expiring an open step widens bounds without creating fake step diffs.
        self.call("open", day=1029)
        self.call("expire", day=1030)
        self.report.write_text(
            json.dumps(self._full_report([], steps={"abandoned": 2, "unknown": 1}, day=1030))
        )
        exp = self.call("compare", day=1030)
        self.assertEqual(exp["local_minus_efficiency1"], {})
        self.assertEqual(exp["reconciliation"]["steps"]["local_expired"], 1)
        self.assertEqual(exp["reconciliation"]["steps"]["local_total"], 4)
        self.assertIn("expired_steps", exp["reconciliation"]["warnings"])

    def test_swapped_outcomes_and_groups_cannot_cancel(self):
        for outcome, ack in (("first_pass", "confirmed"), ("unresolved", "lost")):
            self.call("open")
            self.before("verify", group="logs")
            self.call("after", "complete")
            self.call("step", outcome)
            self.call("ack", ack)
        external = self._full_report([
            (group, "verify", "planned", "unchanged", True, 0, 1)
            for group in ("logs", "raw")
        ], {"first_pass": 1, "recovered": 1})
        self.report.write_text(json.dumps(external))
        rec = self.call("compare")["reconciliation"]
        self.assertEqual(rec["steps"]["missing_steps"], 1)
        self.assertEqual(rec["steps"]["extra_steps"], 1)
        self.assertLessEqual(rec["steps"]["first_pass_bounds"]["lower"], 1/3)
        self.assertEqual(rec["calls"]["all"]["missing_calls"], 1)
        self.assertEqual(rec["calls"]["all"]["extra_calls"], 1)
        self.assertEqual(rec["calls"]["all"]["missing_complete"], 1)
        self.assertEqual(rec["calls"]["all"]["extra_complete"], 1)
        self.assertGreaterEqual(rec["rework"]["retry_bounds"]["upper"], 1/3)

    def test_incomplete_deliveries_in_different_groups_do_not_cancel(self):
        self.call("open")
        self.before(group="logs")
        self.call("after", "failed")
        external = self._full_report([("raw", "verify", "planned", "unchanged", False, 0, 0)])
        self.report.write_text(json.dumps(external))
        rows = self.call("compare")["reconciliation"]["calls"]
        self.assertEqual(rows["logs"]["missing_incomplete"], 1)
        self.assertEqual(rows["raw"]["extra_incomplete"], 1)
        for key in ("missing_incomplete", "extra_incomplete", "missing_calls", "extra_calls"):
            self.assertEqual(rows["all"][key], 1, key)

    def test_reason_already_used_by_a_log_cannot_explain_a_non_log_retry(self):
        self.call("open")
        self.before("verify", "capture_gap", group="logs")
        self.call("after", "complete")
        self.before("retry", "planned", group="pairs")
        self.call("after", "complete")
        self.assertEqual(self.call("status")["attribution"]["all"]["retry"]["planned"], 1)
        path = self.root / pilot.DETAILS
        details = json.loads(path.read_text())
        details["tables"]["retry_reason"].update(planned=0, capture_gap=1)
        path.write_text(json.dumps(details))
        self.assertRaisesRegex(pilot.Refusal, "invalid_data", self.call, "status")

    def test_unknown_outcome_does_not_prove_incomplete_delivery(self):
        self.call("open")
        self.before(group="logs")
        self.call("after", "unknown")
        external = self._full_report([("logs", "verify", "planned", "unchanged", True, 0, 10)])
        self.report.write_text(json.dumps(external))
        row = self.call("compare")["reconciliation"]["calls"]["all"]
        self.assertEqual(row["local_unknown"], 1)
        for field in ("local_incomplete", "missing_incomplete", "extra_complete",
                      "missing_calls", "extra_calls"):
            self.assertEqual(row[field], 0, field)

    def test_expire_legacy_preserves_uncertainty_and_v1_shape(self):
        self.call("open")
        self.before("retry", "filter_failure", group="pairs")
        self.call("after", "complete")
        self.call("step", "first_pass")
        self.call("ack", "confirmed")
        self.call("open")
        state = json.loads(self.ledger.read_text())
        self.assertEqual(state.keys(), pilot.LEGACY_STATE_KEYS)
        (self.root / pilot.DETAILS).unlink()
        self.call("expire", day=1030)
        self.assertEqual(json.loads(self.ledger.read_text()).keys(), pilot.LEGACY_STATE_KEYS)
        metrics = self.call("status", day=1030)["step_metrics"]
        self.assertEqual(metrics["expired"], 1)
        self.assertEqual(metrics["first_pass_bounds"], {"lower": 0.5, "upper": 1.0})

    def test_primary_remains_authoritative_across_interrupted_writes(self):
        self.call("open")
        self.before("retry", "missing_detail")
        self.call("after", "complete")
        original = pilot.write_private

        def stop_before(name):
            def write(root, directory, target, data):
                if target == name:
                    raise OSError
                original(root, directory, target, data)
            return patch("pilot.write_private", side_effect=write)

        with stop_before(pilot.DETAILS):
            self.assertRaises(OSError, self.before, "retry", "child_failure")
        status = self.call("status")
        self.assertEqual(status["attempts"], 2)
        self.assertEqual(status["phase"], "logs")
        self.assertEqual(status["attribution"]["status"], "unavailable")
        self.call("after", "unknown")
        with stop_before(pilot.FILE):
            self.assertRaises(OSError, self.call, "expire", day=1030)
        status = self.call("status", day=1030)
        self.assertEqual(status["phase"], "open")
        self.assertEqual(status["step_metrics"]["expired"], 0)
        self.call("expire", day=1030)
        self.assertEqual(self.call("status", day=1030)["step_metrics"]["expired"], 1)

    def test_partial_table_cannot_reuse_one_forced_reason(self):
        report = self._full_report([
            ("logs", "drill", "missing_detail", "unchanged", True, 0, 12),
            ("pairs", "retry", "planned", "unchanged", True, 15, 12),
        ])
        w = report["last_30_days"]
        w["counts"].update(retry_reasons={"run": {"missing_detail": 1}}, drill_reasons={})
        rows, _ = pilot.read_counts(w)
        self.assertRaisesRegex(pilot.Refusal, "inconsistent_report", pilot.read_rework, w, rows)
        w["counts"]["retry_reasons"] = {"run": {"planned": 1}}
        self.assertTrue(pilot.read_rework(w, rows)["present"])

    def test_retry_denominator_is_checked_even_without_any_labels(self):
        report = self._full_report([("logs", "unknown", "unknown", "unknown", True, 0, 5)])
        self.report.write_text(json.dumps(report))
        self.assertEqual(self.call("compare")["efficiency1"]["retry_bounds"], {"lower": 0., "upper": 1.})
        report["last_30_days"]["metrics"]["retry_rate"] = 0
        self.report.write_text(json.dumps(report))
        self.assertRaisesRegex(pilot.Refusal, "inconsistent_report", self.call, "compare")

    def test_only_out_of_range_derived_totals_are_null(self):
        maximum = 2**64 - 1
        for first, recovered in ((2**63, 2**63 - 1), (2**63, 2**63), (maximum, maximum)):
            with self.subTest(first=first, recovered=recovered):
                report = self._full_report([], {"first_pass": first, "recovered": recovered})
                metrics = report["last_30_days"]["metrics"]
                steps = metrics["steps"]
                expected = maximum if first + recovered == maximum else None
                steps.update(total=expected, solved=expected, evaluable=expected)
                steps["first_pass_bounds"] = {"lower": 0.5, "upper": 0.5}
                metrics["first_pass_rate"] = 0.5
                self.report.write_text(json.dumps(report))
                checked = self.call("compare")["efficiency1"]
                self.assertEqual(checked["first_pass_rate"], 0.5)
                self.assertEqual(checked["step_metrics"]["first_pass_bounds"], steps["first_pass_bounds"])
                steps["total"] = maximum if expected is None else None
                self.report.write_text(json.dumps(report))
                self.assertRaisesRegex(pilot.Refusal, "inconsistent_report", self.call, "compare")

    def test_storage_loss_is_visible_even_if_the_aggregate_counts_match(self):
        report = fixture()
        healthy = {"fallback_writes": 1, "dropped": 0, "dropped_by_reason": {}}
        week = {"efficiency": healthy, "reasons": healthy}
        storage = dict(status="best_effort", last_7_days=week, last_30_days=week)
        report["last_7_days"] = dict(report["last_7_days"], storage=dict(week, status="best_effort"))
        report["last_30_days"] = dict(report["last_30_days"], storage=dict(week, status="best_effort"))
        self.report.write_text(json.dumps(report))
        comparison = self.call("compare")
        self.assertFalse(comparison["reconciliation"]["gaps_detected"])
        self.assertEqual(comparison["efficiency1"]["storage"], storage)
        storage = report["last_30_days"]["storage"]
        storage["status"] = "degraded"
        storage["efficiency"] = dict(healthy, dropped=1, dropped_by_reason={"store_invalid": 1})
        self.report.write_text(json.dumps(report))
        result = self.call("compare")
        self.assertTrue(result["reconciliation"]["gaps_detected"])
        self.assertIn("storage_drops", result["issues"])
        self.assertIn("storage_drops", result["reconciliation"]["warnings"])
        storage["status"] = "best_effort"
        self.report.write_text(json.dumps(report))
        self.assertRaisesRegex(pilot.Refusal, "inconsistent_report", self.call, "compare")
        storage["status"] = "degraded"
        storage["efficiency"]["dropped_by_reason"] = {"private_marker": 1}
        self.report.write_text(json.dumps(report))
        code, out, err = self.cli("compare")
        self.assertEqual(code, 2)
        self.assertNotIn("private_marker", out + err)

    def test_legacy_ledger_and_partial_efficiency1_reports_without_guessing(self):
        # 1. Legacy efficiency1 report (without retry_reasons/drill_reasons/new metrics) works cleanly.
        self.call("open")
        self.before("retry", "filter_failure", "to_raw", group="pairs")
        self.call("after", "complete")
        self.call("step", "recovered")
        self.call("ack", "confirmed")
        legacy_rep = report_from_events(
            [("pairs", "retry", "filter_failure", "to_raw", True, 20, 10)],
            steps={"recovered": 1},
        )
        self.report.write_text(json.dumps(legacy_rep))
        res = self.call("compare")
        self.assertEqual(res["local_minus_efficiency1"], {})
        self.assertEqual(res["reconciliation"]["rework"]["local_attribution_status"], "complete")
        self.assertEqual(res["reconciliation"]["rework"]["efficiency1_attribution_status"], "unavailable")
        self.assertEqual(res["efficiency1"]["attribution"]["all"]["retry"]["unattributed"], 1)
        self.assertEqual(res["reconciliation"]["rework"]["forced_retry_bounds"], {"lower": 0.0, "upper": 1.0})
        self.assertIn("unattributed_legacy_rework", res["reconciliation"]["warnings"])

        # 2. Legacy pilot-v1.json on disk (without new rework tables / expired_steps) still loads and updates.
        (self.root / pilot.DETAILS).unlink()
        st = self.call("status")
        self.assertEqual(st["attribution"]["status"], "unavailable")
        self.assertEqual(st["attribution"]["all"]["retry"]["unattributed"], 1)
        # Can continue recording on legacy ledger without fabricating past reasons.
        self.call("open")
        self.before("initial", "planned", "unchanged", group="pairs")
        self.call("after", "complete")
        self.call("step", "first_pass")
        self.call("ack", "confirmed")
        # Half-migrated ledger (only one new table present) must fail closed.
        broken = json.loads(self.ledger.read_text())
        broken["expired_steps"] = 0
        self.ledger.write_text(json.dumps(broken))
        self.assertEqual(self.cli("status")[0], 2)

    def test_rejects_inconsistent_new_report_attribution_and_swapped_reasons(self):
        events = [
            ("pairs", "drill", "missing_detail", "unchanged", True, 20, 10),
            ("pairs", "retry", "wrong_request", "unchanged", True, 20, 10),
        ]
        self.call("open")
        for group, purpose, reason, switch, complete, _, _ in events:
            self.before(purpose, reason, switch, group=group)
            self.call("after", "complete" if complete else "failed")
        self.call("step", "recovered")
        self.call("ack", "confirmed")

        # 1. Swapping retry_reasons and drill_reasons on non-log ops leaves ALL 1D tables identical,
        # yet compare() still catches the swap via retry_reason / drill_reason!
        swapped = self._full_report(
            [
                ("pairs", "drill", "wrong_request", "unchanged", True, 20, 10),
                ("pairs", "retry", "missing_detail", "unchanged", True, 20, 10),
            ],
            steps={"recovered": 1},
        )
        self.report.write_text(json.dumps(swapped))
        comparison = self.call("compare")
        diff = comparison["local_minus_efficiency1"]
        self.assertEqual(set(diff.keys()), {"retry_reason", "drill_reason"})
        self.assertTrue(comparison["reconciliation"]["gaps_detected"])
        self.assertIn("counter_difference", comparison["reconciliation"]["warnings"])

        # 2. Forging retry_reasons sum > purpose.retry fails closed with inconsistent_report.
        bad_sum = self._full_report(events, steps={"recovered": 1})
        bad_sum["last_30_days"]["counts"]["retry_reasons"]["run"]["wrong_request"] = 2
        self.report.write_text(json.dumps(bad_sum))
        self.assertRaisesRegex(pilot.Refusal, "inconsistent_report", self.call, "compare")

        # 3. Forging a derived bound in new metrics fails closed with inconsistent_report.
        bad_bound = self._full_report(events, steps={"recovered": 1})
        bad_bound["last_30_days"]["metrics"]["forced_rework_bounds"]["lower"] = 0.0
        self.report.write_text(json.dumps(bad_bound))
        self.assertRaisesRegex(pilot.Refusal, "inconsistent_report", self.call, "compare")

        # 4. Partial new metrics (only attribution without *_bounds) fails closed with wrong_schema.
        partial_schema = self._full_report(events, steps={"recovered": 1})
        del partial_schema["last_30_days"]["metrics"]["retry_bounds"]
        self.report.write_text(json.dumps(partial_schema))
        self.assertRaisesRegex(pilot.Refusal, "wrong_schema", self.call, "compare")

        # 5. Tampering local ledger retry_reason so sum != purpose["retry"] fails closed.
        details = self.root / pilot.DETAILS
        tampered = json.loads(details.read_text())
        tampered["tables"]["retry_reason"]["wrong_request"] = 0
        details.write_text(json.dumps(tampered))
        self.assertEqual(self.cli("status")[0], 2)

    def _partial_report(self, events, retry_reasons, drill_reasons=None, steps=None, day=1000):
        """Build a valid efficiency1 report with partial rework attribution tables."""
        rep = self._full_report(events, steps=steps, day=day)
        window = rep["last_30_days"]
        window["counts"]["retry_reasons"] = retry_reasons
        window["counts"]["drill_reasons"] = {} if drill_reasons is None else drill_reasons
        rows, _ = pilot.read_counts(window)
        rework = pilot.read_rework(window, rows)
        window["metrics"].update(pilot.compute_extended_metrics(rows, rework))
        rep["last_7_days"] = window
        rep["last_30_days"] = window
        return rep

    def test_v1_reason_totals_still_disprove_swapped_partial_retries(self):
        self.call("open")
        for group, reason in (("logs", "filter_failure"), ("pairs", "planned")):
            self.before("retry", reason, "unchanged", group=group)
            self.call("after", "complete")
        extra = [("logs", "verify", "planned", "unchanged", True, 0, 5)] * 99
        for _ in extra:
            self.before("verify", "planned", "unchanged", group="logs")
            self.call("after", "complete")
        self.call("step", "recovered")
        self.call("ack", "confirmed")
        (self.root / pilot.DETAILS).unlink()
        for log_reason, other_reason, expected in (
            ("planned", "filter_failure", {"non_log_reason": {"filter_failure": -1}}),
            ("filter_failure", "planned", {}),
        ):
            events = [
                ("logs", "retry", log_reason, "unchanged", True, 0, 5),
                ("pairs", "retry", other_reason, "unchanged", True, 20, 10),
                *extra,
            ]
            report = self._partial_report(events, {"run": {other_reason: 1}}, steps={"recovered": 1})
            self.report.write_text(json.dumps(report))
            result = self.call("compare")
            self.assertEqual(result["local_minus_efficiency1"], expected)
            self.assertEqual(result["issues"], ["counter_difference"] if expected else [])
            self.assertEqual(self.cli("compare")[0], 3 if expected else 0)

    def test_clipped_counter_partition_cannot_be_reconciled_exactly(self):
        window = fixture()["last_30_days"]
        maximum = 2**64 - 1
        window["metrics"]["pairs"].update(calls=maximum, complete=maximum)
        window["counts"]["purpose"] = {
            k: dict(calls=2**63, output_bytes=0) for k in ("initial", "retry")
        }
        self.assertRaisesRegex(pilot.Refusal, "saturated_report", pilot.read_counts, window)
        window["metrics"]["pairs"].update(calls=1, complete=1)
        self.assertRaisesRegex(pilot.Refusal, "inconsistent_report", pilot.read_counts, window)

    def test_partial_rework_detects_non_log_mismatch_without_double_counting_or_guessing(self):
        # 1. Exact Astra case: pilot recorded logs/retry/filter_failure and pairs/retry/planned,
        # while CLI had the reverse distribution and kept only run/filter_failure.
        self.call("open")
        self.before("retry", "filter_failure", "unchanged", group="logs")
        self.call("after", "complete")
        self.before("retry", "planned", "unchanged", group="pairs")
        self.call("after", "complete")
        self.call("step", "recovered")
        self.call("ack", "confirmed")

        cli_swapped_events = [
            ("logs", "retry", "planned", "unchanged", True, 0, 5),
            ("pairs", "retry", "filter_failure", "unchanged", True, 20, 10),
        ]
        partial_swapped = self._partial_report(
            cli_swapped_events,
            retry_reasons={"run": {"filter_failure": 1}},
            steps={"recovered": 1},
        )
        self.report.write_text(json.dumps(partial_swapped))
        res = self.call("compare")
        self.assertEqual(res["efficiency1"]["attribution"]["status"], "partial")
        # Only the provable non-log excess is flagged; no double entry in retry_reason
        # and no invented gap for the unattributed label.
        self.assertEqual(res["local_minus_efficiency1"], {"non_log_retry_reason": {"filter_failure": -1}})
        self.assertIn("counter_difference", res["issues"])
        self.assertIn("counter_difference", res["reconciliation"]["warnings"])
        self.assertTrue(res["reconciliation"]["gaps_detected"])

        # 2. Adjacent valid cases on the same pilot state: only run/planned or only
        # slice/filter_failure survived in CLI -> zero counter difference.
        cli_matching_events = [
            ("logs", "retry", "filter_failure", "unchanged", True, 0, 5),
            ("pairs", "retry", "planned", "unchanged", True, 20, 10),
        ]
        for retry_reasons in ({"run": {"planned": 1}}, {"slice": {"filter_failure": 1}}):
            with self.subTest(retry_reasons=retry_reasons):
                valid_partial = self._partial_report(
                    cli_matching_events, retry_reasons=retry_reasons, steps={"recovered": 1}
                )
                self.report.write_text(json.dumps(valid_partial))
                ok = self.call("compare")
                self.assertEqual(ok["efficiency1"]["attribution"]["status"], "partial")
                self.assertEqual(ok["local_minus_efficiency1"], {})
                self.assertNotIn("counter_difference", ok["issues"])
                self.assertNotIn("counter_difference", ok["reconciliation"]["warnings"])

        # 3. Adjacent valid case for the same CLI report (only run/filter_failure saved):
        # when pilot actually recorded pairs/retry/filter_failure and logs/retry/planned,
        # no mismatch is raised and the unattributed log retry is not guessed.
        adj = self.base / "partial_adj"
        adj.mkdir(mode=0o700)
        with patch.dict(self.env, {"XDG_STATE_HOME": str(adj)}):
            self.report.write_text(json.dumps(fixture()))
            self.call("init")
            self.call("open")
            self.before("retry", "planned", "unchanged", group="logs")
            self.call("after", "complete")
            self.before("retry", "filter_failure", "unchanged", group="pairs")
            self.call("after", "complete")
            self.call("step", "recovered")
            self.call("ack", "confirmed")
            self.report.write_text(json.dumps(partial_swapped))
            ok = self.call("compare")
            self.assertEqual(ok["local_minus_efficiency1"], {})
            self.assertNotIn("counter_difference", ok["issues"])
            self.assertNotIn("counter_difference", ok["reconciliation"]["warnings"])

        # 4. Masked double non-log excess and no double-counting against retry_reason:
        # local has 1 log filter_failure and 0 non-log filter_failure; CLI has 2 run/filter_failure
        # plus 1 unattributed log retry -> non-log gap is -2, reported once.
        double_root = self.base / "partial_double"
        double_root.mkdir(mode=0o700)
        with patch.dict(self.env, {"XDG_STATE_HOME": str(double_root)}):
            self.report.write_text(json.dumps(fixture()))
            self.call("init")
            self.call("open")
            self.before("retry", "filter_failure", "unchanged", group="logs")
            self.call("after", "complete")
            self.before("retry", "planned", "unchanged", group="pairs")
            self.call("after", "complete")
            self.before("retry", "planned", "unchanged", group="pairs")
            self.call("after", "complete")
            self.before("initial", "filter_failure", "unchanged", group="pairs")
            self.call("after", "complete")
            self.call("step", "recovered")
            self.call("ack", "confirmed")
            cli_double = self._partial_report(
                [
                    ("logs", "retry", "planned", "unchanged", True, 0, 5),
                    ("pairs", "retry", "filter_failure", "unchanged", True, 20, 10),
                    ("pairs", "retry", "filter_failure", "unchanged", True, 20, 10),
                    ("pairs", "initial", "planned", "unchanged", True, 20, 10),
                ],
                retry_reasons={"run": {"filter_failure": 2}},
                steps={"recovered": 1},
            )
            self.report.write_text(json.dumps(cli_double))
            res_double = self.call("compare")
            self.assertEqual(
                res_double["local_minus_efficiency1"],
                {"non_log_retry_reason": {"filter_failure": -2}},
            )

        # 5. Same non-log swap for partial drill tables inside the same log_drill bucket
        # (both missing_detail and capture_gap map to forced, so 1D tables match).
        drill_root = self.base / "partial_drill"
        drill_root.mkdir(mode=0o700)
        with patch.dict(self.env, {"XDG_STATE_HOME": str(drill_root)}):
            self.report.write_text(json.dumps(fixture()))
            self.call("init")
            self.call("open")
            self.before("drill", "missing_detail", "unchanged", group="logs")
            self.call("after", "complete")
            self.before("drill", "capture_gap", "unchanged", group="pairs")
            self.call("after", "complete")
            self.call("step", "recovered")
            self.call("ack", "confirmed")
            cli_drill = self._partial_report(
                [
                    ("logs", "drill", "capture_gap", "unchanged", True, 0, 5),
                    ("pairs", "drill", "missing_detail", "unchanged", True, 20, 10),
                ],
                retry_reasons={},
                drill_reasons={"run": {"missing_detail": 1}},
                steps={"recovered": 1},
            )
            self.report.write_text(json.dumps(cli_drill))
            res_drill = self.call("compare")
            self.assertEqual(
                res_drill["local_minus_efficiency1"],
                {"non_log_drill_reason": {"missing_detail": -1}},
            )
            self.assertIn("counter_difference", res_drill["issues"])

    def _write_legacy_v1(self, root, state):
        path = root / pilot.FILE
        with os.fdopen(os.open(path, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600), "w") as f:
            json.dump({k: state[k] for k in pilot.LEGACY_STATE_KEYS}, f, sort_keys=True)

    def test_legacy_expire_zero_steps_ambiguous_post_window_and_confirmed_late_ack(self):
        # 1. Exact 463c94d2fb02 legacy case: init 1000, open 1029, expire 1030,
        # no pilot-rework-v1.json and zero recorded steps -> proves 1 expired step with [0, 1].
        legacy_zero = self.base / "legacy_zero"
        legacy_zero.mkdir(mode=0o700)
        state_zero = pilot.fresh("lab", 1000)
        state_zero["last"] = 1030
        self._write_legacy_v1(legacy_zero, state_zero)
        with patch.dict(self.env, {"XDG_STATE_HOME": str(legacy_zero)}):
            st = self.call("status", day=1030)
            sm = st["step_metrics"]
            self.assertEqual(sm["total"], 1)
            self.assertEqual(sm["recorded"], 0)
            self.assertEqual(sm["expired"], 1)
            self.assertEqual(sm["expired_uncertain"], 0)
            self.assertEqual(sm["coverage"], 0.0)
            self.assertEqual(sm["first_pass_bounds"], {"lower": 0.0, "upper": 1.0})
            self.report.write_text(json.dumps(self._full_report([], steps={}, day=1030)))
            cmp_zero = self.call("compare", day=1030)
            self.assertEqual(cmp_zero["local_minus_efficiency1"], {})
            rec_steps = cmp_zero["reconciliation"]["steps"]
            self.assertEqual(rec_steps["local_expired"], 1)
            self.assertEqual(rec_steps["local_expired_uncertain"], 0)
            self.assertEqual(rec_steps["local_total"], 1)
            self.assertEqual(rec_steps["missing_steps"], 1)
            self.assertEqual(rec_steps["first_pass_bounds"], {"lower": 0.0, "upper": 1.0})
            self.assertIn("expired_steps", cmp_zero["reconciliation"]["warnings"])
            self.assertNotIn("uncertain_expired_step", cmp_zero["reconciliation"]["warnings"])

        # 2. Ambiguous legacy v1 ledger with recorded steps (identical on disk for
        # legacy expire after 1 step vs legacy late ack on day 1030): must report
        # honest uncertainty without falsely asserting expired == 0 or expired == 1.
        for outcome, expected_bounds in (
            ("first_pass", {"lower": 0.5, "upper": 1.0}),
            ("recovered", {"lower": 0.0, "upper": 0.5}),
        ):
            with self.subTest(ambiguous_outcome=outcome):
                amb = self.base / f"legacy_amb_{outcome}"
                amb.mkdir(mode=0o700)
                state_amb = pilot.fresh("lab", 1000)
                state_amb["steps"][outcome] = 1
                state_amb["ack"]["confirmed"] = 1
                state_amb["last"] = 1030
                self._write_legacy_v1(amb, state_amb)
                with patch.dict(self.env, {"XDG_STATE_HOME": str(amb)}):
                    st = self.call("status", day=1030)
                    sm = st["step_metrics"]
                    self.assertEqual(sm["recorded"], 1)
                    self.assertIsNone(sm["total"])
                    self.assertIsNone(sm["expired"])
                    self.assertEqual(sm["expired_uncertain"], 1)
                    self.assertIsNone(sm["coverage"])
                    self.assertIsNone(sm["abandoned_share"])
                    self.assertIsNone(sm["unknown_share"])
                    self.assertEqual(sm["first_pass_bounds"], expected_bounds)
                    self.report.write_text(
                        json.dumps(self._full_report([], steps={outcome: 1}, day=1030))
                    )
                    cmp_amb = self.call("compare", day=1030)
                    self.assertEqual(cmp_amb["local_minus_efficiency1"], {})
                    rec = cmp_amb["reconciliation"]
                    self.assertIsNone(rec["steps"]["local_expired"])
                    self.assertEqual(rec["steps"]["local_expired_uncertain"], 1)
                    self.assertIsNone(rec["steps"]["local_total"])
                    self.assertEqual(rec["steps"]["missing_steps"], 0)
                    self.assertEqual(rec["steps"]["extra_steps"], 0)
                    self.assertEqual(rec["steps"]["first_pass_bounds"], expected_bounds)
                    self.assertEqual(rec["warnings"], ["uncertain_expired_step"])
                    self.assertTrue(rec["gaps_detected"])

        # 3. Mixed writer: new pilot wrote pilot-rework-v1.json on day 1000 (window_close=none),
        # then legacy 463c94d2fb02 expired a second step on day 1030 without updating DETAILS.
        # Stale expired_steps=0 must NOT be mistaken for a confirmed late ack.
        mixed = self.base / "mixed_writer"
        mixed.mkdir(mode=0o700)
        with patch.dict(self.env, {"XDG_STATE_HOME": str(mixed)}):
            self.report.write_text(json.dumps(fixture()))
            self.call("init", day=1000)
            self.call("open", day=1000)
            self.before("retry", "filter_failure", group="pairs", day=1000)
            self.call("after", "complete", day=1000)
            self.call("step", "first_pass", day=1000)
            self.call("ack", "confirmed", day=1000)
            # Simulate legacy binary running open 1029 + expire 1030 (touches only pilot-v1.json).
            v1 = json.loads((mixed / pilot.FILE).read_text())
            v1["last"] = 1030
            self._write_legacy_v1(mixed, v1)
            st_mixed = self.call("status", day=1030)
            self.assertIsNone(st_mixed["step_metrics"]["expired"])
            self.assertEqual(st_mixed["step_metrics"]["expired_uncertain"], 1)
            self.assertEqual(st_mixed["step_metrics"]["first_pass_bounds"], {"lower": 0.5, "upper": 1.0})

        # 4. Confirmed new late ack on day 1030 keeps pilot-v1.json strictly v1-compatible
        # and resolves ambiguity to exact expired=0, total=1, first_pass_bounds=[1, 1].
        late = self.base / "confirmed_late_ack"
        late.mkdir(mode=0o700)
        with patch.dict(self.env, {"XDG_STATE_HOME": str(late)}):
            self.report.write_text(json.dumps(fixture()))
            self.call("init", day=1000)
            self.call("open", day=1029)
            self.call("step", "first_pass", day=1029)
            with patch.dict(self.env, {"BROXY_FEEDBACK": "0", "BROXY_EFFICIENCY": "0"}):
                self.assertEqual(self.call("ack", "confirmed", day=1030)["phase"], "idle")
            raw_v1 = json.loads((late / pilot.FILE).read_text())
            self.assertEqual(raw_v1.keys(), pilot.LEGACY_STATE_KEYS)
            pilot.validate(raw_v1, "lab")
            st_late = self.call("status", day=1030)
            sm_late = st_late["step_metrics"]
            self.assertEqual(sm_late["total"], 1)
            self.assertEqual(sm_late["expired"], 0)
            self.assertEqual(sm_late["expired_uncertain"], 0)
            self.assertEqual(sm_late["coverage"], 1.0)
            self.assertEqual(sm_late["first_pass_bounds"], {"lower": 1.0, "upper": 1.0})
            self.report.write_text(
                json.dumps(self._full_report([], steps={"first_pass": 1}, day=1030))
            )
            cmp_late = self.call("compare", day=1030)
            self.assertEqual(cmp_late["reconciliation"]["steps"]["local_expired"], 0)
            self.assertEqual(cmp_late["reconciliation"]["steps"]["local_expired_uncertain"], 0)
            self.assertEqual(cmp_late["reconciliation"]["steps"]["local_total"], 1)
            self.assertEqual(cmp_late["reconciliation"]["steps"]["missing_steps"], 0)
            self.assertEqual(cmp_late["reconciliation"]["steps"]["first_pass_bounds"],
                             {"lower": 1.0, "upper": 1.0})
            self.assertEqual(cmp_late["reconciliation"]["warnings"], [])
            self.assertFalse(cmp_late["reconciliation"]["gaps_detected"])
            self.assertEqual(cmp_late["issues"], ["unfinished", "outside_window"])

        # 5. Interrupted new late ack (crash before DETAILS write) degrades honestly to
        # uncertain instead of falsely asserting expired=0.
        crash_ack = self.base / "crash_late_ack"
        crash_ack.mkdir(mode=0o700)
        with patch.dict(self.env, {"XDG_STATE_HOME": str(crash_ack)}):
            self.report.write_text(json.dumps(fixture()))
            self.call("init", day=1000)
            self.call("open", day=1029)
            self.call("step", "first_pass", day=1029)
            original = pilot.write_private

            def fail_details(root, directory, target, data):
                if target == pilot.DETAILS:
                    raise OSError
                original(root, directory, target, data)

            with patch("pilot.write_private", side_effect=fail_details):
                self.assertRaises(OSError, self.call, "ack", "confirmed", day=1030)
            st_crash = self.call("status", day=1030)
            self.assertEqual(st_crash["phase"], "idle")
            self.assertIsNone(st_crash["step_metrics"]["expired"])
            self.assertEqual(st_crash["step_metrics"]["expired_uncertain"], 1)
            self.assertEqual(st_crash["step_metrics"]["first_pass_bounds"], {"lower": 0.5, "upper": 1.0})

        # 6. Stale aborted expire marker (close_steps mismatch) degrades to uncertainty;
        # tampered DETAILS schema fails closed with code 2.
        stale = self.base / "stale_expire_marker"
        stale.mkdir(mode=0o700)
        with patch.dict(self.env, {"XDG_STATE_HOME": str(stale)}):
            self.report.write_text(json.dumps(fixture()))
            self.call("init", day=1000)
            self.call("open", day=1029)
            self.call("step", "first_pass", day=1029)
            self.call("ack", "confirmed", day=1030)
            details_path = stale / pilot.DETAILS
            # Simulate stale expired close marker from an earlier step count (close_steps=0 vs 1).
            details_path.write_text(json.dumps({
                "followups": 0, "expired_steps": 1, "window_close": "expired",
                "close_steps": 0, "tables": {},
            }))
            st_stale = self.call("status", day=1030)
            self.assertIsNone(st_stale["step_metrics"]["expired"])
            self.assertEqual(st_stale["step_metrics"]["expired_uncertain"], 1)
            # Legacy 787215b DETAILS without window_close still recognizes confirmed expired_steps=1.
            details_path.write_text(json.dumps({
                "followups": 0, "expired_steps": 1, "tables": {},
            }))
            self.assertEqual(self.call("status", day=1030)["step_metrics"]["expired"], 1)
            # Contradictory window_close/expired_steps fails closed.
            for bad in (
                {"followups": 0, "expired_steps": 1, "window_close": "ack", "close_steps": 1, "tables": {}},
                {"followups": 0, "expired_steps": 0, "window_close": "ack", "close_steps": 0, "tables": {}},
                {"followups": 0, "expired_steps": 0, "window_close": "none", "close_steps": 1, "tables": {}},
                {"followups": 0, "expired_steps": 0, "window_close": "bad", "close_steps": 0, "tables": {}},
            ):
                details_path.write_text(json.dumps(bad))
                self.assertEqual(self.cli("status", day=1030)[0], 2)
