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
exec cat ../fixture
''')
        self.env = dict(XDG_STATE_HOME=str(self.root), PILOT_BROXY=str(cli),
                        BROXY_FEEDBACK="1", BROXY_EFFICIENCY="1")
        self.ledger = self.root / "pilot-v1.json"
        self.call("init")

    def call(self, *args, sample="lab", day=1000):
        return pilot.execute([sample, *args], self.env, day)

    def before(self, purpose="verify", reason="planned", switch="unchanged", group="logs"):
        self.env.update(BROXY_EFFICIENCY_PURPOSE=purpose, BROXY_EFFICIENCY_REASON=reason,
                        BROXY_EFFICIENCY_SWITCH=switch)
        return self.call("before", group)

    def cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, self.env, clear=True), patch("pilot.time.time", return_value=86400000):
            with redirect_stdout(out), redirect_stderr(err):
                code = pilot.main(["lab", *args])
        return code, out.getvalue(), err.getvalue()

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
