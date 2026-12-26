"""The answer checker is independent of CLI exit status and lookup strategy."""

import os
from pathlib import Path
from subprocess import CompletedProcess
from unittest import TestCase

from paired_lookup import answer, fixture, question, resolve, summary
from lab_session import check_runtime
from upgrade_probe import verify_lookup, verify_notices, verify_recovered_line, verify_views


class LookupEvidence(TestCase):
    def test_mixed_history_requires_exact_attribution_and_bytes(self):
        def totals(calls, size):
            return dict(calls=calls, complete=calls, output_bytes=size, forced_rework_calls=calls)
        views = dict(status="partial", total_views=totals(4, 42),
                     unattributed=totals(2, 21), grep_view=totals(1, 11),
                     log_facts=totals(1, 10), log_facts_projected=totals(1, 10),
                     log_facts_key_only=totals(0, 0))
        verify_views(views, 2, {"grep": 11, "facts": 10})
        for name, wrong in (("grep_view", totals(2, 22)), ("unattributed", totals(2, 20)),
                            ("log_facts_projected", totals(0, 0)), ("status", "complete")):
            with self.assertRaises(ValueError):
                verify_views({**views, name: wrong}, 2, {"grep": 11, "facts": 10})

    def test_recovered_line_must_be_exact_with_no_warning(self):
        good = b"1: result_192\n"
        verify_recovered_line(CompletedProcess([], 0, good, b""))
        for bad, warning in ((b"1: result_1920\n", b""), (good * 2, b""), (good, b"partial")):
            with self.assertRaises(ValueError):
                verify_recovered_line(CompletedProcess([], 0, bad, warning))

    def test_socket_path_cannot_escape_the_disposable_directory(self):
        suffix = len(f"/bx-{os.getuid()}-") + 24
        check_runtime(Path("/" + "t" * (94 - suffix)))
        with self.assertRaises(ValueError):
            check_runtime(Path("/" + "t" * (95 - suffix)))

    def test_exact_pair_in_plain_numbered_or_projected_form(self):
        target = (b"ready", b"cobalt")
        self.assertEqual(answer(fixture(48, 1, target)), target)
        self.assertEqual(question(target).evaluate_evidence(fixture(48, 1, target)).state, "present")
        self.assertEqual(answer(b"312: proof k07 value=cobalt\n313: event k07 status=ready\n"), target)
        self.assertEqual(answer(b"312: [proof k07] value=cobalt\n313: [event k07] status=ready\n"), target)

    def test_counterexamples(self):
        event = b"event k07 status=ready\n"
        proof = b"proof k07 value=cobalt\n"
        for value in (event, proof, event + proof.replace(b"k07", b"k070"),
                      event + proof + b"proof k07 value=other\n", event + event + proof,
                      event + proof + b"event k07 status=failed retry=yes\n",
                      event + proof + b"proof k07 value=wrong result\n",
                      event + proof + b"333: [event k07] status=wrong side=other\n"):
            self.assertFalse(answer(value))
            self.assertEqual(question((b"ready", b"cobalt")).evaluate_evidence(value).state, "absent")

    def test_complete_wrong_answer_does_not_get_a_hint_from_the_oracle(self):
        class NoSecondChance:
            def read(self, args, *, reason):
                if args[1] != "facts":
                    raise AssertionError("the independent oracle chose a fallback")
                return CompletedProcess([], 0, b"event k07 status=ready\nproof k07 value=other\n", b"")

        initial = CompletedProcess([], 0, b"{{ref:log_synthetic}}", b"")
        observed = resolve(NoSecondChance(), initial, True)
        self.assertEqual(observed, (b"ready", b"other"))
        self.assertNotEqual(observed, (b"ready", b"cobalt"))

    def test_missing_event_is_not_a_cheaper_lookup(self):
        for op, payload in (("grep", b"314: proof marker01 value=cobalt\n"),
                            ("facts", b"314: [proof marker01] value=cobalt\n")):
            with self.assertRaises(ValueError):
                verify_lookup(op, payload)

    def test_executed_does_not_imply_delivered(self):
        counts = {"events": 2, "child_zero_events": 2}
        metrics = {"child_zero_notice_written": 2, "child_zero_notice_write_lost": 0,
                   "notice_reader_closed_total": 0, "unattributed_events": 0,
                   "child_zero_unattributed_events": 0}
        report = {"recovery": {"status": "complete", "counts": counts, "metrics": metrics}}
        with self.assertRaises(ValueError):
            verify_notices(report, both_closed=True)
        metrics.update(child_zero_notice_written=1, child_zero_notice_write_lost=1,
                       notice_reader_closed_total=1)
        verify_notices(report, both_closed=True)
        with self.assertRaises(ValueError):
            verify_notices(report, both_closed=True, prior_loss=True)
        report["recovery"]["status"] = "partial"
        with self.assertRaises(ValueError):
            verify_notices(report, both_closed=True, prior_loss=True)
        metrics.update(unattributed_events=1, child_zero_unattributed_events=1)
        verify_notices(report, both_closed=True, prior_loss=True)

    def test_missing_coverage_or_p95_regression_blocks_a_win(self):
        trial = {"verdict": {"status": "regression_hidden_as_log_win",
                             "regressions": ["p95"]},
                 "tenfold": {"any_proven": False},
                 "comparability": {"status": "verified_paired_sequence"},
                 "issues": ["false_win_detected"], "step_coverage": {"status": "matched"}}
        self.assertFalse(summary(trial)["accepted"])
        self.assertEqual(summary(trial)["verdict"], trial["verdict"])
        trial.update(verdict={"status": "broxy_scoped_win", "regressions": []}, issues=[])
        self.assertTrue(summary(trial)["accepted"])
        trial["comparability"]["status"] = "aggregate_only"
        self.assertFalse(summary(trial)["accepted"])
        trial["comparability"]["status"] = "verified_paired_sequence"
        trial["step_coverage"]["status"] = "mismatch"
        self.assertFalse(summary(trial)["accepted"])

    def test_unusable_projection_pays_for_one_fallback(self):
        class Reads:
            def __init__(self):
                self.views = []

            def read(self, args, *, reason):
                self.views.append(args[1])
                payload = fixture(48, 8, (b"ready", b"cobalt")) if args[1] == "slice" else b"event k07 status=ready\n"
                return CompletedProcess([], 0, payload, b"")

        initial = CompletedProcess([], 0, b"{{ref:log_synthetic}}", b"")
        step = Reads()
        self.assertTrue(resolve(step, initial, True))
        self.assertEqual(step.views, ["facts", "slice"])

    def test_first_answer_and_no_reference_are_terminal(self):
        self.assertTrue(resolve(None, CompletedProcess([], 0, fixture(48, 1, (b"ready", b"cobalt")), b""), True))
        self.assertFalse(resolve(None, CompletedProcess([], 0, b"other", b""), True))
