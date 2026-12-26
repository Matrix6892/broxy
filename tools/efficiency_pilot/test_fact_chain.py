"""Tests for 4-stage causal-chain localization, minimal pairs, predicates, and unknown bounds."""

from __future__ import annotations

import itertools
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

_THIS_DIR = Path(__file__).resolve().parent
_TOOLS_DIR = _THIS_DIR.parent
for _p in (str(_THIS_DIR), str(_TOOLS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import fact_benchmark  # noqa: E402
import fact_compare  # noqa: E402
from fact_ledger import DetailClaim, FactArmLedger  # noqa: E402
from fact_predicates import FactCondition  # noqa: E402
from fact_schema import (  # noqa: E402
    CHAIN_OUTCOMES,
    FILTER_EXONERATED_UNKNOWN_REASONS,
    FILTER_POSSIBLE_UNKNOWN_REASONS,
    STAGE_STATES,
    UNKNOWN_REASONS,
    Refusal,
    classify_chain,
    validate_fact_state,
)


class FactChainAndMinimalPairTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"])
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.arm_dir = self.base / "arm"
        self.arm_dir.mkdir(mode=0o700)
        self.env = {
            "BROXY_FEEDBACK": "1",
            "BROXY_EFFICIENCY": "1",
        }
        self.ledger = FactArmLedger.init(
            self.arm_dir,
            sample="lab",
            arm="standalone",
            env=self.env,
            day=1000,
            day_provider=lambda: 1000,
        )

    def test_exhaustive_81_state_truth_table_soundness_and_monotonicity(self) -> None:
        self.assertEqual(
            FILTER_EXONERATED_UNKNOWN_REASONS | FILTER_POSSIBLE_UNKNOWN_REASONS,
            frozenset(UNKNOWN_REASONS),
        )
        self.assertEqual(
            FILTER_EXONERATED_UNKNOWN_REASONS & FILTER_POSSIBLE_UNKNOWN_REASONS,
            frozenset(),
        )

        seen_outcomes: set[str] = set()
        for src, bx, cli, ans in itertools.product(STAGE_STATES, repeat=4):
            outcome, unk_reason = classify_chain(
                source=src,
                broxy_first=bx,
                client_visible=cli,
                final_answer=ans,
                declared_before_first_call=True,
                verifiable=True,
            )
            self.assertIn(outcome, CHAIN_OUTCOMES)
            self.assertNotEqual(outcome, "new_question")
            seen_outcomes.add(outcome)
            if outcome == "unknown":
                self.assertIn(unk_reason, UNKNOWN_REASONS)
            else:
                self.assertIsNone(unk_reason)

            # Invariant 1: Every monotonicity inversion MUST fail closed to unknown(stage_inversion).
            if (src == "absent" and (bx == "present" or cli == "present")) or (
                bx == "absent" and cli == "present"
            ):
                self.assertEqual((outcome, unk_reason), ("unknown", "stage_inversion"))
                continue

            # Invariant 2: Exact necessary & sufficient conditions for every proven outcome.
            if outcome == "absent_in_source":
                self.assertEqual(src, "absent")
                self.assertNotEqual(bx, "present")
                self.assertNotEqual(cli, "present")
            elif outcome == "lost_in_filter":
                self.assertEqual(src, "present")
                self.assertEqual(bx, "absent")
                self.assertNotEqual(cli, "present")
            elif outcome == "lost_in_client":
                self.assertNotEqual(src, "absent")
                self.assertEqual(bx, "present")
                self.assertEqual(cli, "absent")
            elif outcome == "delivered_not_used":
                self.assertNotEqual(src, "absent")
                self.assertEqual(bx, "present")
                self.assertEqual(cli, "present")
                self.assertEqual(ans, "absent")
            elif outcome == "success":
                self.assertNotEqual(src, "absent")
                self.assertEqual(bx, "present")
                self.assertEqual(cli, "present")
                self.assertEqual(ans, "present")
            else:
                # Invariant 3: Filter-exonerated unknown reasons prove bx == present & src != absent.
                if unk_reason in FILTER_EXONERATED_UNKNOWN_REASONS:
                    self.assertEqual(bx, "present")
                    self.assertNotEqual(src, "absent")

        self.assertEqual(
            seen_outcomes,
            {
                "absent_in_source",
                "lost_in_filter",
                "lost_in_client",
                "delivered_not_used",
                "success",
                "unknown",
            },
        )

    def _run_single_fact_step(
        self,
        *,
        cond: FactCondition,
        source: bytes | str | None,
        broxy_first: bytes | str | None,
        client_visible: bytes | str | None,
        final_answer: bytes | str | None,
        source_complete: bool = True,
        broxy_complete: bool = True,
        client_complete: bool = True,
        answer_complete: bool = True,
        missing_detail: bool = True,
    ) -> tuple[str, str | None]:
        lease = self.ledger.begin_step(conditions=[cond], auto_finish=False, day=1000)
        if source is not None or not source_complete:
            lease.observe_source(source, complete=source_complete)
        if broxy_first is not None or not broxy_complete:
            lease.observe_broxy_first(broxy_first, complete=broxy_complete)
        if client_visible is not None or not client_complete:
            lease.observe_client_visible(client_visible, complete=client_complete)
        if final_answer is not None or not answer_complete:
            lease.observe_final_answer(final_answer, complete=answer_complete)
        if missing_detail:
            lease.note_missing_detail()
        lease.finish(day=1000)
        self.assertEqual(len(lease.last_classifications), 1)
        c = lease.last_classifications[0]
        return c.outcome, c.unknown_reason

    def test_minimal_pairs_single_stage_flips_end_to_end(self) -> None:
        cond = FactCondition.key_value("value", "cobalt")
        yes = "row 19 proof k07 value=cobalt\n"
        no = "row 19 proof k07 summary=folded\n"

        # Pair 1: flip ONLY raw source -> absent_in_source vs lost_in_filter.
        self.assertEqual(
            self._run_single_fact_step(cond=cond, source=no, broxy_first=no, client_visible=no, final_answer=no),
            ("absent_in_source", None),
        )
        self.assertEqual(
            self._run_single_fact_step(cond=cond, source=yes, broxy_first=no, client_visible=no, final_answer=no),
            ("lost_in_filter", None),
        )

        # Pair 2: flip ONLY Broxy first output -> lost_in_filter vs lost_in_client.
        self.assertEqual(
            self._run_single_fact_step(cond=cond, source=yes, broxy_first=yes, client_visible=no, final_answer=no),
            ("lost_in_client", None),
        )

        # Pair 3: flip ONLY client-visible output -> lost_in_client vs delivered_not_used.
        self.assertEqual(
            self._run_single_fact_step(cond=cond, source=yes, broxy_first=yes, client_visible=yes, final_answer=no),
            ("delivered_not_used", None),
        )

        # Pair 4: flip ONLY final answer -> delivered_not_used vs success.
        self.assertEqual(
            self._run_single_fact_step(cond=cond, source=yes, broxy_first=yes, client_visible=yes, final_answer=yes),
            ("success", None),
        )

        # Pair 5: recovered filter loss (answer=present after drill!) is STILL lost_in_filter!
        self.assertEqual(
            self._run_single_fact_step(cond=cond, source=yes, broxy_first=no, client_visible=no, final_answer=yes),
            ("lost_in_filter", None),
        )

        # Pair 6: zero-rerun live mode (source unobserved):
        # 6a. broxy_first absent => unknown(source_unobserved) (cannot separate source vs filter!)
        self.assertEqual(
            self._run_single_fact_step(cond=cond, source=None, broxy_first=no, client_visible=no, final_answer=no),
            ("unknown", "source_unobserved"),
        )
        # 6b. broxy_first present, client absent => lost_in_client (proven without re-run!)
        self.assertEqual(
            self._run_single_fact_step(cond=cond, source=None, broxy_first=yes, client_visible=no, final_answer=no),
            ("lost_in_client", None),
        )

        # Pair 7: missing downstream stages => honest unknown with exact reason!
        self.assertEqual(
            self._run_single_fact_step(cond=cond, source=yes, broxy_first=None, client_visible=None, final_answer=None),
            ("unknown", "broxy_first_unobserved"),
        )
        self.assertEqual(
            self._run_single_fact_step(cond=cond, source=yes, broxy_first=yes, client_visible=None, final_answer=yes),
            ("unknown", "client_visible_unobserved"),
        )
        self.assertEqual(
            self._run_single_fact_step(cond=cond, source=yes, broxy_first=yes, client_visible=yes, final_answer=None),
            ("unknown", "final_answer_unobserved"),
        )

        # Pair 8: incomplete observer capture fails closed to unknown.
        self.assertEqual(
            self._run_single_fact_step(
                cond=cond, source=yes, broxy_first=no, client_visible=no, final_answer=no,
                source_complete=False,
            ),
            ("unknown", "incomplete_capture"),
        )
        self.assertEqual(
            self._run_single_fact_step(
                cond=cond, source=yes, broxy_first=yes, client_visible=yes, final_answer=yes,
                broxy_complete=False,
            ),
            ("unknown", "incomplete_capture"),
        )

        # Pair 9: stage inversions fail closed to unknown(stage_inversion).
        self.assertEqual(
            self._run_single_fact_step(cond=cond, source=no, broxy_first=yes, client_visible=yes, final_answer=yes),
            ("unknown", "stage_inversion"),
        )
        self.assertEqual(
            self._run_single_fact_step(cond=cond, source=yes, broxy_first=no, client_visible=yes, final_answer=yes),
            ("unknown", "stage_inversion"),
        )

        # Pair 10: unverifiable condition and evaluator failures fail closed.
        self.assertEqual(
            self._run_single_fact_step(
                cond=FactCondition.unverifiable(),
                source=yes, broxy_first=yes, client_visible=yes, final_answer=yes,
            ),
            ("unknown", "unverifiable_question"),
        )
        for error in (ValueError, None):
            with patch("fact_predicates._kv_match", side_effect=error, return_value="truthy-not-bool"):
                self.assertEqual(
                    self._run_single_fact_step(
                        cond=cond, source=yes, broxy_first=yes, client_visible=yes, final_answer=yes,
                    ),
                    ("unknown", "evaluator_error"),
                )

        state = self.ledger.load(required=True)
        validate_fact_state(state, "lab", "standalone")
        summary = fact_compare.summarize_fact_arm(state, day=1000)
        # Filter-loss recovery split: 1 failed_in_answer + 1 recovered_in_answer = 2 total!
        self.assertEqual(summary["filter_loss_diagnostics"]["total"], 2)
        self.assertEqual(summary["filter_loss_diagnostics"]["recovered_in_answer"], 1)
        self.assertEqual(summary["filter_loss_diagnostics"]["failed_in_answer"], 1)

    def test_pre_call_sealing_and_new_question_timing_flip(self) -> None:
        cond = FactCondition.literal("E0308")
        lease = self.ledger.begin_step(auto_finish=False, day=1000)
        # Before sealing, declare_condition succeeds; record_new_question is refused.
        with self.assertRaises(Refusal) as ctx_early:
            lease.record_new_question(claim=DetailClaim.MISSING_DETAIL)
        self.assertEqual(str(ctx_early.exception), "pre_call_not_sealed")

        h1 = lease.declare_condition(cond)
        # Observing source automatically seals pre-call declarations (anti-peeking!).
        lease.observe_source("error[E0308]: mismatched types\n")
        self.assertTrue(lease.pre_call_sealed)
        with self.assertRaises(Refusal) as ctx_sealed:
            lease.declare_condition(FactCondition.literal("extra"))
        self.assertEqual(str(ctx_sealed.exception), "pre_call_sealed")

        # Double observation on any stage is refused.
        with self.assertRaises(Refusal) as ctx_dup:
            lease.observe_source("second source")
        self.assertEqual(str(ctx_dup.exception), "already_observed")

        lease.observe_broxy_first("error[E0308]: mismatched types\n")
        lease.observe_client_visible("error[E0308]: mismatched types\n")
        lease.observe_final_answer("E0308")
        # Post-call new question is allowed and explicitly typed as new_question.
        nq = lease.record_new_question(claim=DetailClaim.MISSING_DETAIL)
        lease.mark_claim(h1, DetailClaim.NON_FORCED)
        lease.mark_claim(nq, DetailClaim.MISSING_DETAIL)
        state = lease.finish(day=1000)

        self.assertEqual([c.outcome for c in lease.last_classifications], ["success", "new_question"])
        self.assertEqual(state["outcome_by_claim"]["new_question"]["missing_detail"], 1)
        self.assertEqual(state["outcome_by_claim"]["lost_in_filter"]["missing_detail"], 0)
        self.assertEqual(state["steps"]["missing_detail_false_accusation"], 1)

    def test_multi_check_and_undeclared_missing_detail_partition(self) -> None:
        # Case A: 2 pre-call checks (1 success, 1 lost_in_filter) + step-level missing_detail
        # without per-check tagging -> NO false accusation on check 1; step is proven filter loss!
        lease1 = self.ledger.begin_step(
            conditions=[FactCondition.literal("alpha"), FactCondition.literal("beta")],
            auto_finish=False,
            day=1000,
        )
        lease1.observe_source("alpha beta")
        lease1.observe_broxy_first("alpha only")
        lease1.observe_client_visible("alpha only")
        lease1.observe_final_answer("alpha beta")
        lease1.note_missing_detail()
        lease1.finish(day=1000)
        self.assertEqual(
            [(c.outcome, c.claim) for c in lease1.last_classifications],
            [("success", "unknown_claim"), ("lost_in_filter", "unknown_claim")],
        )

        # Case B: 0 pre-call checks + 0 new questions + missing_detail -> automatic undeclared_unknown!
        lease2 = self.ledger.begin_step(conditions=[], auto_finish=False, day=1000)
        lease2.note_missing_detail()
        lease2.finish(day=1000)
        self.assertEqual(
            [(c.outcome, c.unknown_reason, c.claim, c.is_undeclared_fallback) for c in lease2.last_classifications],
            [("unknown", "unverifiable_question", "missing_detail", True)],
        )

        # Case C: 0 pre-call checks + 1 new_question + missing_detail -> new_question (no fallback!).
        lease3 = self.ledger.begin_step(conditions=[], auto_finish=False, day=1000)
        lease3.seal_pre_call()
        lease3.record_new_question(claim=DetailClaim.MISSING_DETAIL)
        lease3.finish(day=1000)
        self.assertEqual(
            [(c.outcome, c.claim, c.is_new_question) for c in lease3.last_classifications],
            [("new_question", "missing_detail", True)],
        )

        st = self.ledger.load(required=True)
        validate_fact_state(st, "lab", "standalone")
        self.assertEqual(st["steps"]["with_missing_detail_claim"], 3)
        self.assertEqual(st["steps"]["missing_detail_proven_filter_loss"], 1)
        self.assertEqual(st["steps"]["missing_detail_uncertain"], 1)
        self.assertEqual(st["steps"]["missing_detail_false_accusation"], 1)
        self.assertEqual(st["checks"]["undeclared_unknown"], 1)

    def test_predicates_boundaries_aliases_stages_and_invalid_utf8(self) -> None:
        # Whole-token numeric boundary hygiene (matching Broxy log facts).
        c_tok = FactCondition.literal("01", whole_word=True)
        for bad in ("010", "101", "001", "01_1", "2026-01-15", "10:01:02", "1.01", "/01/", "заказ01"):
            self.assertEqual(c_tok.evaluate_evidence(bad).state, "absent", bad)
        for good in ("event 01 status=ok", "(01)", "01"):
            self.assertEqual(c_tok.evaluate_evidence(good).state, "present", good)

        # Key-value strict key and numeric boundaries (plain + JSON).
        c_kv = FactCondition.key_value("status", "200")
        for bad in ("http_status=200", "status=2000", "status=200.5", '{"http_status": 200}'):
            self.assertEqual(c_kv.evaluate_evidence(bad).state, "absent", bad)
        for good in ("status=200", "status=200.", "status: 200", '{"status": 200}', '{"status": "200"}'):
            self.assertEqual(c_kv.evaluate_evidence(good).state, "present", good)

        # Symmetric path aliasing across raw path and Broxy $REPO/$HOME.
        c_path = FactCondition.path_fact("src/auth.rs", roots=("/srv/work/repo",), line=42)
        self.assertEqual(c_path.evaluate_evidence("at /srv/work/repo/src/auth.rs:42").state, "present")
        self.assertEqual(c_path.evaluate_evidence("at $REPO/src/auth.rs:42").state, "present")
        self.assertEqual(c_path.evaluate_evidence("at $REPO/src/auth.rs:99").state, "absent")

        # Separate pre-declared evidence vs answer predicate.
        c_staged = FactCondition.for_stages(
            evidence=FactCondition.all_literals("proof k07", "value=cobalt"),
            answer=FactCondition.literal("cobalt", whole_word=True),
        )
        self.assertEqual(c_staged.evaluate_evidence("proof k07 value=cobalt").state, "present")
        self.assertEqual(c_staged.evaluate_evidence("cobalt").state, "absent")
        self.assertEqual(c_staged.evaluate_answer("The proof value is cobalt.").state, "present")

        # Invalid UTF-8 bytes in raw source do not break UTF-8 literal matching.
        raw_with_bad_byte = b"status=502\n\xff\xfejunk\n"
        self.assertEqual(FactCondition.key_value("status", "502").evaluate_evidence(raw_with_bad_byte).state, "present")
        self.assertFalse(hasattr(FactCondition, "custom"))
        for text in ('value="cobalt blue"', 'value="cobalt', 'value=cobaltblue', 'value=cobalt-blue'):
            self.assertEqual(FactCondition.key_value("value", "cobalt").evaluate_evidence(text).state, "absent")
        impostor = Mock(spec=FactCondition, is_verifiable=True)
        for construct in (FactCondition.all_of, FactCondition.any_of, FactCondition.negate,
                          lambda fake: FactCondition.for_stages(evidence=fake, answer=c_kv),
                          lambda fake: self.ledger.begin_step(conditions=[fake], day=1000)):
            with self.assertRaises(Refusal):
                construct(impostor)
        with self.assertRaises(AttributeError):
            c_kv._evidence_fn = lambda *_: False
        with self.assertRaises(TypeError):
            FactCondition(kind="literal", verifiable=True, evidence_fn=lambda *_: True)
        for bad in ("status=200я", "яstatus=200", "status=200_0"):
            self.assertEqual(c_kv.evaluate_evidence(bad).state, "absent")
        self.assertEqual(FactCondition.key_value("вид", "кот").evaluate_evidence("вид=котик").state, "absent")
        self.assertEqual(c_path.evaluate_evidence("$REPO/src/auth.rs:429").state, "absent")
        self.assertEqual(c_path.evaluate_evidence("$REPO/other/src/auth.rs:42").state, "absent")

        # Combinators: all_of, any_of, negate, regex.
        c_comb = FactCondition.all_of(
            FactCondition.any_of(FactCondition.literal("E0308"), FactCondition.regex(r"E0\d{3}")),
            FactCondition.negate(FactCondition.literal("false_alarm")),
        )
        self.assertEqual(c_comb.evaluate_evidence("error[E0425] found").state, "present")
        self.assertEqual(c_comb.evaluate_evidence("error[E0308] false_alarm").state, "absent")

    def test_observed_attribution_matches_each_fixture_and_preserves_unknowns(self) -> None:
        report = fact_benchmark.run_attribution_benchmark(str(self.base))
        self.assertEqual(
            report["minimal_pairs"]["passed"],
            report["minimal_pairs"]["total_pairs"],
        )
        self.assertTrue(report["call_count_matched"])
        self.assertTrue(report["call_sequence_matched"])
        self.assertEqual(report["missing_detail_reads"], 10)
        self.assertEqual(report["checked_steps"], 10)
        self.assertEqual(report["matched_steps"], 10)

        md = report["missing_detail_summary"]
        self.assertEqual(md["checks"], 10)
        self.assertEqual(md["proven_filter_loss"], 2)
        self.assertEqual(md["proven_false_accusations"], 5)
        self.assertEqual(md["filter_exonerated_unknown"], 1)
        self.assertEqual(md["filter_possible_unknown"], 2)
        # Filter loss rate among 10 synthetic missing_detail checks: [0.2, 0.4].
        self.assertAlmostEqual(md["filter_loss_rate_bounds"]["lower"], 0.2)
        self.assertAlmostEqual(md["filter_loss_rate_bounds"]["upper"], 0.4)
        # False accusation rate among 10 missing_detail checks: strictly [0.6, 0.8] (5 proven + 1 filter-exonerated)!
        self.assertAlmostEqual(md["false_accusation_rate_bounds"]["lower"], 0.6)
        self.assertAlmostEqual(md["false_accusation_rate_bounds"]["upper"], 0.8)
        # Complement conservation law: lower + upper == 1.0!
        self.assertAlmostEqual(
            md["filter_loss_rate_bounds"]["lower"] + md["false_accusation_rate_bounds"]["upper"],
            1.0,
        )
        self.assertAlmostEqual(
            md["filter_loss_rate_bounds"]["upper"] + md["false_accusation_rate_bounds"]["lower"],
            1.0,
        )
        # Filter-loss breakdown: 1 complete-delivery compression drop (recovered) + 1 failed-delivery refusal (failed).
        diag = report["filter_loss_diagnostics"]
        self.assertEqual(diag["on_complete_delivery"], 1)
        self.assertEqual(diag["on_incomplete_delivery"], 1)
        self.assertEqual(diag["recovered_in_answer"], 1)
        self.assertEqual(diag["failed_in_answer"], 1)


if __name__ == "__main__":
    unittest.main()
