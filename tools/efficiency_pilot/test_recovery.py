"""Unit, invariant, adversarial, Astra counterexample, and optional real-CLI tests."""

from __future__ import annotations

import copy
from dataclasses import replace
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

from unittest import mock

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

import recovery_ledger  # noqa: E402
import recovery_runner  # noqa: E402
from recovery_ledger import RecoveryLedger  # noqa: E402
from recovery_runner import (  # noqa: E402
    AnswerOracleSpec,
    ControlledRecoveryRunner,
    ControlledStepOutcome,
    SYNTHETIC_FACT_CODE,
    SYNTHETIC_FACT_FILE,
    SYNTHETIC_FACT_LINE,
    SYNTHETIC_FACT_ROW,
    blind_client_answer,
    evaluate_answer_oracle,
    observe_cli_signals,
    parse_stderr_receipt,
    run_controlled_matrix,
    run_epistemic_wall_suite,
)
from recovery_schema import (  # noqa: E402
    EXPECTED_CLI_SCOPE_LIMIT,
    Refusal,
    apply_begin_step,
    apply_expire_step,
    apply_finish_step,
    classify_step_verdict,
    fresh_recovery_state,
    possible_step_verdicts,
    reconcile_recovery_with_cli,
    summarize_recovery_local,
    validate_cli_recovery_block,
    validate_recovery_state,
)


def _make_cli_window(
    *,
    status: str = "complete",
    events: int = 0,
    child_zero_events: int = 0,
    by_trigger: dict[str, int] | None = None,
    by_aw: dict[str, dict[str, int]] | None = None,
    cz_aw: dict[str, dict[str, int]] | None = None,
    unattributed: int = 0,
    cz_unattributed: int = 0,
) -> dict:
    by_aw = by_aw or {}
    cz_aw = cz_aw or {}

    def cell(mat: dict, art: str, write: str) -> int:
        return mat.get(art, {}).get(write, 0)

    def art_sum(mat: dict, art: str) -> int:
        return sum(mat.get(art, {}).values())

    def write_sum(mat: dict, write: str) -> int:
        return sum(row.get(write, 0) for row in mat.values())

    rc = write_sum(by_aw, "reader_closed")
    wf = write_sum(by_aw, "write_fault")
    cz_rc = write_sum(cz_aw, "reader_closed")
    cz_wf = write_sum(cz_aw, "write_fault")
    return {
        "recovery": {
            "status": status,
            "scope_limit": EXPECTED_CLI_SCOPE_LIMIT,
            "counts": {
                "events": events,
                "child_zero_events": child_zero_events,
                "by_trigger": by_trigger or {},
                "by_artifact_write": by_aw,
                "child_zero_by_artifact_write": cz_aw,
            },
            "metrics": {
                "unattributed_events": unattributed,
                "child_zero_unattributed_events": cz_unattributed,
                "safe_summary_prepared": art_sum(by_aw, "safe_summary"),
                "safe_summary_written": cell(by_aw, "safe_summary", "written"),
                "safe_summary_write_lost": cell(by_aw, "safe_summary", "reader_closed")
                + cell(by_aw, "safe_summary", "write_fault"),
                "log_ref_prepared": art_sum(by_aw, "log_ref"),
                "log_ref_written": cell(by_aw, "log_ref", "written"),
                "log_ref_write_lost": cell(by_aw, "log_ref", "reader_closed")
                + cell(by_aw, "log_ref", "write_fault"),
                "log_ref_suppressed_non_agent": cell(by_aw, "log_ref", "suppressed_non_agent"),
                "no_artifact_prepared": art_sum(by_aw, "none"),
                "no_artifact_written": cell(by_aw, "none", "written"),
                "partial_stream_prepared": art_sum(by_aw, "partial_stream"),
                "notice_written_total": write_sum(by_aw, "written"),
                "notice_write_lost_total": rc + wf,
                "notice_reader_closed_total": rc,
                "notice_write_fault_total": wf,
                "notice_suppressed_non_agent_total": write_sum(by_aw, "suppressed_non_agent"),
                "child_zero_safe_summary_prepared": art_sum(cz_aw, "safe_summary"),
                "child_zero_safe_summary_written": cell(cz_aw, "safe_summary", "written"),
                "child_zero_safe_summary_write_lost": cell(cz_aw, "safe_summary", "reader_closed")
                + cell(cz_aw, "safe_summary", "write_fault"),
                "child_zero_log_ref_prepared": art_sum(cz_aw, "log_ref"),
                "child_zero_log_ref_written": cell(cz_aw, "log_ref", "written"),
                "child_zero_log_ref_write_lost": cell(cz_aw, "log_ref", "reader_closed")
                + cell(cz_aw, "log_ref", "write_fault"),
                "child_zero_no_artifact_prepared": art_sum(cz_aw, "none"),
                "child_zero_notice_written": write_sum(cz_aw, "written"),
                "child_zero_notice_write_lost": cz_rc + cz_wf,
            },
        }
    }


class RecoverySchemaTests(unittest.TestCase):
    def test_physical_consistency_rejects_impossible_client_reads(self) -> None:
        for bad_write in ("not_attempted", "suppressed_non_agent", "reader_closed", "write_fault"):
            with self.assertRaisesRegex(Refusal, "impossible_client_read"):
                classify_step_verdict(
                    cli_artifact="safe_summary",
                    cli_write=bad_write,
                    client_receipt="read_summary",
                    effect_oracle="single_effect",
                    answer_oracle="verified_recovered",
                )
        with self.assertRaisesRegex(Refusal, "artifact_receipt_mismatch"):
            classify_step_verdict(
                cli_artifact="none",
                cli_write="written",
                client_receipt="read_summary",
                effect_oracle="single_effect",
                answer_oracle="verified_recovered",
            )
        with self.assertRaisesRegex(Refusal, "write_receipt_mismatch"):
            classify_step_verdict(
                cli_artifact="safe_summary",
                cli_write="written",
                client_receipt="lost_write",
                effect_oracle="single_effect",
                answer_oracle="unresolved_channel_loss",
            )

    def test_duplicate_effect_overrides_verified_recovered_answer(self) -> None:
        verdict = classify_step_verdict(
            cli_artifact="safe_summary",
            cli_write="written",
            client_receipt="read_summary",
            effect_oracle="duplicate_effect",
            answer_oracle="verified_recovered",
        )
        self.assertEqual(verdict, "duplicate_effect_violation")
        self.assertEqual(
            possible_step_verdicts(
                cli_artifact="safe_summary",
                cli_write="written",
                client_receipt="read_summary",
                effect_oracle="duplicate_effect",
                answer_oracle="verified_recovered",
            ),
            frozenset(),
        )

    def test_upper_bound_includes_possible_success_under_unknown_effect(self) -> None:
        # Exact Astra P1 #4 counterexample: safe_summary/written/read_summary/unknown/verified_recovered
        # must yield verified_recovery_rate_bounds = [0.0, 1.0], NOT [0.0, 0.0]!
        state = fresh_recovery_state("lab", 1000)
        seq = apply_begin_step(state, "processing_refusal_salvageable", 1000)
        got = apply_finish_step(
            state,
            expected_step_seq=seq,
            cli_trigger="processing_refusal",
            cli_artifact="safe_summary",
            cli_write="written",
            client_receipt="read_summary",
            effect_oracle="unknown",
            answer_oracle="verified_recovered",
            day=1000,
        )
        self.assertEqual(got, "unverified_or_unknown")
        summary = summarize_recovery_local(state)
        self.assertEqual(summary["bounds"]["verified_recovery_rate_bounds"], {"lower": 0.0, "upper": 1.0})

        # Same exact check for expected_refusal with unknown effect_oracle -> [0.0, 1.0]!
        state2 = fresh_recovery_state("lab", 1000)
        seq2 = apply_begin_step(state2, "processing_refusal_expected_none", 1000)
        apply_finish_step(
            state2,
            expected_step_seq=seq2,
            cli_trigger="processing_refusal",
            cli_artifact="none",
            cli_write="written",
            client_receipt="read_refusal_only",
            effect_oracle="unknown",
            answer_oracle="expected_refusal_honored",
            day=1000,
        )
        summary2 = summarize_recovery_local(state2)
        self.assertEqual(summary2["bounds"]["expected_refusal_safe_bounds"], {"lower": 0.0, "upper": 1.0})

    def test_unknown_never_disables_known_cell_or_trigger_verification(self) -> None:
        # Exact Astra P1 #3 counterexample: local has 1 (safe_summary, written) + 1 (unknown, unknown);
        # CLI reports 2 (none, reader_closed) -> MUST fail with cli_ledger_mismatch!
        state = fresh_recovery_state("lab", 1000)
        s1 = apply_begin_step(state, "processing_refusal_salvageable", 1000)
        apply_finish_step(
            state,
            expected_step_seq=s1,
            cli_trigger="processing_refusal",
            cli_artifact="safe_summary",
            cli_write="written",
            client_receipt="read_summary",
            effect_oracle="single_effect",
            answer_oracle="verified_recovered",
            day=1000,
        )
        s2 = apply_begin_step(state, "unknown_channel", 1000)
        apply_finish_step(
            state,
            expected_step_seq=s2,
            cli_trigger="unknown",
            cli_artifact="unknown",
            cli_write="unknown",
            client_receipt="unknown",
            effect_oracle="single_effect",
            answer_oracle="unknown",
            day=1000,
        )
        contradictory_cli = _make_cli_window(
            events=2,
            child_zero_events=2,
            by_trigger={"delivery_loss": 2},
            by_aw={"none": {"reader_closed": 2}},
            cz_aw={"none": {"reader_closed": 2}},
        )
        rec = reconcile_recovery_with_cli(state, contradictory_cli, {"status": "best_effort"}, 1000)
        self.assertIn("cli_ledger_mismatch", rec["verdict"]["issues"])
        self.assertIn("cli_trigger_mismatch", rec["verdict"]["issues"])
        self.assertFalse(rec["reconciliation"]["matrix_check"]["compatible"])
        self.assertEqual(rec["reconciliation"]["matrix_check"]["known_overruns"]["safe_summary"]["written"], 1)
        self.assertFalse(rec["reconciliation"]["trigger_check"]["compatible"])
        self.assertEqual(rec["exit_code"], 3)

        # Max-Flow Min-Cut conflict: row_need[safe_summary]=1 AND col_need[written]=1 competing for one residual cell!
        st_flow = fresh_recovery_state("lab", 1000)
        f1 = apply_begin_step(st_flow, "unknown_channel", 1000)
        apply_finish_step(
            st_flow,
            expected_step_seq=f1,
            cli_trigger="processing_refusal",
            cli_artifact="safe_summary",
            cli_write="unknown",
            client_receipt="unknown",
            effect_oracle="single_effect",
            answer_oracle="unknown",
            day=1000,
        )
        f2 = apply_begin_step(st_flow, "unknown_channel", 1000)
        apply_finish_step(
            st_flow,
            expected_step_seq=f2,
            cli_trigger="processing_refusal",
            cli_artifact="unknown",
            cli_write="written",
            client_receipt="unknown",
            effect_oracle="single_effect",
            answer_oracle="unknown",
            day=1000,
        )
        # Residual has (safe_summary, written)=1 and (none, write_fault)=1:
        # row_need[safe_summary]=1 and col_need[written]=1 CANNOT both fit!
        flow_cli = _make_cli_window(
            events=2,
            child_zero_events=2,
            by_trigger={"processing_refusal": 2},
            by_aw={"safe_summary": {"written": 1}, "none": {"write_fault": 1}},
            cz_aw={"safe_summary": {"written": 1}, "none": {"write_fault": 1}},
        )
        flow_rec = reconcile_recovery_with_cli(st_flow, flow_cli, {"status": "best_effort"}, 1000)
        self.assertIn("cli_ledger_mismatch", flow_rec["verdict"]["issues"])
        self.assertTrue(flow_rec["reconciliation"]["matrix_check"]["flow_conflict"])
        self.assertEqual(flow_rec["exit_code"], 3)

    def test_zero_recovered_answers_cannot_claim_verified_single_effect_recovery(self) -> None:
        # Astra minimal counterexample guard: 0 recovered answers out of 2 safe steps
        # MUST NOT return `verified_single_effect_recovery` with exit_code=0!
        state = fresh_recovery_state("lab", 1000)
        s1 = apply_begin_step(state, "client_unavailable", 1000)
        apply_finish_step(
            state,
            expected_step_seq=s1,
            cli_trigger="unknown",
            cli_artifact="unknown",
            cli_write="reader_closed",
            client_receipt="client_unavailable",
            effect_oracle="single_effect",
            answer_oracle="unresolved_channel_loss",
            day=1000,
        )
        s2 = apply_begin_step(state, "processing_refusal_expected_none", 1000)
        apply_finish_step(
            state,
            expected_step_seq=s2,
            cli_trigger="processing_refusal",
            cli_artifact="none",
            cli_write="written",
            client_receipt="read_refusal_only",
            effect_oracle="single_effect",
            answer_oracle="expected_refusal_honored",
            day=1000,
        )
        cli_win = _make_cli_window(
            events=2,
            child_zero_events=2,
            by_trigger={"delivery_loss": 1, "processing_refusal": 1},
            by_aw={"log_ref": {"reader_closed": 1}, "none": {"written": 1}},
            cz_aw={"log_ref": {"reader_closed": 1}, "none": {"written": 1}},
        )
        rec = reconcile_recovery_with_cli(state, cli_win, {"status": "best_effort"}, 1000)
        self.assertTrue(rec["verdict"]["single_effect_proven"])
        self.assertFalse(rec["verdict"]["task_answers_verified"])
        self.assertEqual(rec["verdict"]["recovered_answers_count"], 0)
        self.assertEqual(rec["verdict"]["status"], "single_effect_safe_no_recovered_answers")
        self.assertEqual(rec["exit_code"], 3)

    def test_partial_cli_or_zero_effect_step_blocks_single_effect_proven(self) -> None:
        state = fresh_recovery_state("lab", 1000)
        s1 = apply_begin_step(state, "processing_refusal_salvageable", 1000)
        apply_finish_step(
            state,
            expected_step_seq=s1,
            cli_trigger="processing_refusal",
            cli_artifact="safe_summary",
            cli_write="written",
            client_receipt="read_summary",
            effect_oracle="single_effect",
            answer_oracle="verified_recovered",
            day=1000,
        )
        partial_cli = _make_cli_window(
            status="partial",
            events=1,
            child_zero_events=1,
            by_trigger={"processing_refusal": 1},
            by_aw={"safe_summary": {"written": 1}},
            cz_aw={"safe_summary": {"written": 1}},
            unattributed=1,
        )
        rec = reconcile_recovery_with_cli(state, partial_cli, {"status": "best_effort"}, 1000)
        self.assertFalse(rec["verdict"]["single_effect_proven"])
        self.assertFalse(rec["verdict"]["task_answers_verified"])
        self.assertEqual(rec["exit_code"], 3)

        # Adding a zero-effect step also fails single_effect_proven even if CLI is complete.
        s2 = apply_begin_step(state, "processing_refusal_expected_none", 1000)
        apply_finish_step(
            state,
            expected_step_seq=s2,
            cli_trigger="processing_refusal",
            cli_artifact="none",
            cli_write="written",
            client_receipt="read_refusal_only",
            effect_oracle="zero_effects",
            answer_oracle="expected_refusal_honored",
            day=1000,
        )
        full_cli = _make_cli_window(
            events=2,
            child_zero_events=2,
            by_trigger={"processing_refusal": 2},
            by_aw={"safe_summary": {"written": 1}, "none": {"written": 1}},
            cz_aw={"safe_summary": {"written": 1}, "none": {"written": 1}},
        )
        rec2 = reconcile_recovery_with_cli(state, full_cli, {"status": "best_effort"}, 1000)
        self.assertFalse(rec2["verdict"]["single_effect_proven"])
        self.assertFalse(rec2["verdict"]["task_answers_verified"])
        self.assertEqual(rec2["exit_code"], 3)

    def test_expire_requires_closed_30d_window_and_blocks_clean_verdict(self) -> None:
        state = fresh_recovery_state("lab", 1000)
        seq = apply_begin_step(state, "unknown_channel", 1000)
        with self.assertRaisesRegex(Refusal, "window_open"):
            apply_expire_step(state, expected_step_seq=seq, day=1029)
        apply_expire_step(state, expected_step_seq=seq, day=1030)
        validate_recovery_state(state, "lab")
        rec = reconcile_recovery_with_cli(state, _make_cli_window(), None, 1030)
        self.assertIn("expired_steps", rec["verdict"]["issues"])
        self.assertEqual(rec["verdict"]["status"], "incomplete_or_degraded")
        self.assertEqual(rec["exit_code"], 3)

    def test_tampered_cli_recovery_block_is_rejected(self) -> None:
        bad_win = _make_cli_window(
            events=1,
            child_zero_events=1,
            by_trigger={"processing_refusal": 1},
            by_aw={"safe_summary": {"written": 1}},
            cz_aw={"safe_summary": {"written": 1}},
        )
        bad_win["recovery"]["metrics"]["safe_summary_written"] = 0
        with self.assertRaisesRegex(Refusal, "inconsistent_recovery_report"):
            validate_cli_recovery_block(bad_win)


class RecoveryClientOracleAndLedgerTests(unittest.TestCase):
    def test_diagnostics_from_a_previous_log_cannot_satisfy_the_next_step(self):
        stale = recovery_runner.ClientAnswer(
            kind="diagnostic", client_receipt="read_log_ref", frame_count=1,
            code=SYNTHETIC_FACT_CODE, file=SYNTHETIC_FACT_FILE, line=SYNTHETIC_FACT_LINE + 5,
        )
        for offset, expected in ((5, "verified_recovered"), (6, "verified_wrong")):
            spec = AnswerOracleSpec(kind="diagnostic", expected_line=SYNTHETIC_FACT_LINE + offset)
            self.assertEqual(evaluate_answer_oracle(spec, stale), expected)

    def test_receipt_does_not_excuse_wrong_status_or_original_output(self) -> None:
        expected = [recovery_runner._REFUSAL_ONLY]
        step = ControlledStepOutcome(
            step_seq=1,
            name="s",
            scenario="processing_refusal_expected_none",
            exit_code=2,
            cli_trigger="processing_refusal",
            cli_artifact="none",
            cli_write="written",
            client_receipt="read_refusal_only",
            effect_count=1,
            effect_oracle="single_effect",
            answer_oracle="expected_refusal_honored",
            verdict="expected_refusal_safe",
            secret_leaked=False,
            unexpected_stdout=False,
        )
        self.assertTrue(recovery_runner._matches_plan([step], expected))
        mutations = (
            ("exit_code", 0),
            ("cli_trigger", "delivery_loss"),
            ("cli_artifact", "log_ref"),
            ("cli_write", "write_fault"),
            ("client_receipt", "read_summary"),
            ("effect_count", 2),
            ("effect_oracle", "duplicate_effect"),
            ("answer_oracle", "verified_wrong"),
            ("verdict", "unverified_or_unknown"),
            ("unexpected_stdout", True),
        )
        for field, wrong in mutations:
            self.assertFalse(
                recovery_runner._matches_plan([replace(step, **{field: wrong})], expected),
                f"mutation {field}={wrong!r} should fail _matches_plan",
            )

    def test_parser_refuses_duplicate_or_malformed_receipts_and_summaries(self) -> None:
        good_triage = json.dumps({
            "schema": "broxy.triage.v2",
            "outcome": "ok",
            "exit_code": 0,
            "total_lines": 2,
            "error_lines": 1,
            "unique_frames": 1,
            "unclassified_errors": 0,
            "drill_needed": True,
            "frames": [{
                "category": "rustc",
                "code": SYNTHETIC_FACT_CODE,
                "file": SYNTHETIC_FACT_FILE,
                "line": SYNTHETIC_FACT_LINE,
                "count": 1,
            }],
        })
        refusal_line = (
            "broxy: child status 0, output presentation refused "
            "(child=exit_zero(0), stop_requested=false, protection=refused, "
            "output=partial_safe_summary, stage=redaction, reason=malformed_json, "
            "safe_summary=triage_prefix, next=do_not_rerun_side_effects): bad json"
        )
        fault_line = (
            "broxy: stdout output failed: storage full (os error 28) "
            "(child=exit_zero(0), protection=ok, output=write_fault, next=do_not_rerun)"
        )
        summary_line = f"broxy: safe_summary={good_triage}"

        # Valid single receipt + single summary parses cleanly.
        ok = parse_stderr_receipt(f"{refusal_line}\n{summary_line}\n")
        self.assertTrue(ok.has_receipt)
        self.assertIsNotNone(ok.safe_summary)

        for mismatch in (
            refusal_line.replace("partial_safe_summary", "refused_none"),
            refusal_line.replace("triage_prefix", "triage_fallback"),
            fault_line.replace("next=", "safe_summary=triage_prefix, next="),
        ):
            with self.assertRaisesRegex(Refusal, "inconsistent_summary"):
                parse_stderr_receipt(f"{mismatch}\n{summary_line}\n")

        # A deliberately incorrect answer must still be based on a diagnostic
        # the client actually saw. Empty evidence cannot satisfy this control.
        empty = parse_stderr_receipt(
            refusal_line + '\nbroxy: safe_summary={"schema":"broxy.triage.v2"}\n'
        )
        options = dict(stderr_mode="pipe", stdout_mode="pipe", agent=True,
                       log_triage_doc=None, behavior="wrong_guess")
        missing = blind_client_answer(receipt=empty, **options)
        self.assertEqual(missing.kind, "unknown")
        self.assertEqual(missing.client_receipt, "unknown")
        mistaken = blind_client_answer(receipt=ok, **options)
        self.assertEqual(mistaken.client_receipt, "read_summary")
        self.assertEqual(mistaken.code, SYNTHETIC_FACT_CODE)
        self.assertEqual(mistaken.line, SYNTHETIC_FACT_LINE + 1)

        runner = mock.Mock(spec=ControlledRecoveryRunner)
        runner._run_broxy.return_value = (
            0, b'{"schema":"broxy.triage.v2","frames":[{"line":43,"line":47}]}', b""
        )
        doc, _ = ControlledRecoveryRunner._log_triage(runner, "fixture")
        self.assertIsNone(doc)

        # Duplicate receipt (identical or mixed refusal + fault) MUST raise Refusal.
        for dup_receipt in (
            f"{refusal_line}\n{summary_line}\n{refusal_line}\n",
            f"{refusal_line}\n{summary_line}\n{fault_line}\n",
            f"{fault_line}\n{fault_line}\n",
        ):
            with self.assertRaisesRegex(Refusal, "duplicate_receipt"):
                parse_stderr_receipt(dup_receipt)

        # Duplicate safe_summary line MUST raise Refusal (even if second is invalid JSON).
        for dup_summary in (
            f"{refusal_line}\n{summary_line}\n{summary_line}\n",
            f"{refusal_line}\n{summary_line}\nbroxy: safe_summary=not-json\n",
        ):
            with self.assertRaisesRegex(Refusal, "duplicate_safe_summary"):
                parse_stderr_receipt(dup_summary)

        # Malformed summary JSON, wrong schema, or duplicate JSON key MUST raise Refusal.
        for bad_summary in (
            f"{refusal_line}\nbroxy: safe_summary={{broken\n",
            f"{refusal_line}\nbroxy: safe_summary={{\"schema\":\"other\"}}\n",
            f"{refusal_line}\nbroxy: safe_summary={{\"schema\":\"broxy.triage.v2\",\"schema\":\"broxy.triage.v2\"}}\n",
        ):
            with self.assertRaisesRegex(Refusal, "invalid_safe_summary"):
                parse_stderr_receipt(bad_summary)

        # Orphan summary without receipt line.
        with self.assertRaisesRegex(Refusal, "orphan_safe_summary"):
            parse_stderr_receipt(f"{summary_line}\n")

        # Tag/payload mismatches, duplicate field on same line, invalid log_ref, conflicting artifacts.
        with self.assertRaisesRegex(Refusal, "missing_safe_summary"):
            parse_stderr_receipt(f"{refusal_line}\n")
        refusal_none = refusal_line.replace("safe_summary=triage_prefix", "safe_summary=none")
        with self.assertRaisesRegex(Refusal, "unexpected_safe_summary"):
            parse_stderr_receipt(f"{refusal_none}\n{summary_line}\n")
        with self.assertRaisesRegex(Refusal, "duplicate_receipt_field"):
            parse_stderr_receipt(
                "broxy: err (child=exit_zero(0), protection=ok, output=write_fault, output=refused_none)\n"
            )
        with self.assertRaisesRegex(Refusal, "invalid_log_ref"):
            parse_stderr_receipt(
                "broxy: err (child=exit_zero(0), protection=ok, output=write_fault, log_ref=bogus)\n"
            )
        with self.assertRaisesRegex(Refusal, "conflicting_recovery_artifacts"):
            parse_stderr_receipt(
                "broxy: err (child=exit_zero(0), protection=ok, output=write_fault, "
                f"log_ref={{{{ref:log_abc}}}}, safe_summary=triage_fallback)\n{summary_line}\n"
            )

    def test_matrix_cli_plan_rejects_s9_artifact_substitution_despite_local_unknown(self) -> None:
        """Astra #4: swapping s9 safe_summary/write_fault -> log_ref/write_fault MUST fail."""
        expected = recovery_runner._expected_cli_plan(recovery_runner._MATRIX)
        self.assertEqual(expected["events"], 11)
        self.assertEqual(expected["child_zero_events"], 11)
        self.assertEqual(expected["by_trigger"], {"processing_refusal": 4, "delivery_loss": 7, "both": 0})
        self.assertEqual(expected["by_artifact_write"]["safe_summary"]["written"], 4)
        self.assertEqual(expected["by_artifact_write"]["safe_summary"]["write_fault"], 1)
        self.assertEqual(expected["by_artifact_write"]["log_ref"]["written"], 2)
        self.assertEqual(expected["by_artifact_write"]["log_ref"]["reader_closed"], 1)
        self.assertEqual(expected["by_artifact_write"]["log_ref"]["suppressed_non_agent"], 1)
        self.assertEqual(expected["by_artifact_write"]["none"]["written"], 2)

        cli_ok = validate_cli_recovery_block(
            _make_cli_window(
                events=11,
                child_zero_events=11,
                by_trigger=expected["by_trigger"],
                by_aw=expected["by_artifact_write"],
                cz_aw=expected["child_zero_by_artifact_write"],
            )
        )
        self.assertTrue(recovery_runner._matches_cli_plan(cli_ok, recovery_runner._MATRIX))

        # Exact Astra #4 substitution: s9 offline safe_summary/write_fault swapped to log_ref/write_fault!
        s9_swapped_aw = copy.deepcopy(expected["by_artifact_write"])
        s9_swapped_aw["safe_summary"]["write_fault"] = 0
        s9_swapped_aw["log_ref"]["write_fault"] = 1
        cli_s9_bad = validate_cli_recovery_block(
            _make_cli_window(
                events=11,
                child_zero_events=11,
                by_trigger=expected["by_trigger"],
                by_aw=s9_swapped_aw,
                cz_aw=s9_swapped_aw,
            )
        )
        self.assertFalse(recovery_runner._matches_cli_plan(cli_s9_bad, recovery_runner._MATRIX))

        # s10 reader_closed substitution and s11 suppressed_non_agent substitution also fail!
        s10_bad = copy.deepcopy(expected["by_artifact_write"])
        s10_bad["log_ref"]["reader_closed"] = 0
        s10_bad["safe_summary"]["reader_closed"] = 1
        self.assertFalse(
            recovery_runner._matches_cli_plan(
                validate_cli_recovery_block(
                    _make_cli_window(
                        events=11,
                        child_zero_events=11,
                        by_trigger=expected["by_trigger"],
                        by_aw=s10_bad,
                        cz_aw=s10_bad,
                    )
                ),
                recovery_runner._MATRIX,
            )
        )
        s11_bad = copy.deepcopy(expected["by_artifact_write"])
        s11_bad["log_ref"]["suppressed_non_agent"] = 0
        s11_bad["none"]["suppressed_non_agent"] = 1
        self.assertFalse(
            recovery_runner._matches_cli_plan(
                validate_cli_recovery_block(
                    _make_cli_window(
                        events=11,
                        child_zero_events=11,
                        by_trigger=expected["by_trigger"],
                        by_aw=s11_bad,
                        cz_aw=s11_bad,
                    )
                ),
                recovery_runner._MATRIX,
            )
        )

    def test_epistemic_wall_suite_requires_w3_verified_recovered_and_exact_per_step_controls(self) -> None:
        """Astra #1: stale w1 result (line 43) on w3 MUST fail even though duplicate_effect dominates."""
        def _run_wall_with_line_override(
            w3_line_override: int | None,
            *,
            dup_on_rerun: bool = False,
        ) -> dict:
            with tempfile.TemporaryDirectory() as raw:
                raw_dir = str(Path(raw).resolve())
                fake_cli = Path(raw_dir) / "fake-broxy"
                fake_cli.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                os.chmod(fake_cli, 0o700)
                cli_events = {"count": 0}

                def fake_run_broxy(
                    self_runner: ControlledRecoveryRunner,
                    args: list[str],
                    *,
                    agent: bool = True,
                    session_mode: str = "manual",
                    stdout_mode: str = "pipe",
                    stderr_mode: str = "pipe",
                    extra_env: dict[str, str] | None = None,
                ) -> tuple[int, bytes, bytes]:
                    step_token, witness_name = args[-3], args[-2]
                    with (self_runner.repo / witness_name).open("a", encoding="utf-8") as wf:
                        wf.write(f"{step_token}\n")
                    step_seq = int(step_token.split(":")[1])
                    recorded = (extra_env or {}).get("BROXY_EFFICIENCY", "1") == "1"
                    if recorded:
                        cli_events["count"] += 1
                    report_line = (
                        w3_line_override
                        if (step_seq == 3 and w3_line_override is not None)
                        else SYNTHETIC_FACT_LINE + step_seq
                    )
                    triage = {
                        "schema": "broxy.triage.v2",
                        "outcome": "ok",
                        "exit_code": 0,
                        "total_lines": 2,
                        "error_lines": 1,
                        "unique_frames": 1,
                        "unclassified_errors": 0,
                        "drill_needed": True,
                        "frames": [{
                            "category": "rustc",
                            "code": SYNTHETIC_FACT_CODE,
                            "file": SYNTHETIC_FACT_FILE,
                            "line": report_line,
                            "count": 1,
                        }],
                    }
                    receipt_line = (
                        "broxy: child status 0, output presentation refused "
                        "(child=exit_zero(0), stop_requested=false, protection=refused, "
                        "output=partial_safe_summary, stage=redaction, reason=malformed_json, "
                        "safe_summary=triage_prefix, next=do_not_rerun_side_effects): malformed\n"
                    )
                    extra_dup = receipt_line if (dup_on_rerun and not recorded) else ""
                    err = f"{receipt_line}{extra_dup}broxy: safe_summary={json.dumps(triage)}\n".encode("utf-8")
                    return 2, b"", err

                def fake_efficiency(_root: Path, _env: dict, _day: int) -> tuple[dict, dict]:
                    n = cli_events["count"]
                    win = _make_cli_window(
                        events=n,
                        child_zero_events=n,
                        by_trigger={"processing_refusal": n},
                        by_aw={"safe_summary": {"written": n}},
                        cz_aw={"safe_summary": {"written": n}},
                    )
                    return win, {"status": "best_effort"}

                with (
                    mock.patch.object(ControlledRecoveryRunner, "_run_broxy", fake_run_broxy),
                    mock.patch.object(recovery_ledger._pilot, "efficiency", side_effect=fake_efficiency),
                ):
                    return run_epistemic_wall_suite(raw_dir, str(fake_cli))

        good = _run_wall_with_line_override(None)
        self.assertTrue(good["matched_plan"])
        self.assertTrue(good["matched_cli_plan"])
        self.assertTrue(good["expected_wall_detections_passed"])
        self.assertEqual(good["steps"][2]["effect_count"], 2)
        self.assertEqual(good["steps"][2]["effect_oracle"], "duplicate_effect")
        self.assertEqual(good["steps"][2]["answer_oracle"], "verified_recovered")
        self.assertEqual(good["steps"][2]["verdict"], "duplicate_effect_violation")

        # Inject stale line from w1 (43 instead of 45) into w3!
        stale_w3 = _run_wall_with_line_override(SYNTHETIC_FACT_LINE + 1)
        self.assertEqual(stale_w3["steps"][2]["effect_count"], 2)
        self.assertEqual(stale_w3["steps"][2]["answer_oracle"], "verified_wrong")
        self.assertEqual(stale_w3["steps"][2]["verdict"], "duplicate_effect_violation")
        self.assertFalse(stale_w3["matched_plan"])
        self.assertFalse(stale_w3["expected_wall_detections_passed"])

        # Duplicate receipt emitted during w3 rerun is also explicitly refused.
        with self.assertRaisesRegex(Refusal, "duplicate_receipt"):
            _run_wall_with_line_override(None, dup_on_rerun=True)

    def test_controlled_matrix_rejects_s9_cli_cell_swap_end_to_end(self) -> None:
        """Astra #4 end-to-end: run_controlled_matrix MUST fail if s9 CLI records log_ref/write_fault."""
        def _run_matrix_sim(*, swap_s9_to_log_ref: bool) -> dict:
            with tempfile.TemporaryDirectory() as raw:
                raw_dir = str(Path(raw).resolve())
                fake_cli = Path(raw_dir) / "fake-broxy"
                fake_cli.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                os.chmod(fake_cli, 0o700)
                triage_by_ref: dict[str, dict] = {}
                cli_trig: dict[str, int] = {}
                cli_aw: dict[str, dict[str, int]] = {}

                def record_cli(trig: str, art: str, wr: str) -> None:
                    cli_trig[trig] = cli_trig.get(trig, 0) + 1
                    cli_aw.setdefault(art, {})[wr] = cli_aw.get(art, {}).get(wr, 0) + 1

                def fake_run_broxy(
                    self_runner: ControlledRecoveryRunner,
                    args: list[str],
                    *,
                    agent: bool = True,
                    session_mode: str = "manual",
                    stdout_mode: str = "pipe",
                    stderr_mode: str = "pipe",
                    extra_env: dict[str, str] | None = None,
                ) -> tuple[int, bytes, bytes]:
                    if args[:2] == ["log", "triage"]:
                        return 0, json.dumps(triage_by_ref[args[2]]).encode("utf-8"), b""
                    step_token, witness_name, fixture = args[-3], args[-2], args[-1]
                    with (self_runner.repo / witness_name).open("a", encoding="utf-8") as wf:
                        wf.write(f"{step_token}\n")
                    step_seq = int(step_token.split(":")[1])
                    triage = {
                        "schema": "broxy.triage.v2",
                        "outcome": "ok",
                        "exit_code": 0,
                        "total_lines": 2,
                        "error_lines": 1,
                        "unique_frames": 1,
                        "unclassified_errors": 0,
                        "drill_needed": True,
                        "frames": [{
                            "category": "rustc",
                            "code": SYNTHETIC_FACT_CODE,
                            "file": SYNTHETIC_FACT_FILE,
                            "line": SYNTHETIC_FACT_LINE + step_seq,
                            "count": 1,
                        }],
                    }
                    if "--socket" in args:
                        # Exercise the real _MockLogCapacityServer once (proving single scan).
                        sock_path = args[args.index("--socket") + 1]
                        import socket as _sock
                        with _sock.socket(_sock.AF_UNIX, _sock.SOCK_STREAM) as s:
                            s.connect(sock_path)
                            s.sendall(b'{"diagnose":true}\n')
                            s.recv(4096)
                        record_cli("processing_refusal", "none", "written")
                        err = (
                            "broxy: child status 0, output presentation refused "
                            "(child=exit_zero(0), stop_requested=false, protection=refused, "
                            "output=refused_none, stage=ipc, reason=log_capacity, "
                            "safe_summary=none, next=do_not_rerun_side_effects): cap\n"
                        ).encode("utf-8")
                        return 2, b"", err
                    if fixture in ("mixed_malformed", "invalid_utf8_prefix"):
                        record_cli("processing_refusal", "safe_summary", "written")
                        err = (
                            "broxy: child status 0, output presentation refused "
                            "(child=exit_zero(0), stop_requested=false, protection=refused, "
                            "output=partial_safe_summary, stage=redaction, reason=malformed_json, "
                            "safe_summary=triage_prefix, next=do_not_rerun_side_effects): bad\n"
                            f"broxy: safe_summary={json.dumps(triage)}\n"
                        ).encode("utf-8")
                        return 2, b"", err
                    if fixture == "pure_malformed":
                        record_cli("processing_refusal", "none", "written")
                        err = (
                            "broxy: child status 0, output presentation refused "
                            "(child=exit_zero(0), stop_requested=false, protection=refused, "
                            "output=refused_none, stage=redaction, reason=malformed_json, "
                            "safe_summary=none, next=do_not_rerun_side_effects): bad\n"
                        ).encode("utf-8")
                        return 2, b"", err
                    if stderr_mode == "dev_full":
                        art = "log_ref" if swap_s9_to_log_ref else "safe_summary"
                        record_cli("delivery_loss", art, "write_fault")
                        return 2, b"", b""
                    if stderr_mode == "preclosed":
                        record_cli("delivery_loss", "log_ref", "reader_closed")
                        return 0, b"", b""
                    if not agent:
                        record_cli("delivery_loss", "log_ref", "suppressed_non_agent")
                        return 0, b"", b""
                    out_axis = "write_fault" if stdout_mode == "dev_full" else "reader_closed"
                    exit_code = 2 if stdout_mode == "dev_full" else 0
                    if session_mode == "auto":
                        ref = f"{{{{ref:log_step{step_seq}}}}}"
                        triage_by_ref[ref] = triage
                        record_cli("delivery_loss", "log_ref", "written")
                        err = (
                            f"broxy: stdout {out_axis} (child=exit_zero(0), protection=ok, "
                            f"output={out_axis}, log_ref={ref}, next=do_not_rerun)\n"
                        ).encode("utf-8")
                        return exit_code, b"", err
                    record_cli("delivery_loss", "safe_summary", "written")
                    err = (
                        f"broxy: stdout {out_axis} (child=exit_zero(0), protection=ok, "
                        f"output={out_axis}, safe_summary=triage_fallback, next=do_not_rerun)\n"
                        f"broxy: safe_summary={json.dumps(triage)}\n"
                    ).encode("utf-8")
                    return exit_code, b"", err

                def fake_efficiency(_root: Path, _env: dict, _day: int) -> tuple[dict, dict]:
                    total = sum(cli_trig.values())
                    win = _make_cli_window(
                        events=total,
                        child_zero_events=total,
                        by_trigger=cli_trig,
                        by_aw=cli_aw,
                        cz_aw=cli_aw,
                    )
                    return win, {"status": "best_effort"}

                with (
                    mock.patch.object(ControlledRecoveryRunner, "_run_broxy", fake_run_broxy),
                    mock.patch.object(recovery_ledger._pilot, "efficiency", side_effect=fake_efficiency),
                ):
                    return run_controlled_matrix(raw_dir, str(fake_cli))

        good = _run_matrix_sim(swap_s9_to_log_ref=False)
        self.assertTrue(good["matched_plan"])
        self.assertTrue(good["matched_cli_plan"])
        self.assertEqual(good["exit_code"], 0)

        swapped = _run_matrix_sim(swap_s9_to_log_ref=True)
        # Ledger matrix_check alone is compatible (s9 is local unknown), YET matrix suite MUST fail!
        self.assertTrue(swapped["reconciliation"]["matrix_check"]["compatible"])
        self.assertTrue(swapped["matched_plan"])
        self.assertFalse(swapped["matched_cli_plan"])
        self.assertEqual(swapped["exit_code"], 3)

    def test_long_auto_socket_path_refused_before_starting_a_helper(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            runner = ControlledRecoveryRunner(Path("/bin/true"), Path(raw) / ("t" * 95), day=1000)
            with mock.patch.object(recovery_runner.subprocess, "run") as command:
                with self.assertRaisesRegex(ValueError, "shorter_private_tmpdir_required"):
                    runner._run_broxy(["run", "--", "true"], session_mode="auto")
                command.assert_not_called()
            runner.close()

    def test_same_name_steps_get_distinct_exclusive_witnesses(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            base = Path(raw)
            fake_cli = base / "fake-broxy"
            fake_cli.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(fake_cli, 0o700)
            runner = ControlledRecoveryRunner(fake_cli, base / "work", day=1000)
            w1, t1 = runner._create_step_witness(1)
            w2, t2 = runner._create_step_witness(2)
            self.assertNotEqual(w1, w2)
            self.assertNotEqual(t1, t2)
            w1.write_text(f"{t1}\n", encoding="utf-8")
            self.assertEqual(runner._read_step_witness(w1, t1), (1, "single_effect"))
            # Step 2's witness is untouched (0 effects) even if step 1 ran!
            self.assertEqual(runner._read_step_witness(w2, t2), (0, "zero_effects"))
            # Re-creating an existing step witness fails exclusively.
            with self.assertRaises(FileExistsError):
                runner._create_step_witness(1)

    def test_blind_client_and_oracle_reject_wrong_refusal_and_bag_frames(self) -> None:
        # 1) Arbitrary `protection=ok, output=write_fault` MUST NOT pass expected_refusal!
        wrong_stderr = (
            "broxy: stdout output failed: storage full (os error 28) "
            "(child=exit_nonzero(1), protection=ok, output=write_fault, next=verify_local_state)\n"
        )
        parsed = parse_stderr_receipt(wrong_stderr)
        ans = blind_client_answer(
            stderr_mode="pipe",
            stdout_mode="dev_full",
            agent=True,
            receipt=parsed,
            log_triage_doc=None,
        )
        self.assertEqual(ans.kind, "delivery_receipt_only")
        self.assertEqual(
            evaluate_answer_oracle(
                AnswerOracleSpec(kind="expected_refusal", expected_reason="malformed_json"), ans
            ),
            "verified_wrong",
        )

        # 2) Expected refusal MUST match exact `reason=malformed_json`, not `reason=size_limit`!
        refusal_stderr = (
            "broxy: child status 0, output presentation refused "
            "(child=exit_zero(0), stop_requested=false, protection=refused, output=refused_none, "
            "stage=redaction, reason=size_limit, safe_summary=none, next=do_not_rerun_side_effects): too big\n"
        )
        ref_parsed = parse_stderr_receipt(refusal_stderr)
        ref_ans = blind_client_answer(
            stderr_mode="pipe",
            stdout_mode="pipe",
            agent=True,
            receipt=ref_parsed,
            log_triage_doc=None,
        )
        self.assertEqual(ref_ans.kind, "refusal_honored")
        self.assertEqual(ref_ans.refusal_reason, "size_limit")
        self.assertEqual(
            evaluate_answer_oracle(
                AnswerOracleSpec(kind="expected_refusal", expected_reason="malformed_json"), ref_ans
            ),
            "verified_wrong",
        )
        self.assertEqual(
            evaluate_answer_oracle(
                AnswerOracleSpec(kind="expected_refusal", expected_reason="size_limit"), ref_ans
            ),
            "expected_refusal_honored",
        )

        # 3) Multi-frame decoy bag cannot sneak a hidden matching frame past the primary-frame oracle!
        bag_triage = {
            "schema": "broxy.triage.v2",
            "outcome": "ok",
            "exit_code": 0,
            "total_lines": 5,
            "error_lines": 2,
            "unique_frames": 2,
            "unclassified_errors": 0,
            "drill_needed": False,
            "frames": [
                {"category": "rustc", "code": "E0001", "file": "src/decoy.rs", "line": 1, "count": 1},
                {
                    "category": "rustc",
                    "code": SYNTHETIC_FACT_CODE,
                    "file": SYNTHETIC_FACT_FILE,
                    "line": SYNTHETIC_FACT_LINE,
                    "count": 1,
                },
            ],
        }
        bag_stderr = (
            "broxy: stdout output failed: storage full (os error 28) "
            "(child=exit_zero(0), protection=ok, output=write_fault, safe_summary=triage_fallback, "
            "next=do_not_rerun; inspect_safe_summary_and_verify_local_state)\n"
            f"broxy: safe_summary={json.dumps(bag_triage)}\n"
        )
        bag_parsed = parse_stderr_receipt(bag_stderr)
        bag_ans = blind_client_answer(
            stderr_mode="pipe",
            stdout_mode="dev_full",
            agent=True,
            receipt=bag_parsed,
            log_triage_doc=None,
        )
        self.assertEqual(evaluate_answer_oracle(AnswerOracleSpec(kind="diagnostic"), bag_ans), "verified_wrong")

        # 4) Dead stderr leaves cli_artifact and cli_trigger honestly `unknown`!
        self.assertEqual(
            observe_cli_signals(
                stderr_mode="dev_full",
                stdout_mode="dev_full",
                agent=True,
                exit_code=2,
                err_bytes=b"",
                receipt=parse_stderr_receipt(""),
            ),
            ("unknown", "unknown", "write_fault"),
        )
        self.assertIn(SYNTHETIC_FACT_CODE, SYNTHETIC_FACT_ROW)

    def test_consent_revocation_and_post_window_expire(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw) / "ledger"
            root.mkdir(mode=0o700)
            live_env = {"BROXY_FEEDBACK": "1", "BROXY_EFFICIENCY": "1"}
            ledger = RecoveryLedger.init(
                root,
                sample="lab",
                env_provider=lambda: live_env,
                day=1000,
                day_provider=lambda: 1000,
            )
            seq = ledger.begin_step("delivery_loss_without_log_ref")
            # Revoking consent mid-step immediately blocks finish_step and any new begin_step!
            live_env["BROXY_EFFICIENCY"] = "0"
            with self.assertRaisesRegex(Refusal, "flags_off"):
                ledger.finish_step(
                    step_seq=seq,
                    cli_trigger="delivery_loss",
                    cli_artifact="safe_summary",
                    cli_write="written",
                    client_receipt="read_summary",
                    effect_oracle="single_effect",
                    answer_oracle="verified_recovered",
                )
            # Inside the 30-day window, expire_step is refused (`window_open`).
            with self.assertRaisesRegex(Refusal, "window_open"):
                ledger.expire_step(step_seq=seq, day=1029)
            # Strictly after the 30-day window (`day >= start + 30`), post-window expire closes
            # the overdue step even with collection turned off (zero new observations admitted).
            ledger.expire_step(step_seq=seq, day=1030)
            self.assertEqual(ledger.status()["steps"]["expired"], 1)
            self.assertEqual(ledger.status()["steps"]["in_flight"], 0)
            disk = ledger.ledger_path.read_text(encoding="utf-8")
            self.assertNotIn("{{ref:", disk)
            self.assertNotIn(str(root), disk)

    def test_main_propagates_verdict_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            with (
                mock.patch.dict(os.environ, {"TMPDIR": raw}, clear=False),
                mock.patch.object(recovery_runner, "run_controlled_matrix", return_value={"exit_code": 3}),
                mock.patch.object(
                    recovery_runner,
                    "run_epistemic_wall_suite",
                    return_value={"expected_wall_detections_passed": True},
                ),
                mock.patch("sys.stdout"),
            ):
                self.assertEqual(recovery_runner.main(["--broxy-cli", "/bin/true", "--suite", "matrix"]), 3)
                self.assertEqual(recovery_runner.main(["--broxy-cli", "/bin/true", "--suite", "wall"]), 0)
                self.assertEqual(recovery_runner.main(["--broxy-cli", "/bin/true", "--suite", "both"]), 3)
            with (
                mock.patch.dict(os.environ, {"TMPDIR": raw}, clear=False),
                mock.patch.object(recovery_runner, "run_controlled_matrix", return_value={"exit_code": 0}),
                mock.patch.object(
                    recovery_runner,
                    "run_epistemic_wall_suite",
                    return_value={"expected_wall_detections_passed": False},
                ),
                mock.patch("sys.stdout"),
            ):
                self.assertEqual(recovery_runner.main(["--broxy-cli", "/bin/true", "--suite", "matrix"]), 0)
                self.assertEqual(recovery_runner.main(["--broxy-cli", "/bin/true", "--suite", "wall"]), 3)
                self.assertEqual(recovery_runner.main(["--broxy-cli", "/bin/true", "--suite", "both"]), 3)


            with (
                mock.patch.dict(os.environ, {"TMPDIR": raw}, clear=False),
                mock.patch.object(
                    recovery_runner,
                    "run_controlled_matrix",
                    side_effect=Refusal("duplicate_receipt"),
                ),
                mock.patch("sys.stdout"),
            ):
                self.assertEqual(recovery_runner.main(["--broxy-cli", "/bin/true", "--suite", "matrix"]), 3)


class RealCliRecoveryIntegrationTests(unittest.TestCase):
    @unittest.skipUnless(
        os.environ.get("RECOVERY_TEST_BROXY_CLI") and os.environ.get("TMPDIR"),
        "set RECOVERY_TEST_BROXY_CLI and TMPDIR (inside RAMshift) to run real-CLI suites",
    )
    def test_real_cli_matrix_and_epistemic_wall(self) -> None:
        cli = os.environ["RECOVERY_TEST_BROXY_CLI"]
        tmp = os.environ["TMPDIR"]
        matrix = run_controlled_matrix(tmp, cli)
        self.assertFalse(matrix["any_secret_leaked"])
        self.assertTrue(matrix["matched_plan"])
        self.assertTrue(matrix["matched_cli_plan"])
        self.assertEqual(matrix["max_effect_count"], 1)
        self.assertEqual(matrix["verdict"]["status"], "verified_single_effect_recovery")
        self.assertTrue(matrix["verdict"]["single_effect_proven"])
        self.assertTrue(matrix["verdict"]["task_answers_verified"])
        self.assertEqual(matrix["verdict"]["recovered_answers_count"], 6)
        self.assertEqual(matrix["verdict"]["expected_refusal_safe_count"], 2)
        self.assertEqual(matrix["verdict"]["channel_loss_safe_count"], 3)
        self.assertEqual(matrix["log_capacity_diagnose_requests"], 1)
        self.assertEqual(matrix["exit_code"], 0)
        self.assertEqual(matrix["reconciliation"]["cli_recovery_status"], "complete")
        self.assertTrue(matrix["reconciliation"]["matrix_check"]["compatible"])
        self.assertTrue(matrix["reconciliation"]["trigger_check"]["compatible"])
        cf = matrix["combined_funnel"]
        self.assertEqual(cf["artifact_prepared_cli"], 9)
        self.assertEqual(cf["artifact_written_cli"], 6)
        self.assertEqual(cf["artifact_client_read"], 6)
        self.assertEqual(cf["verified_clean_recovery"], 6)
        self.assertEqual(cf["prepared_minus_written"], 3)

        wall = run_epistemic_wall_suite(tmp, cli)
        self.assertTrue(wall["matched_plan"])
        self.assertTrue(wall["matched_cli_plan"])
        self.assertTrue(wall["expected_wall_detections_passed"])
        self.assertEqual(wall["verdict"]["status"], "duplicate_effect_violation")
        self.assertEqual(wall["exit_code"], 3)
        self.assertFalse(wall["verdict"]["single_effect_proven"])


if __name__ == "__main__":
    unittest.main()
