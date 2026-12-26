"""Unit, invariant, adversarial, Astra counterexample, and optional real-CLI tests."""

from __future__ import annotations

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

import recovery_runner  # noqa: E402
from recovery_ledger import RecoveryLedger  # noqa: E402
from recovery_runner import (  # noqa: E402
    AnswerOracleSpec,
    ControlledRecoveryRunner,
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

    def test_receipt_does_not_excuse_wrong_status_or_original_output(self):
        expected = [recovery_runner._REFUSAL_ONLY]
        step = mock.Mock(exit_code=2, cli_trigger="processing_refusal", cli_artifact="none",
                         cli_write="written", unexpected_stdout=False)
        self.assertTrue(recovery_runner._matches_plan([step], expected))
        for field, wrong in (("exit_code", 0), ("cli_artifact", "log_ref"), ("unexpected_stdout", True)):
            with mock.patch.object(step, field, wrong):
                self.assertFalse(recovery_runner._matches_plan([step], expected))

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
        self.assertTrue(wall["expected_wall_detections_passed"])
        self.assertEqual(wall["verdict"]["status"], "duplicate_effect_violation")
        self.assertEqual(wall["exit_code"], 3)
        self.assertFalse(wall["verdict"]["single_effect_proven"])


if __name__ == "__main__":
    unittest.main()
