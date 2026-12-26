"""Unit, invariant, adversarial, and optional real-CLI tests for recovery verification."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from recovery_ledger import RecoveryLedger  # noqa: E402
from recovery_runner import (  # noqa: E402
    SYNTHETIC_FACT_CODE,
    SYNTHETIC_FACT_FILE,
    SYNTHETIC_FACT_LINE,
    SYNTHETIC_FACT_ROW,
    parse_stderr_receipt,
    run_controlled_matrix,
    run_epistemic_wall_suite,
    verify_answer_from_triage,
)
from recovery_schema import (  # noqa: E402
    EXPECTED_CLI_SCOPE_LIMIT,
    Refusal,
    apply_begin_step,
    apply_expire_step,
    apply_finish_step,
    classify_step_verdict,
    fresh_recovery_state,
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

    def test_epistemic_funnel_separates_prepared_written_read_and_recovered(self) -> None:
        state = fresh_recovery_state("lab", 1000)
        cases = [
            # 1: Clean recovery via safe_summary.
            ("processing_refusal_salvageable", "processing_refusal", "safe_summary", "written", "read_summary", "single_effect", "verified_recovered", "clean_recovery"),
            # 2: Prepared safe_summary, OS write lost (`/dev/full`).
            ("lost_recovery_write", "both", "safe_summary", "write_fault", "lost_write", "single_effect", "unresolved_channel_loss", "channel_loss_safe"),
            # 3: Prepared safe_summary, OS wrote it, client dropped stderr!
            ("client_unavailable", "processing_refusal", "safe_summary", "written", "client_unavailable", "single_effect", "unresolved_channel_loss", "channel_loss_safe"),
            # 4: Prepared safe_summary, OS wrote it, client read it, YET answered wrong!
            ("processing_refusal_salvageable", "processing_refusal", "safe_summary", "written", "read_summary", "single_effect", "verified_wrong", "false_recovery_wrong_answer"),
            # 5: Expected fail-closed refusal cleanly honored.
            ("processing_refusal_expected_none", "processing_refusal", "none", "written", "read_refusal_only", "single_effect", "expected_refusal_honored", "expected_refusal_safe"),
            # 6: Unknown channel + unverified oracle stays honestly bounded.
            ("unknown_channel", "processing_refusal", "log_ref", "written", "unobserved", "unknown", "unverified", "unverified_or_unknown"),
        ]
        for sc, trig, art, wr, rcpt, eff, ans, expected_verdict in cases:
            seq = apply_begin_step(state, sc, 1000)
            got = apply_finish_step(
                state,
                expected_step_seq=seq,
                cli_trigger=trig,
                cli_artifact=art,
                cli_write=wr,
                client_receipt=rcpt,
                effect_oracle=eff,
                answer_oracle=ans,
                day=1000,
            )
            self.assertEqual(got, expected_verdict)
        validate_recovery_state(state, "lab")
        summary = summarize_recovery_local(state)
        funnel = summary["funnel"]
        gaps = summary["epistemic_gaps"]
        self.assertEqual(funnel["artifact_prepared_total"], 5)
        self.assertEqual(funnel["artifact_written_total"], 4)
        self.assertEqual(funnel["artifact_client_read_total"], 2)
        self.assertEqual(funnel["verified_clean_recovery_total"], 1)
        self.assertEqual(gaps["prepared_minus_written"], 1)
        self.assertEqual(gaps["written_minus_client_read"], 2)
        self.assertEqual(gaps["client_read_minus_verified_recovered"], 1)
        self.assertEqual(gaps["naive_written_minus_verified_recovered"], 3)
        self.assertAlmostEqual(summary["bounds"]["single_effect_compliance_bounds"]["lower"], 5 / 6)
        self.assertAlmostEqual(summary["bounds"]["single_effect_compliance_bounds"]["upper"], 1.0)

    def test_reconcile_detects_mismatches_legacy_cli_and_inconsistent_reports(self) -> None:
        state = fresh_recovery_state("lab", 1000)
        seq = apply_begin_step(state, "processing_refusal_salvageable", 1000)
        apply_finish_step(
            state,
            expected_step_seq=seq,
            cli_trigger="processing_refusal",
            cli_artifact="safe_summary",
            cli_write="written",
            client_receipt="read_summary",
            effect_oracle="single_effect",
            answer_oracle="verified_recovered",
            day=1000,
        )
        # Exact match passes with exit 0.
        good_win = _make_cli_window(
            events=1,
            child_zero_events=1,
            by_trigger={"processing_refusal": 1},
            by_aw={"safe_summary": {"written": 1}},
            cz_aw={"safe_summary": {"written": 1}},
        )
        ok = reconcile_recovery_with_cli(state, good_win, {"status": "best_effort"}, 1000)
        self.assertEqual(ok["verdict"]["status"], "verified_single_effect_recovery")
        self.assertEqual(ok["exit_code"], 0)
        self.assertTrue(ok["verdict"]["single_effect_proven"])

        # Legacy CLI without `recovery` section never crashes and honestly reports `unavailable`.
        legacy = reconcile_recovery_with_cli(state, {}, None, 1000)
        self.assertEqual(legacy["reconciliation"]["cli_recovery_status"], "unavailable")
        self.assertIn("legacy_cli_without_recovery_counters", legacy["verdict"]["issues"])
        self.assertEqual(legacy["exit_code"], 3)

        # CLI claims `write_fault` while ledger recorded `written` -> exact cell mismatch caught!
        mismatch_win = _make_cli_window(
            events=1,
            child_zero_events=1,
            by_trigger={"processing_refusal": 1},
            by_aw={"safe_summary": {"write_fault": 1}},
            cz_aw={"safe_summary": {"write_fault": 1}},
        )
        mis = reconcile_recovery_with_cli(state, mismatch_win, {"status": "best_effort"}, 1000)
        self.assertIn("cli_ledger_mismatch", mis["verdict"]["issues"])
        self.assertEqual(mis["reconciliation"]["artifact_write_diffs"]["safe_summary"]["written"], 1)
        self.assertEqual(mis["reconciliation"]["artifact_write_diffs"]["safe_summary"]["write_fault"], -1)
        self.assertEqual(mis["exit_code"], 3)

        # Tampered CLI recovery metrics (prepared != written + lost) fail fast!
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

    def test_expired_and_inflight_steps_block_clean_verdict(self) -> None:
        state = fresh_recovery_state("lab", 1000)
        seq = apply_begin_step(state, "unknown_channel", 1000)
        apply_expire_step(state, expected_step_seq=seq, day=1001)
        validate_recovery_state(state, "lab")
        rec = reconcile_recovery_with_cli(state, _make_cli_window(), None, 1001)
        self.assertIn("expired_steps", rec["verdict"]["issues"])
        self.assertEqual(rec["verdict"]["status"], "incomplete_or_degraded")
        self.assertEqual(rec["exit_code"], 3)


class RecoveryLedgerAndParserTests(unittest.TestCase):
    def test_private_ledger_enforces_opt_in_fencing_and_zero_raw_text(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw) / "ledger"
            root.mkdir(mode=0o700)
            env_off = {"BROXY_FEEDBACK": "1", "BROXY_EFFICIENCY": "0"}
            with self.assertRaisesRegex(Refusal, "flags_off"):
                RecoveryLedger.init(root, sample="lab", env=env_off, day=1000)

            env_on = {"BROXY_FEEDBACK": "1", "BROXY_EFFICIENCY": "1"}
            ledger = RecoveryLedger.init(root, sample="lab", env=env_on, day=1000, day_provider=lambda: 1000)
            seq = ledger.begin_step("delivery_loss_without_log_ref")
            with self.assertRaisesRegex(Refusal, "stale_step_lease"):
                ledger.finish_step(
                    step_seq=seq + 1,
                    cli_trigger="delivery_loss",
                    cli_artifact="safe_summary",
                    cli_write="written",
                    client_receipt="read_summary",
                    effect_oracle="single_effect",
                    answer_oracle="verified_recovered",
                )
            verdict = ledger.finish_step(
                step_seq=seq,
                cli_trigger="delivery_loss",
                cli_artifact="safe_summary",
                cli_write="written",
                client_receipt="read_summary",
                effect_oracle="single_effect",
                answer_oracle="verified_recovered",
            )
            self.assertEqual(verdict, "clean_recovery")
            disk = ledger.ledger_path.read_text(encoding="utf-8")
            self.assertNotIn("{{ref:", disk)
            self.assertNotIn(str(root), disk)
            self.assertEqual(ledger.status()["funnel"]["verified_clean_recovery_total"], 1)

    def test_receipt_parser_and_oracle_verify_triage_coordinates(self) -> None:
        triage = {
            "schema": "broxy.triage.v2",
            "outcome": "ok",
            "exit_code": 0,
            "total_lines": 2,
            "error_lines": 1,
            "unique_frames": 1,
            "unclassified_errors": 0,
            "drill_needed": False,
            "frames": [
                {
                    "category": "rustc",
                    "code": SYNTHETIC_FACT_CODE,
                    "file": SYNTHETIC_FACT_FILE,
                    "line": SYNTHETIC_FACT_LINE,
                    "count": 1,
                }
            ],
        }
        stderr = (
            "broxy: stdout output failed: storage full (os error 28) "
            "(child=exit_zero(0), protection=ok, output=write_fault, safe_summary=triage_fallback, "
            "next=do_not_rerun; inspect_safe_summary_and_verify_local_state)\n"
            f"broxy: safe_summary={json.dumps(triage)}\n"
        )
        parsed = parse_stderr_receipt(stderr)
        self.assertTrue(parsed.has_receipt)
        self.assertEqual(parsed.child_axis, "exit_zero(0)")
        self.assertEqual(parsed.output_axis, "write_fault")
        self.assertEqual(parsed.safe_summary_tag, "triage_fallback")
        self.assertIsNone(parsed.log_ref)
        self.assertTrue(verify_answer_from_triage(parsed.safe_summary))
        self.assertFalse(verify_answer_from_triage(parsed.safe_summary, expected_line=99))
        self.assertIn(SYNTHETIC_FACT_CODE, SYNTHETIC_FACT_ROW)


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
        self.assertEqual(matrix["exit_code"], 0)
        self.assertEqual(matrix["reconciliation"]["cli_recovery_status"], "complete")
        self.assertEqual(matrix["reconciliation"]["missing_cli_events"], 0)
        self.assertEqual(matrix["reconciliation"]["extra_cli_events"], 0)
        self.assertEqual(matrix["reconciliation"]["artifact_write_diffs"], {})
        self.assertEqual(matrix["local"]["funnel"]["safe_summary_prepared"], 6)
        self.assertEqual(matrix["local"]["funnel"]["safe_summary_written"], 5)
        self.assertEqual(matrix["local"]["funnel"]["safe_summary_write_lost"], 1)
        self.assertEqual(matrix["local"]["funnel"]["log_ref_prepared"], 4)
        self.assertEqual(matrix["local"]["funnel"]["log_ref_written"], 2)
        self.assertEqual(matrix["local"]["funnel"]["log_ref_write_lost"], 1)
        self.assertEqual(matrix["local"]["funnel"]["log_ref_suppressed_non_agent"], 1)

        wall = run_epistemic_wall_suite(tmp, cli)
        self.assertEqual(wall["verdict"]["status"], "duplicate_effect_violation")
        self.assertEqual(wall["exit_code"], 3)
        self.assertEqual(wall["reconciliation"]["artifact_write_diffs"], {})
        self.assertEqual(wall["local"]["funnel"]["artifact_written_total"], 4)
        self.assertEqual(wall["local"]["funnel"]["artifact_client_read_total"], 2)
        self.assertEqual(wall["local"]["funnel"]["verified_clean_recovery_total"], 0)
        self.assertEqual(wall["local"]["epistemic_gaps"]["naive_written_minus_verified_recovered"], 4)


if __name__ == "__main__":
    unittest.main()
