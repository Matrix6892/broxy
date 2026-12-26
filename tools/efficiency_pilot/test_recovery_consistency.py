"""Exhaustive consistency, physical-constraint, tamper-resistance, and consent regression tests.

Covers all Astra re-review findings plus exhaustive single-step domain proofs,
correlated multi-step pre-aggregation reconciliation, systematic counter-tampering
fuzzing, live explicit env opt-out, and `zero_effects` compliance bounds.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
import random
import sys
import tempfile
import unittest
from unittest import mock

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from recovery_ledger import RecoveryLedger  # noqa: E402
from recovery_schema import (  # noqa: E402
    ANSWER_ORACLES,
    BOUNDED_VERDICTS,
    CLI_ARTIFACTS,
    CLI_KNOWN_ARTIFACTS,
    CLI_KNOWN_TRIGGERS,
    CLI_KNOWN_WRITES,
    CLI_WRITES,
    CLIENT_RECEIPTS,
    EFFECT_ORACLES,
    EXPECTED_CLI_SCOPE_LIMIT,
    MAX_LEDGER_BYTES,
    STEP_VERDICTS,
    TOP_KEYS,
    Refusal,
    apply_begin_step,
    apply_expire_step,
    apply_finish_step,
    effective_cli_constraint,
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
    child_zero_events: int | None = None,
    by_trigger: dict[str, int] | None = None,
    by_aw: dict[str, dict[str, int]] | None = None,
    cz_aw: dict[str, dict[str, int]] | None = None,
    unattributed: int = 0,
    cz_unattributed: int = 0,
) -> dict:
    by_aw = by_aw or {}
    if cz_aw is None:
        cz_aw = copy.deepcopy(by_aw)
    if child_zero_events is None:
        child_zero_events = events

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


def _exact_ground_domain(art: str, write: str, receipt: str) -> frozenset[tuple[str, str]]:
    """Independent reference oracle: exact Cartesian intersection of CLI observation and client receipt."""
    arts = frozenset(CLI_KNOWN_ARTIFACTS) if art == "unknown" else frozenset((art,))
    writes = frozenset(CLI_KNOWN_WRITES) if write == "unknown" else frozenset((write,))
    if receipt == "read_summary":
        r_arts, r_writes = frozenset(("safe_summary",)), frozenset(("written",))
    elif receipt == "read_log_ref":
        r_arts, r_writes = frozenset(("log_ref",)), frozenset(("written",))
    elif receipt == "read_refusal_only":
        r_arts, r_writes = frozenset(("none", "partial_stream")), frozenset(("written",))
    elif receipt == "lost_write":
        r_arts, r_writes = frozenset(CLI_KNOWN_ARTIFACTS), frozenset(("write_fault",))
    elif receipt == "suppressed_non_agent":
        r_arts, r_writes = frozenset(CLI_KNOWN_ARTIFACTS), frozenset(("suppressed_non_agent",))
    else:
        r_arts, r_writes = frozenset(CLI_KNOWN_ARTIFACTS), frozenset(CLI_KNOWN_WRITES)
    return frozenset((a, w) for a in (arts & r_arts) for w in (writes & r_writes))


def _bucket_to_ground_cells(eff_art: str, eff_write: str) -> frozenset[tuple[str, str]]:
    if eff_art == "refusal_only":
        arts = frozenset(("none", "partial_stream"))
    elif eff_art == "unknown":
        arts = frozenset(CLI_KNOWN_ARTIFACTS)
    else:
        arts = frozenset((eff_art,))
    writes = frozenset(CLI_KNOWN_WRITES) if eff_write == "unknown" else frozenset((eff_write,))
    return frozenset((a, w) for a in arts for w in writes)


def _assert_ironclad_exit_zero_invariant(state: dict, rec: dict) -> None:
    if rec["exit_code"] == 0:
        v = rec["verdict"]
        steps = state["steps"]
        eff = state["effect_oracles"]
        ans = state["answer_oracles"]
        assert v["status"] == "verified_single_effect_recovery"
        assert v["single_effect_proven"] is True
        assert v["task_answers_verified"] is True
        assert v["issues"] == []
        assert rec["reconciliation"]["cli_recovery_status"] == "complete"
        assert rec["reconciliation"]["matrix_check"]["compatible"] is True
        assert rec["reconciliation"]["trigger_check"]["compatible"] is True
        assert steps["finished"] > 0
        assert steps["started"] == steps["finished"]
        assert steps["in_flight"] == 0
        assert steps["expired"] == 0
        assert steps["uncollected"] == 0
        assert eff["single_effect"] == steps["finished"]
        assert eff["duplicate_effect"] == 0
        assert eff["zero_effects"] == 0
        assert eff["unknown"] == 0
        assert ans["verified_wrong"] == 0
        assert ans["unverified"] == 0
        assert ans["unknown"] == 0
        assert state["verdicts"]["clean_recovery"] > 0


def _build_two_step_clean_and_refusal_state() -> tuple[dict, dict]:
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
        by_trigger={"processing_refusal": 2},
        by_aw={"safe_summary": {"written": 1}, "none": {"written": 1}},
    )
    return state, cli_win


class ClientConstraintReconciliationTests(unittest.TestCase):
    def test_astra_p1_lost_write_with_unknown_cli_write_rejected_against_written_only(self) -> None:
        """Astra P1 #1: `lost_write` + `cli_write=unknown` MUST NOT reconcile with `written`-only CLI."""
        for art in ("unknown", "safe_summary"):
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
            s2 = apply_begin_step(state, "lost_recovery_write", 1000)
            apply_finish_step(
                state,
                expected_step_seq=s2,
                cli_trigger="delivery_loss",
                cli_artifact=art,
                cli_write="unknown",
                client_receipt="lost_write",
                effect_oracle="single_effect",
                answer_oracle="unresolved_channel_loss",
                day=1000,
            )
            written_only_cli = _make_cli_window(
                events=2,
                by_trigger={"processing_refusal": 1, "delivery_loss": 1},
                by_aw={"safe_summary": {"written": 2}},
            )
            rec = reconcile_recovery_with_cli(state, written_only_cli, {"status": "best_effort"}, 1000)
            self.assertFalse(rec["reconciliation"]["matrix_check"]["compatible"])
            self.assertIn("cli_ledger_mismatch", rec["verdict"]["issues"])
            self.assertFalse(rec["verdict"]["single_effect_proven"])
            self.assertEqual(rec["verdict"]["status"], "incomplete_or_degraded")
            self.assertEqual(rec["exit_code"], 3)

            # Old draft 15-key format without `cli_constraints` is strictly rejected everywhere!
            legacy_state = dict(state)
            del legacy_state["cli_constraints"]
            with self.assertRaisesRegex(Refusal, "invalid_data"):
                validate_recovery_state(legacy_state, "lab")
            with self.assertRaisesRegex(Refusal, "invalid_data"):
                reconcile_recovery_with_cli(legacy_state, written_only_cli, {"status": "best_effort"}, 1000)
            with self.assertRaisesRegex(Refusal, "invalid_data"):
                apply_begin_step(legacy_state, "unknown_channel", 1000)

            # Compatible CLI with a real `write_fault` cell reconciles cleanly!
            good_cli = _make_cli_window(
                events=2,
                by_trigger={"processing_refusal": 1, "delivery_loss": 1},
                by_aw={"safe_summary": {"written": 1, "write_fault": 1}},
            )
            ok = reconcile_recovery_with_cli(state, good_cli, {"status": "best_effort"}, 1000)
            self.assertTrue(ok["reconciliation"]["matrix_check"]["compatible"])
            self.assertTrue(ok["verdict"]["single_effect_proven"])
            self.assertTrue(ok["verdict"]["task_answers_verified"])
            self.assertEqual(ok["verdict"]["status"], "verified_single_effect_recovery")
            self.assertEqual(ok["exit_code"], 0)

    def test_astra_three_step_incomplete_observations_rejected_and_legacy_format_unsupported(self) -> None:
        """Astra #2 exact counterexample: 3 steps need (safe_summary, write_fault); old format rejected."""
        state = fresh_recovery_state("lab", 1000)
        for sc, trig, art, wr, rcpt, ans in (
            ("processing_refusal_salvageable", "processing_refusal", "safe_summary", "written", "read_summary", "verified_recovered"),
            ("lost_recovery_write", "delivery_loss", "safe_summary", "unknown", "lost_write", "unresolved_channel_loss"),
            ("client_unavailable", "delivery_loss", "unknown", "unknown", "client_unavailable", "unresolved_channel_loss"),
        ):
            seq = apply_begin_step(state, sc, 1000)
            apply_finish_step(
                state,
                expected_step_seq=seq,
                cli_trigger=trig,
                cli_artifact=art,
                cli_write=wr,
                client_receipt=rcpt,
                effect_oracle="single_effect",
                answer_oracle=ans,
                day=1000,
            )

        impossible_cli = _make_cli_window(
            events=3,
            by_trigger={"processing_refusal": 1, "delivery_loss": 2},
            by_aw={
                "safe_summary": {"written": 1, "reader_closed": 1},
                "log_ref": {"write_fault": 1},
            },
        )
        rec = reconcile_recovery_with_cli(state, impossible_cli, {"status": "best_effort"}, 1000)
        self.assertFalse(rec["reconciliation"]["matrix_check"]["compatible"])
        self.assertEqual(
            rec["reconciliation"]["matrix_check"]["known_overruns"]["safe_summary"]["write_fault"], 1
        )
        self.assertIn("cli_ledger_mismatch", rec["verdict"]["issues"])
        self.assertFalse(rec["verdict"]["single_effect_proven"])
        self.assertEqual(rec["exit_code"], 3)

        # Stripping `cli_constraints` (old pre-wave draft format) is refused on load, validate, continue, reconcile!
        no_constraints = copy.deepcopy(state)
        del no_constraints["cli_constraints"]
        with self.assertRaisesRegex(Refusal, "invalid_data"):
            validate_recovery_state(no_constraints, "lab")
        with self.assertRaisesRegex(Refusal, "invalid_data"):
            reconcile_recovery_with_cli(no_constraints, impossible_cli, {"status": "best_effort"}, 1000)
        with self.assertRaisesRegex(Refusal, "invalid_data"):
            apply_begin_step(no_constraints, "unknown_channel", 1000)
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw) / "state"
            root.mkdir(mode=0o700)
            env = {"BROXY_FEEDBACK": "1", "BROXY_EFFICIENCY": "1"}
            ledger = RecoveryLedger.init(root, sample="lab", env=env, day=1000, day_provider=lambda: 1000)
            ledger.ledger_path.write_text(json.dumps(no_constraints, sort_keys=True), encoding="utf-8")
            with self.assertRaisesRegex(Refusal, "invalid_data"):
                ledger.status()
            with self.assertRaisesRegex(Refusal, "invalid_data"):
                ledger.begin_step("unknown_channel")

        # True CLI with (safe_summary, write_fault) reconciles cleanly!
        valid_cli = _make_cli_window(
            events=3,
            by_trigger={"processing_refusal": 1, "delivery_loss": 2},
            by_aw={
                "safe_summary": {"written": 1, "write_fault": 1},
                "log_ref": {"reader_closed": 1},
            },
        )
        ok = reconcile_recovery_with_cli(state, valid_cli, {"status": "best_effort"}, 1000)
        self.assertTrue(ok["reconciliation"]["matrix_check"]["compatible"])
        self.assertEqual(ok["exit_code"], 0)

    def test_pre_aggregation_catches_correlated_two_step_write_fault_shortage(self) -> None:
        """World A vs World B: identical marginals, opposite physical feasibility!"""
        # World A (IMPOSSIBLE): step 1 is (safe_summary, write_fault, unobserved) AND
        # step 2 is (unknown, unknown, lost_write) -> physically requires TWO write_fault events!
        world_a = fresh_recovery_state("lab", 1000)
        a1 = apply_begin_step(world_a, "unknown_channel", 1000)
        apply_finish_step(
            world_a,
            expected_step_seq=a1,
            cli_trigger="delivery_loss",
            cli_artifact="safe_summary",
            cli_write="write_fault",
            client_receipt="unobserved",
            effect_oracle="single_effect",
            answer_oracle="unverified",
            day=1000,
        )
        a2 = apply_begin_step(world_a, "lost_recovery_write", 1000)
        apply_finish_step(
            world_a,
            expected_step_seq=a2,
            cli_trigger="delivery_loss",
            cli_artifact="unknown",
            cli_write="unknown",
            client_receipt="lost_write",
            effect_oracle="single_effect",
            answer_oracle="unresolved_channel_loss",
            day=1000,
        )

        # World B (POSSIBLE): step 1 is (safe_summary, write_fault, lost_write) AND
        # step 2 is (unknown, unknown, unobserved) -> only ONE write_fault event required!
        world_b = fresh_recovery_state("lab", 1000)
        b1 = apply_begin_step(world_b, "lost_recovery_write", 1000)
        apply_finish_step(
            world_b,
            expected_step_seq=b1,
            cli_trigger="delivery_loss",
            cli_artifact="safe_summary",
            cli_write="write_fault",
            client_receipt="lost_write",
            effect_oracle="single_effect",
            answer_oracle="unresolved_channel_loss",
            day=1000,
        )
        b2 = apply_begin_step(world_b, "unknown_channel", 1000)
        apply_finish_step(
            world_b,
            expected_step_seq=b2,
            cli_trigger="delivery_loss",
            cli_artifact="unknown",
            cli_write="unknown",
            client_receipt="unobserved",
            effect_oracle="single_effect",
            answer_oracle="unverified",
            day=1000,
        )

        # Marginals are literally identical between World A and World B!
        self.assertEqual(world_a["cli_artifact_write"], world_b["cli_artifact_write"])
        self.assertEqual(world_a["client_receipts"], world_b["client_receipts"])

        cli_one_wf = _make_cli_window(
            events=2,
            by_trigger={"delivery_loss": 2},
            by_aw={"safe_summary": {"write_fault": 1}, "none": {"written": 1}},
        )
        rec_a = reconcile_recovery_with_cli(world_a, cli_one_wf, {"status": "best_effort"}, 1000)
        rec_b = reconcile_recovery_with_cli(world_b, cli_one_wf, {"status": "best_effort"}, 1000)
        self.assertFalse(rec_a["reconciliation"]["matrix_check"]["compatible"])
        self.assertIn("cli_ledger_mismatch", rec_a["verdict"]["issues"])
        self.assertFalse(rec_a["verdict"]["single_effect_proven"])
        self.assertEqual(rec_a["exit_code"], 3)
        self.assertTrue(rec_b["reconciliation"]["matrix_check"]["compatible"])
        self.assertNotIn("cli_ledger_mismatch", rec_b["verdict"]["issues"])

    def test_pre_aggregation_intersects_known_artifact_with_lost_write(self) -> None:
        """Step (safe_summary, unknown, lost_write) pinpoints exact cell (safe_summary, write_fault)."""
        state = fresh_recovery_state("lab", 1000)
        s1 = apply_begin_step(state, "lost_recovery_write", 1000)
        apply_finish_step(
            state,
            expected_step_seq=s1,
            cli_trigger="delivery_loss",
            cli_artifact="safe_summary",
            cli_write="unknown",
            client_receipt="lost_write",
            effect_oracle="single_effect",
            answer_oracle="unresolved_channel_loss",
            day=1000,
        )
        s2 = apply_begin_step(state, "unknown_channel", 1000)
        apply_finish_step(
            state,
            expected_step_seq=s2,
            cli_trigger="delivery_loss",
            cli_artifact="none",
            cli_write="write_fault",
            client_receipt="unobserved",
            effect_oracle="single_effect",
            answer_oracle="unverified",
            day=1000,
        )
        # CLI has (safe_summary, written)=1 and (none, write_fault)=1:
        # raw marginals match AND receipt marginals match, YET step 1 requires (safe_summary, write_fault)!
        swapped_cli = _make_cli_window(
            events=2,
            by_trigger={"delivery_loss": 2},
            by_aw={"safe_summary": {"written": 1}, "none": {"write_fault": 1}},
        )
        rec = reconcile_recovery_with_cli(state, swapped_cli, {"status": "best_effort"}, 1000)
        self.assertFalse(rec["reconciliation"]["matrix_check"]["compatible"])
        self.assertEqual(
            rec["reconciliation"]["matrix_check"]["known_overruns"]["safe_summary"]["write_fault"], 1
        )
        self.assertIn("cli_ledger_mismatch", rec["verdict"]["issues"])
        self.assertEqual(rec["exit_code"], 3)

    def test_refusal_only_max_flow_conflict_detected(self) -> None:
        """(none, unknown, unobserved) and (unknown, unknown, read_refusal_only) competing for (none, written)."""
        state = fresh_recovery_state("lab", 1000)
        s1 = apply_begin_step(state, "unknown_channel", 1000)
        apply_finish_step(
            state,
            expected_step_seq=s1,
            cli_trigger="processing_refusal",
            cli_artifact="none",
            cli_write="unknown",
            client_receipt="unobserved",
            effect_oracle="single_effect",
            answer_oracle="unverified",
            day=1000,
        )
        s2 = apply_begin_step(state, "unknown_channel", 1000)
        apply_finish_step(
            state,
            expected_step_seq=s2,
            cli_trigger="processing_refusal",
            cli_artifact="unknown",
            cli_write="unknown",
            client_receipt="read_refusal_only",
            effect_oracle="single_effect",
            answer_oracle="expected_refusal_honored",
            day=1000,
        )
        cli_conflict = _make_cli_window(
            events=2,
            by_trigger={"processing_refusal": 2},
            by_aw={"none": {"written": 1}, "safe_summary": {"write_fault": 1}},
        )
        rec = reconcile_recovery_with_cli(state, cli_conflict, {"status": "best_effort"}, 1000)
        self.assertFalse(rec["reconciliation"]["matrix_check"]["compatible"])
        self.assertTrue(rec["reconciliation"]["matrix_check"]["flow_conflict"])
        self.assertIn("cli_ledger_mismatch", rec["verdict"]["issues"])
        self.assertEqual(rec["exit_code"], 3)

        # Adding (partial_stream, written) instead of (safe_summary, write_fault) resolves the conflict!
        cli_ok = _make_cli_window(
            events=2,
            by_trigger={"processing_refusal": 2},
            by_aw={"none": {"written": 1}, "partial_stream": {"written": 1}},
        )
        rec_ok = reconcile_recovery_with_cli(state, cli_ok, {"status": "best_effort"}, 1000)
        self.assertTrue(rec_ok["reconciliation"]["matrix_check"]["compatible"])
        self.assertFalse(rec_ok["reconciliation"]["matrix_check"]["flow_conflict"])

    def test_exhaustive_single_step_domain_and_cli_reconciliation_oracle(self) -> None:
        """Exhaustively prove exact equivalence across all 240 triples x 20 CLI cells and all 2,976 valid 5-tuples."""
        valid_triples: list[tuple[str, str, str, frozenset[tuple[str, str]]]] = []
        for art in CLI_ARTIFACTS:
            for write in CLI_WRITES:
                for receipt in CLIENT_RECEIPTS:
                    expected_domain = _exact_ground_domain(art, write, receipt)
                    if not expected_domain:
                        with self.assertRaises(Refusal):
                            effective_cli_constraint(
                                cli_artifact=art, cli_write=write, client_receipt=receipt
                            )
                    else:
                        eff_art, eff_write = effective_cli_constraint(
                            cli_artifact=art, cli_write=write, client_receipt=receipt
                        )
                        self.assertEqual(
                            _bucket_to_ground_cells(eff_art, eff_write),
                            expected_domain,
                            f"bucket mismatch for {(art, write, receipt)}",
                        )
                        valid_triples.append((art, write, receipt, expected_domain))

        self.assertEqual(len(valid_triples), 124)

        # Every valid triple reconciled against all 20 ground CLI cells matches exact_domain IFF compatible!
        for art, write, receipt, expected_domain in valid_triples:
            state = fresh_recovery_state("lab", 1000)
            seq = apply_begin_step(state, "unknown_channel", 1000)
            apply_finish_step(
                state,
                expected_step_seq=seq,
                cli_trigger="processing_refusal",
                cli_artifact=art,
                cli_write=write,
                client_receipt=receipt,
                effect_oracle="single_effect",
                answer_oracle="unverified",
                day=1000,
            )
            validate_recovery_state(state, "lab")
            for g_art in CLI_KNOWN_ARTIFACTS:
                for g_write in CLI_KNOWN_WRITES:
                    cli_win = _make_cli_window(
                        events=1,
                        by_trigger={"processing_refusal": 1},
                        by_aw={g_art: {g_write: 1}},
                    )
                    rec = reconcile_recovery_with_cli(state, cli_win, {"status": "best_effort"}, 1000)
                    expected_ok = (g_art, g_write) in expected_domain
                    self.assertEqual(
                        rec["reconciliation"]["matrix_check"]["compatible"],
                        expected_ok,
                        f"reconcile mismatch for {(art, write, receipt)} vs {(g_art, g_write)}",
                    )
                    _assert_ironclad_exit_zero_invariant(state, rec)

        # Exhaustively test ALL 124 * 4 * 6 = 2,976 valid 5-tuples pass validation and bounds invariants!
        count = 0
        for art, write, receipt, _ in valid_triples:
            for effect in EFFECT_ORACLES:
                for answer in ANSWER_ORACLES:
                    state = fresh_recovery_state("lab", 1000)
                    seq = apply_begin_step(state, "unknown_channel", 1000)
                    apply_finish_step(
                        state,
                        expected_step_seq=seq,
                        cli_trigger="unknown",
                        cli_artifact=art,
                        cli_write=write,
                        client_receipt=receipt,
                        effect_oracle=effect,
                        answer_oracle=answer,
                        day=1000,
                    )
                    validate_recovery_state(state, "lab")
                    summary = summarize_recovery_local(state)
                    for bname, bval in summary["bounds"].items():
                        self.assertIsNotNone(bval["lower"], bname)
                        self.assertIsNotNone(bval["upper"], bname)
                        self.assertLessEqual(0.0, bval["lower"])
                        self.assertLessEqual(bval["lower"], bval["upper"])
                        self.assertLessEqual(bval["upper"], 1.0)
                    count += 1
        self.assertEqual(count, 2976)

    def test_randomized_multistep_property_reconciliation_and_size_bound(self) -> None:
        """200 random valid multi-step ledgers reconcile cleanly with true ground CLI and stay tiny."""
        rng = random.Random(20261226)
        valid_triples = [
            (a, w, r, _exact_ground_domain(a, w, r))
            for a in CLI_ARTIFACTS
            for w in CLI_WRITES
            for r in CLIENT_RECEIPTS
            if _exact_ground_domain(a, w, r)
        ]
        for _ in range(200):
            state = fresh_recovery_state("lab", 1000)
            n_steps = rng.randint(1, 10)
            cli_aw: dict[str, dict[str, int]] = {}
            cli_trig: dict[str, int] = {}
            for _step in range(n_steps):
                art, write, receipt, dom = rng.choice(valid_triples)
                g_art, g_write = rng.choice(sorted(dom))
                trig = rng.choice((*CLI_KNOWN_TRIGGERS, "unknown"))
                g_trig = rng.choice(CLI_KNOWN_TRIGGERS) if trig == "unknown" else trig
                cli_aw.setdefault(g_art, {})[g_write] = cli_aw.get(g_art, {}).get(g_write, 0) + 1
                cli_trig[g_trig] = cli_trig.get(g_trig, 0) + 1
                seq = apply_begin_step(state, "unknown_channel", 1000)
                apply_finish_step(
                    state,
                    expected_step_seq=seq,
                    cli_trigger=trig,
                    cli_artifact=art,
                    cli_write=write,
                    client_receipt=receipt,
                    effect_oracle=rng.choice(EFFECT_ORACLES),
                    answer_oracle=rng.choice(ANSWER_ORACLES),
                    day=1000,
                )
            validate_recovery_state(state, "lab")
            encoded = json.dumps(state, sort_keys=True).encode("ascii")
            self.assertLess(len(encoded), MAX_LEDGER_BYTES // 4)
            cli_win = _make_cli_window(events=n_steps, by_trigger=cli_trig, by_aw=cli_aw)
            rec = reconcile_recovery_with_cli(state, cli_win, {"status": "best_effort"}, 1000)
            self.assertTrue(rec["reconciliation"]["matrix_check"]["compatible"])
            self.assertTrue(rec["reconciliation"]["trigger_check"]["compatible"])
            _assert_ironclad_exit_zero_invariant(state, rec)

            # Stripping `cli_constraints` MUST be rejected rather than silently accepted.
            legacy = copy.deepcopy(state)
            del legacy["cli_constraints"]
            with self.assertRaisesRegex(Refusal, "invalid_data"):
                validate_recovery_state(legacy, "lab")


class ClosedOutcomeValidationAndTamperTests(unittest.TestCase):
    def test_astra_p1_replace_second_single_effect_with_duplicate_effect_rejected(self) -> None:
        """Astra P1 #2: swapping second single_effect to duplicate_effect MUST be rejected everywhere."""
        base_state, cli_win = _build_two_step_clean_and_refusal_state()
        ok = reconcile_recovery_with_cli(base_state, cli_win, {"status": "best_effort"}, 1000)
        self.assertEqual(ok["verdict"]["status"], "verified_single_effect_recovery")
        self.assertTrue(ok["verdict"]["single_effect_proven"])
        self.assertTrue(ok["verdict"]["task_answers_verified"])
        self.assertEqual(ok["exit_code"], 0)

        for replacement in ("duplicate_effect", "zero_effects", "unknown"):
            tampered = copy.deepcopy(base_state)
            tampered["effect_oracles"]["single_effect"] = 1
            tampered["effect_oracles"][replacement] = 1
            with self.assertRaisesRegex(Refusal, "invalid_data"):
                validate_recovery_state(tampered, "lab")
            with self.assertRaisesRegex(Refusal, "invalid_data"):
                summarize_recovery_local(tampered)
            with self.assertRaisesRegex(Refusal, "invalid_data"):
                reconcile_recovery_with_cli(tampered, cli_win, {"status": "best_effort"}, 1000)

            # Stripping `cli_constraints` is equally rejected.
            legacy_tampered = copy.deepcopy(tampered)
            del legacy_tampered["cli_constraints"]
            with self.assertRaisesRegex(Refusal, "invalid_data"):
                validate_recovery_state(legacy_tampered, "lab")
            with self.assertRaisesRegex(Refusal, "invalid_data"):
                reconcile_recovery_with_cli(legacy_tampered, cli_win, {"status": "best_effort"}, 1000)

    def test_tampered_ledger_on_disk_rejected_by_recovery_ledger_load(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw) / "state"
            root.mkdir(mode=0o700)
            env = {"BROXY_FEEDBACK": "1", "BROXY_EFFICIENCY": "1"}
            ledger = RecoveryLedger.init(root, sample="lab", env=env, day=1000, day_provider=lambda: 1000)
            s1 = ledger.begin_step("processing_refusal_salvageable")
            ledger.finish_step(
                step_seq=s1,
                cli_trigger="processing_refusal",
                cli_artifact="safe_summary",
                cli_write="written",
                client_receipt="read_summary",
                effect_oracle="single_effect",
                answer_oracle="verified_recovered",
            )
            s2 = ledger.begin_step("processing_refusal_expected_none")
            ledger.finish_step(
                step_seq=s2,
                cli_trigger="processing_refusal",
                cli_artifact="none",
                cli_write="written",
                client_receipt="read_refusal_only",
                effect_oracle="single_effect",
                answer_oracle="expected_refusal_honored",
            )
            disk = json.loads(ledger.ledger_path.read_text(encoding="utf-8"))
            self.assertEqual(disk.keys(), TOP_KEYS)
            disk["effect_oracles"]["single_effect"] = 1
            disk["effect_oracles"]["duplicate_effect"] = 1
            ledger.ledger_path.write_text(json.dumps(disk, sort_keys=True), encoding="utf-8")
            with self.assertRaisesRegex(Refusal, "invalid_data"):
                ledger.status()

    def test_tampering_answers_verdicts_possible_receipts_and_constraints_rejected(self) -> None:
        base_state, _ = _build_two_step_clean_and_refusal_state()

        # 1) Smuggle verified_wrong / unverified / unknown into answer_oracles.
        for bad_ans in ("verified_wrong", "unverified", "unknown"):
            st = copy.deepcopy(base_state)
            st["answer_oracles"]["expected_refusal_honored"] = 0
            st["answer_oracles"][bad_ans] = 1
            with self.assertRaisesRegex(Refusal, "invalid_data"):
                validate_recovery_state(st, "lab")

        # 2) Hide definite clean_recovery inside unverified_or_unknown on a 1-step clean ledger.
        one = fresh_recovery_state("lab", 1000)
        s1 = apply_begin_step(one, "processing_refusal_salvageable", 1000)
        apply_finish_step(
            one,
            expected_step_seq=s1,
            cli_trigger="processing_refusal",
            cli_artifact="safe_summary",
            cli_write="written",
            client_receipt="read_summary",
            effect_oracle="single_effect",
            answer_oracle="verified_recovered",
            day=1000,
        )
        hidden = copy.deepcopy(one)
        hidden["verdicts"]["clean_recovery"] = 0
        hidden["verdicts"]["unverified_or_unknown"] = 1
        hidden["verdict_by_scenario"]["processing_refusal_salvageable"]["clean_recovery"] = 0
        hidden["verdict_by_scenario"]["processing_refusal_salvageable"]["unverified_or_unknown"] = 1
        with self.assertRaisesRegex(Refusal, "invalid_data"):
            validate_recovery_state(hidden, "lab")

        # 3) Fake clean_recovery when cli_write was unknown.
        unk_write = fresh_recovery_state("lab", 1000)
        u1 = apply_begin_step(unk_write, "processing_refusal_salvageable", 1000)
        apply_finish_step(
            unk_write,
            expected_step_seq=u1,
            cli_trigger="processing_refusal",
            cli_artifact="safe_summary",
            cli_write="unknown",
            client_receipt="read_summary",
            effect_oracle="single_effect",
            answer_oracle="verified_recovered",
            day=1000,
        )
        fake_clean = copy.deepcopy(unk_write)
        fake_clean["verdicts"]["unverified_or_unknown"] = 0
        fake_clean["verdicts"]["clean_recovery"] = 1
        fake_clean["verdict_by_scenario"]["processing_refusal_salvageable"]["unverified_or_unknown"] = 0
        fake_clean["verdict_by_scenario"]["processing_refusal_salvageable"]["clean_recovery"] = 1
        with self.assertRaisesRegex(Refusal, "invalid_data"):
            validate_recovery_state(fake_clean, "lab")

        # 4) Impossible receipt demand vs raw cells cannot be satisfied by any cli_constraints:
        #    read_summary + lost_write competing for a single (safe_summary, unknown) cell!
        hall = copy.deepcopy(base_state)
        for a in CLI_ARTIFACTS:
            for w in CLI_WRITES:
                hall["cli_artifact_write"][a][w] = 0
                hall["cli_constraints"][a][w] = 0
        hall["cli_constraints"]["refusal_only"]["written"] = 0
        hall["cli_artifact_write"]["safe_summary"]["unknown"] = 1
        hall["cli_artifact_write"]["none"]["written"] = 1
        hall["cli_constraints"]["safe_summary"]["written"] = 1
        hall["cli_constraints"]["none"]["written"] = 1
        for r in CLIENT_RECEIPTS:
            hall["client_receipts"][r] = 0
        hall["client_receipts"]["read_summary"] = 1
        hall["client_receipts"]["lost_write"] = 1
        for v in STEP_VERDICTS:
            hall["verdicts"][v] = 0
            for sc in hall["verdict_by_scenario"]:
                hall["verdict_by_scenario"][sc][v] = 0
        hall["verdicts"]["unverified_or_unknown"] = 2
        hall["verdict_by_scenario"]["processing_refusal_salvageable"]["unverified_or_unknown"] = 1
        hall["verdict_by_scenario"]["processing_refusal_expected_none"]["unverified_or_unknown"] = 1
        for k in BOUNDED_VERDICTS:
            hall["possible_verdicts"][k] = 0
        hall["possible_verdicts"]["clean_recovery"] = 1
        with self.assertRaisesRegex(Refusal, "invalid_data"):
            validate_recovery_state(hall, "lab")
        # Replacing (none, written) with (none, write_fault) in both raw and cli_constraints resolves it.
        hall["cli_artifact_write"]["none"]["written"] = 0
        hall["cli_artifact_write"]["none"]["write_fault"] = 1
        hall["cli_constraints"]["none"]["written"] = 0
        hall["cli_constraints"]["none"]["write_fault"] = 1
        validate_recovery_state(hall, "lab")

        # 5) Tampering cli_constraints to relax lost_write back to unknown/unknown.
        lw = fresh_recovery_state("lab", 1000)
        l1 = apply_begin_step(lw, "lost_recovery_write", 1000)
        apply_finish_step(
            lw,
            expected_step_seq=l1,
            cli_trigger="delivery_loss",
            cli_artifact="unknown",
            cli_write="unknown",
            client_receipt="lost_write",
            effect_oracle="single_effect",
            answer_oracle="unresolved_channel_loss",
            day=1000,
        )
        lw_tampered = copy.deepcopy(lw)
        lw_tampered["cli_constraints"]["unknown"]["write_fault"] = 0
        lw_tampered["cli_constraints"]["unknown"]["unknown"] = 1
        with self.assertRaisesRegex(Refusal, "invalid_data"):
            validate_recovery_state(lw_tampered, "lab")

        # 6) Inflating possible_verdicts beyond disjoint safe-verdict budget.
        pv_bad = copy.deepcopy(base_state)
        pv_bad["possible_verdicts"]["clean_recovery"] = 2
        with self.assertRaisesRegex(Refusal, "invalid_data"):
            validate_recovery_state(pv_bad, "lab")

    def test_systematic_single_pair_counter_mutation_fuzzing_never_forges_exit_zero(self) -> None:
        """Mutate every single counter pair in a verified 3-step ledger: ZERO false exit_code=0."""
        state = fresh_recovery_state("lab", 1000)
        for sc, trig, art, wr, rcpt, ans in (
            ("processing_refusal_salvageable", "processing_refusal", "safe_summary", "written", "read_summary", "verified_recovered"),
            ("processing_refusal_expected_none", "processing_refusal", "none", "written", "read_refusal_only", "expected_refusal_honored"),
            ("lost_recovery_write", "delivery_loss", "unknown", "unknown", "lost_write", "unresolved_channel_loss"),
        ):
            seq = apply_begin_step(state, sc, 1000)
            apply_finish_step(
                state,
                expected_step_seq=seq,
                cli_trigger=trig,
                cli_artifact=art,
                cli_write=wr,
                client_receipt=rcpt,
                effect_oracle="single_effect",
                answer_oracle=ans,
                day=1000,
            )
        cli_win = _make_cli_window(
            events=3,
            by_trigger={"processing_refusal": 2, "delivery_loss": 1},
            by_aw={
                "safe_summary": {"written": 1},
                "none": {"written": 1, "write_fault": 1},
            },
        )
        baseline = reconcile_recovery_with_cli(state, cli_win, {"status": "best_effort"}, 1000)
        self.assertEqual(baseline["exit_code"], 0)
        _assert_ironclad_exit_zero_invariant(state, baseline)

        # Try every 1-unit transfer in effect_oracles, answer_oracles, client_receipts, verdicts, possible_verdicts.
        flat_maps = ("effect_oracles", "answer_oracles", "client_receipts", "verdicts")
        for field in flat_maps:
            keys = list(state[field].keys())
            for src in keys:
                if state[field][src] == 0:
                    continue
                for dst in keys:
                    if src == dst:
                        continue
                    mutated = copy.deepcopy(state)
                    mutated[field][src] -= 1
                    mutated[field][dst] += 1
                    try:
                        rec = reconcile_recovery_with_cli(mutated, cli_win, {"status": "best_effort"}, 1000)
                    except Refusal:
                        continue
                    _assert_ironclad_exit_zero_invariant(mutated, rec)
                    # Any mutation to effect_oracles, answer_oracles, or verdicts MUST NOT stay exit_code=0!
                    if field in ("effect_oracles", "answer_oracles", "verdicts"):
                        self.assertEqual(rec["exit_code"], 3, f"false exit 0 on {field}: {src}->{dst}")

        # Try mutating possible_verdicts +/- 1.
        for key in BOUNDED_VERDICTS:
            for delta in (-1, 1):
                mutated = copy.deepcopy(state)
                if mutated["possible_verdicts"][key] + delta < 0:
                    continue
                mutated["possible_verdicts"][key] += delta
                with self.assertRaisesRegex(Refusal, "invalid_data"):
                    validate_recovery_state(mutated, "lab")

    def test_empty_ledger_uncollected_expired_and_cli_schema_edge_cases(self) -> None:
        # 1) Empty 0-step ledger MUST NOT claim single_effect_safe or exit 0.
        empty = fresh_recovery_state("lab", 1000)
        rec = reconcile_recovery_with_cli(empty, _make_cli_window(events=0), {"status": "best_effort"}, 1000)
        self.assertFalse(rec["verdict"]["single_effect_proven"])
        self.assertFalse(rec["verdict"]["task_answers_verified"])
        self.assertIn("no_finished_steps", rec["verdict"]["issues"])
        self.assertEqual(rec["verdict"]["status"], "incomplete_or_degraded")
        self.assertEqual(rec["exit_code"], 3)

        # 2) Uncollected expired step keeps expected_cli_events non-negative (>= 0) and fails exit 0.
        uncol = fresh_recovery_state("lab", 1000)
        seq = apply_begin_step(uncol, "unknown_channel", 1000, collected=False)
        apply_expire_step(uncol, expected_step_seq=seq, day=1030)
        validate_recovery_state(uncol, "lab")
        rec_u = reconcile_recovery_with_cli(uncol, _make_cli_window(events=0), None, 1030)
        self.assertEqual(rec_u["reconciliation"]["expected_cli_events"], 0)
        self.assertEqual(rec_u["reconciliation"]["extra_cli_events"], 0)
        self.assertEqual(rec_u["exit_code"], 3)

        # 2b) Astra #5: begin_step(collected=False) MUST NOT reduce expected_cli_events for
        #     already-finished collected steps (whether in-flight, expired, or later finished).
        base_two, cli_two = _build_two_step_clean_and_refusal_state()
        s3 = apply_begin_step(base_two, "unknown_channel", 1000, collected=False)
        validate_recovery_state(base_two, "lab")
        self.assertEqual(base_two["steps"]["uncollected"], 1)
        self.assertEqual(base_two["steps"]["finished_uncollected"], 0)

        # While uncollected s3 is in-flight, expected_cli_events stays 2 (NOT 1!).
        rec_inflight = reconcile_recovery_with_cli(base_two, cli_two, {"status": "best_effort"}, 1000)
        self.assertEqual(rec_inflight["reconciliation"]["expected_cli_events"], 2)
        self.assertEqual(rec_inflight["reconciliation"]["missing_cli_events"], 0)
        self.assertEqual(rec_inflight["reconciliation"]["extra_cli_events"], 0)
        self.assertTrue(rec_inflight["reconciliation"]["matrix_check"]["compatible"])
        self.assertNotIn("cli_ledger_mismatch", rec_inflight["verdict"]["issues"])
        self.assertIn("in_flight_step", rec_inflight["verdict"]["issues"])
        self.assertIn("uncollected_steps", rec_inflight["verdict"]["issues"])
        self.assertEqual(rec_inflight["exit_code"], 3)

        # If CLI actually missed 1 of the 2 finished collected events, missing_cli_events == 1!
        cli_one = _make_cli_window(
            events=1,
            by_trigger={"processing_refusal": 1},
            by_aw={"safe_summary": {"written": 1}},
        )
        rec_miss = reconcile_recovery_with_cli(base_two, cli_one, {"status": "best_effort"}, 1000)
        self.assertEqual(rec_miss["reconciliation"]["expected_cli_events"], 2)
        self.assertEqual(rec_miss["reconciliation"]["missing_cli_events"], 1)
        self.assertIn("cli_ledger_mismatch", rec_miss["verdict"]["issues"])

        # After expiring uncollected s3, expected_cli_events STILL stays 2!
        expired_branch = copy.deepcopy(base_two)
        apply_expire_step(expired_branch, expected_step_seq=s3, day=1030)
        validate_recovery_state(expired_branch, "lab")
        self.assertEqual(expired_branch["steps"]["finished_uncollected"], 0)
        rec_exp = reconcile_recovery_with_cli(expired_branch, cli_two, {"status": "best_effort"}, 1030)
        self.assertEqual(rec_exp["reconciliation"]["expected_cli_events"], 2)
        self.assertEqual(rec_exp["reconciliation"]["extra_cli_events"], 0)
        self.assertTrue(rec_exp["reconciliation"]["matrix_check"]["compatible"])
        self.assertEqual(rec_exp["exit_code"], 3)

        # After finishing uncollected s3, finished == 3 and finished_uncollected == 1 -> expected == 2!
        finished_branch = copy.deepcopy(base_two)
        apply_finish_step(
            finished_branch,
            expected_step_seq=s3,
            cli_trigger="unknown",
            cli_artifact="unknown",
            cli_write="unknown",
            client_receipt="unobserved",
            effect_oracle="single_effect",
            answer_oracle="unverified",
            day=1000,
        )
        validate_recovery_state(finished_branch, "lab")
        self.assertEqual(finished_branch["steps"]["finished"], 3)
        self.assertEqual(finished_branch["steps"]["uncollected"], 1)
        self.assertEqual(finished_branch["steps"]["finished_uncollected"], 1)
        rec_fin = reconcile_recovery_with_cli(finished_branch, cli_two, {"status": "best_effort"}, 1000)
        self.assertEqual(rec_fin["reconciliation"]["expected_cli_events"], 2)
        self.assertEqual(rec_fin["reconciliation"]["missing_cli_events"], 0)
        self.assertEqual(rec_fin["reconciliation"]["extra_cli_events"], 0)
        self.assertNotIn("cli_ledger_mismatch", rec_fin["verdict"]["issues"])
        self.assertIn("uncollected_steps", rec_fin["verdict"]["issues"])
        self.assertEqual(rec_fin["exit_code"], 3)

        # Count mismatch with finished_uncollected > 0 still surfaces cli_ledger_mismatch.
        rec_fin_miss = reconcile_recovery_with_cli(finished_branch, cli_one, {"status": "best_effort"}, 1000)
        self.assertEqual(rec_fin_miss["reconciliation"]["missing_cli_events"], 1)
        self.assertIn("cli_ledger_mismatch", rec_fin_miss["verdict"]["issues"])

        # Tampered uncollected / finished_uncollected step counters are rejected.
        for bad_steps in (
            {"uncollected": 0, "finished_uncollected": 1},
            {"uncollected": 1, "finished_uncollected": 0},  # 0 expired, 0 in-flight -> impossible!
            {"uncollected": 4, "finished_uncollected": 4},  # finished_uncollected > finished (3)
        ):
            bad_st = copy.deepcopy(finished_branch)
            bad_st["steps"].update(bad_steps)
            with self.assertRaisesRegex(Refusal, "invalid_data"):
                validate_recovery_state(bad_st, "lab")

        # 3) Missing unattributed_events raises Refusal (not KeyError); cz_unattr > unattr raises Refusal.
        bad_cli = _make_cli_window(events=0)
        del bad_cli["recovery"]["metrics"]["unattributed_events"]
        with self.assertRaisesRegex(Refusal, "wrong_recovery_schema"):
            validate_cli_recovery_block(bad_cli)

        bad_cz = _make_cli_window(events=0, unattributed=1, cz_unattributed=2)
        with self.assertRaisesRegex(Refusal, "inconsistent_recovery_report"):
            validate_cli_recovery_block(bad_cz)

        # 4) Unknown storage status fails reconciliation cleanly.
        base_state, cli_win = _build_two_step_clean_and_refusal_state()
        rec_deg = reconcile_recovery_with_cli(base_state, cli_win, {"status": "unknown"}, 1000)
        self.assertIn("storage_degraded", rec_deg["verdict"]["issues"])
        self.assertFalse(rec_deg["verdict"]["single_effect_proven"])
        self.assertEqual(rec_deg["exit_code"], 3)


class SingleEffectComplianceBoundsTests(unittest.TestCase):
    def test_astra_p2_one_single_and_one_zero_effect_gives_half_not_one(self) -> None:
        """Astra P2 #4: 1 single_effect + 1 zero_effects MUST yield [0.5, 0.5], NOT [1.0, 1.0]."""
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
        summary = summarize_recovery_local(state)
        self.assertEqual(
            summary["bounds"]["single_effect_compliance_bounds"],
            {"lower": 0.5, "upper": 0.5},
        )

        # Adding an unknown-effect step yields [1/3, 2/3].
        s3 = apply_begin_step(state, "unknown_channel", 1000)
        apply_finish_step(
            state,
            expected_step_seq=s3,
            cli_trigger="unknown",
            cli_artifact="unknown",
            cli_write="unknown",
            client_receipt="unknown",
            effect_oracle="unknown",
            answer_oracle="unknown",
            day=1000,
        )
        summary3 = summarize_recovery_local(state)
        self.assertAlmostEqual(summary3["bounds"]["single_effect_compliance_bounds"]["lower"], 1 / 3)
        self.assertAlmostEqual(summary3["bounds"]["single_effect_compliance_bounds"]["upper"], 2 / 3)

    def test_only_zero_effects_yields_zero_bounds_and_empty_yields_none(self) -> None:
        empty = fresh_recovery_state("lab", 1000)
        self.assertEqual(
            summarize_recovery_local(empty)["bounds"]["single_effect_compliance_bounds"],
            {"lower": None, "upper": None},
        )
        seq = apply_begin_step(empty, "processing_refusal_expected_none", 1000)
        apply_finish_step(
            empty,
            expected_step_seq=seq,
            cli_trigger="processing_refusal",
            cli_artifact="none",
            cli_write="written",
            client_receipt="read_refusal_only",
            effect_oracle="zero_effects",
            answer_oracle="expected_refusal_honored",
            day=1000,
        )
        self.assertEqual(
            summarize_recovery_local(empty)["bounds"]["single_effect_compliance_bounds"],
            {"lower": 0.0, "upper": 0.0},
        )


class ExplicitEnvConsentTests(unittest.TestCase):
    def test_astra_p2_explicit_env_is_not_frozen_after_init(self) -> None:
        """Astra P2 #3: disabling explicit `env` after `init` MUST block subsequent writes."""
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw) / "ledger"
            root.mkdir(mode=0o700)
            live_env = {"BROXY_FEEDBACK": "1", "BROXY_EFFICIENCY": "1"}
            ledger = RecoveryLedger.init(
                root,
                sample="lab",
                env=live_env,
                day=1000,
                day_provider=lambda: 1000,
            )
            seq = ledger.begin_step("processing_refusal_salvageable")
            before_bytes = ledger.ledger_path.read_bytes()

            # Revoke BROXY_EFFICIENCY on the explicit env dict passed to init!
            live_env["BROXY_EFFICIENCY"] = "0"
            with self.assertRaisesRegex(Refusal, "flags_off"):
                ledger.finish_step(
                    step_seq=seq,
                    cli_trigger="processing_refusal",
                    cli_artifact="safe_summary",
                    cli_write="written",
                    client_receipt="read_summary",
                    effect_oracle="single_effect",
                    answer_oracle="verified_recovered",
                )
            # Per-call override with flags ON CANNOT bypass revoked explicit env!
            with self.assertRaisesRegex(Refusal, "flags_off"):
                ledger.finish_step(
                    step_seq=seq,
                    cli_trigger="processing_refusal",
                    cli_artifact="safe_summary",
                    cli_write="written",
                    client_receipt="read_summary",
                    effect_oracle="single_effect",
                    answer_oracle="verified_recovered",
                    env={"BROXY_FEEDBACK": "1", "BROXY_EFFICIENCY": "1"},
                )
            self.assertEqual(ledger.ledger_path.read_bytes(), before_bytes)

            # Read-only status and post-window expire_step remain allowed when flags are off!
            self.assertEqual(ledger.status()["steps"]["in_flight"], 1)
            ledger.expire_step(step_seq=seq, day=1030)
            self.assertEqual(ledger.status()["steps"]["expired"], 1)

    def test_explicit_env_deletion_and_reopened_instance_and_per_call_veto(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw) / "ledger"
            root.mkdir(mode=0o700)
            live_env = {"BROXY_FEEDBACK": "1", "BROXY_EFFICIENCY": "1"}
            RecoveryLedger.init(root, sample="lab", env=live_env, day=1000, day_provider=lambda: 1000)

            reopened = RecoveryLedger(root, sample="lab", env=live_env, day_provider=lambda: 1000)
            # Per-call opt-out vetoes write even when live_env is ON.
            with self.assertRaisesRegex(Refusal, "flags_off"):
                reopened.begin_step(
                    "unknown_channel",
                    env={"BROXY_FEEDBACK": "1", "BROXY_EFFICIENCY": "0"},
                )
            # Deleting BROXY_FEEDBACK from live_env immediately blocks begin_step.
            del live_env["BROXY_FEEDBACK"]
            with self.assertRaisesRegex(Refusal, "flags_off"):
                reopened.begin_step("unknown_channel")

    def test_mid_lock_consent_revocation_writes_zero_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw) / "ledger"
            root.mkdir(mode=0o700)
            live_env = {"BROXY_FEEDBACK": "1", "BROXY_EFFICIENCY": "1"}
            ledger = RecoveryLedger.init(
                root,
                sample="lab",
                env=live_env,
                day=1000,
                day_provider=lambda: 1000,
            )
            before_bytes = ledger.ledger_path.read_bytes()
            orig_load = ledger._load

            def revoke_during_load() -> dict:
                state = orig_load()
                live_env["BROXY_EFFICIENCY"] = "0"
                return state

            with mock.patch.object(ledger, "_load", side_effect=revoke_during_load):
                with self.assertRaisesRegex(Refusal, "flags_off"):
                    ledger.begin_step("unknown_channel")
            self.assertEqual(ledger.ledger_path.read_bytes(), before_bytes)


if __name__ == "__main__":
    unittest.main()
