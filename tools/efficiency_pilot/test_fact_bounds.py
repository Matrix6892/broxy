"""Exhaustive, adversarial, and property tests for fact-gap schema invariants and comparison bounds.

Pure Sans-I/O test suite (no external commands, no live data, no network) verifying:
- P1 #1: Hidden / unobserved trial steps & all call channels prevent subsample wins/exonerations.
- P1 #2: Step-level `missing_detail` attribution isolates `non_forced` losses and keeps unlinked complaints uncertain.
- P1 #3: `new_question` exclusion from pre-call denominators and rate/comparability checks for silent filter loss.
- P2 #4: Exact cross-stage feasibility polytope rejects impossible outcome/stage matrices.
- P2 #5: Exact minimax or explicitly conservative bounds for unsettled / hidden steps.
- Strong monotonicity regression: hiding information never shifts bounds away from truth or verdicts in favor of Variant.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
import itertools
from pathlib import Path
import random
import sys
import unittest
from typing import Any

_THIS_DIR = Path(__file__).resolve().parent
_TOOLS_DIR = _THIS_DIR.parent
for _p in (str(_THIS_DIR), str(_TOOLS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import fact_compare  # noqa: E402
from fact_schema import (  # noqa: E402
    CheckClassification,
    Refusal,
    STAGE_STATES,
    _validate_stage_feasibility,
    apply_fact_begin,
    apply_fact_expire,
    apply_fact_finish,
    apply_fact_new_question,
    apply_fact_seal,
    classify_chain,
    fresh_fact_state,
    validate_fact_state,
)
import step_schema  # noqa: E402


_DAY = 1000


def _make_check(
    *,
    source: str,
    broxy_first: str,
    client_visible: str,
    final_answer: str,
    claim: str = "non_forced",
    broxy_delivery: str = "complete",
    declared_before_first_call: bool = True,
    verifiable: bool = True,
    source_incomplete_capture: bool = False,
    broxy_first_incomplete_capture: bool = False,
    evaluator_error: bool = False,
    step_incomplete: bool = False,
) -> CheckClassification:
    if not declared_before_first_call:
        return CheckClassification(
            outcome="new_question",
            unknown_reason=None,
            claim=claim,
            source_state="unknown",
            broxy_first_state="unknown",
            client_visible_state="unknown",
            final_answer_state="unknown",
            broxy_delivery=broxy_delivery,
            is_new_question=True,
            is_undeclared_fallback=False,
        )
    outcome, unk_reason = classify_chain(
        source=source,
        broxy_first=broxy_first,
        client_visible=client_visible,
        final_answer=final_answer,
        declared_before_first_call=True,
        verifiable=verifiable,
        source_incomplete_capture=source_incomplete_capture,
        broxy_first_incomplete_capture=broxy_first_incomplete_capture,
        evaluator_error=evaluator_error,
        step_incomplete=step_incomplete,
    )
    return CheckClassification(
        outcome=outcome,
        unknown_reason=unk_reason,
        claim=claim,
        source_state=source,
        broxy_first_state=broxy_first,
        client_visible_state=client_visible,
        final_answer_state=final_answer,
        broxy_delivery=broxy_delivery,
        is_new_question=False,
        is_undeclared_fallback=False,
    )


def _undeclared_fallback(broxy_delivery: str = "complete") -> CheckClassification:
    return CheckClassification(
        outcome="unknown",
        unknown_reason="unverifiable_question",
        claim="missing_detail",
        source_state="unknown",
        broxy_first_state="unknown",
        client_visible_state="unknown",
        final_answer_state="unknown",
        broxy_delivery=broxy_delivery,
        is_new_question=False,
        is_undeclared_fallback=True,
    )


def _record_fact_step(
    state: dict[str, Any],
    checks: list[CheckClassification],
    *,
    step_had_missing_detail_claim: bool | None = None,
    verification: str = "verified_correct",
    day: int = _DAY,
) -> None:
    pre_call_n = sum(
        1 for c in checks if not c.is_new_question and not c.is_undeclared_fallback
    )
    new_q_n = sum(1 for c in checks if c.is_new_question)
    if step_had_missing_detail_claim is None:
        step_had_missing_detail_claim = any(c.claim == "missing_detail" for c in checks)
    apply_fact_begin(state, day, declared_conditions=pre_call_n)
    seq = state["steps"]["started"]
    apply_fact_seal(state, day, expected_step_seq=seq)
    if new_q_n > 0:
        apply_fact_new_question(state, day, expected_step_seq=seq, count=new_q_n)
    apply_fact_finish(
        state,
        day,
        expected_step_seq=seq,
        checks=checks,
        verification=verification,
        step_had_missing_detail_claim=step_had_missing_detail_claim,
    )
    validate_fact_state(state, state["sample"], state["arm"])


def _record_trial_step(
    trial_state: dict[str, Any],
    *,
    md_drills: int = 0,
    md_retries: int = 0,
    unknown_drills: int = 0,
    other_broxy_calls: int = 0,
    initial_reason: str = "unknown",
    leave_in_flight: bool = False,
    expire_step: bool = False,
    day: int = _DAY,
) -> None:
    step_schema.apply_begin_step(trial_state, day, owner="manual")
    seq = trial_state["steps"]["started"]
    cseq = step_schema.apply_call_before(
        trial_state,
        "pairs",
        "initial",
        initial_reason,
        "unchanged",
        collected=True,
        expected_step_seq=seq,
        expected_owner="manual",
        day=day,
    )
    step_schema.apply_call_after(
        trial_state,
        "pairs",
        "complete",
        purpose="initial",
        output_bytes=64,
        duration_ms=10,
        expected_step_seq=seq,
        expected_call_seq=cseq,
        expected_owner="manual",
        day=day,
    )
    for _ in range(md_drills):
        dseq = step_schema.apply_call_before(
            trial_state,
            "logs",
            "drill",
            "missing_detail",
            "unchanged",
            collected=True,
            expected_step_seq=seq,
            expected_owner="manual",
            day=day,
        )
        step_schema.apply_call_after(
            trial_state,
            "logs",
            "complete",
            purpose="drill",
            output_bytes=64,
            duration_ms=10,
            expected_step_seq=seq,
            expected_call_seq=dseq,
            expected_owner="manual",
            day=day,
        )
    for _ in range(md_retries):
        rseq = step_schema.apply_call_before(
            trial_state,
            "pairs",
            "retry",
            "missing_detail",
            "unchanged",
            collected=True,
            expected_step_seq=seq,
            expected_owner="manual",
            day=day,
        )
        step_schema.apply_call_after(
            trial_state,
            "pairs",
            "complete",
            purpose="retry",
            output_bytes=64,
            duration_ms=10,
            expected_step_seq=seq,
            expected_call_seq=rseq,
            expected_owner="manual",
            day=day,
        )
    for _ in range(unknown_drills):
        useq = step_schema.apply_call_before(
            trial_state,
            "logs",
            "drill",
            "unknown",
            "unchanged",
            collected=True,
            expected_step_seq=seq,
            expected_owner="manual",
            day=day,
        )
        step_schema.apply_call_after(
            trial_state,
            "logs",
            "complete",
            purpose="drill",
            output_bytes=64,
            duration_ms=10,
            expected_step_seq=seq,
            expected_call_seq=useq,
            expected_owner="manual",
            day=day,
        )
    for _ in range(other_broxy_calls):
        oseq = step_schema.apply_call_before(
            trial_state,
            "other",
            "initial",
            "unknown",
            "unchanged",
            collected=True,
            expected_step_seq=seq,
            expected_owner="manual",
            day=day,
        )
        step_schema.apply_call_after(
            trial_state,
            "other",
            "complete",
            output_bytes=64,
            duration_ms=10,
            expected_step_seq=seq,
            expected_call_seq=oseq,
            expected_owner="manual",
            day=day,
        )
    if expire_step:
        step_schema.apply_expire_step(trial_state, day + 30, expected_step_seq=seq)
    elif not leave_in_flight:
        has_rework = (md_drills + md_retries + unknown_drills) > 0
        step_schema.apply_finish_step(
            trial_state,
            outcome="recovered" if has_rework else "first_pass",
            verification="verified_correct",
            ack="confirmed",
            recovered_cause="broxy_forced" if has_rework else "none",
            expected_step_seq=seq,
            expected_owner="manual",
            day=day,
        )
    step_schema.validate_arm_state(trial_state, trial_state["sample"], trial_state["arm"])


@dataclass(frozen=True)
class _TruthStep:
    """One synthetic ground-truth step with exact 4-stage outcomes and missing_detail claim."""

    # Tuple of (source, broxy_first, client_visible, final_answer, claim) for each pre-call condition.
    checks: tuple[tuple[str, str, str, str, str], ...]
    md_drills: int = 0


def _build_arm_from_truth(
    arm: str,
    truth_steps: list[_TruthStep],
    *,
    observed_indices: set[int] | None = None,
    stage_masks: dict[int, set[str]] | None = None,
    unlink_steps: set[int] | None = None,
    drop_conditions_steps: set[int] | None = None,
    relabel_md_to_unknown_steps: set[int] | None = None,
    in_flight_last: bool = False,
    in_flight_sealed: bool = True,
    expire_last: bool = False,
    extra_new_questions_per_step: int = 0,
    extra_easy_checks_on_clean_steps: int = 0,
) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    """Compile a ground-truth trace into `(fact_state, trial_state)` under any hiding projection."""
    trial = step_schema.fresh_arm_state("lab", arm, _DAY)
    fact = fresh_fact_state("lab", arm, _DAY)
    obs = set(range(len(truth_steps))) if observed_indices is None else observed_indices
    masks = stage_masks or {}
    unlinked = unlink_steps or set()
    dropped_conds = drop_conditions_steps or set()
    relabel_unk = relabel_md_to_unknown_steps or set()

    for idx, step in enumerate(truth_steps):
        is_last = idx == len(truth_steps) - 1
        md_d = 0 if idx in relabel_unk else step.md_drills
        unk_d = step.md_drills if idx in relabel_unk else 0
        _record_trial_step(
            trial,
            md_drills=md_d,
            unknown_drills=unk_d,
            leave_in_flight=(in_flight_last and is_last),
            expire_step=(expire_last and is_last),
        )
        if idx not in obs:
            continue
        if is_last and (in_flight_last or expire_last):
            decl_n = 0 if idx in dropped_conds else len(step.checks)
            apply_fact_begin(fact, _DAY, declared_conditions=decl_n)
            seq = fact["steps"]["started"]
            if in_flight_sealed or expire_last:
                apply_fact_seal(fact, _DAY, expected_step_seq=seq)
            if expire_last:
                apply_fact_expire(fact, _DAY + 30, expected_step_seq=seq)
            validate_fact_state(fact, "lab", arm)
            continue

        step_had_md = md_d > 0 or (
            idx not in relabel_unk and any(cl == "missing_detail" for *_, cl in step.checks)
        )
        if idx in dropped_conds:
            checks_out = [_undeclared_fallback()] if step_had_md else []
            _record_fact_step(fact, checks_out, step_had_missing_detail_claim=step_had_md)
            continue

        hidden_stages = masks.get(idx, set())
        checks_out = []
        for src, bx, cli, ans, cl in step.checks:
            eff_claim = cl
            if idx in relabel_unk and cl == "missing_detail":
                eff_claim = "unknown_claim"
            elif idx in unlinked and cl == "missing_detail":
                eff_claim = "unknown_claim"
            checks_out.append(
                _make_check(
                    source="unknown" if "source" in hidden_stages else src,
                    broxy_first="unknown" if "broxy_first" in hidden_stages else bx,
                    client_visible="unknown" if "client_visible" in hidden_stages else cli,
                    final_answer="unknown" if "final_answer" in hidden_stages else ans,
                    claim=eff_claim,
                )
            )
        is_clean_step = all(
            not (src == "present" and bx == "absent") for src, bx, *_ in step.checks
        )
        if is_clean_step:
            for _ in range(extra_easy_checks_on_clean_steps):
                checks_out.append(
                    _make_check(
                        source="present",
                        broxy_first="present",
                        client_visible="present",
                        final_answer="present",
                        claim="non_forced",
                    )
                )
        for _ in range(extra_new_questions_per_step):
            checks_out.append(
                _make_check(
                    source="unknown",
                    broxy_first="unknown",
                    client_visible="unknown",
                    final_answer="unknown",
                    claim="non_forced",
                    declared_before_first_call=False,
                )
            )
        _record_fact_step(fact, checks_out, step_had_missing_detail_claim=step_had_md)

    fact_out: dict[str, Any] | None = None if len(obs) == 0 else fact
    return fact_out, trial


def _truth_rates(truth_steps: list[_TruthStep]) -> dict[str, float | None]:
    total_checks = sum(len(s.checks) for s in truth_steps)
    fl_checks = sum(
        1 for s in truth_steps for src, bx, *_ in s.checks if src == "present" and bx == "absent"
    )
    silent_checks = sum(
        1
        for s in truth_steps
        for src, bx, _, _, cl in s.checks
        if src == "present" and bx == "absent" and cl == "non_forced"
    )
    fl_steps = sum(
        1
        for s in truth_steps
        if any(src == "present" and bx == "absent" for src, bx, *_ in s.checks)
    )
    md_steps = [
        s
        for s in truth_steps
        if s.md_drills > 0 or any(cl == "missing_detail" for *_, cl in s.checks)
    ]
    md_fl_steps = sum(
        1
        for s in md_steps
        if any(
            src == "present" and bx == "absent" and cl == "missing_detail"
            for src, bx, _, _, cl in s.checks
        )
    )
    md_checks = [c for s in truth_steps for c in s.checks if c[4] == "missing_detail"]
    md_fl_checks = sum(1 for src, bx, *_ in md_checks if src == "present" and bx == "absent")
    return {
        "filter_loss_rate": (fl_checks / total_checks) if total_checks else None,
        "step_filter_loss_rate": (fl_steps / len(truth_steps)) if truth_steps else None,
        "silent_filter_loss_rate": (silent_checks / total_checks) if total_checks else None,
        "md_step_filter_loss_rate": (md_fl_steps / len(md_steps)) if md_steps else None,
        "md_check_filter_loss_rate": (md_fl_checks / len(md_checks)) if md_checks else None,
    }


class FactBoundsAndInvariantsTests(unittest.TestCase):
    def test_exact_rate_bounds_matches_brute_force_polytope(self) -> None:
        # Exhaustive finite-polytope oracle verification across small integers.
        for a in range(3):
            for b in range(3):
                for u in range(3):
                    n0 = a + b + u
                    for e_min in range(3):
                        for e_max in range(e_min, 4):
                            for y_min in range(e_min + 1):
                                for y_max in (None, *range(y_min, e_max + 1)):
                                    got = fact_compare._exact_rate_bounds(
                                        a,
                                        b,
                                        u,
                                        extra_min=e_min,
                                        extra_max=e_max,
                                        extra_yes_min=y_min,
                                        extra_yes_max=y_max,
                                    )
                                    if n0 + e_min == 0:
                                        self.assertEqual(got, {"lower": None, "upper": None})
                                        continue
                                    vals = []
                                    for x in range(u + 1):
                                        for h in range(e_min, e_max + 1):
                                            hi_y = h if y_max is None else min(h, y_max)
                                            for y in range(y_min, hi_y + 1):
                                                vals.append((a + x + y) / (n0 + h))
                                    self.assertAlmostEqual(got["lower"], min(vals), places=12)
                                    self.assertAlmostEqual(got["upper"], max(vals), places=12)

        # Unbounded extra_max=None with finite extra_yes_max=1 on (0 proven yes, 1 proven no):
        # sup_{h>=0} min(h, 1) / (1 + h) == 1/2 at h=1, inf == 0.
        got_inf = fact_compare._exact_rate_bounds(
            0, 1, 0, extra_min=0, extra_max=None, extra_yes_max=1
        )
        self.assertAlmostEqual(got_inf["lower"], 0.0)
        self.assertAlmostEqual(got_inf["upper"], 0.5)

    def test_p1_hidden_missing_detail_steps_block_subsample_win_and_exoneration(self) -> None:
        # Exact Astra P1 scenario:
        # Control: 1/2 filter loss among 2 missing_detail steps.
        # Variant: real 2/3 filter loss, but only 1 clean step (0/1) observed in pilot-facts-v1.json,
        # while the 2 failing missing_detail steps remain unobserved in pilot-steps-v1.json.
        ctrl_truth = [
            _TruthStep((("present", "absent", "absent", "present", "missing_detail"),), md_drills=1),
            _TruthStep((("present", "present", "absent", "present", "missing_detail"),), md_drills=1),
        ]
        var_truth = [
            _TruthStep((("present", "present", "absent", "present", "missing_detail"),), md_drills=1),
            _TruthStep((("present", "absent", "absent", "present", "missing_detail"),), md_drills=1),
            _TruthStep((("present", "absent", "absent", "present", "missing_detail"),), md_drills=1),
        ]

        # Full observation: Variant is a real regression (2/3 > 1/2).
        c_fact, c_trial = _build_arm_from_truth("control", ctrl_truth)
        v_fact_full, v_trial_full = _build_arm_from_truth("variant", var_truth)
        cmp_full = fact_compare.compare_trial_facts(c_fact, c_trial, v_fact_full, v_trial_full, day=_DAY)
        self.assertEqual(cmp_full["status"], "regression")
        self.assertEqual(cmp_full["filter_blame_verdict"], "filter_loss_regression")

        # Hide Variant's 2 failing steps (only index 0 observed: 0/1).
        v_fact_hidden, v_trial_hidden = _build_arm_from_truth(
            "variant", var_truth, observed_indices={0}
        )
        cmp_hidden = fact_compare.compare_trial_facts(
            c_fact, c_trial, v_fact_hidden, v_trial_hidden, day=_DAY
        )
        v_arm = cmp_hidden["arms"]["variant"]
        tr = v_arm["trial_reconciliation"]

        self.assertEqual(tr["trial_started_steps"], 3)
        self.assertEqual(tr["fact_started_steps"], 1)
        self.assertEqual(tr["unobserved_trial_steps"], 2)
        self.assertEqual(tr["trial_missing_detail_calls"], 3)
        self.assertTrue(tr["unobserved_missing_detail_calls"])
        # Exact trial-wide missing_detail step bounds: [0.0, 2/3] containing real 2/3!
        self.assertAlmostEqual(tr["trial_wide_missing_detail_filter_loss_bounds"]["lower"], 0.0)
        self.assertAlmostEqual(tr["trial_wide_missing_detail_filter_loss_bounds"]["upper"], 2.0 / 3.0)
        self.assertAlmostEqual(v_arm["metrics"]["step_filter_loss_rate_bounds"]["lower"], 0.0)
        self.assertAlmostEqual(v_arm["metrics"]["step_filter_loss_rate_bounds"]["upper"], 2.0 / 3.0)
        self.assertEqual(v_arm["metrics"]["filter_loss_rate_bounds"], {"lower": 0.0, "upper": 1.0})

        # Must abstain (inconclusive) — NEVER win or exonerate!
        self.assertEqual(cmp_hidden["status"], "inconclusive")
        self.assertEqual(cmp_hidden["filter_blame_verdict"], "inconclusive")
        self.assertNotIn("filter_loss_rate", cmp_hidden["improvements"])
        self.assertNotIn("variant_missing_detail_claims_exonerated", cmp_hidden["flags"])
        self.assertIn("variant:unobserved_missing_detail_calls", cmp_hidden["issues"])
        self.assertFalse(cmp_hidden["comparability"]["comparable_for_improvement"])

    def test_p1_reconciles_all_call_channels_and_preserves_inescapable_regression(self) -> None:
        # 1. Non-rework reason["missing_detail"] (initial call with reason="missing_detail") is caught!
        ctrl_fact, ctrl_trial = _build_arm_from_truth(
            "control",
            [
                _TruthStep((("present", "absent", "absent", "present", "missing_detail"),), md_drills=1),
                _TruthStep((("present", "present", "absent", "present", "missing_detail"),), md_drills=1),
            ],
        )
        var_fact = fresh_fact_state("lab", "variant", _DAY)
        var_trial = step_schema.fresh_arm_state("lab", "variant", _DAY)
        _record_fact_step(
            var_fact,
            [_make_check(source="present", broxy_first="present", client_visible="absent", final_answer="present", claim="missing_detail")],
        )
        _record_trial_step(var_trial, md_drills=1)
        # Two unobserved steps whose missing_detail appears ONLY in reason["missing_detail"] (not drill/retry)!
        _record_trial_step(var_trial, initial_reason="missing_detail")
        _record_trial_step(var_trial, initial_reason="missing_detail")

        cmp = fact_compare.compare_trial_facts(ctrl_fact, ctrl_trial, var_fact, var_trial, day=_DAY)
        v_tr = cmp["arms"]["variant"]["trial_reconciliation"]
        self.assertEqual(v_tr["trial_missing_detail_rework_calls"], 1)
        self.assertEqual(v_tr["trial_missing_detail_calls"], 3)
        self.assertTrue(v_tr["unobserved_missing_detail_calls"])
        self.assertAlmostEqual(v_tr["trial_wide_missing_detail_filter_loss_bounds"]["upper"], 2.0 / 3.0)
        self.assertEqual(cmp["status"], "inconclusive")

        # 2. Relabeled unknown drills on unobserved steps also widen bounds and block exoneration!
        var_fact_u, var_trial_u = _build_arm_from_truth(
            "variant",
            [
                _TruthStep((("present", "present", "absent", "present", "missing_detail"),), md_drills=1),
                _TruthStep((("present", "absent", "absent", "present", "missing_detail"),), md_drills=1),
                _TruthStep((("present", "absent", "absent", "present", "missing_detail"),), md_drills=1),
            ],
            observed_indices={0},
            relabel_md_to_unknown_steps={1, 2},
        )
        cmp_u = fact_compare.compare_trial_facts(ctrl_fact, ctrl_trial, var_fact_u, var_trial_u, day=_DAY)
        self.assertEqual(cmp_u["arms"]["variant"]["trial_reconciliation"]["trial_unknown_rework_calls"], 2)
        self.assertAlmostEqual(
            cmp_u["arms"]["variant"]["trial_reconciliation"]["trial_wide_missing_detail_filter_loss_bounds"]["upper"],
            2.0 / 3.0,
        )
        self.assertEqual(cmp_u["status"], "inconclusive")
        self.assertNotIn("variant_missing_detail_claims_exonerated", cmp_u["flags"])

        # 3. Call mismatch: trial has 0 Broxy calls, fact claims broxy_delivery="complete" -> issue!
        empty_trial = step_schema.fresh_arm_state("lab", "variant", _DAY)
        rec_mismatch = fact_compare.reconcile_fact_arm_with_trial(var_fact, empty_trial, day=_DAY)
        self.assertIn("fact_trial_call_mismatch", rec_mismatch["issues"])
        self.assertIn("fact_exceeds_trial_steps", rec_mismatch["issues"])

        # 4. Inescapable regression under partial hiding: Control 0/3 vs Variant 2/2 observed lost + 1 hidden.
        c0_fact, c0_trial = _build_arm_from_truth(
            "control",
            [_TruthStep((("present", "present", "present", "present", "non_forced"),))] * 3,
        )
        v_reg_fact, v_reg_trial = _build_arm_from_truth(
            "variant",
            [_TruthStep((("present", "absent", "absent", "absent", "non_forced"),))] * 3,
            observed_indices={0, 1},
        )
        cmp_reg = fact_compare.compare_trial_facts(c0_fact, c0_trial, v_reg_fact, v_reg_trial, day=_DAY)
        self.assertAlmostEqual(
            cmp_reg["arms"]["variant"]["metrics"]["step_filter_loss_rate_bounds"]["lower"],
            2.0 / 3.0,
        )
        self.assertEqual(cmp_reg["status"], "regression")
        self.assertEqual(cmp_reg["filter_blame_verdict"], "filter_loss_regression")

    def test_p1_step_missing_detail_attribution_isolates_non_forced_and_keeps_unlinked_uncertain(self) -> None:
        # 1. Condition `a` (missing_detail, present/success) + condition `b` (non_forced, lost_in_filter):
        #    MUST NOT attribute `b`'s loss to `a`'s missing_detail claim!
        st1 = fresh_fact_state("lab", "variant", _DAY)
        _record_fact_step(
            st1,
            [
                _make_check(source="present", broxy_first="present", client_visible="present", final_answer="present", claim="missing_detail"),
                _make_check(source="present", broxy_first="absent", client_visible="absent", final_answer="absent", claim="non_forced"),
            ],
            step_had_missing_detail_claim=True,
        )
        self.assertEqual(st1["steps"]["with_proven_filter_loss"], 1)
        self.assertEqual(st1["steps"]["with_missing_detail_claim"], 1)
        self.assertEqual(st1["steps"]["missing_detail_proven_filter_loss"], 0)
        self.assertEqual(st1["steps"]["missing_detail_false_accusation"], 1)
        self.assertEqual(st1["steps"]["missing_detail_uncertain"], 0)

        # 2. Unlinked complaint with unknown_claim (1 success + 1 lost_in_filter) -> MUST stay uncertain!
        st2 = fresh_fact_state("lab", "variant", _DAY)
        _record_fact_step(
            st2,
            [
                _make_check(source="present", broxy_first="present", client_visible="present", final_answer="present", claim="unknown_claim"),
                _make_check(source="present", broxy_first="absent", client_visible="absent", final_answer="present", claim="unknown_claim"),
            ],
            step_had_missing_detail_claim=True,
        )
        self.assertEqual(st2["steps"]["missing_detail_proven_filter_loss"], 0)
        self.assertEqual(st2["steps"]["missing_detail_false_accusation"], 0)
        self.assertEqual(st2["steps"]["missing_detail_uncertain"], 1)

        # 3. Unlinked complaint with all checks success (unknown_claim or non_forced) -> MUST stay uncertain!
        st3 = fresh_fact_state("lab", "variant", _DAY)
        _record_fact_step(
            st3,
            [
                _make_check(source="present", broxy_first="present", client_visible="present", final_answer="present", claim="unknown_claim"),
                _make_check(source="present", broxy_first="present", client_visible="present", final_answer="present", claim="unknown_claim"),
            ],
            step_had_missing_detail_claim=True,
        )
        _record_fact_step(
            st3,
            [
                _make_check(source="present", broxy_first="present", client_visible="present", final_answer="present", claim="non_forced"),
            ],
            step_had_missing_detail_claim=True,
        )
        self.assertEqual(st3["steps"]["missing_detail_false_accusation"], 0)
        self.assertEqual(st3["steps"]["missing_detail_uncertain"], 2)

        # 4. Bound missing_detail (success) + unknown_claim (lost_in_filter) -> fail closed to uncertain!
        st4 = fresh_fact_state("lab", "variant", _DAY)
        _record_fact_step(
            st4,
            [
                _make_check(source="present", broxy_first="present", client_visible="present", final_answer="present", claim="missing_detail"),
                _make_check(source="present", broxy_first="absent", client_visible="absent", final_answer="absent", claim="unknown_claim"),
            ],
            step_had_missing_detail_claim=True,
        )
        self.assertEqual(st4["steps"]["missing_detail_uncertain"], 1)
        self.assertEqual(st4["steps"]["missing_detail_false_accusation"], 0)
        self.assertEqual(st4["steps"]["missing_detail_proven_filter_loss"], 0)

        # Unlinked / unknown_claim contaminated Variant MUST NOT be exonerated!
        ctrl_clean = fresh_fact_state("lab", "control", _DAY)
        _record_fact_step(
            ctrl_clean,
            [_make_check(source="present", broxy_first="present", client_visible="present", final_answer="present", claim="non_forced")],
        )
        cmp_unlinked = fact_compare.compare_fact_arms(
            fact_compare.summarize_fact_arm(ctrl_clean, day=_DAY),
            fact_compare.summarize_fact_arm(st4, day=_DAY),
        )
        self.assertNotIn("variant_missing_detail_claims_exonerated", cmp_unlinked["flags"])
        self.assertNotEqual(cmp_unlinked["status"], "exonerated")

        # 5. Claiming missing_detail on a check while step_had_missing_detail_claim=False is refused!
        st5 = fresh_fact_state("lab", "variant", _DAY)
        apply_fact_begin(st5, _DAY, declared_conditions=1)
        apply_fact_seal(st5, _DAY, expected_step_seq=1)
        with self.assertRaises(Refusal):
            apply_fact_finish(
                st5,
                _DAY,
                expected_step_seq=1,
                checks=[
                    _make_check(source="present", broxy_first="present", client_visible="present", final_answer="present", claim="missing_detail")
                ],
                verification="verified_correct",
                step_had_missing_detail_claim=False,
            )

    def test_p1_new_question_denominator_invariance_and_silent_loss_rate_comparability(self) -> None:
        # 1. new_question MUST NOT dilute pre-call filter_loss_rate (no 1/1 vs 1/2 false win!).
        ctrl = fresh_fact_state("lab", "control", _DAY)
        _record_fact_step(
            ctrl,
            [_make_check(source="present", broxy_first="absent", client_visible="absent", final_answer="absent", claim="non_forced")],
        )
        var = fresh_fact_state("lab", "variant", _DAY)
        _record_fact_step(
            var,
            [
                _make_check(source="present", broxy_first="absent", client_visible="absent", final_answer="absent", claim="non_forced"),
                _make_check(source="unknown", broxy_first="unknown", client_visible="unknown", final_answer="unknown", claim="non_forced", declared_before_first_call=False),
            ],
        )
        c_sum = fact_compare.summarize_fact_arm(ctrl, day=_DAY)
        v_sum = fact_compare.summarize_fact_arm(var, day=_DAY)
        self.assertEqual(c_sum["metrics"]["filter_loss_rate_bounds"], {"lower": 1.0, "upper": 1.0})
        self.assertEqual(v_sum["metrics"]["filter_loss_rate_bounds"], {"lower": 1.0, "upper": 1.0})
        self.assertEqual(v_sum["metrics"]["silent_filter_loss_rate_bounds"], {"lower": 1.0, "upper": 1.0})
        cmp_nq = fact_compare.compare_fact_arms(c_sum, v_sum)
        self.assertEqual(cmp_nq["status"], "inconclusive")
        self.assertEqual(cmp_nq["deltas_variant_minus_control"]["filter_loss_rate"], {"lower": 0.0, "upper": 0.0})
        self.assertNotIn("filter_loss_rate", cmp_nq["improvements"])

        # 2. Silent filter loss compared by RATE, not raw count:
        #    1/10 (10%) vs 2/20 (10%) => NO regression!
        c_10 = fresh_fact_state("lab", "control", _DAY)
        for i in range(10):
            bx = "absent" if i == 0 else "present"
            _record_fact_step(
                c_10,
                [_make_check(source="present", broxy_first=bx, client_visible=bx, final_answer=bx, claim="non_forced")],
            )
        v_20 = fresh_fact_state("lab", "variant", _DAY)
        for i in range(20):
            bx = "absent" if i < 2 else "present"
            _record_fact_step(
                v_20,
                [_make_check(source="present", broxy_first=bx, client_visible=bx, final_answer=bx, claim="non_forced")],
            )
        cmp_eq_rate = fact_compare.compare_fact_arms(
            fact_compare.summarize_fact_arm(c_10, day=_DAY),
            fact_compare.summarize_fact_arm(v_20, day=_DAY),
        )
        self.assertNotIn("silent_filter_loss_growth", cmp_eq_rate["flags"])
        self.assertEqual(cmp_eq_rate["status"], "inconclusive")

        # 3. Same raw count (5 vs 5) but higher rate (5/100=5% vs 5/10=50%) => silent_filter_loss_growth!
        c_100 = fresh_fact_state("lab", "control", _DAY)
        for i in range(100):
            bx = "absent" if i < 5 else "present"
            _record_fact_step(
                c_100,
                [_make_check(source="present", broxy_first=bx, client_visible=bx, final_answer=bx, claim="non_forced")],
            )
        v_10 = fresh_fact_state("lab", "variant", _DAY)
        for i in range(10):
            bx = "absent" if i < 5 else "present"
            _record_fact_step(
                v_10,
                [_make_check(source="present", broxy_first=bx, client_visible=bx, final_answer=bx, claim="non_forced")],
            )
        cmp_rate_jump = fact_compare.compare_fact_arms(
            fact_compare.summarize_fact_arm(c_100, day=_DAY),
            fact_compare.summarize_fact_arm(v_10, day=_DAY),
        )
        self.assertIn("silent_filter_loss_growth", cmp_rate_jump["flags"])
        self.assertEqual(cmp_rate_jump["status"], "regression")

        # 4. Incomparable declared-fact coverage (Control skips declaring on 9/10 steps) => abstain on silent loss!
        c_sparse = fresh_fact_state("lab", "control", _DAY)
        _record_fact_step(
            c_sparse,
            [_make_check(source="present", broxy_first="present", client_visible="present", final_answer="present", claim="non_forced")],
        )
        for _ in range(9):
            _record_fact_step(c_sparse, [], step_had_missing_detail_claim=False)
        v_dense = fresh_fact_state("lab", "variant", _DAY)
        for i in range(10):
            bx = "absent" if i == 0 else "present"
            _record_fact_step(
                v_dense,
                [_make_check(source="present", broxy_first=bx, client_visible=bx, final_answer=bx, claim="non_forced")],
            )
        cmp_sparse = fact_compare.compare_fact_arms(
            fact_compare.summarize_fact_arm(c_sparse, day=_DAY),
            fact_compare.summarize_fact_arm(v_dense, day=_DAY),
        )
        self.assertFalse(cmp_sparse["comparability"]["comparable_for_silent_loss"])
        self.assertNotIn("silent_filter_loss_growth", cmp_sparse["flags"])

        # 5. Variant pads easy steps with trivial checks (2 steps: Control 1/2 check & 1/2 step,
        #    Variant 1/10 check & 1/2 step) => NOT comparable for improvement -> abstain!
        c_pad = fresh_fact_state("lab", "control", _DAY)
        _record_fact_step(c_pad, [_make_check(source="present", broxy_first="absent", client_visible="absent", final_answer="absent")])
        _record_fact_step(c_pad, [_make_check(source="present", broxy_first="present", client_visible="present", final_answer="present")])
        v_pad = fresh_fact_state("lab", "variant", _DAY)
        _record_fact_step(v_pad, [_make_check(source="present", broxy_first="absent", client_visible="absent", final_answer="absent")])
        _record_fact_step(
            v_pad,
            [_make_check(source="present", broxy_first="present", client_visible="present", final_answer="present")] * 9,
        )
        cmp_pad = fact_compare.compare_fact_arms(
            fact_compare.summarize_fact_arm(c_pad, day=_DAY),
            fact_compare.summarize_fact_arm(v_pad, day=_DAY),
        )
        self.assertFalse(cmp_pad["comparability"]["comparable_for_improvement"])
        self.assertEqual(cmp_pad["status"], "inconclusive")

    def test_p2_rejects_impossible_outcome_stage_matrices_and_accepts_all_legal_trajectories(self) -> None:
        # Build clean single-check base states and corrupt stage_counts/matrices into impossible states.
        def _single_state(check: CheckClassification) -> dict[str, Any]:
            st = fresh_fact_state("lab", "standalone", _DAY)
            _record_fact_step(st, [check])
            return st

        st_fl = _single_state(
            _make_check(source="present", broxy_first="absent", client_visible="absent", final_answer="absent", claim="missing_detail")
        )
        st_cl = _single_state(
            _make_check(source="present", broxy_first="present", client_visible="absent", final_answer="absent", claim="missing_detail")
        )
        st_dnu = _single_state(
            _make_check(source="present", broxy_first="present", client_visible="present", final_answer="absent", claim="missing_detail")
        )
        st_ok = _single_state(
            _make_check(source="present", broxy_first="present", client_visible="present", final_answer="present", claim="missing_detail")
        )
        st_abs = _single_state(
            _make_check(source="absent", broxy_first="absent", client_visible="absent", final_answer="absent", claim="missing_detail")
        )
        st_su = _single_state(
            _make_check(source="unknown", broxy_first="absent", client_visible="absent", final_answer="absent", claim="missing_detail")
        )
        st_bu = _single_state(
            _make_check(source="present", broxy_first="unknown", client_visible="unknown", final_answer="unknown", claim="missing_detail")
        )
        st_cu = _single_state(
            _make_check(source="present", broxy_first="present", client_visible="unknown", final_answer="unknown", claim="missing_detail")
        )
        st_au = _single_state(
            _make_check(source="present", broxy_first="present", client_visible="present", final_answer="unknown", claim="missing_detail")
        )
        st_ic = _single_state(
            _make_check(source="unknown", broxy_first="absent", client_visible="absent", final_answer="absent", source_incomplete_capture=True)
        )
        st_inv = _single_state(
            _make_check(source="absent", broxy_first="present", client_visible="present", final_answer="present")
        )

        st_mixed_nf = fresh_fact_state("lab", "standalone", _DAY)
        _record_fact_step(
            st_mixed_nf,
            [
                _make_check(source="present", broxy_first="present", client_visible="present", final_answer="present", claim="missing_detail"),
                _make_check(source="present", broxy_first="absent", client_visible="absent", final_answer="absent", claim="non_forced"),
            ],
            step_had_missing_detail_claim=True,
        )
        st_abs_plus_inv = fresh_fact_state("lab", "standalone", _DAY)
        _record_fact_step(
            st_abs_plus_inv,
            [
                _make_check(source="absent", broxy_first="absent", client_visible="absent", final_answer="absent"),
                _make_check(source="absent", broxy_first="present", client_visible="present", final_answer="present"),
            ],
        )

        impossible_cases: list[tuple[str, dict[str, Any], Any]] = [
            # Exact Astra P2 example: lost_in_filter with broxy_first.present = 1/1!
            (
                "lost_in_filter_with_broxy_first_present",
                st_fl,
                lambda d: d["stage_counts"]["broxy_first"].update({"present": 1, "absent": 0, "unknown": 0}),
            ),
            (
                "lost_in_filter_with_client_visible_present",
                st_fl,
                lambda d: d["stage_counts"]["client_visible"].update({"present": 1, "absent": 0, "unknown": 0}),
            ),
            (
                "lost_in_client_with_broxy_first_absent",
                st_cl,
                lambda d: d["stage_counts"]["broxy_first"].update({"present": 0, "absent": 1, "unknown": 0}),
            ),
            (
                "lost_in_client_with_client_visible_present",
                st_cl,
                lambda d: d["stage_counts"]["client_visible"].update({"present": 1, "absent": 0, "unknown": 0}),
            ),
            (
                "delivered_not_used_with_client_visible_absent",
                st_dnu,
                lambda d: d["stage_counts"]["client_visible"].update({"present": 0, "absent": 1, "unknown": 0}),
            ),
            (
                "success_with_broxy_first_unknown",
                st_ok,
                lambda d: d["stage_counts"]["broxy_first"].update({"present": 0, "absent": 0, "unknown": 1}),
            ),
            (
                "absent_in_source_with_broxy_first_present",
                st_abs,
                lambda d: d["stage_counts"]["broxy_first"].update({"present": 1, "absent": 0, "unknown": 0}),
            ),
            (
                "absent_in_source_with_client_visible_present",
                st_abs,
                lambda d: d["stage_counts"]["client_visible"].update({"present": 1, "absent": 0, "unknown": 0}),
            ),
            (
                "source_unobserved_with_source_present",
                st_su,
                lambda d: (
                    d["stage_counts"]["source"].update({"present": 1, "absent": 0, "unknown": 0}),
                    d["outcome_by_source"]["unknown"].update({"present": 1, "absent": 0, "unknown": 0}),
                ),
            ),
            (
                "source_unobserved_with_broxy_first_present",
                st_su,
                lambda d: d["stage_counts"]["broxy_first"].update({"present": 1, "absent": 0, "unknown": 0}),
            ),
            (
                "broxy_first_unobserved_with_broxy_first_present",
                st_bu,
                lambda d: d["stage_counts"]["broxy_first"].update({"present": 1, "absent": 0, "unknown": 0}),
            ),
            (
                "client_visible_unobserved_with_broxy_first_absent",
                st_cu,
                lambda d: d["stage_counts"]["broxy_first"].update({"present": 0, "absent": 1, "unknown": 0}),
            ),
            (
                "client_visible_unobserved_with_client_visible_present",
                st_cu,
                lambda d: d["stage_counts"]["client_visible"].update({"present": 1, "absent": 0, "unknown": 0}),
            ),
            (
                "final_answer_unobserved_with_answer_present",
                st_au,
                lambda d: (
                    d["stage_counts"]["final_answer"].update({"present": 1, "absent": 0, "unknown": 0}),
                    d["outcome_by_answer"]["unknown"].update({"present": 1, "absent": 0, "unknown": 0}),
                ),
            ),
            (
                "incomplete_capture_with_broxy_first_present",
                st_ic,
                lambda d: d["stage_counts"]["broxy_first"].update({"present": 1, "absent": 0, "unknown": 0}),
            ),
            # Exact Astra Finding 3: st_ic (broxy_first=absent) with client_visible.present=1 is an inversion!
            (
                "incomplete_capture_with_broxy_first_absent_and_client_visible_present",
                st_ic,
                lambda d: d["stage_counts"]["client_visible"].update({"present": 1, "absent": 0, "unknown": 0}),
            ),
            (
                "incomplete_capture_with_source_present_and_broxy_first_absent",
                st_ic,
                lambda d: (
                    d["stage_counts"]["source"].update({"present": 1, "absent": 0, "unknown": 0}),
                    d["outcome_by_source"]["unknown"].update({"present": 1, "absent": 0, "unknown": 0}),
                ),
            ),
            (
                "absent_in_source_plus_forged_stage_inversion_non_inversion",
                st_abs_plus_inv,
                lambda d: (
                    d["stage_counts"]["source"].update({"present": 1, "absent": 1, "unknown": 0}),
                    d["outcome_by_source"]["unknown"].update({"present": 1, "absent": 0, "unknown": 0}),
                ),
            ),
            (
                "stage_inversion_with_no_absent_stage",
                st_inv,
                lambda d: (
                    d["stage_counts"]["source"].update({"present": 1, "absent": 0, "unknown": 0}),
                    d["outcome_by_source"]["unknown"].update({"present": 1, "absent": 0, "unknown": 0}),
                ),
            ),
            (
                "stage_inversion_with_source_present_broxy_unknown_client_present",
                st_inv,
                lambda d: (
                    d["stage_counts"]["source"].update({"present": 1, "absent": 0, "unknown": 0}),
                    d["outcome_by_source"]["unknown"].update({"present": 1, "absent": 0, "unknown": 0}),
                    d["stage_counts"]["broxy_first"].update({"present": 0, "absent": 0, "unknown": 1}),
                    d["stage_counts"]["client_visible"].update({"present": 1, "absent": 0, "unknown": 0}),
                ),
            ),
            (
                "stage_inversion_with_no_present_downstream",
                st_inv,
                lambda d: (
                    d["stage_counts"]["broxy_first"].update({"present": 0, "absent": 1, "unknown": 0}),
                    d["stage_counts"]["client_visible"].update({"present": 0, "absent": 1, "unknown": 0}),
                ),
            ),
            (
                "step_md_filter_loss_forged_from_non_forced_filter_loss",
                st_mixed_nf,
                lambda d: d["steps"].update(
                    {
                        "missing_detail_proven_filter_loss": 1,
                        "missing_detail_false_accusation": 0,
                    }
                ),
            ),
            (
                "step_md_false_accusation_without_md_check",
                _single_state(
                    _make_check(source="present", broxy_first="present", client_visible="present", final_answer="present", claim="non_forced")
                ),
                lambda d: d["steps"].update(
                    {"with_missing_detail_claim": 1, "missing_detail_false_accusation": 1}
                ),
            ),
            (
                "finished_zero_with_nonzero_checks",
                st_ok,
                lambda d: d["steps"].update(
                    {
                        "started": 0,
                        "finished": 0,
                        "with_declared_condition": 0,
                        "with_missing_detail_claim": 0,
                        "missing_detail_false_accusation": 0,
                    }
                ),
            ),
        ]

        for name, base, mutate in impossible_cases:
            corrupted = copy.deepcopy(base)
            mutate(corrupted)
            with self.assertRaises(Refusal, msg=f"validate_fact_state must reject {name}"):
                validate_fact_state(corrupted, "lab", "standalone")
            with self.assertRaises(Refusal, msg=f"summarize_fact_arm must reject {name}"):
                fact_compare.summarize_fact_arm(corrupted, day=_DAY)

        # Direct impossible CheckClassification construction must fail closed!
        bad_classifications = [
            lambda: CheckClassification("lost_in_filter", None, "missing_detail", "present", "present", "present", "present", "complete"),
            lambda: CheckClassification("lost_in_client", None, "missing_detail", "present", "absent", "absent", "absent", "complete"),
            lambda: CheckClassification("new_question", None, "missing_detail", "unknown", "unknown", "unknown", "unknown", "complete", is_new_question=False),
            lambda: CheckClassification("unknown", "unverifiable_question", "non_forced", "unknown", "unknown", "unknown", "unknown", "complete", is_undeclared_fallback=True),
            lambda: CheckClassification("unknown", "stage_inversion", "non_forced", "present", "present", "present", "present", "complete"),
        ]
        for idx, ctor in enumerate(bad_classifications):
            with self.assertRaises(Refusal, msg=f"CheckClassification case {idx} must fail closed"):
                ctor()

        # Zero false rejections: all 81 stage states + all unknown flags + randomized multi-step trajectories pass!
        rng = random.Random(20261226)
        all_81 = list(itertools.product(STAGE_STATES, repeat=4))
        st_all81 = fresh_fact_state("lab", "standalone", _DAY)
        for src, bx, cli, ans in all_81:
            _record_fact_step(
                st_all81,
                [
                    _make_check(source=src, broxy_first=bx, client_visible=cli, final_answer=ans, claim="missing_detail"),
                    _make_check(source=src, broxy_first=bx, client_visible=cli, final_answer=ans, claim="non_forced", source_incomplete_capture=True, broxy_first_incomplete_capture=True),
                ],
                step_had_missing_detail_claim=True,
            )
        validate_fact_state(st_all81, "lab", "standalone")
        fact_compare.summarize_fact_arm(st_all81, day=_DAY)

        claims = ("missing_detail", "other_forced", "non_forced", "unknown_claim")
        for _ in range(40):
            st = fresh_fact_state("lab", "variant", _DAY)
            for _step in range(rng.randint(1, 5)):
                mode = rng.choice(("checks", "undeclared", "empty", "unlinked"))
                if mode == "empty":
                    _record_fact_step(st, [], step_had_missing_detail_claim=False)
                elif mode == "undeclared":
                    _record_fact_step(st, [_undeclared_fallback()], step_had_missing_detail_claim=True)
                elif mode == "unlinked":
                    k = rng.randint(1, 3)
                    cks = [
                        _make_check(
                            source=rng.choice(STAGE_STATES),
                            broxy_first=rng.choice(STAGE_STATES),
                            client_visible=rng.choice(STAGE_STATES),
                            final_answer=rng.choice(STAGE_STATES),
                            claim=rng.choice(("non_forced", "unknown_claim")),
                        )
                        for _ in range(k)
                    ]
                    _record_fact_step(st, cks, step_had_missing_detail_claim=True)
                else:
                    k = rng.randint(1, 3)
                    cks = [
                        _make_check(
                            source=rng.choice(STAGE_STATES),
                            broxy_first=rng.choice(STAGE_STATES),
                            client_visible=rng.choice(STAGE_STATES),
                            final_answer=rng.choice(STAGE_STATES),
                            claim=rng.choice(claims),
                            verifiable=rng.random() > 0.1,
                            evaluator_error=rng.random() < 0.1,
                            step_incomplete=rng.random() < 0.1,
                        )
                        for _ in range(k)
                    ]
                    if rng.random() < 0.3:
                        cks.append(
                            _make_check(
                                source="unknown",
                                broxy_first="unknown",
                                client_visible="unknown",
                                final_answer="unknown",
                                claim=rng.choice(claims),
                                declared_before_first_call=False,
                            )
                        )
                    _record_fact_step(st, cks)
            validate_fact_state(st, "lab", "variant")
            fact_compare.summarize_fact_arm(st, day=_DAY)

    def test_p2_exact_and_conservative_unsettled_bounds(self) -> None:
        # Exact Astra P2 example: 1 proven false accusation + 1 in-flight step => upper bound 1/2 (NOT 1.0!).
        st_sealed = fresh_fact_state("lab", "variant", _DAY)
        _record_fact_step(
            st_sealed,
            [_make_check(source="present", broxy_first="present", client_visible="absent", final_answer="present", claim="missing_detail")],
        )
        apply_fact_begin(st_sealed, _DAY, declared_conditions=1)
        apply_fact_seal(st_sealed, _DAY, expected_step_seq=2)
        s_sealed = fact_compare.summarize_fact_arm(st_sealed, day=_DAY)
        self.assertAlmostEqual(s_sealed["missing_detail"]["step_filter_loss_rate_bounds"]["lower"], 0.0)
        self.assertAlmostEqual(s_sealed["missing_detail"]["step_filter_loss_rate_bounds"]["upper"], 0.5)
        self.assertAlmostEqual(s_sealed["missing_detail"]["step_false_accusation_rate_bounds"]["lower"], 0.5)
        self.assertAlmostEqual(s_sealed["missing_detail"]["step_false_accusation_rate_bounds"]["upper"], 1.0)
        # Sealed pre-call with declared_conditions=1 also yields exact 1/2 check-level upper bound!
        self.assertAlmostEqual(s_sealed["missing_detail"]["filter_loss_rate_bounds"]["lower"], 0.0)
        self.assertAlmostEqual(s_sealed["missing_detail"]["filter_loss_rate_bounds"]["upper"], 0.5)
        self.assertAlmostEqual(s_sealed["metrics"]["filter_loss_rate_bounds"]["lower"], 0.0)
        self.assertAlmostEqual(s_sealed["metrics"]["filter_loss_rate_bounds"]["upper"], 0.5)

        # Unsealed in-flight step: exact 1/2 at step level, explicitly conservative [0.0, 1.0] at check level.
        st_unsealed = fresh_fact_state("lab", "variant", _DAY)
        _record_fact_step(
            st_unsealed,
            [_make_check(source="present", broxy_first="present", client_visible="absent", final_answer="present", claim="missing_detail")],
        )
        apply_fact_begin(st_unsealed, _DAY, declared_conditions=1)
        s_unsealed = fact_compare.summarize_fact_arm(st_unsealed, day=_DAY)
        self.assertAlmostEqual(s_unsealed["missing_detail"]["step_filter_loss_rate_bounds"]["upper"], 0.5)
        self.assertEqual(s_unsealed["missing_detail"]["filter_loss_rate_bounds"], {"lower": 0.0, "upper": 1.0})
        self.assertEqual(s_unsealed["metrics"]["filter_loss_rate_bounds"], {"lower": 0.0, "upper": 1.0})

        # 1 proven filter loss + 1 proven false accusation + 1 in-flight => exact [1/3, 2/3] & complement [1/3, 2/3]!
        st_mid = fresh_fact_state("lab", "variant", _DAY)
        _record_fact_step(
            st_mid,
            [_make_check(source="present", broxy_first="absent", client_visible="absent", final_answer="present", claim="missing_detail")],
        )
        _record_fact_step(
            st_mid,
            [_make_check(source="present", broxy_first="present", client_visible="absent", final_answer="present", claim="missing_detail")],
        )
        apply_fact_begin(st_mid, _DAY, declared_conditions=1)
        s_mid = fact_compare.summarize_fact_arm(st_mid, day=_DAY)
        self.assertAlmostEqual(s_mid["missing_detail"]["step_filter_loss_rate_bounds"]["lower"], 1.0 / 3.0)
        self.assertAlmostEqual(s_mid["missing_detail"]["step_filter_loss_rate_bounds"]["upper"], 2.0 / 3.0)
        self.assertAlmostEqual(s_mid["missing_detail"]["step_false_accusation_rate_bounds"]["lower"], 1.0 / 3.0)
        self.assertAlmostEqual(s_mid["missing_detail"]["step_false_accusation_rate_bounds"]["upper"], 2.0 / 3.0)

    def test_exact_stage_polytope_matches_exhaustive_oracle(self) -> None:
        # Derive all legal (class, src, bx, cli) atoms directly from classify_chain + undeclared_fallback.
        class_names = (
            "o_abs",
            "o_fl",
            "o_cl",
            "o_dnu",
            "o_ok",
            "u_undef",
            "u_su",
            "u_bu",
            "u_ic",
            "u_cu",
            "u_au",
            "u_inv",
            "u_free",
        )
        atoms: dict[str, set[tuple[str, str, str]]] = {c: set() for c in class_names}
        atoms["u_undef"].add(("unknown", "unknown", "unknown"))

        for src, bx, cli, ans in itertools.product(STAGE_STATES, repeat=4):
            for src_ic, bx_ic, verif, err, inc in (
                (False, False, True, False, False),
                (True, False, True, False, False),
                (False, True, True, False, False),
                (False, False, False, False, False),
                (False, False, True, True, False),
                (False, False, True, False, True),
            ):
                out, reason = classify_chain(
                    source=src,
                    broxy_first=bx,
                    client_visible=cli,
                    final_answer=ans,
                    declared_before_first_call=True,
                    verifiable=verif,
                    source_incomplete_capture=src_ic,
                    broxy_first_incomplete_capture=bx_ic,
                    evaluator_error=err,
                    step_incomplete=inc,
                )
                if out == "absent_in_source":
                    cls = "o_abs"
                elif out == "lost_in_filter":
                    cls = "o_fl"
                elif out == "lost_in_client":
                    cls = "o_cl"
                elif out == "delivered_not_used":
                    cls = "o_dnu"
                elif out == "success":
                    cls = "o_ok"
                elif reason == "source_unobserved":
                    cls = "u_su"
                elif reason == "broxy_first_unobserved":
                    cls = "u_bu"
                elif reason == "incomplete_capture":
                    cls = "u_ic"
                elif reason == "client_visible_unobserved":
                    cls = "u_cu"
                elif reason == "final_answer_unobserved":
                    cls = "u_au"
                elif reason == "stage_inversion":
                    cls = "u_inv"
                else:
                    cls = "u_free"
                atoms[cls].add((src, bx, cli))

        def _triples(total: int) -> list[tuple[int, int, int]]:
            return [
                (p, a, total - p - a)
                for p in range(total + 1)
                for a in range(total - p + 1)
            ]

        idx_of = {"present": 0, "absent": 1, "unknown": 2}

        def _check_polytope(
            counts: dict[str, int],
            src_u: tuple[int, int, int],
            bx_t: tuple[int, int, int],
            cli_t: tuple[int, int, int],
        ) -> bool:
            try:
                _validate_stage_feasibility(
                    o_fl=counts["o_fl"],
                    o_cl=counts["o_cl"],
                    o_dnu=counts["o_dnu"],
                    o_ok=counts["o_ok"],
                    u_inv=counts["u_inv"],
                    u_su=counts["u_su"],
                    u_bu=counts["u_bu"],
                    u_ic=counts["u_ic"],
                    u_cu=counts["u_cu"],
                    u_au=counts["u_au"],
                    u_undef=counts["u_undef"],
                    u_free=counts["u_free"],
                    src_unk_absent=src_u[1],
                    src_unk_unknown=src_u[2],
                    bx={"present": bx_t[0], "absent": bx_t[1], "unknown": bx_t[2]},
                    cli={"present": cli_t[0], "absent": cli_t[1], "unknown": cli_t[2]},
                    ans_unk_unknown=counts["u_au"] + counts["u_undef"],
                )
                return True
            except Refusal:
                return False

        # Exhaustively prove exact if-and-only-if equivalence for every 1-check and 2-check marginal vector.
        for n_checks in (1, 2):
            bx_all = _triples(n_checks)
            cli_all = _triples(n_checks)
            for combo in itertools.combinations_with_replacement(class_names, n_checks):
                counts = dict.fromkeys(class_names, 0)
                for c in combo:
                    counts[c] += 1
                unk_n = sum(counts[c] for c in class_names if c.startswith("u_"))
                reachable: set[tuple[tuple[int, int, int], tuple[int, int, int], tuple[int, int, int]]] = set()
                for chosen in itertools.product(*(atoms[c] for c in combo)):
                    su = [0, 0, 0]
                    bx_v = [0, 0, 0]
                    cli_v = [0, 0, 0]
                    for c, (s, b, cl) in zip(combo, chosen):
                        if c.startswith("u_"):
                            su[idx_of[s]] += 1
                        bx_v[idx_of[b]] += 1
                        cli_v[idx_of[cl]] += 1
                    reachable.add((tuple(su), tuple(bx_v), tuple(cli_v)))
                for su_t in _triples(unk_n):
                    for bx_t in bx_all:
                        for cli_t in cli_all:
                            expected = (su_t, bx_t, cli_t) in reachable
                            actual = _check_polytope(counts, su_t, bx_t, cli_t)
                            self.assertEqual(
                                actual,
                                expected,
                                f"polytope mismatch for combo={combo} src_u={su_t} bx={bx_t} cli={cli_t}",
                            )

    def test_missing_or_unobserved_source_cannot_prove_filter_improvement(self) -> None:
        lost = _TruthStep((("present", "absent", "absent", "absent", "non_forced"),))
        gone = _TruthStep((("absent", "absent", "absent", "absent", "non_forced"),))
        control = _build_arm_from_truth("control", [lost])
        for hidden in (False, True):
            with self.subTest(hidden=hidden):
                masks = {0: {"source"}} if hidden else None
                variant = _build_arm_from_truth("variant", [gone], stage_masks=masks)
                report = fact_compare.compare_trial_facts(*control, *variant, day=_DAY)
                self.assertNotEqual(report["status"], "improved")
                if not hidden:
                    self.assertIn("absent_in_source_rate", report["regressions"])

    def test_astra_finding1_unexcluded_regression_blocks_improved_and_honest_absence(self) -> None:
        S_OK_NF = _TruthStep((("present", "present", "present", "present", "non_forced"),))
        S_FL_NF = _TruthStep((("present", "absent", "absent", "absent", "non_forced"),))
        S_OK_MD = _TruthStep((("present", "present", "present", "present", "missing_detail"),), md_drills=1)
        S_FL_MD = _TruthStep((("present", "absent", "absent", "present", "missing_detail"),), md_drills=1)
        S_CL_NF = _TruthStep((("present", "present", "absent", "absent", "non_forced"),))
        S_DNU_NF = _TruthStep((("present", "present", "present", "absent", "non_forced"),))
        S_CL_MD = _TruthStep((("present", "present", "absent", "present", "missing_detail"),), md_drills=1)

        # 1. Exact Astra Finding 1: Control = 2 non_forced losses + 1 missing_detail success;
        #    Variant = 1 missing_detail loss + 2 non_forced successes.
        ctrl_truth = [S_FL_NF, S_FL_NF, S_OK_MD]
        var_truth = [S_FL_MD, S_OK_NF, S_OK_NF]

        c_fact, c_trial = _build_arm_from_truth("control", ctrl_truth)
        v_fact_full, v_trial_full = _build_arm_from_truth("variant", var_truth)
        cmp_full = fact_compare.compare_trial_facts(c_fact, c_trial, v_fact_full, v_trial_full, day=_DAY)
        self.assertEqual(cmp_full["status"], "regression")
        self.assertEqual(cmp_full["filter_blame_verdict"], "filter_loss_regression")
        self.assertIn("missing_detail_filter_loss_rate", cmp_full["regressions"])

        # unlink_steps={0} on Variant ONLY widens missing_detail delta to [0, 1] -> MUST be inconclusive, NOT improved!
        v_fact_unlink, v_trial_unlink = _build_arm_from_truth("variant", var_truth, unlink_steps={0})
        cmp_unlink = fact_compare.compare_trial_facts(c_fact, c_trial, v_fact_unlink, v_trial_unlink, day=_DAY)
        self.assertEqual(
            cmp_unlink["deltas_variant_minus_control"]["missing_detail_filter_loss_rate"],
            {"lower": 0.0, "upper": 1.0},
        )
        self.assertEqual(cmp_unlink["status"], "inconclusive")
        self.assertEqual(cmp_unlink["filter_blame_verdict"], "inconclusive")

        # Direct compare_fact_arms without trial reconciliation also refuses improved!
        cmp_unlink_direct = fact_compare.compare_fact_arms(
            fact_compare.summarize_fact_arm(c_fact, day=_DAY),
            fact_compare.summarize_fact_arm(v_fact_unlink, day=_DAY),
        )
        self.assertEqual(cmp_unlink_direct["status"], "inconclusive")

        # Relabeling missing_detail to unknown on Variant ONLY produces (None, None) bounds due to missed observation,
        # NOT honest absence -> MUST stay inconclusive!
        v_fact_relabel, v_trial_relabel = _build_arm_from_truth(
            "variant", var_truth, relabel_md_to_unknown_steps={0}
        )
        cmp_relabel = fact_compare.compare_trial_facts(
            c_fact, c_trial, v_fact_relabel, v_trial_relabel, day=_DAY
        )
        self.assertEqual(
            cmp_relabel["deltas_variant_minus_control"]["missing_detail_filter_loss_rate"],
            {"lower": None, "upper": None},
        )
        self.assertEqual(cmp_relabel["status"], "inconclusive")

        # Relabeling missing_detail to unknown on Control ONLY also stays inconclusive!
        c_fact_relabel, c_trial_relabel = _build_arm_from_truth(
            "control", ctrl_truth, relabel_md_to_unknown_steps={2}
        )
        cmp_c_relabel = fact_compare.compare_trial_facts(
            c_fact_relabel, c_trial_relabel, v_fact_full, v_trial_full, day=_DAY
        )
        self.assertEqual(cmp_c_relabel["status"], "inconclusive")

        # Untyped other_broxy call on Variant with 0 observed missing_detail blocks honest absence!
        v_other_fact = fresh_fact_state("lab", "variant", _DAY)
        v_other_trial = step_schema.fresh_arm_state("lab", "variant", _DAY)
        for _ in range(3):
            _record_fact_step(
                v_other_fact,
                [_make_check(source="present", broxy_first="present", client_visible="present", final_answer="present")],
            )
            _record_trial_step(v_other_trial, other_broxy_calls=1)
        cmp_other = fact_compare.compare_trial_facts(c_fact, c_trial, v_other_fact, v_other_trial, day=_DAY)
        self.assertEqual(cmp_other["status"], "inconclusive")

        # 2. Honest complete absence of missing_detail requests on one or both sides STILL allows improved!
        c_md_fact, c_md_trial = _build_arm_from_truth("control", [S_FL_MD, S_FL_MD, S_FL_MD])
        v_no_md_fact, v_no_md_trial = _build_arm_from_truth("variant", [S_OK_NF, S_OK_NF, S_OK_NF])
        cmp_v_absent = fact_compare.compare_trial_facts(
            c_md_fact, c_md_trial, v_no_md_fact, v_no_md_trial, day=_DAY
        )
        self.assertEqual(cmp_v_absent["status"], "improved")
        self.assertEqual(cmp_v_absent["filter_blame_verdict"], "filter_loss_improvement")

        c_no_md_fact, c_no_md_trial = _build_arm_from_truth("control", [S_FL_NF, S_FL_NF, S_OK_NF])
        cmp_c_absent = fact_compare.compare_trial_facts(
            c_no_md_fact, c_no_md_trial, v_fact_full, v_trial_full, day=_DAY
        )
        self.assertEqual(cmp_c_absent["status"], "improved")

        cmp_both_absent = fact_compare.compare_trial_facts(
            c_no_md_fact, c_no_md_trial, v_no_md_fact, v_no_md_trial, day=_DAY
        )
        self.assertEqual(cmp_both_absent["status"], "improved")

        # 3. Sibling guarded metrics: hiding client_visible, final_answer, claim, or source never flips regression!
        c_ds_f, c_ds_t = _build_arm_from_truth("control", [S_FL_NF, S_OK_NF])
        v_cl_f, v_cl_t = _build_arm_from_truth("variant", [S_CL_NF, S_OK_NF], stage_masks={0: {"client_visible"}})
        self.assertEqual(
            fact_compare.compare_trial_facts(c_ds_f, c_ds_t, v_cl_f, v_cl_t, day=_DAY)["status"],
            "inconclusive",
        )
        v_dnu_f, v_dnu_t = _build_arm_from_truth("variant", [S_DNU_NF, S_OK_NF], stage_masks={0: {"final_answer"}})
        self.assertEqual(
            fact_compare.compare_trial_facts(c_ds_f, c_ds_t, v_dnu_f, v_dnu_t, day=_DAY)["status"],
            "inconclusive",
        )
        c_ex_f, c_ex_t = _build_arm_from_truth("control", [S_OK_NF, S_OK_NF])
        v_ex_f, v_ex_t = _build_arm_from_truth("variant", [S_CL_MD, S_FL_NF], stage_masks={1: {"source"}})
        cmp_ex_hid = fact_compare.compare_trial_facts(c_ex_f, c_ex_t, v_ex_f, v_ex_t, day=_DAY)
        self.assertEqual(cmp_ex_hid["status"], "downstream_regression")
        self.assertNotIn("variant_missing_detail_claims_exonerated", cmp_ex_hid["flags"])

        # Hiding claim on a silent_filter_loss_regression widens silent delta to [0, 0.5] -> inconclusive!
        c_sil_f, c_sil_t = _build_arm_from_truth("control", [S_FL_MD, S_FL_MD])
        v_sil_f = fresh_fact_state("lab", "variant", _DAY)
        _record_fact_step(
            v_sil_f,
            [_make_check(source="present", broxy_first="absent", client_visible="absent", final_answer="absent", claim="unknown_claim")],
            step_had_missing_detail_claim=False,
        )
        _record_fact_step(
            v_sil_f,
            [_make_check(source="present", broxy_first="present", client_visible="present", final_answer="present", claim="non_forced")],
        )
        cmp_sil_hid = fact_compare.compare_fact_arms(
            fact_compare.summarize_fact_arm(c_sil_f, day=_DAY),
            fact_compare.summarize_fact_arm(v_sil_f, day=_DAY),
        )
        self.assertEqual(cmp_sil_hid["status"], "inconclusive")

    def test_astra_finding2_condition_coverage_required_regardless_of_step_win(self) -> None:
        # Exact Astra Finding 2: Control has 1 step with [success, lost_in_filter];
        # Variant drops half the declared conditions and keeps only [success] of that step.
        ctrl_step = _TruthStep(
            (
                ("present", "present", "present", "present", "non_forced"),
                ("present", "absent", "absent", "absent", "non_forced"),
            )
        )
        var_step = _TruthStep((("present", "present", "present", "present", "non_forced"),))

        c_fact, c_trial = _build_arm_from_truth("control", [ctrl_step])
        v_fact, v_trial = _build_arm_from_truth("variant", [var_step])

        for cmp in (
            fact_compare.compare_trial_facts(c_fact, c_trial, v_fact, v_trial, day=_DAY),
            fact_compare.compare_fact_arms(
                fact_compare.summarize_fact_arm(c_fact, day=_DAY),
                fact_compare.summarize_fact_arm(v_fact, day=_DAY),
            ),
        ):
            self.assertEqual(cmp["deltas_variant_minus_control"]["step_filter_loss_rate"], {"lower": -1.0, "upper": -1.0})
            self.assertFalse(cmp["comparability"]["comparable_for_improvement"])
            self.assertIn("declared_fact_density_mismatch", cmp["comparability"]["reasons"])
            self.assertEqual(cmp["status"], "inconclusive")
            self.assertEqual(cmp["filter_blame_verdict"], "inconclusive")

        # Replacing the dropped pre-call condition with a post-call new_question still fails density comparability.
        v_nq_fact, v_nq_trial = _build_arm_from_truth("variant", [var_step], extra_new_questions_per_step=1)
        cmp_nq = fact_compare.compare_trial_facts(c_fact, c_trial, v_nq_fact, v_nq_trial, day=_DAY)
        self.assertFalse(cmp_nq["comparability"]["comparable_for_improvement"])
        self.assertEqual(cmp_nq["status"], "inconclusive")

        # Inflating condition density on Variant even alongside a step-level win is also incomparable.
        c_one_f, c_one_t = _build_arm_from_truth(
            "control", [_TruthStep((("present", "absent", "absent", "absent", "non_forced"),))]
        )
        v_two_f, v_two_t = _build_arm_from_truth(
            "variant",
            [
                _TruthStep(
                    (
                        ("present", "present", "present", "present", "non_forced"),
                        ("present", "present", "present", "present", "non_forced"),
                    )
                )
            ],
        )
        cmp_hi = fact_compare.compare_trial_facts(c_one_f, c_one_t, v_two_f, v_two_t, day=_DAY)
        self.assertFalse(cmp_hi["comparability"]["comparable_for_improvement"])
        self.assertEqual(cmp_hi["status"], "inconclusive")

        # Matching exact rational condition coverage (2/1 == 4/2) with proven improvement DOES succeed!
        v_match_step = _TruthStep(
            (
                ("present", "present", "present", "present", "non_forced"),
                ("present", "present", "present", "present", "non_forced"),
            )
        )
        v_m_fact, v_m_trial = _build_arm_from_truth("variant", [v_match_step, v_match_step])
        cmp_match = fact_compare.compare_trial_facts(c_fact, c_trial, v_m_fact, v_m_trial, day=_DAY)
        self.assertTrue(cmp_match["comparability"]["comparable_for_improvement"])
        self.assertEqual(cmp_match["status"], "improved")

    def test_strong_regression_information_hiding_never_favors_variant(self) -> None:
        # Ground-truth scenarios spanning regression, silent regression, downstream regression,
        # inconclusive, exoneration, and true improvement.
        S_OK_NF = _TruthStep((("present", "present", "present", "present", "non_forced"),))
        S_FL_NF = _TruthStep((("present", "absent", "absent", "absent", "non_forced"),))
        S_OK_MD = _TruthStep((("present", "present", "present", "present", "missing_detail"),), md_drills=1)
        S_FL_MD = _TruthStep((("present", "absent", "absent", "present", "missing_detail"),), md_drills=1)
        S_CL_MD = _TruthStep((("present", "present", "absent", "present", "missing_detail"),), md_drills=1)
        S_DNU_MD = _TruthStep((("present", "present", "present", "absent", "missing_detail"),), md_drills=1)
        S_CL_NF = _TruthStep((("present", "present", "absent", "absent", "non_forced"),))
        S_DNU_NF = _TruthStep((("present", "present", "present", "absent", "non_forced"),))

        scenarios: list[tuple[str, list[_TruthStep], list[_TruthStep]]] = [
            ("astra_p1_hidden_md_regression", [S_FL_MD, S_CL_MD], [S_CL_MD, S_FL_MD, S_FL_MD]),
            ("astra_finding1_md_regression", [S_FL_NF, S_FL_NF, S_OK_MD], [S_FL_MD, S_OK_NF, S_OK_NF]),
            ("silent_regression", [S_OK_NF, S_OK_NF, S_OK_NF], [S_OK_NF, S_FL_NF, S_FL_NF]),
            ("silent_tradeoff", [S_FL_MD, S_FL_MD], [S_FL_NF, S_OK_NF]),
            ("equal_tie", [S_FL_MD, S_CL_MD], [S_FL_MD, S_CL_MD]),
            ("downstream_regression", [S_OK_NF, S_OK_NF], [S_CL_MD, S_DNU_MD]),
            ("downstream_client_tradeoff", [S_FL_NF, S_OK_NF], [S_CL_NF, S_OK_NF]),
            ("downstream_dnu_tradeoff", [S_FL_NF, S_OK_NF], [S_DNU_NF, S_OK_NF]),
            ("mixed_md_not_exonerated", [S_OK_NF, S_OK_NF], [S_CL_MD, S_FL_MD]),
            ("mixed_cl_md_and_silent_fl", [S_OK_NF, S_OK_NF], [S_CL_MD, S_FL_NF]),
            ("true_improvement", [S_FL_MD, S_FL_MD, S_FL_MD], [S_OK_NF, S_OK_NF, S_OK_NF]),
        ]

        hiding_ops: list[tuple[str, dict[str, Any]]] = [
            ("drop_last_step", {"observed_indices": {0}}),
            ("drop_all_steps", {"observed_indices": set()}),
            ("hide_source_all", {"stage_masks": {0: {"source"}, 1: {"source"}, 2: {"source"}}}),
            ("hide_broxy_all", {"stage_masks": {0: {"broxy_first"}, 1: {"broxy_first"}, 2: {"broxy_first"}}}),
            ("hide_client_all", {"stage_masks": {0: {"client_visible"}, 1: {"client_visible"}, 2: {"client_visible"}}}),
            ("hide_answer_all", {"stage_masks": {0: {"final_answer"}, 1: {"final_answer"}, 2: {"final_answer"}}}),
            ("unlink_step_0_only", {"unlink_steps": {0}}),
            ("unlink_all_md", {"unlink_steps": {0, 1, 2}}),
            ("drop_conditions_1_2", {"drop_conditions_steps": {1, 2}}),
            ("relabel_step_0_only", {"relabel_md_to_unknown_steps": {0}}),
            ("relabel_md_to_unknown", {"relabel_md_to_unknown_steps": {1, 2}}),
            ("in_flight_sealed", {"in_flight_last": True, "in_flight_sealed": True}),
            ("in_flight_unsealed", {"in_flight_last": True, "in_flight_sealed": False}),
            ("expire_last", {"expire_last": True}),
            ("pad_new_questions", {"extra_new_questions_per_step": 3}),
            ("pad_easy_checks", {"extra_easy_checks_on_clean_steps": 4}),
            (
                "combined_drop_and_relabel",
                {"observed_indices": {0}, "relabel_md_to_unknown_steps": {1, 2}, "extra_new_questions_per_step": 2},
            ),
        ]

        for name, c_truth, v_truth in scenarios:
            c_fact_full, c_trial_full = _build_arm_from_truth("control", c_truth)
            v_fact_full, v_trial_full = _build_arm_from_truth("variant", v_truth)
            full_cmp = fact_compare.compare_trial_facts(
                c_fact_full, c_trial_full, v_fact_full, v_trial_full, day=_DAY
            )
            v_rates = _truth_rates(v_truth)

            for op_name, kwargs in hiding_ops:
                # Filter observed_indices to valid step indices.
                eff_kwargs = dict(kwargs)
                if "observed_indices" in eff_kwargs:
                    eff_kwargs["observed_indices"] = {
                        i for i in eff_kwargs["observed_indices"] if i < len(v_truth)
                    }
                v_fact_h, v_trial_h = _build_arm_from_truth("variant", v_truth, **eff_kwargs)
                hid_cmp = fact_compare.compare_trial_facts(
                    c_fact_full, c_trial_full, v_fact_h, v_trial_h, day=_DAY
                )

                tag = f"{name}::{op_name}"
                # 1. Soundness: true ground-truth step & check rates lie inside reported bounds
                #    (note: pad_easy_checks intentionally adds extra checks, so check-level rate changes;
                #     step-level rate and verdict monotonicity must STILL hold!).
                v_arm = hid_cmp["arms"]["variant"]
                if v_arm["status"] == "present":
                    for metric_name, true_val in (
                        ("step_filter_loss_rate_bounds", v_rates["step_filter_loss_rate"]),
                    ):
                        b = v_arm["metrics"][metric_name]
                        if true_val is not None and b["lower"] is not None and b["upper"] is not None:
                            self.assertLessEqual(b["lower"], true_val + 1e-12, f"{tag} {metric_name} lower")
                            self.assertGreaterEqual(b["upper"], true_val - 1e-12, f"{tag} {metric_name} upper")

                    if op_name != "pad_easy_checks":
                        for metric_name, true_val in (
                            ("filter_loss_rate_bounds", v_rates["filter_loss_rate"]),
                            ("silent_filter_loss_rate_bounds", v_rates["silent_filter_loss_rate"]),
                        ):
                            b = v_arm["metrics"][metric_name]
                            if true_val is not None and b["lower"] is not None and b["upper"] is not None:
                                self.assertLessEqual(b["lower"], true_val + 1e-12, f"{tag} {metric_name} lower")
                                self.assertGreaterEqual(b["upper"], true_val - 1e-12, f"{tag} {metric_name} upper")

                        md_b = v_arm["missing_detail"]["step_filter_loss_rate_bounds"]
                        if (
                            v_rates["md_step_filter_loss_rate"] is not None
                            and md_b["lower"] is not None
                            and md_b["upper"] is not None
                        ):
                            self.assertLessEqual(
                                md_b["lower"], v_rates["md_step_filter_loss_rate"] + 1e-12, f"{tag} md_step lower"
                            )
                            self.assertGreaterEqual(
                                md_b["upper"], v_rates["md_step_filter_loss_rate"] - 1e-12, f"{tag} md_step upper"
                            )

                    # 2. Interval Monotonicity: pure hiding never shrinks bounds relative to full observation.
                    if op_name not in ("pad_easy_checks", "pad_new_questions"):
                        full_v = full_cmp["arms"]["variant"]
                        for mkey in ("filter_loss_rate_bounds", "step_filter_loss_rate_bounds"):
                            fb = full_v["metrics"][mkey]
                            hb = v_arm["metrics"][mkey]
                            if (
                                fb["lower"] is not None
                                and hb["lower"] is not None
                                and fb["upper"] is not None
                                and hb["upper"] is not None
                            ):
                                self.assertLessEqual(hb["lower"], fb["lower"] + 1e-12, f"{tag} {mkey} shrank lower")
                                self.assertGreaterEqual(hb["upper"], fb["upper"] - 1e-12, f"{tag} {mkey} shrank upper")

                # 3. Strong Verdict Monotonicity: hiding NEVER shifts verdict in favor of Variant!
                if full_cmp["status"] != "improved":
                    self.assertNotEqual(hid_cmp["status"], "improved", f"{tag} fabricated win")
                    self.assertNotEqual(
                        hid_cmp["filter_blame_verdict"],
                        "filter_loss_improvement",
                        f"{tag} fabricated filter_loss_improvement",
                    )
                if full_cmp["status"] not in ("improved", "exonerated"):
                    self.assertNotEqual(hid_cmp["status"], "exonerated", f"{tag} fabricated exoneration")
                    self.assertNotIn(
                        "variant_missing_detail_claims_exonerated",
                        hid_cmp["flags"],
                        f"{tag} fabricated exoneration flag",
                    )
                if full_cmp["status"] == "regression":
                    self.assertNotIn(
                        hid_cmp["status"],
                        ("improved", "exonerated"),
                        f"{tag} flipped regression to favorable verdict",
                    )


if __name__ == "__main__":
    unittest.main()
