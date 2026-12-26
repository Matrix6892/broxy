"""Pure Sans-I/O fact-gap summary, trial reconciliation, and Control-vs-Variant comparison.

Operates exclusively on closed joint integer sums from `pilot-facts-v1.json`
(and optionally `pilot-steps-v1.json`), producing conservative `[lower, upper]`
uncertainty bounds that separate proven filter losses from proven false filter
accusations (`new_question`, `absent_in_source`, `lost_in_client`,
`delivered_not_used`, redundant `success`, and filter-exonerated `unknown`)
while honestly propagating every unobserved stage or uninstrumented trial step.

Designed for direct import by `step_compare.py` and `trial_cli.py`.
"""

from __future__ import annotations

from typing import Any

if __package__:
    from .fact_schema import (
        CHAIN_OUTCOMES,
        CLIENT_EXONERATED_UNKNOWN_REASONS,
        DETAIL_CLAIMS,
        FILTER_EXONERATED_UNKNOWN_REASONS,
        FILTER_POSSIBLE_UNKNOWN_REASONS,
        NON_FILTER_PROVEN_OUTCOMES,
        STAGE_NAMES,
        UNKNOWN_REASONS,
    )
else:
    from fact_schema import (  # type: ignore[no-redef]
        CHAIN_OUTCOMES,
        CLIENT_EXONERATED_UNKNOWN_REASONS,
        DETAIL_CLAIMS,
        FILTER_EXONERATED_UNKNOWN_REASONS,
        FILTER_POSSIBLE_UNKNOWN_REASONS,
        NON_FILTER_PROVEN_OUTCOMES,
        STAGE_NAMES,
        UNKNOWN_REASONS,
    )


_EPS = 1e-12

# Which unknown reasons could correspond to each outcome class (fail-closed sets).
_ABSENT_SOURCE_POSSIBLE_UNKNOWN = frozenset((
    "unverifiable_question",
    "source_unobserved",
    "broxy_first_unobserved",
    "incomplete_capture",
    "evaluator_error",
    "stage_inversion",
    "step_incomplete",
))

_CLIENT_LOSS_POSSIBLE_UNKNOWN = (
    frozenset(UNKNOWN_REASONS)
    - frozenset(("source_unobserved",))
    - CLIENT_EXONERATED_UNKNOWN_REASONS
)

_DELIVERED_NOT_USED_POSSIBLE_UNKNOWN = (
    frozenset(UNKNOWN_REASONS) - frozenset(("source_unobserved",))
)

_SUCCESS_POSSIBLE_UNKNOWN = (
    frozenset(UNKNOWN_REASONS) - frozenset(("source_unobserved",))
)

_NEW_QUESTION_POSSIBLE_UNKNOWN = frozenset((
    "unverifiable_question",
    "step_incomplete",
))


def _ratio(num: int | float | None, den: int | float | None) -> float | None:
    if num is None or den is None or den == 0:
        return None
    return num / den


def _rate_bounds(
    guaranteed: int,
    uncertain: int,
    total_lower: int,
    total_upper: int,
) -> dict[str, float | None]:
    if total_lower <= 0 or total_upper <= 0:
        return {"lower": None, "upper": None}
    low = max(0, min(guaranteed, total_upper)) / total_upper
    high = max(0, min(guaranteed + uncertain, total_lower)) / total_lower
    if high < low:
        high = low
    return {"lower": low, "upper": high}


def _interval_delta(
    variant_bounds: dict[str, float | None],
    control_bounds: dict[str, float | None],
) -> dict[str, float | None]:
    v_lo, v_hi = variant_bounds["lower"], variant_bounds["upper"]
    c_lo, c_hi = control_bounds["lower"], control_bounds["upper"]
    d_lo = (v_lo - c_hi) if (v_lo is not None and c_hi is not None) else None
    d_hi = (v_hi - c_lo) if (v_hi is not None and c_lo is not None) else None
    return {"lower": d_lo, "upper": d_hi}


def _proven_higher(delta: dict[str, float | None]) -> bool:
    return delta["lower"] is not None and delta["lower"] > _EPS


def _proven_lower(delta: dict[str, float | None]) -> bool:
    return delta["upper"] is not None and delta["upper"] < -_EPS


def _null_bounds() -> dict[str, float | None]:
    return {"lower": None, "upper": None}


def summarize_fact_arm(
    state: dict[str, Any] | None,
    *,
    day: int | None = None,
) -> dict[str, Any]:
    """Summarize one arm's closed fact-gap sums with exact conservative bounds."""
    if state is None:
        return {
            "status": "missing",
            "steps": None,
            "checks": None,
            "outcomes": dict.fromkeys(CHAIN_OUTCOMES, 0),
            "claims": dict.fromkeys(DETAIL_CLAIMS, 0),
            "unknown_reasons": dict.fromkeys(UNKNOWN_REASONS, 0),
            "missing_detail": {
                "checks": 0,
                "proven_filter_loss": 0,
                "proven_false_accusations": 0,
                "proven_false_accusation_breakdown": dict.fromkeys(sorted(NON_FILTER_PROVEN_OUTCOMES), 0),
                "filter_exonerated_unknown": 0,
                "filter_possible_unknown": 0,
                "filter_loss_rate_bounds": _null_bounds(),
                "false_accusation_rate_bounds": _null_bounds(),
                "step_total": 0,
                "step_proven_filter_loss": 0,
                "step_false_accusation": 0,
                "step_uncertain": 0,
                "step_filter_loss_rate_bounds": _null_bounds(),
                "step_false_accusation_rate_bounds": _null_bounds(),
            },
            "metrics": {
                "filter_loss_rate_bounds": _null_bounds(),
                "client_loss_rate_bounds": _null_bounds(),
                "delivered_not_used_rate_bounds": _null_bounds(),
                "absent_in_source_rate_bounds": _null_bounds(),
                "new_question_rate_bounds": _null_bounds(),
                "end_to_end_success_rate_bounds": _null_bounds(),
                "unknown_rate": None,
                "fact_step_coverage": None,
                "source_observed_share": None,
                "broxy_first_observed_share": None,
                "client_observed_share": None,
                "answer_observed_share": None,
            },
            "filter_loss_diagnostics": {
                "total": 0,
                "recovered_in_answer": 0,
                "failed_in_answer": 0,
                "answer_unknown": 0,
                "on_complete_delivery": 0,
                "on_incomplete_delivery": 0,
                "on_other_delivery": 0,
                "silent_without_missing_detail": 0,
            },
            "issues": ["missing_fact_ledger"],
            "blind_spots": ["missing_fact_ledger"],
        }

    steps = state["steps"]
    checks = state["checks"]
    outcomes = state["outcomes"]
    claims = state["claims"]
    obc = state["outcome_by_claim"]
    unk = state["unknown_reasons"]
    ubc = state["unknown_by_claim"]
    stages = state["stage_counts"]
    oba = state["outcome_by_answer"]
    obd = state["outcome_by_broxy_delivery"]

    total_checks = checks["total"]
    non_new_checks = total_checks - outcomes["new_question"]
    in_flight = steps["in_flight"]
    expired = steps["expired"]
    finished = steps["finished"]

    def _unk_sum(reasons: frozenset[str], claim: str | None = None) -> int:
        if claim is None:
            return sum(unk[r] for r in reasons)
        return sum(ubc[r][claim] for r in reasons)

    unk_filter_possible = _unk_sum(FILTER_POSSIBLE_UNKNOWN_REASONS)
    unk_client_possible = _unk_sum(_CLIENT_LOSS_POSSIBLE_UNKNOWN)
    unk_dnu_possible = _unk_sum(_DELIVERED_NOT_USED_POSSIBLE_UNKNOWN)
    unk_absent_src_possible = _unk_sum(_ABSENT_SOURCE_POSSIBLE_UNKNOWN)
    unk_new_q_possible = _unk_sum(_NEW_QUESTION_POSSIBLE_UNKNOWN)
    unk_success_possible = _unk_sum(_SUCCESS_POSSIBLE_UNKNOWN)

    # Check-level `missing_detail` decomposition.
    md_checks = claims["missing_detail"]
    md_filter_loss = obc["lost_in_filter"]["missing_detail"]
    md_false_breakdown = {
        o: obc[o]["missing_detail"] for o in sorted(NON_FILTER_PROVEN_OUTCOMES)
    }
    md_proven_false = sum(md_false_breakdown.values())
    md_filter_exon_unk = _unk_sum(FILTER_EXONERATED_UNKNOWN_REASONS, "missing_detail")
    md_filter_poss_unk = _unk_sum(FILTER_POSSIBLE_UNKNOWN_REASONS, "missing_detail")

    md_filter_loss_bounds = _rate_bounds(
        md_filter_loss, md_filter_poss_unk, md_checks, md_checks
    )
    md_false_acc_bounds = _rate_bounds(
        md_proven_false + md_filter_exon_unk, md_filter_poss_unk, md_checks, md_checks
    )

    # Step-level `missing_detail` decomposition.
    md_steps = steps["with_missing_detail_claim"]
    md_step_filter = steps["missing_detail_proven_filter_loss"]
    md_step_false = steps["missing_detail_false_accusation"]
    md_step_unc = steps["missing_detail_uncertain"]
    md_step_filter_bounds = _rate_bounds(
        md_step_filter, md_step_unc + in_flight + expired, md_steps, md_steps + in_flight + expired
    )
    md_step_false_bounds = _rate_bounds(
        md_step_false, md_step_unc + in_flight + expired, md_steps, md_steps + in_flight + expired
    )

    # Filter-loss breakdown (how often recovered vs failed, compression vs refusal).
    fl_total = outcomes["lost_in_filter"]
    fl_complete = obd["lost_in_filter"]["complete"]
    fl_incomplete = obd["lost_in_filter"]["partial"] + obd["lost_in_filter"]["failed"]
    fl_other = obd["lost_in_filter"]["unknown"] + obd["lost_in_filter"]["no_broxy_call"]

    def _stage_obs_share(stage_name: str) -> float | None:
        row = stages[stage_name]
        return _ratio(row["present"] + row["absent"], non_new_checks)

    issues: list[str] = []
    blind_spots: list[str] = []
    if in_flight:
        issues.append("in_flight_fact_step")
        blind_spots.append("in_flight_fact_step")
    if expired:
        blind_spots.append("expired_fact_steps")
    if day is not None and not (state["last"] <= day < state["start"] + 30):
        issues.append("outside_window")
    if unk["stage_inversion"]:
        issues.append("stage_inversion_detected")
        blind_spots.append("stage_inversion_detected")
    if unk["evaluator_error"]:
        issues.append("fact_evaluator_error")
        blind_spots.append("fact_evaluator_error")
    if unk["source_unobserved"]:
        blind_spots.append("source_unobserved_filter_ambiguity")
    if unk["broxy_first_unobserved"]:
        blind_spots.append("broxy_first_unobserved")
    if unk["client_visible_unobserved"]:
        blind_spots.append("client_visible_unobserved")
    if unk["final_answer_unobserved"]:
        blind_spots.append("final_answer_unobserved")
    if unk["unverifiable_question"]:
        blind_spots.append("unverifiable_questions")
    if unk["incomplete_capture"]:
        blind_spots.append("incomplete_stage_capture")
    if unk["step_incomplete"]:
        issues.append("incomplete_step_accounting")
        blind_spots.append("incomplete_step_accounting")
    if steps["without_declared_condition"]:
        blind_spots.append("steps_without_declared_conditions")
    if state["outcome_by_source"]["lost_in_client"]["unknown"] or state["outcome_by_source"]["delivered_not_used"]["unknown"] or state["outcome_by_source"]["success"]["unknown"]:
        blind_spots.append("downstream_localized_without_raw_source")

    return {
        "status": "present",
        "sample": state["sample"],
        "arm": state["arm"],
        "start_day": state["start"],
        "last_day": state["last"],
        "steps": dict(steps),
        "checks": dict(checks),
        "outcomes": dict(outcomes),
        "claims": dict(claims),
        "outcome_by_claim": {o: dict(obc[o]) for o in CHAIN_OUTCOMES},
        "unknown_reasons": dict(unk),
        "unknown_by_claim": {r: dict(ubc[r]) for r in UNKNOWN_REASONS},
        "stage_counts": {st: dict(stages[st]) for st in STAGE_NAMES},
        "outcome_by_source": {o: dict(state["outcome_by_source"][o]) for o in CHAIN_OUTCOMES},
        "outcome_by_answer": {o: dict(oba[o]) for o in CHAIN_OUTCOMES},
        "outcome_by_broxy_delivery": {o: dict(obd[o]) for o in CHAIN_OUTCOMES},
        "outcome_by_step_verification": {
            o: dict(state["outcome_by_step_verification"][o]) for o in CHAIN_OUTCOMES
        },
        "missing_detail": {
            "checks": md_checks,
            "proven_filter_loss": md_filter_loss,
            "proven_false_accusations": md_proven_false,
            "proven_false_accusation_breakdown": md_false_breakdown,
            "filter_exonerated_unknown": md_filter_exon_unk,
            "filter_possible_unknown": md_filter_poss_unk,
            "filter_loss_rate_bounds": md_filter_loss_bounds,
            "false_accusation_rate_bounds": md_false_acc_bounds,
            "step_total": md_steps,
            "step_proven_filter_loss": md_step_filter,
            "step_false_accusation": md_step_false,
            "step_uncertain": md_step_unc,
            "step_filter_loss_rate_bounds": md_step_filter_bounds,
            "step_false_accusation_rate_bounds": md_step_false_bounds,
        },
        "metrics": {
            "filter_loss_rate_bounds": _rate_bounds(
                fl_total, unk_filter_possible, total_checks, total_checks
            ),
            "client_loss_rate_bounds": _rate_bounds(
                outcomes["lost_in_client"], unk_client_possible, total_checks, total_checks
            ),
            "delivered_not_used_rate_bounds": _rate_bounds(
                outcomes["delivered_not_used"], unk_dnu_possible, total_checks, total_checks
            ),
            "absent_in_source_rate_bounds": _rate_bounds(
                outcomes["absent_in_source"], unk_absent_src_possible, total_checks, total_checks
            ),
            "new_question_rate_bounds": _rate_bounds(
                outcomes["new_question"], unk_new_q_possible, total_checks, total_checks
            ),
            "end_to_end_success_rate_bounds": _rate_bounds(
                outcomes["success"], unk_success_possible, total_checks, total_checks
            ),
            "unknown_rate": _ratio(outcomes["unknown"], total_checks),
            "fact_step_coverage": _ratio(steps["with_declared_condition"], finished),
            "source_observed_share": _stage_obs_share("source"),
            "broxy_first_observed_share": _stage_obs_share("broxy_first"),
            "client_observed_share": _stage_obs_share("client_visible"),
            "answer_observed_share": _stage_obs_share("final_answer"),
        },
        "filter_loss_diagnostics": {
            "total": fl_total,
            "recovered_in_answer": oba["lost_in_filter"]["present"],
            "failed_in_answer": oba["lost_in_filter"]["absent"],
            "answer_unknown": oba["lost_in_filter"]["unknown"],
            "on_complete_delivery": fl_complete,
            "on_incomplete_delivery": fl_incomplete,
            "on_other_delivery": fl_other,
            "silent_without_missing_detail": obc["lost_in_filter"]["non_forced"],
        },
        "issues": issues,
        "blind_spots": sorted(set(blind_spots)),
    }


def reconcile_fact_arm_with_trial(
    fact_state: dict[str, Any] | None,
    trial_arm_state: dict[str, Any],
    *,
    day: int | None = None,
) -> dict[str, Any]:
    """Cross-check `pilot-facts-v1.json` against `pilot-steps-v1.json` without I/O.

    Detects uninstrumented trial steps and unobserved `missing_detail` calls so
    fact observation coverage gaps cannot hide real filter losses.
    """
    summary = summarize_fact_arm(fact_state, day=day)
    trial_steps = trial_arm_state["steps"]
    trial_started = trial_steps["started"]
    trial_in_flight = trial_steps["in_flight"]
    trial_md_calls = (
        trial_arm_state["drill_reason"]["missing_detail"]
        + trial_arm_state["retry_reason"]["missing_detail"]
    )

    if fact_state is None:
        unobserved_steps = trial_started
        extra_fact_steps = 0
        in_flight_mismatch = False
        unobserved_md = trial_md_calls > 0
        step_coverage_share = 0.0 if trial_started > 0 else None
        trial_md_step_filter_bounds = (
            {"lower": 0.0, "upper": 1.0} if unobserved_md else _null_bounds()
        )
    else:
        fact_steps = fact_state["steps"]
        fact_started = fact_steps["started"]
        unobserved_steps = max(0, trial_started - fact_started)
        extra_fact_steps = max(0, fact_started - trial_started)
        in_flight_mismatch = fact_steps["in_flight"] != trial_in_flight
        unobserved_md = trial_md_calls > 0 and fact_steps["with_missing_detail_claim"] == 0
        step_coverage_share = _ratio(min(fact_started, trial_started), trial_started)
        # Conservative trial-wide bounds on missing_detail steps accounting for unobserved trial steps.
        md_steps = fact_steps["with_missing_detail_claim"]
        md_filter = fact_steps["missing_detail_proven_filter_loss"]
        md_unc = fact_steps["missing_detail_uncertain"] + fact_steps["in_flight"] + fact_steps["expired"]
        min_hidden_md_steps = 1 if (md_steps == 0 and trial_md_calls > 0 and unobserved_steps > 0) else 0
        max_hidden_md_steps = min(unobserved_steps, trial_md_calls)
        trial_md_step_filter_bounds = _rate_bounds(
            md_filter,
            md_unc + max_hidden_md_steps,
            md_steps + min_hidden_md_steps,
            md_steps + max_hidden_md_steps + fact_steps["in_flight"] + fact_steps["expired"],
        )

    issues = list(summary["issues"])
    blind_spots = list(summary["blind_spots"])
    if unobserved_steps > 0:
        blind_spots.append("unobserved_trial_steps")
    if extra_fact_steps > 0:
        issues.append("fact_exceeds_trial_steps")
    if in_flight_mismatch:
        issues.append("fact_trial_in_flight_mismatch")
    if unobserved_md:
        issues.append("unobserved_missing_detail_calls")
        blind_spots.append("unobserved_missing_detail_calls")

    return {
        **summary,
        "trial_reconciliation": {
            "trial_started_steps": trial_started,
            "fact_started_steps": 0 if fact_state is None else fact_state["steps"]["started"],
            "unobserved_trial_steps": unobserved_steps,
            "extra_fact_steps": extra_fact_steps,
            "in_flight_mismatch": in_flight_mismatch,
            "trial_missing_detail_calls": trial_md_calls,
            "fact_missing_detail_steps": (
                0 if fact_state is None else fact_state["steps"]["with_missing_detail_claim"]
            ),
            "unobserved_missing_detail_calls": unobserved_md,
            "fact_trial_step_coverage": step_coverage_share,
            "trial_wide_missing_detail_filter_loss_bounds": trial_md_step_filter_bounds,
        },
        "issues": sorted(set(issues)),
        "blind_spots": sorted(set(blind_spots)),
    }


def compare_fact_arms(
    control_summary: dict[str, Any],
    variant_summary: dict[str, Any],
) -> dict[str, Any]:
    """Compare Control vs Variant localized fact-gap summaries with interval arithmetic."""
    if control_summary["status"] != "present" or variant_summary["status"] != "present":
        blind = sorted(set(control_summary["blind_spots"] + variant_summary["blind_spots"]))
        issues = sorted(
            {f"control:{i}" for i in control_summary["issues"]}
            | {f"variant:{i}" for i in variant_summary["issues"]}
        )
        return {
            "status": "incomplete",
            "deltas_variant_minus_control": {},
            "filter_blame_verdict": "missing_fact_observation",
            "regressions": [],
            "improvements": [],
            "flags": [],
            "issues": issues,
            "blind_spots": blind,
        }

    cm, vm = control_summary["metrics"], variant_summary["metrics"]
    cmd, vmd = control_summary["missing_detail"], variant_summary["missing_detail"]

    deltas = {
        "filter_loss_rate": _interval_delta(
            vm["filter_loss_rate_bounds"], cm["filter_loss_rate_bounds"]
        ),
        "client_loss_rate": _interval_delta(
            vm["client_loss_rate_bounds"], cm["client_loss_rate_bounds"]
        ),
        "delivered_not_used_rate": _interval_delta(
            vm["delivered_not_used_rate_bounds"], cm["delivered_not_used_rate_bounds"]
        ),
        "absent_in_source_rate": _interval_delta(
            vm["absent_in_source_rate_bounds"], cm["absent_in_source_rate_bounds"]
        ),
        "end_to_end_success_rate": _interval_delta(
            vm["end_to_end_success_rate_bounds"], cm["end_to_end_success_rate_bounds"]
        ),
        "missing_detail_filter_loss_rate": _interval_delta(
            vmd["filter_loss_rate_bounds"], cmd["filter_loss_rate_bounds"]
        ),
        "missing_detail_false_accusation_rate": _interval_delta(
            vmd["false_accusation_rate_bounds"], cmd["false_accusation_rate_bounds"]
        ),
        "step_missing_detail_filter_loss_rate": _interval_delta(
            vmd["step_filter_loss_rate_bounds"], cmd["step_filter_loss_rate_bounds"]
        ),
    }

    regressions: list[str] = []
    improvements: list[str] = []
    flags: list[str] = []

    if _proven_higher(deltas["filter_loss_rate"]):
        regressions.append("filter_loss_rate")
    elif _proven_lower(deltas["filter_loss_rate"]):
        improvements.append("filter_loss_rate")

    if _proven_higher(deltas["missing_detail_filter_loss_rate"]):
        regressions.append("missing_detail_filter_loss_rate")
    elif _proven_lower(deltas["missing_detail_filter_loss_rate"]):
        improvements.append("missing_detail_filter_loss_rate")

    if _proven_higher(deltas["client_loss_rate"]):
        regressions.append("client_loss_rate")
    elif _proven_lower(deltas["client_loss_rate"]):
        improvements.append("client_loss_rate")

    if _proven_higher(deltas["delivered_not_used_rate"]):
        regressions.append("delivered_not_used_rate")
    elif _proven_lower(deltas["delivered_not_used_rate"]):
        improvements.append("delivered_not_used_rate")

    if _proven_lower(deltas["end_to_end_success_rate"]):
        regressions.append("end_to_end_success_rate")
    elif _proven_higher(deltas["end_to_end_success_rate"]):
        improvements.append("end_to_end_success_rate")

    # Flag 1: Variant has missing_detail claims yet 0 proven and 0 possible filter losses.
    if (
        vmd["checks"] > 0
        and vmd["proven_filter_loss"] == 0
        and vmd["filter_possible_unknown"] == 0
    ):
        flags.append("variant_missing_detail_claims_exonerated")

    # Flag 2: Silent filter loss increased on Variant even when missing_detail claims did not grow.
    v_silent = variant_summary["filter_loss_diagnostics"]["silent_without_missing_detail"]
    c_silent = control_summary["filter_loss_diagnostics"]["silent_without_missing_detail"]
    if v_silent > c_silent and vmd["checks"] <= cmd["checks"]:
        flags.append("silent_filter_loss_growth")

    # Flag 3: Client loss or delivered-not-used dominated Variant's missing_detail claims.
    if vmd["checks"] > 0 and vmd["proven_false_accusations"] > vmd["proven_filter_loss"]:
        flags.append("non_filter_breaks_dominate_missing_detail")

    issues = sorted(
        {f"control:{i}" for i in control_summary["issues"]}
        | {f"variant:{i}" for i in variant_summary["issues"]}
    )
    blind_spots = sorted(
        set(control_summary["blind_spots"] + variant_summary["blind_spots"])
    )

    filter_regressed = (
        "filter_loss_rate" in regressions
        or "missing_detail_filter_loss_rate" in regressions
    )
    if filter_regressed:
        verdict = "filter_loss_regression"
        status = "regression"
    elif "silent_filter_loss_growth" in flags:
        verdict = "silent_filter_loss_regression"
        status = "regression"
    elif "filter_loss_rate" in improvements and not regressions and not issues:
        verdict = "filter_loss_improvement"
        status = "improved"
    elif "variant_missing_detail_claims_exonerated" in flags:
        verdict = "false_filter_accusation_exposed"
        status = "exonerated"
    elif regressions:
        verdict = "non_filter_regression"
        status = "downstream_regression"
    else:
        verdict = "inconclusive"
        status = "inconclusive"

    return {
        "status": status,
        "filter_blame_verdict": verdict,
        "deltas_variant_minus_control": deltas,
        "regressions": regressions,
        "improvements": improvements,
        "flags": flags,
        "issues": issues,
        "blind_spots": blind_spots,
    }


def compare_trial_facts(
    control_fact_state: dict[str, Any] | None,
    control_trial_state: dict[str, Any],
    variant_fact_state: dict[str, Any] | None,
    variant_trial_state: dict[str, Any],
    *,
    day: int | None = None,
) -> dict[str, Any]:
    """Pure Sans-I/O one-call entry point for `step_compare` / `trial_cli` integration."""
    ctrl = reconcile_fact_arm_with_trial(control_fact_state, control_trial_state, day=day)
    var = reconcile_fact_arm_with_trial(variant_fact_state, variant_trial_state, day=day)
    comparison = compare_fact_arms(ctrl, var)
    return {
        "arms": {"control": ctrl, "variant": var},
        **comparison,
    }
