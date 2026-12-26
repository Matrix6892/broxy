"""Pure Sans-I/O fact-gap summary, trial reconciliation, and Control-vs-Variant comparison.

Operates exclusively on closed joint integer sums from `pilot-facts-v1.json`
(and optionally `pilot-steps-v1.json`), turning claims into exact or explicitly
conservative `[lower, upper]` bounds over the feasible world polytope.

Guarantees epistemic monotonicity: hiding steps, stages, claims, or call labels
can only widen bounds and can never turn an inconclusive or regressing result
into a win or filter exoneration for Variant.

Designed for direct import by `step_compare.py` and `trial_cli.py`.
"""

from __future__ import annotations

from typing import Any

if __package__:
    from .fact_schema import (
        CHAIN_OUTCOMES,
        CLIENT_EXONERATED_UNKNOWN_REASONS,
        DETAIL_CLAIMS,
        FACT_ARMS,
        FACT_SAMPLES,
        FILTER_EXONERATED_UNKNOWN_REASONS,
        FILTER_POSSIBLE_UNKNOWN_REASONS,
        NON_FILTER_PROVEN_OUTCOMES,
        STAGE_NAMES,
        UNKNOWN_REASONS,
        require,
        validate_fact_state,
    )
    from .step_schema import GROUPS as _TRIAL_GROUPS
else:
    from fact_schema import (  # type: ignore[no-redef]
        CHAIN_OUTCOMES,
        CLIENT_EXONERATED_UNKNOWN_REASONS,
        DETAIL_CLAIMS,
        FACT_ARMS,
        FACT_SAMPLES,
        FILTER_EXONERATED_UNKNOWN_REASONS,
        FILTER_POSSIBLE_UNKNOWN_REASONS,
        NON_FILTER_PROVEN_OUTCOMES,
        STAGE_NAMES,
        UNKNOWN_REASONS,
        require,
        validate_fact_state,
    )
    from step_schema import GROUPS as _TRIAL_GROUPS  # type: ignore[no-redef]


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


def _null_bounds() -> dict[str, float | None]:
    return {"lower": None, "upper": None}


def _exact_rate_bounds(
    proven_yes: int,
    proven_no: int,
    uncertain: int,
    *,
    extra_min: int = 0,
    extra_max: int | None = 0,
    extra_yes_min: int = 0,
    extra_yes_max: int | None = None,
) -> dict[str, float | None]:
    """Exact minimax `[lower, upper]` bounds for `(a + x + y) / (n0 + h)`.

    Feasible region:
      - `n0 = proven_yes + proven_no + uncertain` items definitely in denominator,
        with `0 <= x <= uncertain` of the uncertain items being YES;
      - `extra_min <= h <= extra_max` extra items entering the denominator
        (`extra_max=None` denotes an unbounded number of extra items);
      - `extra_yes_min <= y <= min(h, extra_yes_max)` extra items being YES
        (`extra_yes_max=None` means every extra item can be YES).

    Returns `{lower: None, upper: None}` whenever `n0 + extra_min <= 0`
    (i.e. an empty denominator is feasible).
    """
    n0 = proven_yes + proven_no + uncertain
    if extra_max is not None and extra_max < extra_min:
        extra_max = extra_min
    if n0 + extra_min <= 0:
        return _null_bounds()

    # Minimum: set x = 0, y = extra_yes_min, maximize denominator h = extra_max.
    min_num = proven_yes + extra_yes_min
    if extra_max is None:
        low = 0.0
    else:
        low = min_num / (n0 + extra_max)

    # Maximum: set x = uncertain, y = min(h, extra_yes_max).
    # For h <= extra_yes_max: (a + u + h) / (n0 + h) = 1 - b / (n0 + h) is non-decreasing.
    # For h >= extra_yes_max: (a + u + extra_yes_max) / (n0 + h) is non-increasing.
    if extra_yes_max is None:
        if extra_max is None:
            high = 1.0
        else:
            high = (proven_yes + uncertain + extra_max) / (n0 + extra_max)
    else:
        h_star = max(extra_min, extra_yes_max)
        if extra_max is not None:
            h_star = min(extra_max, h_star)
        high = (proven_yes + uncertain + min(h_star, extra_yes_max)) / (n0 + h_star)

    low = max(0.0, min(1.0, low))
    high = max(low, min(1.0, high))
    return {"lower": low, "upper": high}


def _complement_bounds(bounds: dict[str, float | None]) -> dict[str, float | None]:
    lo, hi = bounds["lower"], bounds["upper"]
    if lo is None or hi is None:
        return _null_bounds()
    c_lo = max(0.0, min(1.0, 1.0 - hi))
    c_hi = max(c_lo, min(1.0, 1.0 - lo))
    return {"lower": c_lo, "upper": c_hi}


def _interval_delta(
    variant_bounds: dict[str, float | None],
    control_bounds: dict[str, float | None],
) -> dict[str, float | None]:
    v_lo, v_hi = variant_bounds["lower"], variant_bounds["upper"]
    c_lo, c_hi = control_bounds["lower"], control_bounds["upper"]
    d_lo = (v_lo - c_hi) if (v_lo is not None and c_hi is not None) else None
    d_hi = (v_hi - c_lo) if (v_hi is not None and c_lo is not None) else None
    return {"lower": d_lo, "upper": d_hi}


_GUARDED_METRICS: tuple[tuple[str, bool, bool], ...] = (
    ("filter_loss_rate", False, False),
    ("step_filter_loss_rate", False, False),
    ("silent_filter_loss_rate", False, False),
    ("missing_detail_filter_loss_rate", False, True),
    ("step_missing_detail_filter_loss_rate", False, True),
    ("absent_in_source_rate", False, False),
    ("client_loss_rate", False, False),
    ("delivered_not_used_rate", False, False),
    ("end_to_end_success_rate", True, False),
)

_FILTER_REGRESSION_KEYS = frozenset((
    "filter_loss_rate",
    "step_filter_loss_rate",
    "missing_detail_filter_loss_rate",
    "step_missing_detail_filter_loss_rate",
))

_FILTER_EXONERATION_GUARD_KEYS = (
    "filter_loss_rate",
    "step_filter_loss_rate",
    "silent_filter_loss_rate",
)


def _proven_higher(delta: dict[str, float | None]) -> bool:
    return delta["lower"] is not None and delta["lower"] > _EPS


def _bound_is_zero(bounds: dict[str, float | None]) -> bool:
    hi = bounds["upper"]
    return hi is not None and hi <= _EPS


def _classify_metric_delta(
    delta: dict[str, float | None],
    *,
    higher_is_better: bool = False,
    honestly_absent: bool = False,
) -> str:
    """Classify an interval delta into improved / non_regressed / regressed / unknown / not_applicable."""
    lo, hi = delta["lower"], delta["upper"]
    if lo is None or hi is None:
        return "not_applicable" if honestly_absent else "unknown"
    if higher_is_better:
        if lo > _EPS:
            return "improved"
        if hi < -_EPS:
            return "regressed"
        if lo >= -_EPS:
            return "non_regressed"
        return "unknown"
    if hi < -_EPS:
        return "improved"
    if lo > _EPS:
        return "regressed"
    if hi <= _EPS:
        return "non_regressed"
    return "unknown"


def _widen_for_unbounded_extra(bounds: dict[str, float | None]) -> dict[str, float | None]:
    if bounds["lower"] is None or bounds["upper"] is None:
        return _null_bounds()
    return {"lower": 0.0, "upper": 1.0}


def _validate_state_input(state: dict[str, Any]) -> None:
    require(type(state) is dict, "invalid_data")
    sample = state.get("sample")
    arm = state.get("arm")
    require(sample in FACT_SAMPLES, "wrong_sample")
    require(arm in FACT_ARMS, "invalid_arm")
    validate_fact_state(state, sample, arm)


def _active_pre_call_extra(state: dict[str, Any]) -> tuple[int, int | None]:
    """Bounds `(extra_min, extra_max)` on pre-call checks from unsettled fact steps."""
    steps = state["steps"]
    in_flight = steps["in_flight"]
    expired = steps["expired"]
    if in_flight == 0 and expired == 0:
        return 0, 0
    active = state["active_step"]
    if (
        expired == 0
        and in_flight == 1
        and active is not None
        and active["pre_call_sealed"]
        and active["accounting_complete"]
    ):
        declared = active["declared_conditions"]
        if declared > 0:
            return declared, declared
        if active["new_questions"] > 0:
            return 0, 0
        # Zero declared conditions & zero new_questions: at most 1 undeclared_unknown fallback.
        return 0, 1
    return 0, None


def _step_filter_partition(
    state: dict[str, Any],
    unk_filter_possible: int,
) -> tuple[int, int, int]:
    """Partition finished steps into `(proven_filter_loss, proven_no_filter_loss, uncertain)`."""
    steps = state["steps"]
    a = steps["with_proven_filter_loss"]
    decl_steps = steps["with_declared_condition"]
    nodecl_steps = steps["without_declared_condition"]
    # undeclared_unknown checks live inside without_declared_condition steps.
    decl_filter_unk_cap = max(0, unk_filter_possible - state["checks"]["undeclared_unknown"])
    u_decl = min(max(0, decl_steps - a), decl_filter_unk_cap)
    b_decl = decl_steps - a - u_decl
    return a, b_decl, u_decl + nodecl_steps


def summarize_fact_arm(
    state: dict[str, Any] | None,
    *,
    day: int | None = None,
) -> dict[str, Any]:
    """Summarize one arm's closed fact-gap sums with exact or conservative bounds."""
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
                "proven_false_accusation_breakdown": dict.fromkeys(
                    sorted(NON_FILTER_PROVEN_OUTCOMES), 0
                ),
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
                "step_filter_loss_rate_bounds": _null_bounds(),
                "silent_filter_loss_rate_bounds": _null_bounds(),
                "client_loss_rate_bounds": _null_bounds(),
                "delivered_not_used_rate_bounds": _null_bounds(),
                "absent_in_source_rate_bounds": _null_bounds(),
                "new_question_rate_bounds": _null_bounds(),
                "end_to_end_success_rate_bounds": _null_bounds(),
                "unknown_rate": None,
                "fact_step_coverage": None,
                "declared_checks_per_step": None,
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

    _validate_state_input(state)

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
    pre_call_checks = checks["pre_call"]
    undeclared_unk = checks["undeclared_unknown"]
    non_new_checks = total_checks - outcomes["new_question"]
    in_flight = steps["in_flight"]
    expired = steps["expired"]
    finished = steps["finished"]
    unsettled_steps = in_flight + expired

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

    extra_pre_min, extra_pre_max = _active_pre_call_extra(state)
    # Any finished step with zero declared pre-call conditions has an unbounded
    # number of unobserved pre-call facts (even when one undeclared_unknown
    # fallback check was recorded for a missing_detail complaint).
    if steps["without_declared_condition"] > 0:
        extra_pre_max = None

    def _pre_call_bounds(proven_yes: int, uncertain: int) -> dict[str, float | None]:
        proven_no = non_new_checks - proven_yes - uncertain
        return _exact_rate_bounds(
            proven_yes,
            proven_no,
            uncertain,
            extra_min=extra_pre_min,
            extra_max=extra_pre_max,
        )

    # Silent filter loss (`non_forced` lost_in_filter) over pre-call facts (excluding new_question).
    silent_yes = obc["lost_in_filter"]["non_forced"]
    silent_unc = (
        obc["lost_in_filter"]["unknown_claim"]
        + _unk_sum(FILTER_POSSIBLE_UNKNOWN_REASONS, "non_forced")
        + _unk_sum(FILTER_POSSIBLE_UNKNOWN_REASONS, "unknown_claim")
    )
    silent_no = pre_call_checks - silent_yes - silent_unc
    if unsettled_steps == 0 and steps["without_declared_condition"] == 0:
        silent_bounds = _exact_rate_bounds(
            silent_yes,
            silent_no,
            silent_unc,
            extra_min=0,
            extra_max=0,
        )
    elif extra_pre_max is not None:
        silent_bounds = _exact_rate_bounds(
            silent_yes,
            silent_no,
            silent_unc,
            extra_min=extra_pre_min,
            extra_max=extra_pre_max,
            extra_yes_max=extra_pre_max,
        )
    else:
        silent_bounds = _exact_rate_bounds(
            silent_yes,
            silent_no,
            silent_unc,
            extra_min=0,
            extra_max=None,
        )

    # Step-level overall filter loss bounds across all started fact steps.
    st_fl_yes, st_fl_no, st_fl_unc = _step_filter_partition(state, unk_filter_possible)
    step_filter_loss_bounds = _exact_rate_bounds(
        st_fl_yes,
        st_fl_no,
        st_fl_unc,
        extra_min=unsettled_steps,
        extra_max=unsettled_steps,
    )

    # Check-level & step-level `missing_detail` decomposition.
    md_checks = claims["missing_detail"]
    md_filter_loss = obc["lost_in_filter"]["missing_detail"]
    md_false_breakdown = {
        o: obc[o]["missing_detail"] for o in sorted(NON_FILTER_PROVEN_OUTCOMES)
    }
    md_proven_false = sum(md_false_breakdown.values())
    md_filter_exon_unk = _unk_sum(FILTER_EXONERATED_UNKNOWN_REASONS, "missing_detail")
    md_filter_poss_unk = _unk_sum(FILTER_POSSIBLE_UNKNOWN_REASONS, "missing_detail")
    md_proven_non_filter = md_proven_false + md_filter_exon_unk

    unk_claim_total = claims["unknown_claim"]
    unk_claim_filter_poss = (
        obc["lost_in_filter"]["unknown_claim"]
        + _unk_sum(FILTER_POSSIBLE_UNKNOWN_REASONS, "unknown_claim")
    )

    # Step-level `missing_detail` decomposition (exact minimax bounds, including unknown_claim steps).
    md_steps = steps["with_missing_detail_claim"]
    md_step_filter = steps["missing_detail_proven_filter_loss"]
    md_step_false = steps["missing_detail_false_accusation"]
    md_step_unc = steps["missing_detail_uncertain"]
    non_md_finished = max(0, finished - md_steps)
    unk_claim_extra_steps = min(non_md_finished, unk_claim_total)
    unk_claim_extra_fl_steps = min(unk_claim_extra_steps, unk_claim_filter_poss)
    md_step_filter_bounds = _exact_rate_bounds(
        md_step_filter,
        md_step_false,
        md_step_unc,
        extra_min=0,
        extra_max=unsettled_steps + unk_claim_extra_steps,
        extra_yes_max=unsettled_steps + unk_claim_extra_fl_steps,
    )
    md_step_false_bounds = _complement_bounds(md_step_filter_bounds)

    unlinked_md_floor = max(0, md_step_unc - md_filter_poss_unk)

    md_extra_min = 1 if (md_checks == 0 and md_step_unc > 0) else 0
    if unlinked_md_floor > 0:
        md_filter_loss_bounds = _exact_rate_bounds(
            md_filter_loss,
            md_proven_non_filter,
            md_filter_poss_unk,
            extra_min=max(unlinked_md_floor, md_extra_min),
            extra_max=None,
        )
    elif unsettled_steps == 0:
        md_filter_loss_bounds = _exact_rate_bounds(
            md_filter_loss,
            md_proven_non_filter,
            md_filter_poss_unk,
            extra_min=md_extra_min,
            extra_max=max(unk_claim_total, md_extra_min),
            extra_yes_max=unk_claim_filter_poss if unk_claim_total >= md_extra_min else None,
        )
    elif extra_pre_max is not None:
        # Sealed in-flight step: at most `extra_pre_max` filter-loss checks can be added,
        # while post-call `new_question` missing_detail claims remain unbounded (non-filter).
        md_filter_loss_bounds = _exact_rate_bounds(
            md_filter_loss,
            md_proven_non_filter,
            md_filter_poss_unk,
            extra_min=md_extra_min,
            extra_max=None,
            extra_yes_max=unk_claim_filter_poss + extra_pre_max,
        )
    else:
        md_filter_loss_bounds = _exact_rate_bounds(
            md_filter_loss,
            md_proven_non_filter,
            md_filter_poss_unk,
            extra_min=md_extra_min,
            extra_max=None,
        )
    md_false_acc_bounds = _complement_bounds(md_filter_loss_bounds)

    # Filter-loss breakdown (recovery vs failure, complete vs incomplete delivery).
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
    if unk_claim_total or unlinked_md_floor:
        blind_spots.append("unlinked_claims")
    if (
        state["outcome_by_source"]["lost_in_client"]["unknown"]
        or state["outcome_by_source"]["delivered_not_used"]["unknown"]
        or state["outcome_by_source"]["success"]["unknown"]
    ):
        blind_spots.append("downstream_localized_without_raw_source")

    new_q_bounds = _exact_rate_bounds(
        outcomes["new_question"],
        total_checks - outcomes["new_question"] - unk_new_q_possible,
        unk_new_q_possible,
        extra_min=0,
        extra_max=None if unsettled_steps > 0 else 0,
    )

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
            "filter_loss_rate_bounds": _pre_call_bounds(fl_total, unk_filter_possible),
            "step_filter_loss_rate_bounds": step_filter_loss_bounds,
            "silent_filter_loss_rate_bounds": silent_bounds,
            "client_loss_rate_bounds": _pre_call_bounds(
                outcomes["lost_in_client"], unk_client_possible
            ),
            "delivered_not_used_rate_bounds": _pre_call_bounds(
                outcomes["delivered_not_used"], unk_dnu_possible
            ),
            "absent_in_source_rate_bounds": _pre_call_bounds(
                outcomes["absent_in_source"], unk_absent_src_possible
            ),
            "new_question_rate_bounds": new_q_bounds,
            "end_to_end_success_rate_bounds": _pre_call_bounds(
                outcomes["success"], unk_success_possible
            ),
            "unknown_rate": _ratio(outcomes["unknown"], non_new_checks),
            "fact_step_coverage": _ratio(steps["with_declared_condition"], finished),
            "declared_checks_per_step": _ratio(pre_call_checks, finished),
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
            "silent_without_missing_detail": silent_yes,
        },
        "issues": sorted(set(issues)),
        "blind_spots": sorted(set(blind_spots)),
    }


def _extract_trial_calls(trial_arm_state: dict[str, Any]) -> dict[str, int | None]:
    """Read all relevant call counters from `pilot-steps-v1.json` (tolerating minimal fixtures)."""
    drill_r = trial_arm_state.get("drill_reason", {})
    retry_r = trial_arm_state.get("retry_reason", {})
    reason = trial_arm_state.get("reason", {})
    purpose = trial_arm_state.get("purpose", {})
    groups = trial_arm_state.get("groups")
    other_broxy = trial_arm_state.get("other_broxy", {})

    md_rework = drill_r.get("missing_detail", 0) + retry_r.get("missing_detail", 0)
    md_reason = reason.get("missing_detail", 0)
    md_all = max(md_reason, md_rework)

    unk_purpose_entry = purpose.get("unknown", 0)
    unk_purpose_calls = (
        unk_purpose_entry.get("calls", 0)
        if isinstance(unk_purpose_entry, dict)
        else int(unk_purpose_entry)
    )
    unk_rework = (
        drill_r.get("unknown", 0)
        + drill_r.get("other", 0)
        + retry_r.get("unknown", 0)
        + retry_r.get("other", 0)
        + unk_purpose_calls
    )
    other_calls = other_broxy.get("calls", 0) if isinstance(other_broxy, dict) else 0
    other_in_flight = other_broxy.get("in_flight", 0) if isinstance(other_broxy, dict) else 0

    total_broxy: int | None = None
    uncollected = 0
    in_flight_calls = other_in_flight
    if isinstance(groups, dict):
        group_calls = 0
        for g in _TRIAL_GROUPS:
            row = groups.get(g)
            if isinstance(row, dict):
                group_calls += row.get("calls", 0)
                uncollected += row.get("uncollected_calls", 0)
                in_flight_calls += row.get("in_flight", 0)
        total_broxy = group_calls + other_calls

    return {
        "md_rework": md_rework,
        "md_all": md_all,
        "extra_non_rework_md": max(0, md_all - md_rework),
        "unk_rework": unk_rework,
        "other_broxy": other_calls,
        "uncollected": uncollected,
        "in_flight": in_flight_calls,
        "total_broxy": total_broxy,
    }


def reconcile_fact_arm_with_trial(
    fact_state: dict[str, Any] | None,
    trial_arm_state: dict[str, Any],
    *,
    day: int | None = None,
) -> dict[str, Any]:
    """Cross-check `pilot-facts-v1.json` against `pilot-steps-v1.json` without I/O.

    Reconciles all trial steps and calls (including `reason["missing_detail"]`,
    unlabeled rework/other calls, in-flight, and expired steps) and lifts the
    returned arm summary's rate bounds to true trial-wide scope so hidden steps
    cannot manufacture a win or exoneration on an observed subsample.
    """
    summary = summarize_fact_arm(fact_state, day=day)
    trial_steps = trial_arm_state["steps"]
    trial_started = trial_steps["started"]
    trial_finished = trial_steps.get("finished", 0)
    trial_in_flight = trial_steps["in_flight"]
    trial_expired = trial_steps.get("expired", 0)

    calls = _extract_trial_calls(trial_arm_state)
    trial_md_calls = calls["md_all"]
    trial_md_rework = calls["md_rework"]
    extra_non_rework_md = calls["extra_non_rework_md"]
    trial_unk_rework = calls["unk_rework"]
    trial_other_broxy = calls["other_broxy"]
    trial_uncollected = calls["uncollected"]
    trial_in_flight_calls = calls["in_flight"]
    trial_total_broxy = calls["total_broxy"]
    assert trial_md_calls is not None and trial_md_rework is not None
    assert extra_non_rework_md is not None and trial_unk_rework is not None
    assert trial_other_broxy is not None and trial_uncollected is not None
    assert trial_in_flight_calls is not None
    trial_possible_md_calls = trial_md_calls + trial_unk_rework + trial_other_broxy

    issues = list(summary["issues"])
    blind_spots = list(summary["blind_spots"])
    metrics = dict(summary["metrics"])
    missing_detail = dict(summary["missing_detail"])

    if fact_state is None:
        fact_started = 0
        fact_finished = 0
        fact_in_flight = 0
        fact_expired = 0
        md_steps = 0
        unobserved_steps = trial_started
        extra_fact_steps = 0
        unobserved_finished_steps = trial_finished
        extra_fact_finished_steps = 0
        in_flight_mismatch = False
        expired_mismatch = False
        unobserved_md = trial_md_calls > 0
        step_coverage_share = 0.0 if trial_started > 0 else None
        finished_coverage_share = 0.0 if trial_started > 0 else None
        trial_md_step_filter_bounds = (
            {"lower": 0.0, "upper": 1.0} if unobserved_md else _null_bounds()
        )
        trial_md_step_false_bounds = _complement_bounds(trial_md_step_filter_bounds)
        trial_step_filter_bounds = (
            {"lower": 0.0, "upper": 1.0} if trial_started > 0 else _null_bounds()
        )
        call_mismatch = False
        identity_mismatch = False
    else:
        fact_steps = fact_state["steps"]
        fact_started = fact_steps["started"]
        fact_finished = fact_steps["finished"]
        fact_in_flight = fact_steps["in_flight"]
        fact_expired = fact_steps["expired"]
        md_steps = fact_steps["with_missing_detail_claim"]
        md_filter = fact_steps["missing_detail_proven_filter_loss"]
        md_false = fact_steps["missing_detail_false_accusation"]
        md_unc = fact_steps["missing_detail_uncertain"]

        unobserved_steps = max(0, trial_started - fact_started)
        extra_fact_steps = max(0, fact_started - trial_started)
        unobserved_finished_steps = max(0, trial_finished - fact_finished)
        extra_fact_finished_steps = max(0, fact_finished - trial_finished)
        in_flight_mismatch = fact_in_flight != trial_in_flight
        expired_mismatch = fact_expired != trial_expired
        step_coverage_share = _ratio(min(fact_started, trial_started), trial_started)
        finished_coverage_share = _ratio(min(fact_finished, trial_started), trial_started)

        unobserved_md = (
            (trial_md_calls > 0 and md_steps == 0)
            or (trial_md_calls > 0 and unobserved_steps > 0)
            or (extra_non_rework_md > 0 and md_steps < trial_started)
            or (
                trial_md_calls > 0
                and (
                    fact_in_flight > 0
                    or fact_expired > 0
                    or trial_in_flight > 0
                    or trial_expired > 0
                )
            )
        )

        # Conservative trial-wide bounds on missing_detail steps.
        unsettled_fact_steps = fact_in_flight + fact_expired
        # If manual note_missing_detail() already exceeds Broxy call counts, any unobserved step may also have it.
        unobserved_md_cap = (
            unobserved_steps
            if md_steps > trial_possible_md_calls
            else min(unobserved_steps, trial_possible_md_calls)
        )
        non_md_finished = max(0, fact_finished - md_steps)
        finished_hidden_md_cap = min(
            non_md_finished,
            extra_non_rework_md
            + max(
                fact_state["claims"]["unknown_claim"],
                trial_unk_rework + trial_other_broxy,
            ),
        )
        potential_hidden_md_steps = (
            unobserved_md_cap
            + unsettled_fact_steps
            + finished_hidden_md_cap
        )
        if md_steps == 0 and trial_md_calls > 0:
            min_hidden_md_steps = 1
            max_hidden_md_steps = max(
                potential_hidden_md_steps,
                min(max(trial_started, 1), trial_md_calls),
            )
        else:
            min_hidden_md_steps = 0
            max_hidden_md_steps = potential_hidden_md_steps

        trial_md_step_filter_bounds = _exact_rate_bounds(
            md_filter,
            md_false,
            md_unc,
            extra_min=min_hidden_md_steps,
            extra_max=max_hidden_md_steps,
        )
        trial_md_step_false_bounds = _complement_bounds(trial_md_step_filter_bounds)

        # Exact trial-wide overall step filter loss bounds.
        unk_fl_poss = sum(
            fact_state["unknown_reasons"][r] for r in FILTER_POSSIBLE_UNKNOWN_REASONS
        )
        st_yes, st_no, st_unc = _step_filter_partition(fact_state, unk_fl_poss)
        extra_trial_steps = unobserved_steps + unsettled_fact_steps
        trial_step_filter_bounds = _exact_rate_bounds(
            st_yes,
            st_no,
            st_unc,
            extra_min=extra_trial_steps,
            extra_max=extra_trial_steps,
        )

        # Lift summary bounds to true trial-wide scope (no subsample illusion!).
        metrics["step_filter_loss_rate_bounds"] = trial_step_filter_bounds
        missing_detail["step_filter_loss_rate_bounds"] = trial_md_step_filter_bounds
        missing_detail["step_false_accusation_rate_bounds"] = trial_md_step_false_bounds

        if unobserved_steps > 0:
            for key in (
                "filter_loss_rate_bounds",
                "silent_filter_loss_rate_bounds",
                "client_loss_rate_bounds",
                "delivered_not_used_rate_bounds",
                "absent_in_source_rate_bounds",
                "new_question_rate_bounds",
                "end_to_end_success_rate_bounds",
            ):
                metrics[key] = _widen_for_unbounded_extra(metrics[key])

        trial_extra_hidden_md = (
            unobserved_md_cap
            + max(
                0,
                finished_hidden_md_cap
                - min(non_md_finished, fact_state["claims"]["unknown_claim"]),
            )
        )
        if trial_extra_hidden_md > 0 or (md_steps == 0 and trial_md_calls > 0):
            if missing_detail["checks"] > 0 or min_hidden_md_steps > 0:
                missing_detail["filter_loss_rate_bounds"] = {"lower": 0.0, "upper": 1.0}
                missing_detail["false_accusation_rate_bounds"] = {"lower": 0.0, "upper": 1.0}

        # Call-presence & identity cross-checks.
        fact_claimed_broxy_deliveries = sum(
            fact_state["outcome_by_broxy_delivery"][o][d]
            for o in CHAIN_OUTCOMES
            for d in ("complete", "partial", "failed")
        )
        call_mismatch = trial_total_broxy == 0 and fact_claimed_broxy_deliveries > 0
        trial_sample = trial_arm_state.get("sample")
        trial_arm_name = trial_arm_state.get("arm")
        identity_mismatch = (
            (trial_sample is not None and trial_sample != fact_state["sample"])
            or (trial_arm_name is not None and trial_arm_name != fact_state["arm"])
        )

    if unobserved_steps > 0:
        blind_spots.append("unobserved_trial_steps")
    if extra_fact_steps > 0:
        issues.append("fact_exceeds_trial_steps")
    if extra_fact_finished_steps > 0:
        issues.append("fact_finished_exceeds_trial_finished")
    if in_flight_mismatch:
        issues.append("fact_trial_in_flight_mismatch")
    if expired_mismatch:
        issues.append("fact_trial_expired_mismatch")
    if trial_in_flight > 0:
        issues.append("trial_step_in_flight")
        blind_spots.append("trial_step_in_flight")
    if trial_expired > 0:
        blind_spots.append("trial_expired_steps")
    if trial_in_flight_calls > 0:
        issues.append("trial_call_in_flight")
        blind_spots.append("trial_call_in_flight")
    if trial_uncollected > 0:
        blind_spots.append("uncollected_trial_calls")
    if trial_unk_rework > 0:
        blind_spots.append("unlabeled_rework_calls")
    if trial_other_broxy > 0:
        blind_spots.append("other_broxy_calls_untyped")
    if unobserved_md:
        issues.append("unobserved_missing_detail_calls")
        blind_spots.append("unobserved_missing_detail_calls")
    if call_mismatch:
        issues.append("fact_trial_call_mismatch")
    if identity_mismatch:
        issues.append("fact_trial_identity_mismatch")

    return {
        **summary,
        "missing_detail": missing_detail,
        "metrics": metrics,
        "trial_reconciliation": {
            "trial_started_steps": trial_started,
            "trial_finished_steps": trial_finished,
            "trial_in_flight_steps": trial_in_flight,
            "trial_expired_steps": trial_expired,
            "fact_started_steps": fact_started,
            "fact_finished_steps": fact_finished,
            "fact_in_flight_steps": fact_in_flight,
            "fact_expired_steps": fact_expired,
            "unobserved_trial_steps": unobserved_steps,
            "extra_fact_steps": extra_fact_steps,
            "unobserved_finished_steps": unobserved_finished_steps,
            "extra_fact_finished_steps": extra_fact_finished_steps,
            "in_flight_mismatch": in_flight_mismatch,
            "expired_mismatch": expired_mismatch,
            "trial_total_broxy_calls": trial_total_broxy,
            "trial_missing_detail_calls": trial_md_calls,
            "trial_missing_detail_rework_calls": trial_md_rework,
            "trial_unknown_rework_calls": trial_unk_rework,
            "trial_other_broxy_calls": trial_other_broxy,
            "trial_uncollected_calls": trial_uncollected,
            "trial_in_flight_calls": trial_in_flight_calls,
            "fact_missing_detail_steps": md_steps,
            "unobserved_missing_detail_calls": unobserved_md,
            "fact_trial_step_coverage": step_coverage_share,
            "fact_trial_finished_coverage": finished_coverage_share,
            "trial_wide_missing_detail_filter_loss_bounds": trial_md_step_filter_bounds,
            "trial_wide_missing_detail_false_accusation_bounds": trial_md_step_false_bounds,
            "trial_wide_step_filter_loss_bounds": trial_step_filter_bounds,
        },
        "issues": sorted(set(issues)),
        "blind_spots": sorted(set(blind_spots)),
    }


def _arm_coverage_profile(summary: dict[str, Any]) -> dict[str, Any]:
    steps = summary["steps"]
    checks = summary["checks"]
    md = summary["missing_detail"]
    tr = summary.get("trial_reconciliation")
    unobserved_steps = 0 if tr is None else tr["unobserved_trial_steps"]
    trial_in_flight = 0 if tr is None else tr["trial_in_flight_steps"]
    trial_expired = 0 if tr is None else tr["trial_expired_steps"]
    trial_md_calls = 0 if tr is None else tr["trial_missing_detail_calls"]
    trial_unk_rework = 0 if tr is None else tr["trial_unknown_rework_calls"]
    trial_other_broxy = 0 if tr is None else tr["trial_other_broxy_calls"]
    trial_in_flight_calls = 0 if tr is None else tr["trial_in_flight_calls"]
    unobserved_md = False if tr is None else tr["unobserved_missing_detail_calls"]
    finished = steps["finished"]
    pre_call = checks["pre_call"]
    complete_steps = (
        unobserved_steps == 0
        and steps["in_flight"] == 0
        and steps["expired"] == 0
        and trial_in_flight == 0
        and trial_expired == 0
        and trial_in_flight_calls == 0
    )
    full_declared_coverage = (
        finished > 0
        and pre_call > 0
        and steps["without_declared_condition"] == 0
    )
    honest_no_missing_detail = (
        complete_steps
        and steps["without_declared_condition"] == 0
        and md["checks"] == 0
        and md["step_total"] == 0
        and summary["claims"]["unknown_claim"] == 0
        and trial_md_calls == 0
        and trial_unk_rework == 0
        and trial_other_broxy == 0
        and not unobserved_md
        and not summary["issues"]
    )
    return {
        "reconciled": tr is not None,
        "finished": finished,
        "pre_call": pre_call,
        "trial_unk_rework": trial_unk_rework,
        "trial_other_broxy": trial_other_broxy,
        "unobserved_md": unobserved_md,
        "declared_per_step": _ratio(pre_call, finished),
        "complete_steps": complete_steps,
        "full_declared_coverage": full_declared_coverage,
        "honest_no_missing_detail": honest_no_missing_detail,
    }


def _assess_comparability(
    cp: dict[str, Any],
    vp: dict[str, Any],
    step_delta: dict[str, float | None],
    issues: list[str],
) -> dict[str, Any]:
    reasons: list[str] = []

    if cp["reconciled"] != vp["reconciled"]:
        reasons.append("asymmetric_trial_reconciliation")
    if issues:
        reasons.append("accounting_or_reconciliation_issues")
    if not cp["complete_steps"]:
        reasons.append("control_incomplete_step_coverage")
    if not vp["complete_steps"]:
        reasons.append("variant_incomplete_step_coverage")
    if not cp["full_declared_coverage"]:
        reasons.append("control_incomplete_declared_fact_coverage")
    if not vp["full_declared_coverage"]:
        reasons.append("variant_incomplete_declared_fact_coverage")

    c_dps = cp["declared_per_step"]
    v_dps = vp["declared_per_step"]
    density_equal = (
        cp["finished"] > 0
        and vp["finished"] > 0
        and cp["pre_call"] * vp["finished"] == vp["pre_call"] * cp["finished"]
    )
    if c_dps is not None and v_dps is not None and not density_equal:
        reasons.append("declared_fact_density_mismatch")

    base_comparable = (
        cp["reconciled"] == vp["reconciled"]
        and cp["complete_steps"]
        and vp["complete_steps"]
        and cp["full_declared_coverage"]
        and vp["full_declared_coverage"]
    )
    # Improvement requires matching declared condition coverage on both arms
    # regardless of whether step-level filter loss appears lower.
    comparable_for_improvement = base_comparable and not issues and density_equal

    # Silent filter loss comparison requires comparable declared facts on both arms,
    # and if Control declared more checks/step (diluting Control's check denominator),
    # requires step-level filter loss regression too.
    comparable_for_silent_loss = base_comparable and (
        density_equal
        or cp["pre_call"] * vp["finished"] <= vp["pre_call"] * cp["finished"]
        or _proven_higher(step_delta)
    )

    return {
        "comparable_for_improvement": comparable_for_improvement,
        "comparable_for_silent_loss": comparable_for_silent_loss,
        "control_declared_checks_per_step": c_dps,
        "variant_declared_checks_per_step": v_dps,
        "reasons": reasons,
    }


def _variant_missing_detail_exonerated(
    variant_summary: dict[str, Any],
    vp: dict[str, Any],
) -> bool:
    """True iff Variant has missing_detail claims AND proven 0.0 trial-wide filter loss on all of them."""
    vmd = variant_summary["missing_detail"]
    return (
        vmd["checks"] > 0
        and vmd["step_total"] > 0
        and vmd["proven_filter_loss"] == 0
        and vmd["filter_possible_unknown"] == 0
        and vmd["step_proven_filter_loss"] == 0
        and vmd["step_uncertain"] == 0
        and _bound_is_zero(vmd["filter_loss_rate_bounds"])
        and _bound_is_zero(vmd["step_filter_loss_rate_bounds"])
        and vp["complete_steps"]
        and not vp["unobserved_md"]
        and vp["trial_unk_rework"] == 0
        and vp["trial_other_broxy"] == 0
        and not variant_summary["issues"]
    )


def compare_fact_arms(
    control_summary: dict[str, Any],
    variant_summary: dict[str, Any],
) -> dict[str, Any]:
    """Compare Control vs Variant localized fact-gap summaries with monotone interval arithmetic."""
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
            "comparability": {
                "comparable_for_improvement": False,
                "comparable_for_silent_loss": False,
                "control_declared_checks_per_step": None,
                "variant_declared_checks_per_step": None,
                "reasons": ["missing_fact_observation"],
            },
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
        "step_filter_loss_rate": _interval_delta(
            vm["step_filter_loss_rate_bounds"], cm["step_filter_loss_rate_bounds"]
        ),
        "silent_filter_loss_rate": _interval_delta(
            vm["silent_filter_loss_rate_bounds"], cm["silent_filter_loss_rate_bounds"]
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

    issues = sorted(
        {f"control:{i}" for i in control_summary["issues"]}
        | {f"variant:{i}" for i in variant_summary["issues"]}
    )
    cp = _arm_coverage_profile(control_summary)
    vp = _arm_coverage_profile(variant_summary)
    comparability = _assess_comparability(cp, vp, deltas["step_filter_loss_rate"], issues)
    md_honestly_absent = cp["honest_no_missing_detail"] or vp["honest_no_missing_detail"]

    regressions: list[str] = []
    improvements: list[str] = []
    flags: list[str] = []
    metric_states: dict[str, str] = {}

    for metric_key, higher_is_better, is_md_conditional in _GUARDED_METRICS:
        state = _classify_metric_delta(
            deltas[metric_key],
            higher_is_better=higher_is_better,
            honestly_absent=(is_md_conditional and md_honestly_absent),
        )
        metric_states[metric_key] = state
        if metric_key == "silent_filter_loss_rate":
            if comparability["comparable_for_silent_loss"] and state == "regressed":
                regressions.append(metric_key)
                flags.append("silent_filter_loss_growth")
            continue
        if state == "regressed":
            regressions.append(metric_key)
        elif state == "improved":
            improvements.append(metric_key)

    all_guarded_non_regressed = all(
        metric_states[key] in ("improved", "non_regressed", "not_applicable")
        for key, _, _ in _GUARDED_METRICS
    )
    filter_non_regressed = all(
        metric_states[key] in ("improved", "non_regressed")
        or _bound_is_zero(vm[f"{key}_bounds"])
        for key in _FILTER_EXONERATION_GUARD_KEYS
    )

    # Flag 1: Variant missing_detail claims provably exonerated across the full trial,
    # without unexcluded overall or silent filter loss regression.
    if _variant_missing_detail_exonerated(variant_summary, vp) and filter_non_regressed:
        flags.append("variant_missing_detail_claims_exonerated")

    # Flag 3: Proven non-filter breaks strictly dominate Variant's missing_detail claims (> 50% lower bound).
    v_false_lo = vmd["false_accusation_rate_bounds"]["lower"]
    v_step_false_lo = vmd["step_false_accusation_rate_bounds"]["lower"]
    if (
        vmd["checks"] > 0
        and v_false_lo is not None
        and v_false_lo > 0.5 + _EPS
        and (v_step_false_lo is None or v_step_false_lo > 0.5 + _EPS)
    ):
        flags.append("non_filter_breaks_dominate_missing_detail")

    blind_spots = sorted(
        set(
            control_summary["blind_spots"]
            + variant_summary["blind_spots"]
            + (
                ["declared_fact_density_mismatch"]
                if "declared_fact_density_mismatch" in comparability["reasons"]
                else []
            )
        )
    )

    filter_regressed = any(k in regressions for k in _FILTER_REGRESSION_KEYS)
    if filter_regressed:
        verdict = "filter_loss_regression"
        status = "regression"
    elif "silent_filter_loss_growth" in flags:
        verdict = "silent_filter_loss_regression"
        status = "regression"
    elif (
        "filter_loss_rate" in improvements
        and comparability["comparable_for_improvement"]
        and all_guarded_non_regressed
        and not regressions
        and not issues
    ):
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
        "comparability": comparability,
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
