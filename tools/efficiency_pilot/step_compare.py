"""Pure Sans-I/O arm reconciliation and Control-vs-Variant anti-false-win engine.

Combines independent whole-step ledgers (`pilot-steps-v1.json`) with external
Broxy `efficiency1` reports, derives conservative uncertainty bounds across all
unverified/unfinished/dropped/unmeasured dimensions, and refuses to report a win
when log/pairs savings mask extra calls, raw fallback, wrong answers, latency
growth, Broxy-forced recovery, or missing measurements.
"""

from __future__ import annotations

from dataclasses import dataclass
from fractions import Fraction
import math
from typing import Any

if __package__:
    from . import pilot as _pilot
    from .step_schema import (
        ARMS,
        DURATION_BUCKETS,
        DURATION_BUCKET_EDGES_MS,
        GROUPS,
        LOSS_CLASSES,
        PURPOSE,
        REASON,
        RECOVERED_CAUSES,
        SENT_ACKS,
        STEP_DIFFICULTIES,
        STEPS,
        SWITCH,
        TASK_KINDS,
        UNSENT_ACKS,
        VERIFICATIONS,
        TaskProfile,
        TrialPlan,
        is_legacy_trial_meta,
        normalized_arm_view,
    )
else:
    import pilot as _pilot  # type: ignore[no-redef]
    from step_schema import (  # type: ignore[no-redef]
        ARMS,
        DURATION_BUCKETS,
        DURATION_BUCKET_EDGES_MS,
        GROUPS,
        LOSS_CLASSES,
        PURPOSE,
        REASON,
        RECOVERED_CAUSES,
        SENT_ACKS,
        STEP_DIFFICULTIES,
        STEPS,
        SWITCH,
        TASK_KINDS,
        UNSENT_ACKS,
        VERIFICATIONS,
        TaskProfile,
        TrialPlan,
        is_legacy_trial_meta,
        normalized_arm_view,
    )


_NON_FORCED_ACTIONS = (
    "planned_retry_calls_per_step",
    "task_fix_retry_calls_per_step",
    "planned_drill_calls_per_step",
    "task_fix_drill_calls_per_step",
    "verify_calls_per_step",
    "initial_calls_per_step",
)

_SHIFT_COMPANIONS: dict[str, tuple[str, ...]] = {
    "forced_drill_calls_per_step": (
        "forced_retry_calls_per_step",
        "unknown_retry_calls_per_step",
        *_NON_FORCED_ACTIONS,
    ),
    "forced_rework_calls_per_step": _NON_FORCED_ACTIONS,
    "broxy_forced_recovery_rate": (
        *_NON_FORCED_ACTIONS,
        "unknown_purpose_calls_per_step",
        "unknown_retry_calls_per_step",
        "unknown_drill_calls_per_step",
    ),
    "log_read_output_bytes_per_step": (
        "pairs_output_bytes_per_step",
        "raw_output_bytes_per_step",
        "local_output_bytes_per_step",
    ),
    "rework_output_bytes_per_step": (
        "initial_output_bytes_per_step",
        "verify_output_bytes_per_step",
    ),
}


@dataclass(frozen=True)
class _PairedSessionContext:
    """Private in-memory execution context produced exclusively by LocalTrialController.run_paired."""

    plan: TrialPlan
    planned_profiles: tuple[TaskProfile, ...]
    control_profiles: tuple[TaskProfile, ...]
    variant_profiles: tuple[TaskProfile, ...]
    inputs_isolated: bool
    independent_verifier: bool
    verifier_conflicts: int = 0
    interleaved: bool = False
    control_wall_ns_sum: int | None = None
    variant_wall_ns_sum: int | None = None
    per_pair_shift_sums: dict[str, int] | None = None

    def __post_init__(self) -> None:
        _pilot.require(isinstance(self.plan, TrialPlan), "invalid_protocol_proof")
        for name in ("planned_profiles", "control_profiles", "variant_profiles"):
            seq = getattr(self, name)
            _pilot.require(isinstance(seq, tuple), "invalid_protocol_proof")
            for item in seq:
                _pilot.require(type(item) is TaskProfile, "invalid_protocol_proof")
        _pilot.require(
            len(self.planned_profiles) == self.plan.expected_steps
            and TrialPlan.from_profiles(self.planned_profiles) == self.plan,
            "invalid_protocol_proof",
        )
        _pilot.require(isinstance(self.inputs_isolated, bool), "invalid_protocol_proof")
        _pilot.require(isinstance(self.independent_verifier, bool), "invalid_protocol_proof")
        _pilot.require(isinstance(self.interleaved, bool), "invalid_protocol_proof")
        _pilot.number(self.verifier_conflicts)
        if self.control_wall_ns_sum is not None:
            _pilot.number(self.control_wall_ns_sum)
        if self.variant_wall_ns_sum is not None:
            _pilot.number(self.variant_wall_ns_sum)
        if self.per_pair_shift_sums is not None:
            _pilot.require(
                isinstance(self.per_pair_shift_sums, dict)
                and set(self.per_pair_shift_sums.keys()) == set(_SHIFT_COMPANIONS.keys()),
                "invalid_protocol_proof",
            )
            for v in self.per_pair_shift_sums.values():
                _pilot.number(v)

    @property
    def sequence_matched(self) -> bool:
        return (
            self.planned_profiles == self.control_profiles
            and self.planned_profiles == self.variant_profiles
        )

    @property
    def is_verified(self) -> bool:
        return (
            self.sequence_matched
            and self.inputs_isolated
            and self.independent_verifier
            and self.verifier_conflicts == 0
        )


_EPS = 1e-12
_BYTE_LOSS_CLASSES = frozenset((
    "rework_output_bytes_per_step",
    "log_read_output_bytes_per_step",
    "total_output_bytes_per_verified_correct_step",
))
_ORDERED_MEASURED_BUCKETS = (
    "lt_100ms",
    "100ms_1s",
    "1s_5s",
    "5s_30s",
    "30s_120s",
    "ge_120s",
)


def _frac_pair(value: Fraction | None) -> list[int] | None:
    if value is None:
        return None
    return [value.numerator, value.denominator]


def _parse_frac_pair(raw: list[int] | None) -> Fraction | None:
    if raw is None:
        return None
    return Fraction(raw[0], raw[1])


def _frac_rate_bounds(
    guaranteed: int,
    uncertain: int,
    total_lower: int,
    total_upper: int,
) -> tuple[Fraction | None, Fraction | None]:
    if total_lower <= 0 or total_upper <= 0:
        return (None, None)
    low = Fraction(max(0, min(guaranteed, total_upper)), total_upper)
    high = Fraction(max(0, min(guaranteed + uncertain, total_lower)), total_lower)
    if high < low:
        high = low
    return (low, high)


def _frac_cost_bounds(
    cost_lower: int,
    cost_upper: int | None,
    denom_lower: int,
    denom_upper: int,
) -> tuple[Fraction | None, Fraction | None]:
    low = Fraction(cost_lower, denom_upper) if denom_upper > 0 else None
    high = (
        Fraction(cost_upper, denom_lower)
        if (cost_upper is not None and denom_lower > 0)
        else None
    )
    if low is not None and high is not None and high < low:
        high = low
    return (low, high)


def _pack_loss_bounds(pair: tuple[Fraction | None, Fraction | None]) -> dict[str, Any]:
    lo, hi = pair
    return {
        "lower": float(lo) if lo is not None else None,
        "upper": float(hi) if hi is not None else None,
        "exact_lower": _frac_pair(lo),
        "exact_upper": _frac_pair(hi),
    }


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


def _cost_bounds(
    cost_lower: int | float,
    cost_upper: int | float | None,
    denom_lower: int,
    denom_upper: int,
) -> dict[str, float | None]:
    low = (cost_lower / denom_upper) if denom_upper > 0 else None
    high = (
        (cost_upper / denom_lower)
        if (cost_upper is not None and denom_lower > 0)
        else None
    )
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


def bucket_quantile_bounds(buckets: dict[str, int], q: float) -> dict[str, int | None]:
    """Derive exact conservative [lower_ms, upper_ms] bounds for quantile q in (0, 1]."""
    total = sum(buckets[b] for b in DURATION_BUCKETS)
    if total == 0:
        return {"lower_ms": None, "upper_ms": None}
    rank = max(1, min(total, math.ceil(q * total)))
    unmeasured = buckets["unmeasured"]

    # Lower bound: place all unmeasured items at 0 ms, measured items at bucket lower edges.
    seen = unmeasured
    lower_ms: int = 0
    if rank > seen:
        for b in _ORDERED_MEASURED_BUCKETS:
            seen += buckets[b]
            if seen >= rank:
                lower_ms = DURATION_BUCKET_EDGES_MS[b][0]
                break

    # Upper bound: place all unmeasured items at +infinity, measured items at bucket upper edges.
    seen = 0
    upper_ms: int | None = None
    for b in _ORDERED_MEASURED_BUCKETS:
        seen += buckets[b]
        if seen >= rank:
            upper_ms = DURATION_BUCKET_EDGES_MS[b][1]
            break

    return {"lower_ms": lower_ms, "upper_ms": upper_ms}


def _purpose_calls_map(state: dict[str, Any]) -> dict[str, int]:
    return {p: state["purpose"][p]["calls"] for p in PURPOSE}


def _local_attribution(state: dict[str, Any]) -> dict[str, Any]:
    all_calls = sum(state["groups"][g]["calls"] for g in GROUPS)
    log_calls = state["groups"]["logs"]["calls"]
    rework = {
        "present": True,
        "retry_reason": state["retry_reason"],
        "drill_reason": state["drill_reason"],
        "log_retry_reason": state["log_retry_reason"],
        "log_drill_reason": state["log_drill_reason"],
    }
    return _pilot.build_attribution(
        all_calls, log_calls, _purpose_calls_map(state), state["log_purpose"], rework
    )


def summarize_arm_local(state: dict[str, Any]) -> dict[str, Any]:
    """Pure local whole-step summary without invoking an external CLI."""
    state = normalized_arm_view(state)
    steps = state["steps"]
    outcomes = state["outcomes"]
    ver = state["verification"]
    ov = state["outcome_by_verification"]
    rc = state["recovered_causes"]
    se = state["side_effects"]
    wl = state["workload"]
    strata = state["strata"]
    groups = state["groups"]
    other = state["other_broxy"]
    ext = state["external_calls"]
    timing = state["timing"]
    tokens = state["tokens"]
    bypass_mode = state["bypass_observability"]
    token_mode = state["token_truth"]
    side_effect_mode = state["side_effect_observability"]

    started = steps["started"]
    finished = steps["finished"]
    in_flight = steps["in_flight"]
    expired = steps["expired"]
    vc = ver["verified_correct"]
    vw = ver["verified_wrong"]
    unver = ver["unverified"] + ver["verification_error"]
    false_pass = ov["first_pass"]["verified_wrong"] + ov["recovered"]["verified_wrong"]
    claimed_solved_unver = sum(
        ov[o][v]
        for o in ("first_pass", "recovered")
        for v in ("unverified", "verification_error")
    )
    verified_first_pass = ov["first_pass"]["verified_correct"]
    first_pass_unver = ov["first_pass"]["unverified"] + ov["first_pass"]["verification_error"]
    broxy_forced_rec = rc["broxy_forced"] + rc["mixed"]
    task_fix_rec = rc["task_fix"] + rc["mixed"]
    rec_uncertain = rc["unknown_cause"] + outcomes["unknown"] + in_flight + expired

    eff_group_calls = sum(groups[g]["calls"] for g in GROUPS)
    all_broxy_calls = eff_group_calls + other["calls"]
    uncollected_calls = sum(groups[g]["uncollected_calls"] for g in GROUPS)
    broxy_in_flight_calls = sum(groups[g]["in_flight"] for g in GROUPS) + other["in_flight"]
    broxy_output_bytes = (
        sum(groups[g]["observed_output_bytes"] for g in GROUPS) + other["observed_output_bytes"]
    )
    rework_output_bytes = (
        state["purpose"]["retry"]["observed_output_bytes"]
        + state["purpose"]["drill"]["observed_output_bytes"]
    )
    unmeasured_broxy_output = (
        sum(groups[g]["unmeasured_output_calls"] for g in GROUPS) + other["unmeasured_output_calls"]
    )
    broxy_dur_ms = (
        sum(groups[g]["broxy_duration_ms_sum"] for g in GROUPS) + other["broxy_duration_ms_sum"]
    )
    broxy_dur_measured = (
        sum(groups[g]["duration_measured_calls"] for g in GROUPS) + other["duration_measured_calls"]
    )
    broxy_dur_missing = (
        sum(groups[g]["duration_missing_calls"] for g in GROUPS) + other["duration_missing_calls"]
    )

    attribution = _local_attribution(state)
    all_rework_bounds = _pilot.scope_bounds(attribution["all"])
    log_rework_bounds = _pilot.scope_bounds(attribution["logs"])

    ext_block: dict[str, Any]
    if bypass_mode == "unobserved":
        ext_block = {
            "observability": "unobserved",
            "calls": None,
            "steps_with_external_calls": None,
            "observed_output_bytes": None,
            "unmeasured_output_calls": None,
            "duration_ms_sum": None,
        }
    else:
        ext_block = {
            "observability": "controller_observed",
            "calls": ext["calls"],
            "steps_with_external_calls": steps["with_external_calls"],
            "observed_output_bytes": ext["observed_output_bytes"],
            "unmeasured_output_calls": ext["unmeasured_output_calls"],
            "duration_ms_sum": ext["duration_ms_sum"],
            "duration_measured_calls": ext["duration_measured_calls"],
            "duration_missing_calls": ext["duration_missing_calls"],
        }

    token_block: dict[str, Any]
    if token_mode == "unmeasured":
        token_block = {
            "truth_source": "unmeasured",
            "measured_steps": 0,
            "missing_steps": finished,
            "prompt_uncached_tokens": None,
            "cached_input_tokens": None,
            "output_tokens": None,
            "total_tokens": None,
        }
    else:
        total_tok = (
            tokens["prompt_uncached_tokens"]
            + tokens["cached_input_tokens"]
            + tokens["output_tokens"]
        )
        token_block = {
            "truth_source": token_mode,
            "measured_steps": tokens["measured_steps"],
            "missing_steps": tokens["missing_steps"],
            "prompt_uncached_tokens": tokens["prompt_uncached_tokens"],
            "cached_input_tokens": tokens["cached_input_tokens"],
            "output_tokens": tokens["output_tokens"],
            "total_tokens": total_tok,
        }

    active = state["active_step"]
    active_rep_events = active.get("repeated_effects", 0) if active is not None else 0
    active_rep_step = 1 if active_rep_events > 0 else 0
    side_effect_block: dict[str, Any]
    if side_effect_mode == "unobserved":
        side_effect_block = {
            "observability": "unobserved",
            "clean": None,
            "repeated": None,
            "unknown": None,
            "not_observed": se["not_observed"],
            "repeat_events": None,
            "repeated_on_verified_correct": None,
            "expired_repeated": None,
            "expired_repeat_events": None,
            "active_repeat_events": None,
            "known_repeated_steps": None,
            "known_repeat_events": None,
            "repeated_side_effect_rate_bounds": {"lower": None, "upper": None},
        }
    else:
        known_rep_steps = se["repeated"] + se["expired_repeated"] + active_rep_step
        known_rep_events = se["repeat_events"] + se["expired_repeat_events"] + active_rep_events
        uncertain_se = (
            se["unknown"]
            + (in_flight - active_rep_step)
            + (expired - se["expired_repeated"])
        )
        side_effect_block = {
            "observability": "controller_observed",
            "clean": se["clean"],
            "repeated": se["repeated"],
            "unknown": se["unknown"],
            "not_observed": se["not_observed"],
            "repeat_events": se["repeat_events"],
            "repeated_on_verified_correct": se["repeated_on_verified_correct"],
            "expired_repeated": se["expired_repeated"],
            "expired_repeat_events": se["expired_repeat_events"],
            "active_repeat_events": active_rep_events,
            "known_repeated_steps": known_rep_steps,
            "known_repeat_events": known_rep_events,
            "repeated_side_effect_rate_bounds": _rate_bounds(
                known_rep_steps, uncertain_se, started, started
            ),
        }

    workload_block = {
        "work_units_measured": wl["work_units_measured"],
        "work_units_missing": wl["work_units_missing"],
        "work_units_sum": wl["work_units_sum"],
        "work_units_sq_sum": wl["work_units_sq_sum"],
        "work_units_min": wl["work_units_min"],
        "work_units_max": wl["work_units_max"],
        "work_units_buckets": dict(wl["work_units_buckets"]),
        "input_bytes_measured": wl["input_bytes_measured"],
        "input_bytes_missing": wl["input_bytes_missing"],
        "input_bytes_sum": wl["input_bytes_sum"],
        "input_bytes_min": wl["input_bytes_min"],
        "input_bytes_max": wl["input_bytes_max"],
        "input_bytes_buckets": dict(wl["input_bytes_buckets"]),
        "task_kinds": dict(wl["task_kinds"]),
        "by_difficulty": {t: dict(wl["by_difficulty"][t]) for t in STEP_DIFFICULTIES},
    }

    return {
        "sample": state["sample"],
        "arm": state["arm"],
        "start_day": state["start"],
        "last_day": state["last"],
        "steps": {
            **steps,
            "outcomes": dict(outcomes),
            "ack": dict(state["ack"]),
            "verification": dict(ver),
            "outcome_by_verification": {o: dict(ov[o]) for o in STEPS},
            "outcome_by_ack": {o: dict(state["outcome_by_ack"][o]) for o in STEPS},
            "zero_read_by_verification": dict(state["zero_read_by_verification"]),
            "zero_broxy_call_by_verification": dict(state["zero_broxy_call_by_verification"]),
            "recovered_causes": dict(rc),
            "recovered_causes_by_verification": {
                c: dict(state["recovered_causes_by_verification"][c]) for c in RECOVERED_CAUSES
            },
            "false_pass_steps": false_pass,
            "verified_first_pass_steps": verified_first_pass,
            "zero_read_verified_wrong_steps": state["zero_read_by_verification"]["verified_wrong"],
            "zero_broxy_call_verified_wrong_steps": state["zero_broxy_call_by_verification"]["verified_wrong"],
            "unfinished_steps": in_flight + expired + outcomes["abandoned"] + outcomes["unresolved"] + outcomes["unknown"],
            "verification_coverage": _ratio(vc + vw, started),
            "zero_read_share": _ratio(steps["zero_read"], started),
            "zero_broxy_call_share": _ratio(steps["zero_broxy_call"], started),
            "raw_fallback_share": _ratio(steps["with_raw_fallback"], started),
            "verified_correct_rate_bounds": _rate_bounds(vc, unver + in_flight + expired, started, started),
            "verified_wrong_rate_bounds": _rate_bounds(vw, unver + in_flight + expired, started, started),
            "false_pass_rate_bounds": _rate_bounds(
                false_pass, claimed_solved_unver + in_flight + expired, started, started
            ),
            "verified_first_pass_rate_bounds": _rate_bounds(
                verified_first_pass, first_pass_unver + in_flight + expired, started, started
            ),
            "broxy_forced_recovery_rate_bounds": _rate_bounds(
                broxy_forced_rec, rec_uncertain, started, started
            ),
            "task_fix_recovery_rate_bounds": _rate_bounds(
                task_fix_rec, rec_uncertain, started, started
            ),
        },
        "calls": {
            "efficiency_groups": {g: dict(groups[g]) for g in GROUPS},
            "other_broxy": dict(other),
            "all_broxy_calls": all_broxy_calls,
            "uncollected_broxy_calls": uncollected_calls,
            "in_flight_broxy_calls": broxy_in_flight_calls,
            "broxy_observed_output_bytes": broxy_output_bytes,
            "rework_output_bytes": rework_output_bytes,
            "raw_output_bytes": groups["raw"]["observed_output_bytes"],
            "log_output_bytes": groups["logs"]["observed_output_bytes"],
            "pairs_output_bytes": groups["pairs"]["observed_output_bytes"],
            "local_output_bytes": groups["local"]["observed_output_bytes"],
            "unmeasured_broxy_output_calls": unmeasured_broxy_output,
            "broxy_duration_ms_sum": broxy_dur_ms,
            "broxy_duration_measured_calls": broxy_dur_measured,
            "broxy_duration_missing_calls": broxy_dur_missing,
            "attribution": attribution,
            **all_rework_bounds,
            "log_forced_rework_bounds": log_rework_bounds["forced_rework_bounds"],
        },
        "timing": {
            "step_wall_ms_sum": timing["step_wall_ms_sum"],
            "step_measured": timing["step_measured"],
            "step_missing": timing["step_missing"],
            "step_wall_ms_mean": _ratio(timing["step_wall_ms_sum"], timing["step_measured"]),
            "verified_correct_wall_ms_sum": timing["verified_correct_wall_ms_sum"],
            "verified_correct_measured": timing["verified_correct_measured"],
            "verified_correct_missing": timing["verified_correct_missing"],
            "verified_correct_wall_ms_mean": _ratio(
                timing["verified_correct_wall_ms_sum"], timing["verified_correct_measured"]
            ),
            "broxy_call_ms_sum": broxy_dur_ms,
            "broxy_call_ms_mean": _ratio(broxy_dur_ms, broxy_dur_measured),
            "step_buckets": dict(timing["step_buckets"]),
            "verified_correct_buckets": dict(timing["verified_correct_buckets"]),
            "step_p50_ms_bounds": bucket_quantile_bounds(timing["step_buckets"], 0.50),
            "step_p95_ms_bounds": bucket_quantile_bounds(timing["step_buckets"], 0.95),
            "verified_correct_p50_ms_bounds": bucket_quantile_bounds(
                timing["verified_correct_buckets"], 0.50
            ),
            "verified_correct_p95_ms_bounds": bucket_quantile_bounds(
                timing["verified_correct_buckets"], 0.95
            ),
        },
        "bypasses": ext_block,
        "side_effects": side_effect_block,
        "workload": workload_block,
        "strata": {t: dict(strata[t]) for t in STEP_DIFFICULTIES},
        "tokens": token_block,
    }


def _reconcile_group_calls(local_row: dict[str, Any], eff_row: dict[str, Any]) -> dict[str, Any]:
    uncollected = local_row["uncollected_calls"]
    if uncollected == 0:
        row = _pilot.reconcile_calls_row(
            local_row["calls"],
            local_row["complete"],
            local_row["partial"],
            local_row["failed"],
            local_row["unknown"],
            local_row["in_flight"],
            eff_row["calls"],
            eff_row["complete"],
        )
        row["uncollected_calls"] = 0
        row.update(_pilot.delivery_rates(row))
        return row

    expected_eff_calls = local_row["calls"] - uncollected
    loc_comp_min = max(0, local_row["complete"] - uncollected)
    loc_inc_min = max(0, local_row["partial"] + local_row["failed"] - uncollected)
    eff_calls = eff_row["calls"]
    eff_comp = eff_row["complete"]
    eff_inc = eff_calls - eff_comp
    missing = max(0, expected_eff_calls - eff_calls, loc_comp_min - eff_comp, loc_inc_min - eff_inc)
    extra = eff_calls - expected_eff_calls + missing
    row = {
        "local_calls": local_row["calls"],
        "uncollected_calls": uncollected,
        "expected_efficiency1_calls": expected_eff_calls,
        "efficiency1_calls": eff_calls,
        "missing_calls": missing,
        "extra_calls": extra,
        "local_complete": local_row["complete"],
        "efficiency1_complete": eff_comp,
        "missing_complete": max(0, loc_comp_min - eff_comp),
        "extra_complete": max(
            0,
            eff_comp - min(expected_eff_calls, local_row["complete"] + local_row["unknown"] + local_row["in_flight"]),
        ),
        "local_incomplete": local_row["partial"] + local_row["failed"],
        "efficiency1_incomplete": eff_inc,
        "missing_incomplete": max(0, loc_inc_min - eff_inc),
        "extra_incomplete": max(
            0,
            eff_inc
            - min(
                expected_eff_calls,
                local_row["partial"] + local_row["failed"] + local_row["unknown"] + local_row["in_flight"],
            ),
        ),
        "local_partial": local_row["partial"],
        "local_failed": local_row["failed"],
        "local_unknown": local_row["unknown"],
        "local_in_flight": local_row["in_flight"],
    }
    row.update(_pilot.delivery_rates(row))
    return row


def _step_gaps(by_ack: dict[str, Any], recorded: dict[str, int]) -> tuple[dict[str, int], int, int]:
    """Match only outcomes that could have reached efficiency1, separately for each class."""
    differences = {}
    missing = extra = 0
    for outcome, row in by_ack.items():
        # A lost reply can mean either delivery or loss. No unsent outcome
        # can explain a recorded event, even if the totals happen to agree.
        minimum = row["confirmed"]
        maximum = minimum + row["lost"]
        observed = recorded[outcome]
        absent = max(0, maximum - observed)
        surplus = max(0, observed - maximum)
        missing += row["failed"] + absent
        extra += surplus
        if observed < minimum or surplus:
            differences[outcome] = max(0, minimum - observed) - surplus
    return differences, missing, extra


def reconcile_arm(
    state: dict[str, Any],
    report: tuple[dict[str, Any], dict[str, Any] | None],
    day: int,
) -> dict[str, Any]:
    """Reconcile one arm's independent whole-step ledger against its Broxy efficiency1 report."""
    state = normalized_arm_view(state)
    window, storage = report
    rows, byte_rows = _pilot.read_counts(window)
    rework = _pilot.read_rework(window, rows)
    rates = _pilot.measured(window, rows, byte_rows, rework)
    local_sum = summarize_arm_local(state)

    # 1. Per-group call reconciliation (disjoint groups cannot cancel).
    call_rec: dict[str, Any] = {}
    for g in GROUPS:
        call_rec[g] = _reconcile_group_calls(state["groups"][g], rows[g])
    agg_keys = (
        "local_calls",
        "uncollected_calls",
        "efficiency1_calls",
        "missing_calls",
        "extra_calls",
        "local_complete",
        "efficiency1_complete",
        "missing_complete",
        "extra_complete",
        "local_incomplete",
        "efficiency1_incomplete",
        "missing_incomplete",
        "extra_incomplete",
        "local_partial",
        "local_failed",
        "local_unknown",
        "local_in_flight",
    )
    call_rec["all"] = {k: sum(call_rec[g][k] for g in GROUPS) for k in agg_keys}
    call_rec["all"].update(_pilot.delivery_rates(call_rec["all"]))

    # 2. Label / rework counter deltas (only when all efficiency calls were collected).
    delta: dict[str, Any] = {}
    uncollected_total = call_rec["all"]["uncollected_calls"]
    for g in GROUPS:
        row_diff = {}
        expected_calls = state["groups"][g]["calls"] - state["groups"][g]["uncollected_calls"]
        if expected_calls != rows[g]["calls"]:
            row_diff["calls"] = expected_calls - rows[g]["calls"]
        if uncollected_total == 0 and state["groups"][g]["complete"] != rows[g]["complete"]:
            row_diff["complete"] = state["groups"][g]["complete"] - rows[g]["complete"]
        byte_delta = state["groups"][g]["observed_output_bytes"] - rows[g]["output_bytes"]
        if byte_delta:
            row_diff["output_bytes"] = byte_delta
        if row_diff:
            delta[g] = row_diff

    if uncollected_total == 0:
        local_labels = {
            "purpose": _purpose_calls_map(state),
            "reason": state["reason"],
            "mode_switch": state["mode_switch"],
            "log_purpose": state["log_purpose"],
            "log_drill": state["log_drill"],
        }
        for key, local_map in local_labels.items():
            diff = {k: local_map[k] - n for k, n in rows[key].items() if local_map[k] != n}
            if diff:
                delta[key] = diff
        # Equal counts and even equal overall bytes can hide a swap between
        # an initial answer and a recovery. Only compare observed labels.
        amounts = {
            p: state["purpose"][p]["observed_output_bytes"] - byte_rows["purpose"][p]
            for p in PURPOSE
        }
        if any(amounts.values()):
            delta["purpose_output_bytes"] = {p: n for p, n in amounts.items() if n}
        if rework["present"]:
            if rates["attribution"]["status"] == "complete":
                for key in ("retry_reason", "drill_reason", "log_retry_reason", "log_drill_reason"):
                    eff_row = rework[key]
                    diff = {k: state[key][k] - n for k, n in eff_row.items() if state[key][k] != n}
                    if diff:
                        delta[key] = diff
            else:
                for all_key, log_key in (
                    ("retry_reason", "log_retry_reason"),
                    ("drill_reason", "log_drill_reason"),
                ):
                    log_diff = {
                        k: state[log_key][k] - rework[log_key][k]
                        for k in REASON
                        if state[log_key][k] < rework[log_key][k]
                    }
                    if log_diff:
                        delta[log_key] = log_diff
                    non_log_diff = {
                        k: (state[all_key][k] - state[log_key][k]) - (rework[all_key][k] - rework[log_key][k])
                        for k in REASON
                        if (state[all_key][k] - state[log_key][k]) < (rework[all_key][k] - rework[log_key][k])
                    }
                    if non_log_diff:
                        delta["non_" + log_key] = non_log_diff

    # 3. Step reconciliation accounting explicitly for unsent/zero-call/in-flight/expired steps.
    steps = state["steps"]
    outcomes = state["outcomes"]
    ack = state["ack"]
    started = steps["started"]
    finished = steps["finished"]
    in_flight = steps["in_flight"]
    expired = steps["expired"]
    sent_steps = sum(ack[k] for k in SENT_ACKS)
    unsent_steps = sum(ack[k] for k in UNSENT_ACKS)
    eff_step_total = sum(rows["steps"].values())
    unconfirmed_acks = ack["failed"] + ack["lost"]
    invisible_to_eff = in_flight + expired + unsent_steps
    # An empty step legitimately has no feedback. An explicit opt-out or a
    # change of accounting scope cannot certify the cost of the whole step.
    missing_coverage = ack["skipped_disabled"] + ack["skipped_scope"] + ack["not_sent"] > 0

    outcome_diffs, missing_sent_steps, extra_eff_steps = _step_gaps(
        state["outcome_by_ack"], rows["steps"]
    )
    if outcome_diffs:
        delta["steps"] = outcome_diffs

    total_steps_lower = started
    total_steps_upper = started + extra_eff_steps

    # 4. Whole-step bounds incorporating ALL losses, drops, unfinished, and unverified steps.
    ver = state["verification"]
    ov = state["outcome_by_verification"]
    rc = state["recovered_causes"]
    vc = ver["verified_correct"]
    vw = ver["verified_wrong"]
    unver = ver["unverified"] + ver["verification_error"]
    false_pass = ov["first_pass"]["verified_wrong"] + ov["recovered"]["verified_wrong"]
    claimed_solved_unver = sum(
        ov[o][v]
        for o in ("first_pass", "recovered")
        for v in ("unverified", "verification_error")
    )
    verified_first_pass = ov["first_pass"]["verified_correct"]
    first_pass_unver = ov["first_pass"]["unverified"] + ov["first_pass"]["verification_error"]
    broxy_forced_rec = rc["broxy_forced"] + rc["mixed"]
    task_fix_rec = rc["task_fix"] + rc["mixed"]
    step_gap_uncertain = in_flight + expired + extra_eff_steps
    vc_lower = vc
    vc_upper = min(total_steps_upper, vc + unver + step_gap_uncertain)

    verified_correct_bounds = _rate_bounds(
        vc, unver + step_gap_uncertain, total_steps_lower, total_steps_upper
    )
    verified_wrong_bounds = _rate_bounds(
        vw, unver + step_gap_uncertain, total_steps_lower, total_steps_upper
    )
    false_pass_bounds = _rate_bounds(
        false_pass, claimed_solved_unver + step_gap_uncertain, total_steps_lower, total_steps_upper
    )
    verified_first_pass_bounds = _rate_bounds(
        verified_first_pass,
        first_pass_unver + step_gap_uncertain,
        total_steps_lower,
        total_steps_upper,
    )
    broxy_forced_rec_bounds = _rate_bounds(
        broxy_forced_rec,
        rc["unknown_cause"] + outcomes["unknown"] + step_gap_uncertain,
        total_steps_lower,
        total_steps_upper,
    )
    task_fix_rec_bounds = _rate_bounds(
        task_fix_rec,
        rc["unknown_cause"] + outcomes["unknown"] + step_gap_uncertain,
        total_steps_lower,
        total_steps_upper,
    )
    unfinished_steps_count = (
        in_flight + expired + outcomes["abandoned"] + outcomes["unresolved"] + outcomes["unknown"]
    )
    unfinished_or_dropped_bounds = _rate_bounds(
        unfinished_steps_count,
        extra_eff_steps,
        total_steps_lower,
        total_steps_upper,
    )

    # 5. Total delivered output bytes across ALL groups (pairs + raw + logs + local + other + external).
    eff_group_bytes = {g: rows[g]["output_bytes"] for g in GROUPS}
    eff_total_output_bytes = sum(eff_group_bytes.values())
    local_broxy_bytes = local_sum["calls"]["broxy_observed_output_bytes"]
    ext_bytes = state["external_calls"]["observed_output_bytes"]
    unmeasured_output_calls = (
        local_sum["calls"]["unmeasured_broxy_output_calls"]
        + state["external_calls"]["unmeasured_output_calls"]
    )
    in_flight_calls = local_sum["calls"]["in_flight_broxy_calls"]
    storage_degraded = storage is not None and storage["status"] == "degraded"
    # The storage report never covers other or external calls. A shortfall
    # in one channel cannot be offset by a surplus in another.
    output_lower_bytes = sum(
        max(state["groups"][g]["observed_output_bytes"], eff_group_bytes[g]) for g in GROUPS
    ) + state["other_broxy"]["observed_output_bytes"] + ext_bytes
    unknown_delivery = call_rec["all"]["local_unknown"] + state["other_broxy"]["unknown"]
    output_complete = (
        unmeasured_output_calls == 0
        and not missing_coverage
        and not delta
        and not uncollected_total
        and not unknown_delivery
        and in_flight_calls == 0
        and call_rec["all"]["extra_calls"] == 0
        and in_flight == 0
        and expired == 0
        and extra_eff_steps == 0
        and not storage_degraded
    )
    output_upper_bytes: int | None = output_lower_bytes if output_complete else None

    output_per_started = _cost_bounds(
        output_lower_bytes, output_upper_bytes, total_steps_lower, total_steps_upper
    )
    output_per_verified_correct = _cost_bounds(
        output_lower_bytes, output_upper_bytes, vc_lower, vc_upper
    )

    # 6. Calls per started & verified-correct step (all Broxy calls + external if observed).
    ext_calls_count = state["external_calls"]["calls"]
    calls_lower = local_sum["calls"]["all_broxy_calls"] + call_rec["all"]["extra_calls"] + ext_calls_count
    calls_complete = (
        in_flight_calls == 0
        and not missing_coverage
        and in_flight == 0
        and expired == 0
        and call_rec["all"]["extra_calls"] == 0
        and extra_eff_steps == 0
        and not storage_degraded
    )
    calls_upper: int | None = calls_lower if calls_complete else None
    calls_per_started = _cost_bounds(calls_lower, calls_upper, total_steps_lower, total_steps_upper)
    calls_per_verified_correct = _cost_bounds(calls_lower, calls_upper, vc_lower, vc_upper)

    # 7. Wall time per started & verified-correct step.
    timing = state["timing"]
    wall_ms_lower = timing["step_wall_ms_sum"]
    wall_complete = (
        timing["step_missing"] == 0
        and not missing_coverage
        and in_flight == 0
        and expired == 0
        and extra_eff_steps == 0
    )
    wall_ms_upper: int | None = wall_ms_lower if wall_complete else None
    wall_ms_per_started = _cost_bounds(
        wall_ms_lower, wall_ms_upper, total_steps_lower, total_steps_upper
    )
    wall_ms_per_verified_correct = _cost_bounds(
        wall_ms_lower, wall_ms_upper, vc_lower, vc_upper
    )

    # 8. Token truth bounds (strictly null when unmeasured!).
    token_mode = state["token_truth"]
    tokens = state["tokens"]
    tokens_per_started: dict[str, float | None]
    tokens_per_verified_correct: dict[str, float | None]
    if token_mode == "unmeasured":
        tokens_per_started = {"lower": None, "upper": None}
        tokens_per_verified_correct = {"lower": None, "upper": None}
    else:
        total_tok = (
            tokens["prompt_uncached_tokens"]
            + tokens["cached_input_tokens"]
            + tokens["output_tokens"]
        )
        tok_complete = (
            tokens["missing_steps"] == 0
            and not missing_coverage
            and in_flight == 0
            and expired == 0
            and extra_eff_steps == 0
        )
        tokens_per_started = _cost_bounds(
            total_tok, total_tok if tok_complete else None, total_steps_lower, total_steps_upper
        )
        tokens_per_verified_correct = _cost_bounds(
            total_tok, total_tok if tok_complete else None, vc_lower, vc_upper
        )

    # 9. Rework bounds combining local & efficiency1, side-effect bounds, and exact loss-class intervals.
    loc_attr, eff_attr = local_sum["calls"]["attribution"], rates["attribution"]
    all_rework_rec = _pilot.reconcile_scope_bounds(loc_attr["all"], eff_attr["all"], call_rec["all"])
    log_rework_rec = _pilot.reconcile_scope_bounds(loc_attr["logs"], eff_attr["logs"], call_rec["logs"])

    se = state["side_effects"]
    side_effect_mode = state["side_effect_observability"]
    active = state["active_step"]
    active_rep_events = active.get("repeated_effects", 0) if active is not None else 0
    active_rep_step = 1 if active_rep_events > 0 else 0
    known_rep_steps = se["repeated"] + se["expired_repeated"] + active_rep_step
    if side_effect_mode == "unobserved":
        repeated_se_frac = (None, None)
        repeated_se_bounds = {"lower": None, "upper": None}
    else:
        se_uncertain = (
            se["unknown"]
            + se["not_observed"]
            + (in_flight - active_rep_step)
            + (expired - se["expired_repeated"])
            + extra_eff_steps
        )
        repeated_se_frac = _frac_rate_bounds(
            known_rep_steps,
            se_uncertain,
            total_steps_lower,
            total_steps_upper,
        )
        repeated_se_bounds = {
            "lower": float(repeated_se_frac[0]) if repeated_se_frac[0] is not None else None,
            "upper": float(repeated_se_frac[1]) if repeated_se_frac[1] is not None else None,
        }

    other = state["other_broxy"]
    has_incomplete_delivery = bool(
        call_rec["all"]["local_incomplete"] or other["partial"] or other["failed"]
    )
    has_hard_gap = bool(
        in_flight > 0
        or expired > 0
        or extra_eff_steps > 0
        or storage_degraded
        or missing_coverage
        or uncollected_total > 0
        or in_flight_calls > 0
    )

    # Unattributed channels (`other_broxy` and `external_calls`) carry no purpose/reason
    # labels and therefore widen upper bounds on call-based rework/drill loss classes.
    unattributed_calls = other["calls"] + ext_calls_count

    loc_all_fr = loc_attr["all"]["forced_rework_calls"]
    loc_all_fr_u = _pilot.scope_uncertainty(loc_attr["all"])
    eff_all_fr = eff_attr["all"]["forced_rework_calls"]
    eff_all_fr_u = _pilot.scope_uncertainty(eff_attr["all"])
    fr_lo_num = min(loc_all_fr, max(0, eff_all_fr - call_rec["all"]["extra_calls"]))
    fr_hi_num = (
        None
        if has_hard_gap
        else max(
            loc_all_fr + loc_all_fr_u + call_rec["all"]["extra_calls"],
            eff_all_fr + eff_all_fr_u + call_rec["all"]["missing_calls"],
        )
        + unattributed_calls
    )

    # Count `all.drill` across all Broxy efficiency groups (not logs-only), so shifting
    # `drill:missing_detail` from `logs` into `pairs`/`raw`/`local` cannot erase drills,
    # and widen the upper bound by unattributed `other_broxy` + `external` calls.
    loc_all_d = loc_attr["all"]["drill"]
    eff_all_d = eff_attr["all"]["drill"]
    loc_fd = loc_all_d["forced"]
    loc_fd_u = (
        loc_all_d["unknown_reason"]
        + loc_all_d["unattributed"]
        + loc_attr["all"]["unknown_purpose_calls"]
    )
    eff_fd = eff_all_d["forced"]
    eff_fd_u = (
        eff_all_d["unknown_reason"]
        + eff_all_d["unattributed"]
        + eff_attr["all"]["unknown_purpose_calls"]
    )
    fd_lo_num = min(loc_fd, max(0, eff_fd - call_rec["all"]["extra_calls"]))
    fd_hi_num = (
        None
        if has_hard_gap
        else max(
            loc_fd + loc_fd_u + call_rec["all"]["extra_calls"],
            eff_fd + eff_fd_u + call_rec["all"]["missing_calls"],
        )
        + unattributed_calls
    )

    loc_rw_bytes = local_sum["calls"]["rework_output_bytes"]
    eff_rw_bytes = byte_rows["purpose"]["retry"] + byte_rows["purpose"]["drill"]
    unk_purpose_bytes = max(
        state["purpose"]["unknown"]["observed_output_bytes"],
        byte_rows["purpose"]["unknown"],
    )
    rw_bytes_lo = min(loc_rw_bytes, eff_rw_bytes)
    rw_bytes_hi: int | None = (
        None
        if (not output_complete or has_incomplete_delivery)
        else max(loc_rw_bytes, eff_rw_bytes)
        + unk_purpose_bytes
        + other["observed_output_bytes"]
        + ext_bytes
    )

    loc_log_bytes = state["groups"]["logs"]["observed_output_bytes"]
    eff_log_bytes = eff_group_bytes["logs"]
    log_bytes_lo = min(loc_log_bytes, eff_log_bytes)
    log_bytes_hi: int | None = (
        None
        if (not output_complete or has_incomplete_delivery)
        else max(loc_log_bytes, eff_log_bytes) + other["observed_output_bytes"] + ext_bytes
    )

    # Conservative lower bound for Control bytes never inflates via foreign efficiency1 calls.
    guaranteed_all_bytes_lo = (
        sum(
            min(state["groups"][g]["observed_output_bytes"], eff_group_bytes[g])
            for g in GROUPS
        )
        + other["observed_output_bytes"]
        + ext_bytes
    )
    clean_all_bytes_hi: int | None = (
        output_upper_bytes if (output_complete and not has_incomplete_delivery and vw == 0) else None
    )

    # Per-channel and per-bucket companions compared BEFORE summing so drops in one
    # channel/bucket (e.g. local -90 B) can never conceal growth in another (e.g. pairs +90 B),
    # and shifting drills into retries/verify/initial cannot fabricate a 10x reduction.
    def _eff_call_bucket(loc_val: int, eff_val: int) -> dict[str, Any]:
        lo = min(loc_val, max(0, eff_val - call_rec["all"]["extra_calls"]))
        hi: int | None = (
            None
            if has_hard_gap
            else max(
                loc_val + call_rec["all"]["extra_calls"],
                eff_val + call_rec["all"]["missing_calls"],
            )
        )
        return _pack_loss_bounds(_frac_cost_bounds(lo, hi, total_steps_lower, total_steps_upper))

    def _eff_byte_bucket(loc_b: int, eff_b: int) -> dict[str, Any]:
        lo = min(loc_b, eff_b)
        hi: int | None = (
            None if (not output_complete or has_incomplete_delivery) else max(loc_b, eff_b)
        )
        return _pack_loss_bounds(_frac_cost_bounds(lo, hi, total_steps_lower, total_steps_upper))

    loc_all_r = loc_attr["all"]["retry"]
    eff_all_r = eff_attr["all"]["retry"]
    loss_class_companions = {
        "pairs_output_bytes_per_step": _eff_byte_bucket(
            state["groups"]["pairs"]["observed_output_bytes"], eff_group_bytes["pairs"]
        ),
        "raw_output_bytes_per_step": _eff_byte_bucket(
            state["groups"]["raw"]["observed_output_bytes"], eff_group_bytes["raw"]
        ),
        "local_output_bytes_per_step": _eff_byte_bucket(
            state["groups"]["local"]["observed_output_bytes"], eff_group_bytes["local"]
        ),
        "initial_output_bytes_per_step": _eff_byte_bucket(
            state["purpose"]["initial"]["observed_output_bytes"], byte_rows["purpose"]["initial"]
        ),
        "verify_output_bytes_per_step": _eff_byte_bucket(
            state["purpose"]["verify"]["observed_output_bytes"], byte_rows["purpose"]["verify"]
        ),
        "forced_retry_calls_per_step": _eff_call_bucket(loc_all_r["forced"], eff_all_r["forced"]),
        "planned_retry_calls_per_step": _eff_call_bucket(loc_all_r["planned"], eff_all_r["planned"]),
        "task_fix_retry_calls_per_step": _eff_call_bucket(loc_all_r["task_fix"], eff_all_r["task_fix"]),
        "unknown_retry_calls_per_step": _eff_call_bucket(
            loc_all_r["unknown_reason"] + loc_all_r["unattributed"],
            eff_all_r["unknown_reason"] + eff_all_r["unattributed"],
        ),
        "planned_drill_calls_per_step": _eff_call_bucket(loc_all_d["planned"], eff_all_d["planned"]),
        "task_fix_drill_calls_per_step": _eff_call_bucket(loc_all_d["task_fix"], eff_all_d["task_fix"]),
        "verify_calls_per_step": _eff_call_bucket(
            loc_attr["all"]["verify_calls"], eff_attr["all"]["verify_calls"]
        ),
        "initial_calls_per_step": _eff_call_bucket(
            loc_attr["all"]["initial_calls"], eff_attr["all"]["initial_calls"]
        ),
        "total_output_bytes_per_started_step": _pack_loss_bounds(
            _frac_cost_bounds(guaranteed_all_bytes_lo, clean_all_bytes_hi, total_steps_lower, total_steps_upper)
        ),
        "wall_ms_per_started_step": _pack_loss_bounds(
            _frac_cost_bounds(wall_ms_lower, wall_ms_upper, total_steps_lower, total_steps_upper)
        ),
    }

    loss_class_bounds = {
        "forced_rework_calls_per_step": _pack_loss_bounds(
            _frac_cost_bounds(fr_lo_num, fr_hi_num, total_steps_lower, total_steps_upper)
        ),
        "forced_drill_calls_per_step": _pack_loss_bounds(
            _frac_cost_bounds(fd_lo_num, fd_hi_num, total_steps_lower, total_steps_upper)
        ),
        "broxy_forced_recovery_rate": _pack_loss_bounds(
            _frac_rate_bounds(
                broxy_forced_rec,
                rc["unknown_cause"] + outcomes["unknown"] + step_gap_uncertain,
                total_steps_lower,
                total_steps_upper,
            )
        ),
        "repeated_side_effect_rate": _pack_loss_bounds(repeated_se_frac),
        "rework_output_bytes_per_step": _pack_loss_bounds(
            _frac_cost_bounds(rw_bytes_lo, rw_bytes_hi, total_steps_lower, total_steps_upper)
        ),
        "log_read_output_bytes_per_step": _pack_loss_bounds(
            _frac_cost_bounds(log_bytes_lo, log_bytes_hi, total_steps_lower, total_steps_upper)
        ),
        "total_output_bytes_per_verified_correct_step": _pack_loss_bounds(
            _frac_cost_bounds(guaranteed_all_bytes_lo, clean_all_bytes_hi, vc_lower, vc_upper)
        ),
        "wall_ms_per_verified_correct_step": _pack_loss_bounds(
            _frac_cost_bounds(wall_ms_lower, wall_ms_upper, vc_lower, vc_upper)
        ),
        "verified_wrong_rate": _pack_loss_bounds(
            _frac_rate_bounds(vw, unver + step_gap_uncertain, total_steps_lower, total_steps_upper)
        ),
        "false_pass_rate": _pack_loss_bounds(
            _frac_rate_bounds(
                false_pass,
                claimed_solved_unver + step_gap_uncertain,
                total_steps_lower,
                total_steps_upper,
            )
        ),
        "unfinished_or_dropped_rate": _pack_loss_bounds(
            _frac_rate_bounds(
                unfinished_steps_count,
                extra_eff_steps,
                total_steps_lower,
                total_steps_upper,
            )
        ),
    }

    # 10. Naive legacy metrics (explicitly isolated for false-win detection!).
    pairs_in = rows["pairs"]["input_bytes"]
    pairs_log_out = rows["pairs"]["output_bytes"] + rows["logs"]["output_bytes"]
    naive_net_bytes = (pairs_in - pairs_log_out) if pairs_in > 0 else None
    naive_metrics = {
        "pairs_input_bytes": pairs_in,
        "pairs_output_bytes": rows["pairs"]["output_bytes"],
        "logs_output_bytes": rows["logs"]["output_bytes"],
        "naive_pairs_log_net_reduction_bytes": naive_net_bytes,
        "naive_pairs_log_reduction_share": _ratio(naive_net_bytes, pairs_in),
        "naive_log_read_share": rates["log_read_share"],
        "naive_logs_per_started_step": _ratio(state["groups"]["logs"]["calls"], started),
        "naive_claimed_first_pass_rate": rates["first_pass_rate"],
    }

    # 11. Warnings, issues, and honest blind spots.
    warnings: list[str] = []
    issues: list[str] = []
    blind_spots: list[str] = []

    if delta:
        warnings.append("counter_difference")
        issues.append("counter_difference")
    if missing_coverage:
        warnings.append("incomplete_step_collection")
        issues.append("incomplete_step_collection")
    if (local_sum["calls"]["broxy_duration_missing_calls"]
            or state["external_calls"]["duration_missing_calls"]):
        warnings.append("unmeasured_call_duration")
        issues.append("unmeasured_call_duration")
    if call_rec["all"]["missing_calls"]:
        warnings.append("missing_calls")
    if call_rec["all"]["extra_calls"]:
        warnings.append("extra_calls")
    if any(
        call_rec[g]["missing_incomplete"]
        or call_rec[g]["extra_incomplete"]
        or call_rec[g]["missing_complete"]
        or call_rec[g]["extra_complete"]
        for g in GROUPS
    ):
        warnings.append("incomplete_outcome_mismatch")
    if uncollected_total:
        warnings.append("uncollected_broxy_calls")
        issues.append("uncollected_broxy_calls")
    if in_flight_calls:
        warnings.append("in_flight_call")
        issues.append("unfinished")
    if unknown_delivery:
        warnings.append("unknown_delivery")
        issues.append("unconfirmed")
    if missing_sent_steps:
        warnings.append("missing_steps")
    if extra_eff_steps:
        warnings.append("extra_steps")
    if outcome_diffs:
        warnings.append("step_outcome_mismatch")
    if unconfirmed_acks:
        warnings.append("unconfirmed_step_acks")
        if "unconfirmed" not in issues:
            issues.append("unconfirmed")
        blind_spots.append("unconfirmed_step_acks")
    if in_flight:
        warnings.append("open_unclosed_step")
        if "unfinished" not in issues:
            issues.append("unfinished")
        blind_spots.append("unfinished_in_flight_steps")
    if expired:
        warnings.append("expired_steps")
        blind_spots.append("expired_steps")
    if not (state["last"] <= day < state["start"] + 30):
        issues.append("outside_window")
    if storage_degraded:
        warnings.append("storage_drops")
        issues.append("storage_drops")
        blind_spots.append("telemetry_drops")
    if loc_attr["status"] != "complete" or eff_attr["status"] != "complete":
        warnings.append("unattributed_legacy_rework")
    if (
        loc_attr["all"]["unknown_purpose_calls"]
        or eff_attr["all"]["unknown_purpose_calls"]
        or loc_attr["all"]["unknown_rework_calls"]
        or eff_attr["all"]["unknown_rework_calls"]
    ):
        warnings.append("unlabeled_calls")
    if rc["unknown_cause"]:
        blind_spots.append("unattributed_recoveries")
    if unver:
        blind_spots.append("unverified_steps")
    # The aggregate cost includes all responses. It cannot isolate the cost
    # of correct answers or estimate the bytes lost to failed delivery.
    if vw:
        issues.append("cost_includes_wrong_answers")
    if has_incomplete_delivery:
        issues.append("incomplete_output_delivery")
    if known_rep_steps > 0:
        issues.append("repeated_side_effect")
    if unmeasured_output_calls:
        blind_spots.append("unmeasured_output_bytes")
    if timing["step_missing"]:
        blind_spots.append("unmeasured_durations")
    if state["bypass_observability"] == "unobserved":
        blind_spots.append("unobserved_bypasses")
    else:
        blind_spots.append("host_bypass_not_os_enforced")
    if side_effect_mode == "unobserved":
        blind_spots.append("unobserved_side_effects")
    elif se["unknown"] > 0:
        blind_spots.append("unverified_side_effects")
    if state["workload"]["work_units_missing"] > 0:
        blind_spots.append("unmeasured_workload_units")
    if token_mode == "unmeasured":
        blind_spots.append("unmeasured_tokens")
    elif tokens["missing_steps"]:
        blind_spots.append("missing_token_measurements")

    if storage is not None:
        rates["storage"] = storage

    return {
        **local_sum,
        "efficiency1": {**rates, **rows},
        "local_minus_efficiency1": delta,
        "naive_legacy": naive_metrics,
        "metrics": {
            "total_steps_bounds": {"lower": total_steps_lower, "upper": total_steps_upper},
            "verified_correct_rate_bounds": verified_correct_bounds,
            "verified_wrong_rate_bounds": verified_wrong_bounds,
            "false_pass_rate_bounds": false_pass_bounds,
            "verified_first_pass_rate_bounds": verified_first_pass_bounds,
            "broxy_forced_recovery_rate_bounds": broxy_forced_rec_bounds,
            "task_fix_recovery_rate_bounds": task_fix_rec_bounds,
            "unfinished_or_dropped_rate_bounds": unfinished_or_dropped_bounds,
            "repeated_side_effect_rate_bounds": repeated_se_bounds,
            "raw_fallback_share": _ratio(steps["with_raw_fallback"], started),
            "zero_read_share": _ratio(steps["zero_read"], started),
            "zero_broxy_call_share": _ratio(steps["zero_broxy_call"], started),
            "zero_read_verified_wrong_share": _ratio(
                state["zero_read_by_verification"]["verified_wrong"], started
            ),
            "total_output_bytes": {
                "local_broxy_observed": local_broxy_bytes,
                "efficiency1_total": eff_total_output_bytes,
                "efficiency1_by_group": eff_group_bytes,
                "external_observed": ext_bytes if state["bypass_observability"] == "controller_observed" else None,
                "rework_observed": local_sum["calls"]["rework_output_bytes"],
                "raw_lower": max(local_sum["calls"]["raw_output_bytes"], eff_group_bytes["raw"]),
                "conservative_lower": output_lower_bytes,
                "conservative_upper": output_upper_bytes,
                "complete": output_complete,
            },
            "output_bytes_per_started_step": output_per_started,
            "output_bytes_per_verified_correct_step": output_per_verified_correct,
            "calls_per_started_step": calls_per_started,
            "calls_per_verified_correct_step": calls_per_verified_correct,
            "wall_ms_per_started_step": wall_ms_per_started,
            "wall_ms_per_verified_correct_step": wall_ms_per_verified_correct,
            "tokens_per_started_step": tokens_per_started,
            "tokens_per_verified_correct_step": tokens_per_verified_correct,
            "loss_class_bounds": loss_class_bounds,
            "loss_class_companions": loss_class_companions,
        },
        "reconciliation": {
            "calls": call_rec,
            "steps": {
                "local_started": started,
                "local_finished": finished,
                "local_in_flight": in_flight,
                "local_expired": expired,
                "local_sent_steps": sent_steps,
                "local_unsent_steps": unsent_steps,
                "steps_invisible_to_efficiency1": invisible_to_eff,
                "efficiency1_total": eff_step_total,
                "missing_sent_steps": missing_sent_steps,
                "extra_efficiency1_steps": extra_eff_steps,
                "unconfirmed_acks": unconfirmed_acks,
                "outcome_diffs": outcome_diffs,
            },
            "rework": {
                "local_attribution_status": loc_attr["status"],
                "efficiency1_attribution_status": eff_attr["status"],
                **all_rework_rec,
                "log_forced_rework_bounds": log_rework_rec["forced_rework_bounds"],
            },
            "gaps_detected": bool(warnings),
            "warnings": warnings,
        },
        "issues": issues,
        "blind_spots": blind_spots,
    }


def _proven_higher(delta: dict[str, float | None]) -> bool:
    return delta["lower"] is not None and delta["lower"] > _EPS


def _proven_lower(delta: dict[str, float | None]) -> bool:
    return delta["upper"] is not None and delta["upper"] < -_EPS


def _proven_not_lower(delta: dict[str, float | None]) -> bool:
    return delta["lower"] is not None and delta["lower"] >= -_EPS


def _proven_not_higher(delta: dict[str, float | None]) -> bool:
    return delta["upper"] is not None and delta["upper"] <= _EPS


def _point_gt(a: float | None, b: float | None) -> bool:
    return a is not None and b is not None and a > b + _EPS


def _point_lt(a: float | None, b: float | None) -> bool:
    return a is not None and b is not None and a < b - _EPS


_NON_ACCOUNTING_ISSUES = frozenset((
    "cost_includes_wrong_answers",
    "incomplete_output_delivery",
    "repeated_side_effect",
))


def _has_accounting_gaps(arm: dict[str, Any]) -> bool:
    steps = arm["steps"]
    tokens = arm["tokens"]
    hard_issues = [item for item in arm["issues"] if item not in _NON_ACCOUNTING_ISSUES]
    return bool(
        hard_issues
        or arm["reconciliation"]["gaps_detected"]
        or steps["in_flight"] > 0
        or steps["expired"] > 0
        or steps["verification"]["unverified"] > 0
        or steps["verification"]["verification_error"] > 0
        or arm["timing"]["step_missing"] > 0
        or arm["calls"]["unmeasured_broxy_output_calls"] > 0
        or (
            arm["bypasses"]["observability"] == "controller_observed"
            and (arm["bypasses"]["unmeasured_output_calls"] or 0) > 0
        )
        or (tokens["truth_source"] != "unmeasured" and tokens["missing_steps"] > 0)
    )


def _complete_arm(arm: dict[str, Any], *, allow_repeated_side_effect: bool = False) -> bool:
    steps = arm["steps"]
    tokens = arm["tokens"]
    se = arm["side_effects"]
    blocking_issues = [
        item
        for item in arm["issues"]
        if not (allow_repeated_side_effect and item == "repeated_side_effect")
    ]
    se_ok = (
        se["observability"] == "unobserved"
        or (
            se["unknown"] == 0
            and (allow_repeated_side_effect or (se["known_repeated_steps"] or 0) == 0)
        )
    )
    return (
        not blocking_issues
        and not arm["reconciliation"]["gaps_detected"]
        and steps["in_flight"] == steps["expired"] == 0
        and steps["verification"]["unverified"] == steps["verification"]["verification_error"] == 0
        and arm["metrics"]["total_output_bytes"]["complete"]
        and arm["timing"]["step_missing"] == 0
        and se_ok
        and (tokens["truth_source"] == "unmeasured" or tokens["missing_steps"] == 0)
    )


def _evaluate_comparability(
    control: dict[str, Any],
    variant: dict[str, Any],
    *,
    expected_steps: int | None,
    plan: TrialPlan | None,
    session: _PairedSessionContext | None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    cs, vs = control["steps"], variant["steps"]
    if expected_steps is not None:
        _pilot.require(_pilot.number(expected_steps) > 0, "invalid_expected_steps")
    if plan is not None:
        _pilot.require(isinstance(plan, TrialPlan), "invalid_plan")
        if expected_steps is not None:
            _pilot.require(plan.expected_steps == expected_steps, "invalid_plan")
    if session is not None:
        _pilot.require(isinstance(session, _PairedSessionContext), "invalid_protocol_proof")
        if plan is not None:
            _pilot.require(plan == session.plan, "invalid_plan")
        if expected_steps is not None:
            _pilot.require(session.plan.expected_steps == expected_steps, "invalid_plan")
        plan = session.plan
    eff_expected = plan.expected_steps if plan is not None else expected_steps

    if cs["started"] != vs["started"]:
        coverage = "mismatch"
    elif eff_expected is None:
        coverage = "unconfirmed"
    else:
        coverage = "matched" if cs["started"] == eff_expected else "mismatch"
    step_coverage = {"expected_per_arm": eff_expected, "status": coverage}

    mismatches: list[str] = []
    unverified_reasons: list[str] = []

    if coverage == "mismatch":
        mismatches.append("step_count_mismatch")
    elif coverage == "unconfirmed":
        unverified_reasons.append("missing_expected_steps")

    c_diff = {t: control["strata"][t]["started"] for t in STEP_DIFFICULTIES}
    v_diff = {t: variant["strata"][t]["started"] for t in STEP_DIFFICULTIES}
    if c_diff != v_diff:
        mismatches.append("difficulty_strata_mismatch")
    if plan is not None and plan.expected_by_difficulty is not None:
        expected_diff = dict(plan.expected_by_difficulty)
        if c_diff != expected_diff or v_diff != expected_diff:
            mismatches.append("plan_difficulty_strata_mismatch")
    if plan is not None and plan.expected_hard_steps is not None:
        if c_diff["hard"] != plan.expected_hard_steps or v_diff["hard"] != plan.expected_hard_steps:
            mismatches.append("plan_hard_steps_mismatch")

    cw, vw = control["workload"], variant["workload"]
    if cw["task_kinds"] != vw["task_kinds"]:
        mismatches.append("task_kinds_mismatch")
    if plan is not None and plan.expected_task_kinds is not None:
        expected_kinds = dict(plan.expected_task_kinds)
        if cw["task_kinds"] != expected_kinds or vw["task_kinds"] != expected_kinds:
            mismatches.append("plan_task_kinds_mismatch")

    if cs["started"] == 0 or vs["started"] == 0:
        unverified_reasons.append("empty_arm")
    elif cw["work_units_missing"] > 0 or vw["work_units_missing"] > 0:
        if cw["work_units_measured"] > 0 or vw["work_units_measured"] > 0:
            mismatches.append("partial_work_units_coverage")
        else:
            unverified_reasons.append("unmeasured_work_units")
        if plan is not None and plan.expected_work_units_sum is not None:
            mismatches.append("plan_work_units_missing")
    else:
        if cw["work_units_sum"] != vw["work_units_sum"]:
            mismatches.append("work_units_sum_mismatch")
        if cw["work_units_sq_sum"] != vw["work_units_sq_sum"]:
            mismatches.append("work_units_distribution_mismatch")
        if cw["work_units_min"] != vw["work_units_min"] or cw["work_units_max"] != vw["work_units_max"]:
            mismatches.append("work_units_range_mismatch")
        if cw["work_units_buckets"] != vw["work_units_buckets"]:
            mismatches.append("work_units_buckets_mismatch")
        c_wu_diff = {t: cw["by_difficulty"][t]["work_units_sum"] for t in STEP_DIFFICULTIES}
        v_wu_diff = {t: vw["by_difficulty"][t]["work_units_sum"] for t in STEP_DIFFICULTIES}
        if c_wu_diff != v_wu_diff:
            mismatches.append("work_units_by_difficulty_mismatch")
        if plan is not None:
            if (
                plan.expected_work_units_sum is not None
                and (cw["work_units_sum"] != plan.expected_work_units_sum or vw["work_units_sum"] != plan.expected_work_units_sum)
            ):
                mismatches.append("plan_work_units_sum_mismatch")
            if (
                plan.expected_work_units_sq_sum is not None
                and (cw["work_units_sq_sum"] != plan.expected_work_units_sq_sum or vw["work_units_sq_sum"] != plan.expected_work_units_sq_sum)
            ):
                mismatches.append("plan_work_units_distribution_mismatch")
            if (
                plan.expected_work_units_min is not None
                and (cw["work_units_min"] != plan.expected_work_units_min or vw["work_units_min"] != plan.expected_work_units_min)
            ):
                mismatches.append("plan_work_units_range_mismatch")
            if (
                plan.expected_work_units_max is not None
                and (cw["work_units_max"] != plan.expected_work_units_max or vw["work_units_max"] != plan.expected_work_units_max)
            ):
                mismatches.append("plan_work_units_range_mismatch")
            if (
                plan.expected_work_units_buckets is not None
                and (cw["work_units_buckets"] != dict(plan.expected_work_units_buckets) or vw["work_units_buckets"] != dict(plan.expected_work_units_buckets))
            ):
                mismatches.append("plan_work_units_buckets_mismatch")
            if (
                plan.expected_work_units_by_difficulty is not None
                and (c_wu_diff != dict(plan.expected_work_units_by_difficulty) or v_wu_diff != dict(plan.expected_work_units_by_difficulty))
            ):
                mismatches.append("plan_work_units_by_difficulty_mismatch")

    ib_active = (
        cw["input_bytes_measured"] > 0
        or vw["input_bytes_measured"] > 0
        or (plan is not None and plan.expected_input_bytes_sum is not None)
    )
    if ib_active and cs["started"] > 0 and vs["started"] > 0:
        if cw["input_bytes_missing"] > 0 or vw["input_bytes_missing"] > 0:
            mismatches.append("partial_input_scope_bytes_coverage")
        else:
            if cw["input_bytes_sum"] != vw["input_bytes_sum"]:
                mismatches.append("input_scope_bytes_sum_mismatch")
            if cw["input_bytes_min"] != vw["input_bytes_min"] or cw["input_bytes_max"] != vw["input_bytes_max"]:
                mismatches.append("input_scope_bytes_range_mismatch")
            if cw["input_bytes_buckets"] != vw["input_bytes_buckets"]:
                mismatches.append("input_scope_bytes_buckets_mismatch")
            c_ib_diff = {t: cw["by_difficulty"][t]["input_bytes_sum"] for t in STEP_DIFFICULTIES}
            v_ib_diff = {t: vw["by_difficulty"][t]["input_bytes_sum"] for t in STEP_DIFFICULTIES}
            if c_ib_diff != v_ib_diff:
                mismatches.append("input_scope_bytes_by_difficulty_mismatch")
            if plan is not None:
                if (
                    plan.expected_input_bytes_sum is not None
                    and (cw["input_bytes_sum"] != plan.expected_input_bytes_sum or vw["input_bytes_sum"] != plan.expected_input_bytes_sum)
                ):
                    mismatches.append("plan_input_scope_bytes_mismatch")
                if (
                    plan.expected_input_bytes_min is not None
                    and (cw["input_bytes_min"] != plan.expected_input_bytes_min or vw["input_bytes_min"] != plan.expected_input_bytes_min)
                ):
                    mismatches.append("plan_input_scope_bytes_mismatch")
                if (
                    plan.expected_input_bytes_max is not None
                    and (cw["input_bytes_max"] != plan.expected_input_bytes_max or vw["input_bytes_max"] != plan.expected_input_bytes_max)
                ):
                    mismatches.append("plan_input_scope_bytes_mismatch")
                if (
                    plan.expected_input_bytes_buckets is not None
                    and (cw["input_bytes_buckets"] != dict(plan.expected_input_bytes_buckets) or vw["input_bytes_buckets"] != dict(plan.expected_input_bytes_buckets))
                ):
                    mismatches.append("plan_input_scope_bytes_mismatch")
                if (
                    plan.expected_input_bytes_by_difficulty is not None
                    and (c_ib_diff != dict(plan.expected_input_bytes_by_difficulty) or v_ib_diff != dict(plan.expected_input_bytes_by_difficulty))
                ):
                    mismatches.append("plan_input_scope_bytes_mismatch")

    # Separate strict step-by-step paired protocol from aggregate-only evidence.
    if session is None:
        unverified_reasons.append("unverified_task_sequence_protocol")
    else:
        if not session.sequence_matched:
            mismatches.append("task_sequence_mismatch")
        if session.verifier_conflicts > 0:
            mismatches.append("conflicting_verification")
        if not session.inputs_isolated:
            unverified_reasons.append("unisolated_paired_inputs")
        if not session.independent_verifier:
            unverified_reasons.append("self_assessment_not_independent_verifier")

    dedup_mismatches = list(dict.fromkeys(mismatches))
    dedup_unverified = list(dict.fromkeys(unverified_reasons))

    if dedup_mismatches:
        comp_status = "mismatch"
        evidence_level = "mismatch"
        pairing_guarantee = (
            "in_memory_sequence_mismatch"
            if session is not None
            else "aggregate_profile_only"
        )
    elif session is not None and session.is_verified and not dedup_unverified:
        comp_status = "verified_paired_sequence"
        evidence_level = "verified_paired_protocol"
        pairing_guarantee = "verified_in_memory_paired_protocol"
    elif session is None and dedup_unverified == ["unverified_task_sequence_protocol"]:
        comp_status = "aggregate_only"
        evidence_level = "aggregate_only"
        pairing_guarantee = "aggregate_profile_only"
    else:
        comp_status = "unverified"
        evidence_level = "unverified_protocol" if session is not None else "aggregate_only"
        pairing_guarantee = (
            "unverified_in_memory_session"
            if session is not None
            else "aggregate_profile_only"
        )

    comparability = {
        "status": comp_status,
        "evidence_level": evidence_level,
        "mismatches": dedup_mismatches,
        "unverified_reasons": dedup_unverified,
        "control_work_units_sum": cw["work_units_sum"] if cw["work_units_missing"] == 0 and cs["started"] > 0 else None,
        "variant_work_units_sum": vw["work_units_sum"] if vw["work_units_missing"] == 0 and vs["started"] > 0 else None,
        "control_strata_started": c_diff,
        "variant_strata_started": v_diff,
        "pairing_guarantee": pairing_guarantee,
    }
    return step_coverage, comparability


def _evaluate_hard_steps(
    control: dict[str, Any],
    variant: dict[str, Any],
    *,
    plan: TrialPlan | None,
) -> dict[str, Any]:
    ch = control["strata"]["hard"]
    vh = variant["strata"]["hard"]
    expected_hard: int | None = None
    if plan is not None:
        if plan.expected_hard_steps is not None:
            expected_hard = plan.expected_hard_steps
        elif plan.expected_by_difficulty is not None:
            expected_hard = plan.expected_by_difficulty["hard"]

    planned_or_observed = max(ch["started"], vh["started"], expected_hard or 0)
    if planned_or_observed == 0:
        return {
            "status": "no_hard_steps_in_trial",
            "expected": expected_hard,
            "control_started": 0,
            "variant_started": 0,
            "control_verified_correct": 0,
            "variant_verified_correct": 0,
            "lost_reasons": [],
            "incomplete_reasons": [],
            "regression_reasons": [],
        }

    lost_reasons: list[str] = []
    incomplete_reasons: list[str] = []
    regression_reasons: list[str] = []

    if vh["started"] < ch["started"] or (expected_hard is not None and vh["started"] < expected_hard):
        lost_reasons.append("variant_missing_hard_steps")
    if vh["in_flight"] > 0:
        lost_reasons.append("variant_hard_in_flight")
    if vh["expired"] > 0:
        lost_reasons.append("variant_hard_expired")
    if vh["unfinished_outcomes"] > 0:
        lost_reasons.append("variant_hard_unfinished")
    if vh["verified_wrong"] > 0:
        lost_reasons.append("variant_hard_verified_wrong")
    if vh["repeated_effect_steps"] > 0:
        lost_reasons.append("variant_hard_repeated_side_effect")
    if expected_hard is not None and ch["started"] != expected_hard:
        lost_reasons.append("control_hard_count_mismatch")

    if vh["unverified"] > 0 or vh["verification_error"] > 0:
        incomplete_reasons.append("variant_hard_unverified")
    if ch["unverified"] > 0 or ch["verification_error"] > 0:
        incomplete_reasons.append("control_hard_unverified")
    if ch["in_flight"] > 0 or ch["expired"] > 0:
        incomplete_reasons.append("control_hard_unfinished_slot")
    if vh["side_effect_unknown_steps"] > 0 or ch["side_effect_unknown_steps"] > 0:
        incomplete_reasons.append("hard_side_effect_unknown")
    if vh["output_unmeasured_steps"] > 0 or ch["output_unmeasured_steps"] > 0:
        incomplete_reasons.append("hard_output_unmeasured")
    if vh["wall_missing"] > 0 or ch["wall_missing"] > 0:
        incomplete_reasons.append("hard_wall_ms_unmeasured")

    if (
        vh["started"] == ch["started"] > 0
        and vh["finished"] == ch["finished"] == vh["started"]
    ):
        v_vc_upper = vh["verified_correct"] + vh["unverified"] + vh["verification_error"]
        c_fp_upper = ch["false_pass"] + ch["unverified"] + ch["verification_error"]
        c_se_upper = ch["repeated_effect_steps"] + ch["side_effect_unknown_steps"]
        c_bf_upper = ch["broxy_forced_recovered"] + ch["recovered_unknown_cause"]
        if v_vc_upper < ch["verified_correct"]:
            regression_reasons.append("hard_verified_correct_regressed")
        if vh["false_pass"] > c_fp_upper:
            regression_reasons.append("hard_false_pass_regressed")
        if vh["repeated_effect_steps"] > c_se_upper:
            regression_reasons.append("hard_repeated_effect_regressed")
        if vh["broxy_forced_recovered"] > c_bf_upper:
            regression_reasons.append("hard_broxy_forced_recovery_regressed")
        if vh["forced_rework_calls"] > ch["forced_rework_calls"]:
            regression_reasons.append("hard_forced_rework_regressed")
        if (
            ch["verified_wrong"] == 0
            and ch["output_unmeasured_steps"] == 0
            and vh["output_unmeasured_steps"] == 0
            and vh["output_bytes_sum"] > ch["output_bytes_sum"]
        ):
            regression_reasons.append("hard_output_bytes_regressed")
        if ch["verified_wrong"] == 0 and vh["calls_sum"] > ch["calls_sum"]:
            regression_reasons.append("hard_calls_regressed")
        if (
            ch["verified_wrong"] == 0
            and ch["wall_missing"] == 0
            and vh["wall_missing"] == 0
            and vh["wall_ms_sum"] > ch["wall_ms_sum"]
        ):
            regression_reasons.append("hard_wall_ms_regressed")

    if lost_reasons:
        status = "hard_step_lost"
    elif regression_reasons:
        status = "hard_stratum_regression"
    elif incomplete_reasons:
        status = "incomplete"
    else:
        status = "intact"

    return {
        "status": status,
        "expected": expected_hard,
        "control_started": ch["started"],
        "variant_started": vh["started"],
        "control_verified_correct": ch["verified_correct"],
        "variant_verified_correct": vh["verified_correct"],
        "lost_reasons": lost_reasons,
        "incomplete_reasons": incomplete_reasons,
        "regression_reasons": regression_reasons,
    }


def _evaluate_tenfold_loss_classes(
    control: dict[str, Any],
    variant: dict[str, Any],
    *,
    comparability: dict[str, Any],
    hard_steps: dict[str, Any],
    deltas: dict[str, dict[str, float | None]],
    regressions: list[str],
    session: _PairedSessionContext | None,
    target_loss_class: str | None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    if target_loss_class is not None:
        _pilot.require(
            isinstance(target_loss_class, str) and target_loss_class in LOSS_CLASSES,
            "invalid_loss_class",
        )

    cs, vs = control["steps"], variant["steps"]
    c_se, v_se = control["side_effects"], variant["side_effects"]
    token_mode_measured = (
        control["tokens"]["truth_source"] != "unmeasured"
        and variant["tokens"]["truth_source"] != "unmeasured"
        and control["tokens"]["truth_source"] == variant["tokens"]["truth_source"]
    )

    c_has_inc_deliv = bool(
        control["reconciliation"]["calls"]["all"]["local_incomplete"]
        or control["calls"]["other_broxy"]["partial"]
        or control["calls"]["other_broxy"]["failed"]
    )
    v_has_inc_deliv = bool(
        variant["reconciliation"]["calls"]["all"]["local_incomplete"]
        or variant["calls"]["other_broxy"]["partial"]
        or variant["calls"]["other_broxy"]["failed"]
    )

    common_refusal: list[str] = []
    if comparability["status"] == "mismatch":
        common_refusal.append("task_comparability_mismatch")
    if hard_steps["status"] == "hard_step_lost":
        common_refusal.append("hard_step_lost")
    if hard_steps["status"] == "hard_stratum_regression":
        common_refusal.append("hard_stratum_regression")
    if v_se["observability"] == "controller_observed" and (v_se["known_repeated_steps"] or 0) > 0:
        common_refusal.append("variant_repeated_side_effect")
    if vs["verification"]["verified_wrong"] > 0:
        common_refusal.append("variant_verified_wrong")
    if vs["false_pass_steps"] > 0:
        common_refusal.append("variant_false_pass")
    if vs["unfinished_steps"] > 0:
        common_refusal.append("variant_unfinished_steps")
    if v_has_inc_deliv:
        common_refusal.append("variant_incomplete_output_delivery")
    if regressions:
        common_refusal.append("collateral_regression")

    common_incomplete: list[str] = []
    if cs["started"] == 0 or vs["started"] == 0:
        common_incomplete.append("empty_arm")
    if comparability["status"] in ("unverified", "aggregate_only"):
        for reason in comparability["unverified_reasons"]:
            common_incomplete.append(reason)
        if not comparability["unverified_reasons"]:
            common_incomplete.append("unverified_task_comparability")
    if hard_steps["incomplete_reasons"]:
        common_incomplete.append("incomplete_hard_step_verification")
    if (
        cs["verification"]["unverified"] + cs["verification"]["verification_error"] > 0
        or vs["verification"]["unverified"] + vs["verification"]["verification_error"] > 0
    ):
        common_incomplete.append("incomplete_verification")
    if (
        c_se["observability"] != "controller_observed"
        or v_se["observability"] != "controller_observed"
    ):
        common_incomplete.append("unobserved_side_effects")
    elif (c_se["unknown"] or 0) > 0 or (v_se["unknown"] or 0) > 0:
        common_incomplete.append("incomplete_side_effect_verification")
    if (
        control["bypasses"]["observability"] != "controller_observed"
        or variant["bypasses"]["observability"] != "controller_observed"
    ):
        common_incomplete.append("unobserved_bypasses")
    if control["tokens"]["truth_source"] != variant["tokens"]["truth_source"]:
        common_incomplete.append("mismatched_token_mode")
    if _has_accounting_gaps(control) or _has_accounting_gaps(variant):
        common_incomplete.append("accounting_or_measurement_gaps")
    if cs["verification"]["verified_correct"] > 0:
        if not _proven_not_higher(deltas["wall_ms_per_verified_correct_step"]):
            common_incomplete.append("unproven_wall_time_non_regression")
        if token_mode_measured and not _proven_not_higher(deltas["tokens_per_verified_correct_step"]):
            common_incomplete.append("unproven_token_non_regression")
        if token_mode_measured and not _proven_not_higher(deltas["tokens_per_started_step"]):
            common_incomplete.append("unproven_token_per_started_non_regression")
        if (
            cs["verification"]["verified_wrong"] == 0
            and not c_has_inc_deliv
            and not _proven_not_higher(deltas["output_bytes_per_verified_correct_step"])
        ):
            common_incomplete.append("unproven_output_bytes_non_regression")
        if (
            cs["verification"]["verified_wrong"] == 0
            and not _proven_not_higher(deltas["calls_per_verified_correct_step"])
        ):
            common_incomplete.append("unproven_calls_non_regression")
    elif cs["started"] > 0:
        # When Control has 0 verified_correct steps, per-verified-correct cost is undefined.
        # Still check per-started-step cost (wall time, tokens, calls, bytes) so hidden blowups cannot slip through.
        if not _proven_not_higher(deltas["wall_ms_per_started_step"]):
            common_incomplete.append("unproven_wall_time_per_started_non_regression")
        if token_mode_measured and not _proven_not_higher(deltas["tokens_per_started_step"]):
            common_incomplete.append("unproven_token_per_started_non_regression")
        if not _proven_not_higher(deltas["calls_per_started_step"]):
            common_incomplete.append("unproven_calls_per_started_non_regression")
        if not c_has_inc_deliv and not _proven_not_higher(deltas["output_bytes_per_started_step"]):
            common_incomplete.append("unproven_output_bytes_per_started_non_regression")

    residual_limits = [
        "controller_declared_workload_not_os_enforced",
        "host_bypass_not_os_enforced",
        "no_statistical_significance",
    ]
    if comparability["evidence_level"] == "verified_paired_protocol":
        residual_limits.insert(0, "disk_aggregates_omit_task_sequence")
    else:
        residual_limits.insert(0, "aggregate_comparability_no_task_ids")
    if not token_mode_measured:
        residual_limits.append("unmeasured_tokens")
    if hard_steps["status"] == "no_hard_steps_in_trial":
        residual_limits.append("no_hard_steps_tested")
    if min(cs["started"], vs["started"]) < 10:
        residual_limits.append("small_sample_observed_only")

    c_lcb = control["metrics"]["loss_class_bounds"]
    v_lcb = variant["metrics"]["loss_class_bounds"]
    c_comp = control["metrics"]["loss_class_companions"]
    v_comp = variant["metrics"]["loss_class_companions"]
    loss_classes: dict[str, Any] = {}
    proven_classes: list[str] = []
    refused_classes: list[str] = []
    inconclusive_classes: list[str] = []
    not_met_classes: list[str] = []

    def _sum_positive_shifts(companion_keys: tuple[str, ...]) -> Fraction | None:
        total_shift = Fraction(0)
        for key in companion_keys:
            c_other_lo = _parse_frac_pair(c_comp[key]["exact_lower"])
            v_other_hi = _parse_frac_pair(v_comp[key]["exact_upper"])
            if c_other_lo is None or v_other_hi is None:
                return None
            if v_other_hi > c_other_lo:
                total_shift += v_other_hi - c_other_lo
        return total_shift

    c_wall_complete = (
        control["timing"]["step_missing"] == 0
        and control["metrics"]["wall_ms_per_started_step"]["upper"] is not None
    )
    v_wall_complete = (
        variant["timing"]["step_missing"] == 0
        and variant["metrics"]["wall_ms_per_started_step"]["upper"] is not None
    )
    use_exact_wall_ns = (
        session is not None
        and session.control_wall_ns_sum is not None
        and session.variant_wall_ns_sum is not None
        and c_wall_complete
        and v_wall_complete
    )
    c_vc_exact = cs["verification"]["verified_correct"]
    c_vc_upper = (
        c_vc_exact
        + cs["verification"]["unverified"]
        + cs["verification"]["verification_error"]
        + cs["in_flight"]
        + cs["expired"]
        + control["reconciliation"]["steps"]["extra_efficiency1_steps"]
    )
    v_vc_lower = vs["verification"]["verified_correct"]
    v_vc_upper = (
        v_vc_lower
        + vs["verification"]["unverified"]
        + vs["verification"]["verification_error"]
        + vs["in_flight"]
        + vs["expired"]
        + variant["reconciliation"]["steps"]["extra_efficiency1_steps"]
    )
    c_total_upper = control["metrics"]["total_steps_bounds"]["upper"]
    v_total_lower = variant["metrics"]["total_steps_bounds"]["lower"]

    for cls in LOSS_CLASSES:
        cb, vb = c_lcb[cls], v_lcb[cls]
        c_lo = _parse_frac_pair(cb["exact_lower"])
        v_hi = _parse_frac_pair(vb["exact_upper"])
        c_bound_lo = cb["lower"]
        c_bound_hi = cb["upper"]
        v_bound_lo = vb["lower"]

        # Exact in-memory nanosecond wall-time bounds prevent sub-millisecond floor
        # truncation bias (e.g. 10.1 ms / 1.9 ms -> 10 / 1 = 10x vs true 5.32x).
        if cls == "wall_ms_per_verified_correct_step" and use_exact_wall_ns:
            assert session is not None
            assert session.control_wall_ns_sum is not None
            assert session.variant_wall_ns_sum is not None
            if c_vc_upper > 0:
                c_lo = Fraction(session.control_wall_ns_sum, c_vc_upper * 1_000_000)
                c_bound_lo = float(c_lo)
            if c_vc_exact > 0:
                c_bound_hi = float(Fraction(session.control_wall_ns_sum, c_vc_exact * 1_000_000))
            if v_vc_upper > 0:
                v_bound_lo = float(Fraction(session.variant_wall_ns_sum, v_vc_upper * 1_000_000))
            if v_vc_lower > 0:
                v_hi = Fraction(session.variant_wall_ns_sum, v_vc_lower * 1_000_000)

        # Per-channel / per-bucket AND per-pair non-compensating conservation: compare every
        # other channel/bucket per pair BEFORE averaging so neither channel drops (local -90 B)
        # nor opposite shifts on another task pair (pair 1 +90 B, pair 2 -90 B) can cancel.
        if cls == "broxy_forced_recovery_rate" and v_hi is not None:
            # Aggregate counts cannot tell which steps gained a different
            # action. Only add replacements witnessed on the same paired step.
            if session is not None:
                if session.per_pair_shift_sums is None or v_total_lower <= 0:
                    v_hi = None
                else:
                    shifted = Fraction(session.per_pair_shift_sums[cls], v_total_lower)
                    v_hi = min(Fraction(1), v_hi + shifted)
        elif cls in _SHIFT_COMPANIONS and v_hi is not None:
            agg_shift = _sum_positive_shifts(_SHIFT_COMPANIONS[cls])
            if agg_shift is None:
                v_hi = None
            else:
                pair_shift = Fraction(0)
                if (
                    session is not None
                    and session.per_pair_shift_sums is not None
                    and v_total_lower > 0
                ):
                    pair_shift = Fraction(session.per_pair_shift_sums[cls], v_total_lower)
                v_hi = v_hi + max(agg_shift, pair_shift)

        threshold = float(c_lo / 10) if (c_lo is not None and c_lo > 0) else None
        meets_ratio = (
            c_lo is not None
            and c_lo > 0
            and v_hi is not None
            and (v_hi * 10 <= c_lo)
        )
        zero_var_upper = bool(c_lo is not None and c_lo > 0 and v_hi is not None and v_hi == 0)
        min_factor = (
            float(c_lo / v_hi)
            if (c_lo is not None and c_lo > 0 and v_hi is not None and v_hi > 0)
            else None
        )

        cls_limits = list(residual_limits)
        per_started_min_factor: float | None = None
        if cls in ("wall_ms_per_verified_correct_step", "total_output_bytes_per_verified_correct_step"):
            if cls == "wall_ms_per_verified_correct_step" and use_exact_wall_ns:
                assert session is not None
                assert session.control_wall_ns_sum is not None
                assert session.variant_wall_ns_sum is not None
                ps_c_lo = (
                    Fraction(session.control_wall_ns_sum, c_total_upper * 1_000_000)
                    if c_total_upper > 0
                    else None
                )
                ps_v_hi = (
                    Fraction(session.variant_wall_ns_sum, v_total_lower * 1_000_000)
                    if v_total_lower > 0
                    else None
                )
            else:
                comp_key = (
                    "wall_ms_per_started_step"
                    if cls == "wall_ms_per_verified_correct_step"
                    else "total_output_bytes_per_started_step"
                )
                ps_c_lo = _parse_frac_pair(c_comp[comp_key]["exact_lower"])
                ps_v_hi = _parse_frac_pair(v_comp[comp_key]["exact_upper"])
            if ps_c_lo is not None and ps_c_lo > 0 and ps_v_hi is not None and ps_v_hi > 0:
                per_started_min_factor = float(ps_c_lo / ps_v_hi)
            if (
                meets_ratio
                and cs["verification"]["verified_correct"] < cs["started"]
                and (ps_c_lo is None or ps_v_hi is None or ps_v_hi * 10 > ps_c_lo)
            ):
                cls_limits.append("driven_by_correctness_denominator_not_raw_step_speedup")

        cls_refusal = list(common_refusal)
        cls_incomplete = list(common_incomplete)
        if cls in _BYTE_LOSS_CLASSES:
            if cs["verification"]["verified_wrong"] > 0:
                cls_incomplete.append("control_cost_includes_wrong_answers")
            if c_has_inc_deliv:
                cls_incomplete.append("control_incomplete_output_delivery")

        ratio_reasons: list[str] = []
        if c_lo is None or c_lo <= 0:
            ratio_reasons.append("control_lower_not_positive")
        if v_hi is None:
            ratio_reasons.append("variant_upper_unbounded")
        elif c_lo is not None and c_lo > 0 and v_hi * 10 > c_lo:
            ratio_reasons.append("ratio_below_10x")

        if cls_refusal:
            status = "refused"
            blocking = list(dict.fromkeys(cls_refusal + cls_incomplete + ratio_reasons))
            scope = "none"
            refused_classes.append(cls)
        elif cls_incomplete:
            status = "inconclusive"
            blocking = list(dict.fromkeys(cls_incomplete + ratio_reasons))
            scope = "none"
            inconclusive_classes.append(cls)
        elif not meets_ratio:
            status = "not_met"
            blocking = ratio_reasons
            scope = "none"
            not_met_classes.append(cls)
        else:
            status = "proven"
            blocking = []
            scope = (
                "controller_and_tokens_observed"
                if (
                    token_mode_measured
                    and control["tokens"]["missing_steps"] == 0
                    and variant["tokens"]["missing_steps"] == 0
                )
                else "controller_observed"
            )
            proven_classes.append(cls)

        loss_classes[cls] = {
            "status": status,
            "control_bounds": {"lower": c_bound_lo, "upper": c_bound_hi},
            "variant_bounds": {
                "lower": v_bound_lo,
                "upper": float(v_hi) if v_hi is not None else None,
            },
            "target_upper_threshold": threshold,
            "meets_ratio_bound": meets_ratio,
            "min_proven_factor": min_factor,
            "per_started_min_factor": per_started_min_factor,
            "zero_variant_upper": zero_var_upper,
            "blocking_reasons": blocking,
            "proven_scope": scope,
            "limits": cls_limits,
        }

    tenfold_summary: dict[str, Any] = {
        "criterion": "control_lower > 0 and 10 * variant_upper <= control_lower",
        "evidence_level": comparability["evidence_level"],
        "target_loss_class": target_loss_class,
        "target_status": loss_classes[target_loss_class]["status"] if target_loss_class is not None else None,
        "proven_classes": proven_classes,
        "refused_classes": refused_classes,
        "inconclusive_classes": inconclusive_classes,
        "not_met_classes": not_met_classes,
        "any_proven": bool(proven_classes),
        "limits": list(residual_limits),
    }
    return loss_classes, tenfold_summary


def _compare_arms_internal(
    control: dict[str, Any],
    variant: dict[str, Any],
    *,
    expected_steps: int | None = None,
    plan: TrialPlan | None = None,
    session: _PairedSessionContext | None = None,
    target_loss_class: str | None = None,
) -> dict[str, Any]:
    """Internal comparator supporting verified in-memory paired sessions or aggregate diagnostics."""
    cm, vm = control["metrics"], variant["metrics"]
    cn, vn = control["naive_legacy"], variant["naive_legacy"]
    cs, vs = control["steps"], variant["steps"]

    step_coverage, comparability = _evaluate_comparability(
        control,
        variant,
        expected_steps=expected_steps,
        plan=plan,
        session=session,
    )
    effective_plan = session.plan if session is not None else plan
    hard_steps = _evaluate_hard_steps(control, variant, plan=effective_plan)

    deltas = {
        "verified_correct_rate": _interval_delta(
            vm["verified_correct_rate_bounds"], cm["verified_correct_rate_bounds"]
        ),
        "verified_wrong_rate": _interval_delta(
            vm["verified_wrong_rate_bounds"], cm["verified_wrong_rate_bounds"]
        ),
        "false_pass_rate": _interval_delta(
            vm["false_pass_rate_bounds"], cm["false_pass_rate_bounds"]
        ),
        "verified_first_pass_rate": _interval_delta(
            vm["verified_first_pass_rate_bounds"], cm["verified_first_pass_rate_bounds"]
        ),
        "broxy_forced_recovery_rate": _interval_delta(
            vm["broxy_forced_recovery_rate_bounds"], cm["broxy_forced_recovery_rate_bounds"]
        ),
        "task_fix_recovery_rate": _interval_delta(
            vm["task_fix_recovery_rate_bounds"], cm["task_fix_recovery_rate_bounds"]
        ),
        "unfinished_or_dropped_rate": _interval_delta(
            vm["unfinished_or_dropped_rate_bounds"], cm["unfinished_or_dropped_rate_bounds"]
        ),
        "repeated_side_effect_rate": _interval_delta(
            vm["repeated_side_effect_rate_bounds"], cm["repeated_side_effect_rate_bounds"]
        ),
        "output_bytes_per_started_step": _interval_delta(
            vm["output_bytes_per_started_step"], cm["output_bytes_per_started_step"]
        ),
        "output_bytes_per_verified_correct_step": _interval_delta(
            vm["output_bytes_per_verified_correct_step"],
            cm["output_bytes_per_verified_correct_step"],
        ),
        "calls_per_started_step": _interval_delta(
            vm["calls_per_started_step"], cm["calls_per_started_step"]
        ),
        "calls_per_verified_correct_step": _interval_delta(
            vm["calls_per_verified_correct_step"], cm["calls_per_verified_correct_step"]
        ),
        "wall_ms_per_started_step": _interval_delta(
            vm["wall_ms_per_started_step"], cm["wall_ms_per_started_step"]
        ),
        "wall_ms_per_verified_correct_step": _interval_delta(
            vm["wall_ms_per_verified_correct_step"], cm["wall_ms_per_verified_correct_step"]
        ),
        "tokens_per_started_step": _interval_delta(
            vm["tokens_per_started_step"], cm["tokens_per_started_step"]
        ),
        "tokens_per_verified_correct_step": _interval_delta(
            vm["tokens_per_verified_correct_step"], cm["tokens_per_verified_correct_step"]
        ),
    }

    naive_looks_better = (
        _point_gt(vn["naive_pairs_log_reduction_share"], cn["naive_pairs_log_reduction_share"])
        or (
            cn["naive_pairs_log_reduction_share"] is None
            and vn["naive_pairs_log_reduction_share"] is not None
            and vn["naive_pairs_log_reduction_share"] > _EPS
        )
        or _point_lt(vn["naive_log_read_share"], cn["naive_log_read_share"])
        or _point_lt(vn["naive_logs_per_started_step"], cn["naive_logs_per_started_step"])
        or _point_gt(vn["naive_claimed_first_pass_rate"], cn["naive_claimed_first_pass_rate"])
    )

    regressions: list[str] = []
    improvements: list[str] = []
    false_win_flags: list[str] = []

    if cs["started"] == 0 or vs["started"] == 0:
        loss_classes, tenfold = _evaluate_tenfold_loss_classes(
            control,
            variant,
            comparability=comparability,
            hard_steps=hard_steps,
            deltas=deltas,
            regressions=[],
            session=session,
            target_loss_class=target_loss_class,
        )
        return {
            "step_coverage": step_coverage,
            "comparability": comparability,
            "hard_steps": hard_steps,
            "deltas_variant_minus_control": deltas,
            "loss_classes": loss_classes,
            "tenfold": tenfold,
            "verdict": {
                "status": "invalid_or_incomplete",
                "evidence_level": comparability["evidence_level"],
                "proven_scope": "none",
                "naive_legacy_looks_better": naive_looks_better,
                "false_win_detected": False,
                "false_win_flags": [],
                "regressions": [],
                "improvements": [],
                "blind_spots": sorted(set(control["blind_spots"] + variant["blind_spots"] + ["empty_arm"])),
            },
        }

    # Check higher-is-better quality axes.
    if _proven_lower(deltas["verified_correct_rate"]):
        regressions.append("verified_correct_rate")
    elif _proven_higher(deltas["verified_correct_rate"]):
        improvements.append("verified_correct_rate")

    if _proven_lower(deltas["verified_first_pass_rate"]):
        regressions.append("verified_first_pass_rate")
    elif _proven_higher(deltas["verified_first_pass_rate"]):
        improvements.append("verified_first_pass_rate")

    # Check lower-is-better quality, safety, cost, and latency axes.
    lower_is_better_axes = (
        "verified_wrong_rate",
        "false_pass_rate",
        "broxy_forced_recovery_rate",
        "unfinished_or_dropped_rate",
        "repeated_side_effect_rate",
        "output_bytes_per_started_step",
        "output_bytes_per_verified_correct_step",
        "calls_per_started_step",
        "calls_per_verified_correct_step",
        "wall_ms_per_started_step",
        "wall_ms_per_verified_correct_step",
        "tokens_per_started_step",
        "tokens_per_verified_correct_step",
    )
    for axis in lower_is_better_axes:
        if _proven_higher(deltas[axis]):
            regressions.append(axis)
        elif _proven_lower(deltas[axis]):
            improvements.append(axis)

    if hard_steps["status"] == "hard_step_lost":
        regressions.append("hard_step_lost")
    elif hard_steps["status"] == "hard_stratum_regression":
        regressions.append("hard_stratum_regression")

    if session is not None and session.verifier_conflicts > 0:
        regressions.append("conflicting_verification")

    # Exact in-memory nanosecond non-regression check prevents sub-ms floor truncation
    # from masking real latency regressions (e.g. 10.1 -> 10.9 ms, or multi-step 5.0+5.0 vs 4.9+5.9 ms).
    if (
        session is not None
        and session.control_wall_ns_sum is not None
        and session.variant_wall_ns_sum is not None
        and control["timing"]["step_missing"] == 0
        and variant["timing"]["step_missing"] == 0
        and control["metrics"]["wall_ms_per_started_step"]["upper"] is not None
        and variant["metrics"]["wall_ms_per_started_step"]["upper"] is not None
    ):
        c_ns_ps = Fraction(session.control_wall_ns_sum, cs["started"])
        v_ns_ps = Fraction(session.variant_wall_ns_sum, vs["started"])
        if v_ns_ps > c_ns_ps:
            if "wall_ms_per_started_step" not in regressions:
                regressions.append("wall_ms_per_started_step")
            if "wall_ms_per_started_step" in improvements:
                improvements.remove("wall_ms_per_started_step")
        elif v_ns_ps == c_ns_ps and "wall_ms_per_started_step" in improvements:
            improvements.remove("wall_ms_per_started_step")

        c_vc = cs["verification"]["verified_correct"]
        v_vc = vs["verification"]["verified_correct"]
        c_vc_hi = (
            c_vc
            + cs["verification"]["unverified"]
            + cs["verification"]["verification_error"]
            + cs["in_flight"]
            + cs["expired"]
            + control["reconciliation"]["steps"]["extra_efficiency1_steps"]
        )
        v_vc_hi = (
            v_vc
            + vs["verification"]["unverified"]
            + vs["verification"]["verification_error"]
            + vs["in_flight"]
            + vs["expired"]
            + variant["reconciliation"]["steps"]["extra_efficiency1_steps"]
        )
        if (
            c_vc > 0
            and v_vc_hi > 0
            and Fraction(session.variant_wall_ns_sum, v_vc_hi)
            > Fraction(session.control_wall_ns_sum, c_vc)
        ):
            if "wall_ms_per_verified_correct_step" not in regressions:
                regressions.append("wall_ms_per_verified_correct_step")
            if "wall_ms_per_verified_correct_step" in improvements:
                improvements.remove("wall_ms_per_verified_correct_step")
        elif (
            c_vc_hi > 0
            and v_vc > 0
            and Fraction(session.variant_wall_ns_sum, v_vc)
            >= Fraction(session.control_wall_ns_sum, c_vc_hi)
            and "wall_ms_per_verified_correct_step" in improvements
        ):
            improvements.remove("wall_ms_per_verified_correct_step")

    # Zero-read silent wrong answers and raw-fallback regressions (even when logs == 0!).
    zero_read_wrong_regressed = _point_gt(
        vm["zero_read_verified_wrong_share"], cm["zero_read_verified_wrong_share"]
    )
    if zero_read_wrong_regressed:
        regressions.append("zero_read_verified_wrong_share")

    raw_fallback_regressed = _point_gt(vm["raw_fallback_share"], cm["raw_fallback_share"]) or _point_gt(
        _ratio(vm["total_output_bytes"]["raw_lower"], vs["started"]),
        _ratio(cm["total_output_bytes"]["raw_lower"], cs["started"]),
    )
    if raw_fallback_regressed:
        regressions.append("raw_fallback")

    external_bypass_regressed = (
        control["bypasses"]["observability"] == "controller_observed"
        and variant["bypasses"]["observability"] == "controller_observed"
        and (
            _point_gt(
                _ratio(variant["bypasses"]["calls"], vs["started"]),
                _ratio(control["bypasses"]["calls"], cs["started"]),
            )
            or _point_gt(
                _ratio(variant["bypasses"]["observed_output_bytes"], vs["started"]),
                _ratio(control["bypasses"]["observed_output_bytes"], cs["started"]),
            )
        )
    )
    if external_bypass_regressed:
        regressions.append("external_bypass_calls")

    c_p95 = control["timing"]["verified_correct_p95_ms_bounds"]
    v_p95 = variant["timing"]["verified_correct_p95_ms_bounds"]
    p95_regressed = (
        v_p95["lower_ms"] is not None
        and c_p95["upper_ms"] is not None
        and v_p95["lower_ms"] >= c_p95["upper_ms"]
    )
    if p95_regressed:
        regressions.append("verified_correct_p95_ms")

    variant_repeated_se = (
        variant["side_effects"]["observability"] == "controller_observed"
        and (variant["side_effects"]["known_repeated_steps"] or 0) > 0
    )

    # Detect false-win patterns whenever legacy metrics look favorable for Variant.
    wrong_answer_regression = any(
        r in regressions for r in ("verified_correct_rate", "verified_wrong_rate", "false_pass_rate")
    )
    if naive_looks_better:
        if comparability["status"] == "mismatch":
            false_win_flags.append("naive_log_savings_hides_workload_mismatch")
        if "conflicting_verification" in regressions:
            false_win_flags.append("naive_log_savings_hides_conflicting_verification")
        if "hard_step_lost" in regressions:
            false_win_flags.append("naive_log_savings_hides_hard_step_loss")
        if "hard_stratum_regression" in regressions:
            false_win_flags.append("naive_log_savings_hides_hard_stratum_regression")
        if "repeated_side_effect_rate" in regressions or variant_repeated_se:
            false_win_flags.append("naive_log_savings_hides_repeated_side_effects")
        if wrong_answer_regression:
            false_win_flags.append("naive_log_savings_hides_wrong_answers")
        if zero_read_wrong_regressed:
            false_win_flags.append("naive_log_savings_hides_zero_read_wrong_answers")
        if (
            "output_bytes_per_verified_correct_step" in regressions
            or "output_bytes_per_started_step" in regressions
        ):
            false_win_flags.append("naive_log_savings_hides_total_output_growth")
        if raw_fallback_regressed:
            false_win_flags.append("naive_log_savings_hides_raw_fallback")
        if (
            "calls_per_verified_correct_step" in regressions
            or "calls_per_started_step" in regressions
        ):
            false_win_flags.append("naive_log_savings_hides_extra_calls")
        if (
            "wall_ms_per_verified_correct_step" in regressions
            or "wall_ms_per_started_step" in regressions
            or p95_regressed
        ):
            false_win_flags.append("naive_log_savings_hides_latency_regression")
        if "broxy_forced_recovery_rate" in regressions:
            false_win_flags.append("naive_log_savings_hides_broxy_forced_recovery")
        if "unfinished_or_dropped_rate" in regressions:
            false_win_flags.append("naive_log_savings_hides_unfinished_or_dropped_steps")
        if (
            "tokens_per_verified_correct_step" in regressions
            or "tokens_per_started_step" in regressions
        ):
            false_win_flags.append("naive_log_savings_hides_token_growth")
        if external_bypass_regressed:
            false_win_flags.append("naive_log_savings_hides_external_bypass_growth")

    # Unverified optimism: claimed first_pass_rate exceeds proven verified_first_pass lower bound.
    v_claimed_fp = vn["naive_claimed_first_pass_rate"]
    v_ver_fp_low = vm["verified_first_pass_rate_bounds"]["lower"]
    if (
        vs["verification"]["unverified"] + vs["verification"]["verification_error"] > 0
        and v_claimed_fp is not None
        and v_ver_fp_low is not None
        and v_claimed_fp > v_ver_fp_low + _EPS
    ):
        false_win_flags.append("unverified_optimism")

    hard_false_win = any(flag != "unverified_optimism" for flag in false_win_flags)
    blind_spots = set(control["blind_spots"] + variant["blind_spots"])
    if step_coverage["status"] != "matched":
        blind_spots.add("step_coverage_" + step_coverage["status"])
    if comparability["status"] != "verified_paired_sequence":
        blind_spots.add("task_comparability_" + comparability["status"])
        for reason in comparability["unverified_reasons"]:
            blind_spots.add(reason)
    else:
        blind_spots.add("disk_aggregates_omit_task_sequence")

    # Missing evidence on either side can reverse the conclusion.
    token_mode_measured = (
        control["tokens"]["truth_source"] != "unmeasured"
        and variant["tokens"]["truth_source"] != "unmeasured"
    )
    side_effect_observed = (
        control["side_effects"]["observability"] == "controller_observed"
        and variant["side_effects"]["observability"] == "controller_observed"
    )
    tokens_safe = (
        not token_mode_measured
        or (
            _proven_not_higher(deltas["tokens_per_verified_correct_step"])
            and _proven_not_higher(deltas["tokens_per_started_step"])
        )
    )
    side_effects_safe = (
        not side_effect_observed
        or (
            (variant["side_effects"]["known_repeated_steps"] or 0) == 0
            and _proven_not_higher(deltas["repeated_side_effect_rate"])
        )
    )
    comparable = (
        comparability["status"] == "verified_paired_sequence"
        and hard_steps["status"] in ("intact", "no_hard_steps_in_trial")
        and vs["unfinished_steps"] == 0
        and vs["false_pass_steps"] == 0
        and _complete_arm(control, allow_repeated_side_effect=True)
        and _complete_arm(variant, allow_repeated_side_effect=False)
        and control["tokens"]["truth_source"] == variant["tokens"]["truth_source"]
        and control["bypasses"]["observability"] == variant["bypasses"]["observability"]
        and control["side_effects"]["observability"] == variant["side_effects"]["observability"]
    )
    all_core_safe = (
        _proven_not_lower(deltas["verified_correct_rate"])
        and _proven_not_higher(deltas["false_pass_rate"])
        and _proven_not_higher(deltas["broxy_forced_recovery_rate"])
        and _proven_not_higher(deltas["unfinished_or_dropped_rate"])
        and _proven_not_higher(deltas["output_bytes_per_verified_correct_step"])
        and _proven_not_higher(deltas["calls_per_verified_correct_step"])
        and _proven_not_higher(deltas["wall_ms_per_verified_correct_step"])
        and tokens_safe
        and side_effects_safe
        and not raw_fallback_regressed
        and not zero_read_wrong_regressed
        and not external_bypass_regressed
        and not p95_regressed
    )

    regression_false_win = hard_false_win and (bool(regressions) or variant_repeated_se)
    if regression_false_win:
        status = "regression_hidden_as_log_win"
        proven_scope = "none"
    elif regressions:
        status = "regression"
        proven_scope = "none"
    elif comparability["status"] == "mismatch":
        status = "invalid_or_incomplete"
        proven_scope = "none"
    elif improvements and comparable and all_core_safe:
        fully_observed = (
            control["bypasses"]["observability"] == "controller_observed"
            and variant["bypasses"]["observability"] == "controller_observed"
            and side_effect_observed
            and token_mode_measured
            and control["tokens"]["missing_steps"] == 0
            and variant["tokens"]["missing_steps"] == 0
            and control["bypasses"]["unmeasured_output_calls"] == 0
            and variant["bypasses"]["unmeasured_output_calls"] == 0
        )
        if fully_observed:
            status = "full_observed_win"
            proven_scope = "controller_and_tokens_observed"
        else:
            status = "broxy_scoped_win"
            proven_scope = "broxy_scoped_only"
    else:
        status = "inconclusive"
        proven_scope = "none"

    loss_classes, tenfold = _evaluate_tenfold_loss_classes(
        control,
        variant,
        comparability=comparability,
        hard_steps=hard_steps,
        deltas=deltas,
        regressions=regressions,
        session=session,
        target_loss_class=target_loss_class,
    )

    return {
        "step_coverage": step_coverage,
        "comparability": comparability,
        "hard_steps": hard_steps,
        "deltas_variant_minus_control": deltas,
        "loss_classes": loss_classes,
        "tenfold": tenfold,
        "verdict": {
            "status": status,
            "evidence_level": comparability["evidence_level"],
            "proven_scope": proven_scope,
            "naive_legacy_looks_better": naive_looks_better,
            "false_win_detected": hard_false_win,
            "false_win_flags": false_win_flags,
            "regressions": regressions,
            "improvements": improvements,
            "blind_spots": sorted(blind_spots),
        },
    }


def compare_arms(
    control: dict[str, Any],
    variant: dict[str, Any],
    *,
    expected_steps: int | None = None,
    plan: TrialPlan | None = None,
    target_loss_class: str | None = None,
) -> dict[str, Any]:
    """Compare reconciled Control vs Variant arms using aggregate diagnostics only.

    Public aggregate comparison never accepts a caller-supplied pairing proof and
    never awards `full_observed_win`, `broxy_scoped_win`, or `tenfold = "proven"`.
    Verified wins and 10x proofs are emitted exclusively by `LocalTrialController.run_paired`.
    """
    return _compare_arms_internal(
        control,
        variant,
        expected_steps=expected_steps,
        plan=plan,
        session=None,
        target_loss_class=target_loss_class,
    )


def _build_trial_compare_report_internal(
    sample: str,
    meta: dict[str, Any],
    reconciled: dict[str, Any],
    *,
    day: int,
    expected_steps: int | None = None,
    plan: TrialPlan | None = None,
    session: _PairedSessionContext | None = None,
    target_loss_class: str | None = None,
) -> dict[str, Any]:
    """Assemble the canonical trial comparison payload shared by CLI and LocalTrialController."""
    comparison = _compare_arms_internal(
        reconciled["control"],
        reconciled["variant"],
        expected_steps=expected_steps,
        plan=plan,
        session=session,
        target_loss_class=target_loss_class,
    )
    verdict = comparison["verdict"]
    issues: list[str] = []
    for name in ARMS:
        for item in reconciled[name]["issues"]:
            tag = f"{name}:{item}"
            if tag not in issues:
                issues.append(tag)
    if day < meta["last_day"]:
        issues.append("clock_rollback")
    if comparison["step_coverage"]["status"] == "mismatch":
        issues.append("step_count_mismatch")
    if comparison["comparability"]["status"] == "mismatch":
        issues.append("task_comparability_mismatch")
    if comparison["hard_steps"]["status"] == "hard_step_lost":
        issues.append("hard_step_lost")
    elif comparison["hard_steps"]["status"] == "hard_stratum_regression":
        issues.append("hard_stratum_regression")
    if verdict["status"] == "regression_hidden_as_log_win":
        issues.append("false_win_detected")
    elif verdict["status"] == "regression":
        issues.append("variant_regression")
    elif verdict["status"] == "invalid_or_incomplete":
        issues.append("trial_incomplete")
    elif "unverified_optimism" in verdict["false_win_flags"]:
        issues.append("unverified_optimism")
    if target_loss_class is not None and comparison["tenfold"]["target_status"] != "proven":
        issues.append("tenfold_not_proven")
    meta_se = "unobserved" if is_legacy_trial_meta(meta) else meta["side_effect_observability"]
    return {
        "sample": sample,
        "start_day": meta["start_day"],
        "bypass_observability": meta["bypass_observability"],
        "side_effect_observability": meta_se,
        "token_truth": meta["token_truth"],
        "arms": reconciled,
        **comparison,
        "issues": issues,
    }


def build_trial_compare_report(
    sample: str,
    meta: dict[str, Any],
    reconciled: dict[str, Any],
    *,
    day: int,
    expected_steps: int | None = None,
    plan: TrialPlan | None = None,
    target_loss_class: str | None = None,
) -> dict[str, Any]:
    """Assemble an aggregate-only diagnostic trial comparison report (never proves wins/10x)."""
    return _build_trial_compare_report_internal(
        sample,
        meta,
        reconciled,
        day=day,
        expected_steps=expected_steps,
        plan=plan,
        session=None,
        target_loss_class=target_loss_class,
    )
