"""Pure Sans-I/O arm reconciliation and Control-vs-Variant anti-false-win engine.

Combines independent whole-step ledgers (`pilot-steps-v1.json`) with external
Broxy `efficiency1` reports, derives conservative uncertainty bounds across all
unverified/unfinished/dropped/unmeasured dimensions, and refuses to report a win
when log/pairs savings mask extra calls, raw fallback, wrong answers, latency
growth, Broxy-forced recovery, or missing measurements.
"""

from __future__ import annotations

import math
from typing import Any

if __package__:
    from . import pilot as _pilot
    from .step_schema import (
        DURATION_BUCKETS,
        DURATION_BUCKET_EDGES_MS,
        GROUPS,
        PURPOSE,
        REASON,
        RECOVERED_CAUSES,
        SENT_ACKS,
        STEPS,
        SWITCH,
        UNSENT_ACKS,
        VERIFICATIONS,
    )
else:
    import pilot as _pilot  # type: ignore[no-redef]
    from step_schema import (  # type: ignore[no-redef]
        DURATION_BUCKETS,
        DURATION_BUCKET_EDGES_MS,
        GROUPS,
        PURPOSE,
        REASON,
        RECOVERED_CAUSES,
        SENT_ACKS,
        STEPS,
        SWITCH,
        UNSENT_ACKS,
        VERIFICATIONS,
    )


_EPS = 1e-12
_ORDERED_MEASURED_BUCKETS = (
    "lt_100ms",
    "100ms_1s",
    "1s_5s",
    "5s_30s",
    "30s_120s",
    "ge_120s",
)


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
    steps = state["steps"]
    outcomes = state["outcomes"]
    ver = state["verification"]
    ov = state["outcome_by_verification"]
    rc = state["recovered_causes"]
    groups = state["groups"]
    other = state["other_broxy"]
    ext = state["external_calls"]
    timing = state["timing"]
    tokens = state["tokens"]
    bypass_mode = state["bypass_observability"]
    token_mode = state["token_truth"]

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
    tokens_per_verified_correct: dict[str, float | None]
    if token_mode == "unmeasured":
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
        tokens_per_verified_correct = _cost_bounds(
            total_tok, total_tok if tok_complete else None, vc_lower, vc_upper
        )

    # 9. Rework bounds combining local & efficiency1.
    loc_attr, eff_attr = local_sum["calls"]["attribution"], rates["attribution"]
    all_rework_rec = _pilot.reconcile_scope_bounds(loc_attr["all"], eff_attr["all"], call_rec["all"])
    log_rework_rec = _pilot.reconcile_scope_bounds(loc_attr["logs"], eff_attr["logs"], call_rec["logs"])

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
    other = state["other_broxy"]
    if call_rec["all"]["local_incomplete"] or other["partial"] or other["failed"]:
        issues.append("incomplete_output_delivery")
    if unmeasured_output_calls:
        blind_spots.append("unmeasured_output_bytes")
    if timing["step_missing"]:
        blind_spots.append("unmeasured_durations")
    if state["bypass_observability"] == "unobserved":
        blind_spots.append("unobserved_bypasses")
    else:
        blind_spots.append("host_bypass_not_os_enforced")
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
            "tokens_per_verified_correct_step": tokens_per_verified_correct,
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


def _complete_arm(arm: dict[str, Any]) -> bool:
    steps = arm["steps"]
    tokens = arm["tokens"]
    return (
        not arm["issues"]
        and not arm["reconciliation"]["gaps_detected"]
        and steps["in_flight"] == steps["expired"] == 0
        and steps["verification"]["unverified"] == steps["verification"]["verification_error"] == 0
        and arm["metrics"]["total_output_bytes"]["complete"]
        and arm["timing"]["step_missing"] == 0
        and (tokens["truth_source"] == "unmeasured" or tokens["missing_steps"] == 0)
    )


def compare_arms(
    control: dict[str, Any], variant: dict[str, Any], *, expected_steps: int | None = None,
) -> dict[str, Any]:
    """Compare reconciled Control vs Variant arms and detect hidden false wins."""
    cm, vm = control["metrics"], variant["metrics"]
    cn, vn = control["naive_legacy"], variant["naive_legacy"]
    cs, vs = control["steps"], variant["steps"]
    # Observed totals alone cannot reveal a task performed with both
    # observers disabled. Only an independent plan can supply this number.
    if expected_steps is not None:
        _pilot.require(_pilot.number(expected_steps) > 0, "invalid_expected_steps")
    if cs["started"] != vs["started"]:
        coverage = "mismatch"
    elif expected_steps is None:
        coverage = "unconfirmed"
    else:
        coverage = "matched" if cs["started"] == expected_steps else "mismatch"
    step_coverage = {"expected_per_arm": expected_steps, "status": coverage}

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
        return {
            "step_coverage": step_coverage,
            "deltas_variant_minus_control": deltas,
            "verdict": {
                "status": "invalid_or_incomplete",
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

    # Check lower-is-better quality, cost, and latency axes.
    lower_is_better_axes = (
        "verified_wrong_rate",
        "false_pass_rate",
        "broxy_forced_recovery_rate",
        "unfinished_or_dropped_rate",
        "output_bytes_per_started_step",
        "output_bytes_per_verified_correct_step",
        "calls_per_started_step",
        "calls_per_verified_correct_step",
        "wall_ms_per_started_step",
        "wall_ms_per_verified_correct_step",
        "tokens_per_verified_correct_step",
    )
    for axis in lower_is_better_axes:
        if _proven_higher(deltas[axis]):
            regressions.append(axis)
        elif _proven_lower(deltas[axis]):
            improvements.append(axis)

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

    # Detect false-win patterns whenever legacy metrics look favorable for Variant.
    wrong_answer_regression = any(
        r in regressions for r in ("verified_correct_rate", "verified_wrong_rate", "false_pass_rate")
    )
    if naive_looks_better:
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
        if "tokens_per_verified_correct_step" in regressions:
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
    if coverage != "matched":
        blind_spots.add("step_coverage_" + coverage)

    # Missing evidence on either side can reverse the conclusion.
    token_mode_measured = (
        control["tokens"]["truth_source"] != "unmeasured"
        and variant["tokens"]["truth_source"] != "unmeasured"
    )
    tokens_safe = (
        not token_mode_measured
        or _proven_not_higher(deltas["tokens_per_verified_correct_step"])
    )
    comparable = (
        coverage == "matched"
        and _complete_arm(control)
        and _complete_arm(variant)
        and control["tokens"]["truth_source"] == variant["tokens"]["truth_source"]
        and control["bypasses"]["observability"] == variant["bypasses"]["observability"]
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
        and not raw_fallback_regressed
        and not zero_read_wrong_regressed
        and not external_bypass_regressed
        and not p95_regressed
    )

    if hard_false_win:
        status = "regression_hidden_as_log_win"
        proven_scope = "none"
    elif regressions:
        status = "regression"
        proven_scope = "none"
    elif improvements and comparable and all_core_safe:
        fully_observed = (
            control["bypasses"]["observability"] == "controller_observed"
            and variant["bypasses"]["observability"] == "controller_observed"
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

    return {
        "step_coverage": step_coverage,
        "deltas_variant_minus_control": deltas,
        "verdict": {
            "status": status,
            "proven_scope": proven_scope,
            "naive_legacy_looks_better": naive_looks_better,
            "false_win_detected": hard_false_win,
            "false_win_flags": false_win_flags,
            "regressions": regressions,
            "improvements": improvements,
            "blind_spots": sorted(blind_spots),
        },
    }
