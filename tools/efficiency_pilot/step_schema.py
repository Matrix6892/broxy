"""Pure Sans-I/O schema, constants, and cross-table invariants for whole-step trials.

Stores only closed categories, integer counts, byte sums, elapsed millisecond
totals, coarse duration histogram buckets, and whole UTC day numbers.
Never stores IDs, commands, arguments, paths, handles, text, or exact timestamps.
"""

from __future__ import annotations

import os
from typing import Any

if __package__:
    from . import pilot as _pilot
else:
    import pilot as _pilot  # type: ignore[no-redef]


TRIAL_VERSION = 1
TRIAL_FILE = "trial-v1.json"
ARM_FILE = "pilot-steps-v1.json"
MAX_LEDGER_BYTES = 32 * 1024

ARMS = ("control", "variant")
SAMPLES = ("lab", "live")
GROUPS = _pilot.GROUPS
OUTCOMES = _pilot.OUTCOMES
STEPS = _pilot.STEPS
PURPOSE = _pilot.PURPOSE
REASON = _pilot.REASON
SWITCH = _pilot.SWITCH
FORCED = _pilot.FORCED
FORCED_REWORK = _pilot.FORCED_REWORK
PLANNED_REWORK = _pilot.PLANNED_REWORK
TASK_FIX_REWORK = _pilot.TASK_FIX_REWORK
UNKNOWN_REWORK = _pilot.UNKNOWN_REWORK
UNKNOWN_DRILL_REASON = _pilot.UNKNOWN_DRILL_REASON
OTHER_DRILL_REASON = _pilot.OTHER_DRILL_REASON

VERIFICATIONS = (
    "verified_correct",
    "verified_wrong",
    "unverified",
    "verification_error",
)

RECOVERED_CAUSES = (
    "broxy_forced",
    "task_fix",
    "mixed",
    "unknown_cause",
)

STEP_ACKS = (
    "confirmed",
    "failed",
    "lost",
    "skipped_disabled",
    "skipped_scope",
    "skipped_empty",
    "not_sent",
)

SENT_ACKS = frozenset(("confirmed", "failed", "lost"))
UNSENT_ACKS = frozenset(("skipped_disabled", "skipped_scope", "skipped_empty", "not_sent"))

BYPASS_MODES = ("unobserved", "controller_observed")
TOKEN_MODES = ("unmeasured", "api_usage", "pinned_tokenizer")

DURATION_BUCKETS = (
    "lt_100ms",
    "100ms_1s",
    "1s_5s",
    "5s_30s",
    "30s_120s",
    "ge_120s",
    "unmeasured",
)

DURATION_BUCKET_EDGES_MS: dict[str, tuple[int, int | None]] = {
    "lt_100ms": (0, 100),
    "100ms_1s": (100, 1000),
    "1s_5s": (1000, 5000),
    "5s_30s": (5000, 30000),
    "30s_120s": (30000, 120000),
    "ge_120s": (120000, None),
    "unmeasured": (0, None),
}

TRIAL_META_KEYS = frozenset((
    "version",
    "sample",
    "start_day",
    "last_day",
    "arms",
    "bypass_observability",
    "token_truth",
))

ARM_TOP_KEYS = frozenset((
    "version",
    "sample",
    "arm",
    "start",
    "last",
    "bypass_observability",
    "token_truth",
    "steps",
    "outcomes",
    "ack",
    "verification",
    "outcome_by_verification",
    "zero_read_by_verification",
    "zero_broxy_call_by_verification",
    "recovered_causes",
    "recovered_causes_by_verification",
    "groups",
    "other_broxy",
    "purpose",
    "reason",
    "mode_switch",
    "log_purpose",
    "log_reason",
    "log_mode_switch",
    "log_drill",
    "retry_reason",
    "drill_reason",
    "log_retry_reason",
    "log_drill_reason",
    "external_calls",
    "timing",
    "tokens",
))

STEP_COUNTER_KEYS = frozenset((
    "started",
    "finished",
    "in_flight",
    "expired",
    "zero_broxy_call",
    "zero_read",
    "with_raw_fallback",
    "with_external_calls",
))

GROUP_ROW_KEYS = frozenset((
    "calls",
    "complete",
    "partial",
    "failed",
    "unknown",
    "in_flight",
    "uncollected_calls",
    "observed_output_bytes",
    "unmeasured_output_calls",
    "broxy_duration_ms_sum",
    "duration_measured_calls",
    "duration_missing_calls",
))

OTHER_BROXY_KEYS = GROUP_ROW_KEYS - frozenset(("uncollected_calls",))

EXTERNAL_CALL_KEYS = frozenset((
    "calls",
    "observed_output_bytes",
    "unmeasured_output_calls",
    "duration_ms_sum",
    "duration_measured_calls",
    "duration_missing_calls",
))

TIMING_KEYS = frozenset((
    "step_wall_ms_sum",
    "step_measured",
    "step_missing",
    "verified_correct_wall_ms_sum",
    "verified_correct_measured",
    "verified_correct_missing",
    "step_buckets",
    "verified_correct_buckets",
))

TOKEN_KEYS = frozenset((
    "measured_steps",
    "missing_steps",
    "prompt_uncached_tokens",
    "cached_input_tokens",
    "output_tokens",
))

Refusal = _pilot.Refusal
Busy = _pilot.Busy
require = _pilot.require
number = _pilot.number


def duration_bucket(duration_ms: int | None) -> str:
    """Map an elapsed millisecond duration into a closed coarse histogram bucket."""
    if duration_ms is None:
        return "unmeasured"
    number(duration_ms)
    if duration_ms < 100:
        return "lt_100ms"
    if duration_ms < 1000:
        return "100ms_1s"
    if duration_ms < 5000:
        return "1s_5s"
    if duration_ms < 30000:
        return "5s_30s"
    if duration_ms < 120000:
        return "30s_120s"
    return "ge_120s"


def fresh_trial_meta(
    sample: str,
    day: int,
    *,
    bypass_observability: str = "unobserved",
    token_truth: str = "unmeasured",
) -> dict[str, Any]:
    require(sample in SAMPLES, "wrong_sample")
    require(bypass_observability in BYPASS_MODES, "invalid_config")
    require(token_truth in TOKEN_MODES, "invalid_config")
    number(day)
    return {
        "version": TRIAL_VERSION,
        "sample": sample,
        "start_day": day,
        "last_day": day,
        "arms": list(ARMS),
        "bypass_observability": bypass_observability,
        "token_truth": token_truth,
    }


def _zero_group_row(*, include_uncollected: bool = True) -> dict[str, int]:
    keys = GROUP_ROW_KEYS if include_uncollected else OTHER_BROXY_KEYS
    return dict.fromkeys(sorted(keys), 0)


def fresh_arm_state(
    sample: str,
    arm: str,
    day: int,
    *,
    bypass_observability: str = "unobserved",
    token_truth: str = "unmeasured",
) -> dict[str, Any]:
    require(sample in SAMPLES, "wrong_sample")
    require(arm in ARMS, "invalid_arm")
    require(bypass_observability in BYPASS_MODES, "invalid_config")
    require(token_truth in TOKEN_MODES, "invalid_config")
    number(day)
    return {
        "version": TRIAL_VERSION,
        "sample": sample,
        "arm": arm,
        "start": day,
        "last": day,
        "bypass_observability": bypass_observability,
        "token_truth": token_truth,
        "steps": dict.fromkeys(sorted(STEP_COUNTER_KEYS), 0),
        "outcomes": dict.fromkeys(STEPS, 0),
        "ack": dict.fromkeys(STEP_ACKS, 0),
        "verification": dict.fromkeys(VERIFICATIONS, 0),
        "outcome_by_verification": {
            o: dict.fromkeys(VERIFICATIONS, 0) for o in STEPS
        },
        "zero_read_by_verification": dict.fromkeys(VERIFICATIONS, 0),
        "zero_broxy_call_by_verification": dict.fromkeys(VERIFICATIONS, 0),
        "recovered_causes": dict.fromkeys(RECOVERED_CAUSES, 0),
        "recovered_causes_by_verification": {
            c: dict.fromkeys(VERIFICATIONS, 0) for c in RECOVERED_CAUSES
        },
        "groups": {g: _zero_group_row(include_uncollected=True) for g in GROUPS},
        "other_broxy": _zero_group_row(include_uncollected=False),
        "purpose": {p: {"calls": 0, "observed_output_bytes": 0} for p in PURPOSE},
        "reason": dict.fromkeys(REASON, 0),
        "mode_switch": dict.fromkeys(SWITCH, 0),
        "log_purpose": dict.fromkeys(PURPOSE, 0),
        "log_reason": dict.fromkeys(REASON, 0),
        "log_mode_switch": dict.fromkeys(SWITCH, 0),
        "log_drill": {"forced": 0, "unknown": 0, "other": 0},
        "retry_reason": dict.fromkeys(REASON, 0),
        "drill_reason": dict.fromkeys(REASON, 0),
        "log_retry_reason": dict.fromkeys(REASON, 0),
        "log_drill_reason": dict.fromkeys(REASON, 0),
        "external_calls": dict.fromkeys(sorted(EXTERNAL_CALL_KEYS), 0),
        "timing": {
            "step_wall_ms_sum": 0,
            "step_measured": 0,
            "step_missing": 0,
            "verified_correct_wall_ms_sum": 0,
            "verified_correct_measured": 0,
            "verified_correct_missing": 0,
            "step_buckets": dict.fromkeys(DURATION_BUCKETS, 0),
            "verified_correct_buckets": dict.fromkeys(DURATION_BUCKETS, 0),
        },
        "tokens": dict.fromkeys(sorted(TOKEN_KEYS), 0),
    }


def _check_int_map(obj: Any, expected_keys: set[str] | frozenset[str], message: str = "invalid_data") -> None:
    require(type(obj) is dict and obj.keys() == set(expected_keys), message)
    for v in obj.values():
        number(v)


def validate_trial_meta(meta: Any, sample: str) -> None:
    require(type(meta) is dict and meta.keys() == TRIAL_META_KEYS, "invalid_data")
    require(number(meta["version"]) == TRIAL_VERSION, "invalid_data")
    require(meta["sample"] == sample, "wrong_sample")
    require(number(meta["start_day"]) <= number(meta["last_day"]), "invalid_data")
    require(meta["arms"] == list(ARMS), "invalid_data")
    require(meta["bypass_observability"] in BYPASS_MODES, "invalid_data")
    require(meta["token_truth"] in TOKEN_MODES, "invalid_data")


def _validate_group_row(row: Any, *, include_uncollected: bool) -> None:
    keys = GROUP_ROW_KEYS if include_uncollected else OTHER_BROXY_KEYS
    _check_int_map(row, keys)
    finished_calls = sum(row[k] for k in OUTCOMES)
    require(row["calls"] == finished_calls + row["in_flight"])
    if include_uncollected:
        require(row["uncollected_calls"] <= row["calls"])
    require(row["unmeasured_output_calls"] <= finished_calls)
    require(
        row["duration_measured_calls"] + row["duration_missing_calls"] == finished_calls
    )
    require(row["duration_measured_calls"] > 0 or row["broxy_duration_ms_sum"] == 0)
    if finished_calls == row["unmeasured_output_calls"]:
        require(row["observed_output_bytes"] == 0)


def validate_arm_state(state: Any, sample: str, arm: str) -> None:
    """Enforce every structural, privacy, and algebraic invariant on pilot-steps-v1.json."""
    require(type(state) is dict and state.keys() == ARM_TOP_KEYS, "invalid_data")
    require(number(state["version"]) == TRIAL_VERSION, "invalid_data")
    require(state["sample"] == sample, "wrong_sample")
    require(state["arm"] == arm, "wrong_arm")
    require(number(state["start"]) <= number(state["last"]), "invalid_data")
    bypass = state["bypass_observability"]
    token_truth = state["token_truth"]
    require(bypass in BYPASS_MODES, "invalid_data")
    require(token_truth in TOKEN_MODES, "invalid_data")

    steps = state["steps"]
    _check_int_map(steps, STEP_COUNTER_KEYS)
    require(steps["started"] == steps["finished"] + steps["in_flight"] + steps["expired"])
    finished = steps["finished"]
    require(steps["zero_broxy_call"] <= steps["zero_read"] <= finished)
    require(steps["with_raw_fallback"] <= finished - steps["zero_broxy_call"])
    require(steps["with_external_calls"] <= finished)

    outcomes = state["outcomes"]
    _check_int_map(outcomes, set(STEPS))
    require(sum(outcomes.values()) == finished)

    ack = state["ack"]
    _check_int_map(ack, set(STEP_ACKS))
    require(sum(ack.values()) == finished)

    verification = state["verification"]
    _check_int_map(verification, set(VERIFICATIONS))
    require(sum(verification.values()) == finished)

    ov = state["outcome_by_verification"]
    require(type(ov) is dict and ov.keys() == set(STEPS))
    for o in STEPS:
        _check_int_map(ov[o], set(VERIFICATIONS))
        require(sum(ov[o].values()) == outcomes[o])
    for v in VERIFICATIONS:
        require(sum(ov[o][v] for o in STEPS) == verification[v])

    zrv = state["zero_read_by_verification"]
    zbv = state["zero_broxy_call_by_verification"]
    _check_int_map(zrv, set(VERIFICATIONS))
    _check_int_map(zbv, set(VERIFICATIONS))
    require(sum(zrv.values()) == steps["zero_read"])
    require(sum(zbv.values()) == steps["zero_broxy_call"])
    for v in VERIFICATIONS:
        require(zbv[v] <= zrv[v] <= verification[v])

    rc = state["recovered_causes"]
    _check_int_map(rc, set(RECOVERED_CAUSES))
    require(sum(rc.values()) == outcomes["recovered"])

    rcv = state["recovered_causes_by_verification"]
    require(type(rcv) is dict and rcv.keys() == set(RECOVERED_CAUSES))
    for c in RECOVERED_CAUSES:
        _check_int_map(rcv[c], set(VERIFICATIONS))
        require(sum(rcv[c].values()) == rc[c])
    for v in VERIFICATIONS:
        require(sum(rcv[c][v] for c in RECOVERED_CAUSES) == ov["recovered"][v])

    groups = state["groups"]
    require(type(groups) is dict and groups.keys() == set(GROUPS))
    for g in GROUPS:
        _validate_group_row(groups[g], include_uncollected=True)
    _validate_group_row(state["other_broxy"], include_uncollected=False)

    total_eff_calls = sum(groups[g]["calls"] for g in GROUPS)
    total_eff_bytes = sum(groups[g]["observed_output_bytes"] for g in GROUPS)
    log_calls = groups["logs"]["calls"]

    purpose = state["purpose"]
    require(type(purpose) is dict and purpose.keys() == set(PURPOSE))
    purpose_calls: dict[str, int] = {}
    purpose_bytes = 0
    for p in PURPOSE:
        _check_int_map(purpose[p], {"calls", "observed_output_bytes"})
        purpose_calls[p] = purpose[p]["calls"]
        purpose_bytes += purpose[p]["observed_output_bytes"]
        require(purpose[p]["calls"] > 0 or purpose[p]["observed_output_bytes"] == 0)
    require(sum(purpose_calls.values()) == total_eff_calls)
    require(purpose_bytes == total_eff_bytes)

    _check_int_map(state["reason"], set(REASON))
    _check_int_map(state["mode_switch"], set(SWITCH))
    _check_int_map(state["log_purpose"], set(PURPOSE))
    _check_int_map(state["log_reason"], set(REASON))
    _check_int_map(state["log_mode_switch"], set(SWITCH))
    _check_int_map(state["log_drill"], {"forced", "unknown", "other"})
    _check_int_map(state["retry_reason"], set(REASON))
    _check_int_map(state["drill_reason"], set(REASON))
    _check_int_map(state["log_retry_reason"], set(REASON))
    _check_int_map(state["log_drill_reason"], set(REASON))

    require(sum(state["reason"].values()) == total_eff_calls)
    require(sum(state["mode_switch"].values()) == total_eff_calls)
    require(sum(state["log_purpose"].values()) == log_calls)
    require(sum(state["log_reason"].values()) == log_calls)
    require(sum(state["log_mode_switch"].values()) == log_calls)
    require(sum(state["log_drill"].values()) == log_calls)

    for r in REASON:
        require(state["log_reason"][r] <= state["reason"][r])
    for s in SWITCH:
        require(state["log_mode_switch"][s] <= state["mode_switch"][s])

    label_proxy = {
        "purpose": purpose_calls,
        "reason": state["reason"],
        "mode_switch": state["mode_switch"],
        "log_purpose": state["log_purpose"],
        "log_reason": state["log_reason"],
        "log_drill": state["log_drill"],
        "retry_reason": state["retry_reason"],
        "drill_reason": state["drill_reason"],
        "log_retry_reason": state["log_retry_reason"],
        "log_drill_reason": state["log_drill_reason"],
    }
    _pilot.validate_labels(label_proxy)
    _pilot.validate_rework_tables(label_proxy)

    ext = state["external_calls"]
    _check_int_map(ext, EXTERNAL_CALL_KEYS)
    require(ext["unmeasured_output_calls"] <= ext["calls"])
    require(ext["duration_measured_calls"] + ext["duration_missing_calls"] == ext["calls"])
    require(ext["duration_measured_calls"] > 0 or ext["duration_ms_sum"] == 0)
    if ext["calls"] == ext["unmeasured_output_calls"]:
        require(ext["observed_output_bytes"] == 0)
    if bypass == "unobserved":
        require(steps["with_external_calls"] == 0)
        require(all(v == 0 for v in ext.values()))

    timing = state["timing"]
    require(type(timing) is dict and timing.keys() == TIMING_KEYS)
    for k in (
        "step_wall_ms_sum",
        "step_measured",
        "step_missing",
        "verified_correct_wall_ms_sum",
        "verified_correct_measured",
        "verified_correct_missing",
    ):
        number(timing[k])
    _check_int_map(timing["step_buckets"], set(DURATION_BUCKETS))
    _check_int_map(timing["verified_correct_buckets"], set(DURATION_BUCKETS))
    require(timing["step_measured"] + timing["step_missing"] == finished)
    require(timing["step_measured"] > 0 or timing["step_wall_ms_sum"] == 0)
    require(sum(timing["step_buckets"].values()) == finished)
    require(timing["step_buckets"]["unmeasured"] == timing["step_missing"])
    vc = verification["verified_correct"]
    require(timing["verified_correct_measured"] + timing["verified_correct_missing"] == vc)
    require(timing["verified_correct_measured"] > 0 or timing["verified_correct_wall_ms_sum"] == 0)
    require(sum(timing["verified_correct_buckets"].values()) == vc)
    require(timing["verified_correct_buckets"]["unmeasured"] == timing["verified_correct_missing"])
    require(timing["verified_correct_wall_ms_sum"] <= timing["step_wall_ms_sum"])
    for b in DURATION_BUCKETS:
        require(timing["verified_correct_buckets"][b] <= timing["step_buckets"][b])

    tokens = state["tokens"]
    _check_int_map(tokens, TOKEN_KEYS)
    require(tokens["measured_steps"] + tokens["missing_steps"] == finished)
    if token_truth == "unmeasured":
        require(tokens["measured_steps"] == 0)
        require(tokens["prompt_uncached_tokens"] == 0)
        require(tokens["cached_input_tokens"] == 0)
        require(tokens["output_tokens"] == 0)
    elif tokens["measured_steps"] == 0:
        require(
            tokens["prompt_uncached_tokens"] == 0
            and tokens["cached_input_tokens"] == 0
            and tokens["output_tokens"] == 0
        )


def apply_begin_step(state: dict[str, Any], day: int) -> None:
    require(state["last"] <= day < state["start"] + 30, "outside_window")
    state["steps"]["started"] += 1
    state["steps"]["in_flight"] += 1
    state["last"] = max(state["last"], day)


def apply_call_before(
    state: dict[str, Any],
    group: str,
    purpose: str,
    reason: str,
    switch: str,
    *,
    collected: bool,
    day: int,
) -> None:
    require(state["last"] <= day < state["start"] + 30, "outside_window")
    require(state["steps"]["in_flight"] > 0, "no_step_in_flight")
    require(group in (*GROUPS, "other"), "invalid_group")
    if group == "other":
        state["other_broxy"]["calls"] += 1
        state["other_broxy"]["in_flight"] += 1
        state["last"] = max(state["last"], day)
        return
    require(purpose in PURPOSE and reason in REASON and switch in SWITCH, "invalid_labels")
    row = state["groups"][group]
    row["calls"] += 1
    row["in_flight"] += 1
    if not collected:
        row["uncollected_calls"] += 1
    state["purpose"][purpose]["calls"] += 1
    state["reason"][reason] += 1
    state["mode_switch"][switch] += 1
    if purpose == "retry":
        state["retry_reason"][reason] += 1
    elif purpose == "drill":
        state["drill_reason"][reason] += 1
    if group == "logs":
        state["log_purpose"][purpose] += 1
        state["log_reason"][reason] += 1
        state["log_mode_switch"][switch] += 1
        state["log_drill"][_pilot.drill(purpose, reason)] += 1
        if purpose == "retry":
            state["log_retry_reason"][reason] += 1
        elif purpose == "drill":
            state["log_drill_reason"][reason] += 1
    state["last"] = max(state["last"], day)


def apply_call_after(
    state: dict[str, Any],
    group: str,
    outcome: str,
    *,
    purpose: str | None = None,
    output_bytes: int | None = None,
    duration_ms: int | None = None,
    day: int,
) -> None:
    require(day >= state["last"], "outside_window")
    require(group in (*GROUPS, "other"), "invalid_group")
    require(outcome in OUTCOMES, "invalid_outcome")
    row = state["other_broxy"] if group == "other" else state["groups"][group]
    require(row["in_flight"] > 0, "no_call_in_flight")
    if output_bytes is not None:
        number(output_bytes)
    if duration_ms is not None:
        number(duration_ms)
    if group != "other" and output_bytes is not None and output_bytes > 0:
        require(purpose in PURPOSE and state["purpose"][purpose]["calls"] > 0, "invalid_labels")
    row["in_flight"] -= 1
    row[outcome] += 1
    if output_bytes is None:
        row["unmeasured_output_calls"] += 1
    else:
        row["observed_output_bytes"] += output_bytes
        if group != "other" and output_bytes > 0:
            assert purpose is not None
            state["purpose"][purpose]["observed_output_bytes"] += output_bytes
    if duration_ms is None:
        row["duration_missing_calls"] += 1
    else:
        row["duration_measured_calls"] += 1
        row["broxy_duration_ms_sum"] += duration_ms
    state["last"] = max(state["last"], day)


def apply_external_call(
    state: dict[str, Any],
    *,
    output_bytes: int | None = None,
    duration_ms: int | None = None,
    day: int,
) -> None:
    require(state["bypass_observability"] == "controller_observed", "bypass_unobserved")
    require(state["last"] <= day < state["start"] + 30, "outside_window")
    require(state["steps"]["in_flight"] > 0, "no_step_in_flight")
    if output_bytes is not None:
        number(output_bytes)
    if duration_ms is not None:
        number(duration_ms)
    ext = state["external_calls"]
    ext["calls"] += 1
    if output_bytes is None:
        ext["unmeasured_output_calls"] += 1
    else:
        ext["observed_output_bytes"] += output_bytes
    if duration_ms is None:
        ext["duration_missing_calls"] += 1
    else:
        ext["duration_measured_calls"] += 1
        ext["duration_ms_sum"] += duration_ms
    state["last"] = max(state["last"], day)


def apply_finish_step(
    state: dict[str, Any],
    *,
    outcome: str,
    verification: str,
    ack: str,
    recovered_cause: str = "none",
    zero_read: bool = False,
    zero_broxy_call: bool = False,
    had_raw_fallback: bool = False,
    had_external_calls: bool = False,
    wall_duration_ms: int | None = None,
    tokens: tuple[int, int, int] | None = None,
    day: int,
) -> None:
    require(day >= state["last"], "outside_window")
    require(state["steps"]["in_flight"] > 0, "no_step_in_flight")
    require(outcome in STEPS, "invalid_outcome")
    require(verification in VERIFICATIONS, "invalid_verification")
    require(ack in STEP_ACKS, "invalid_ack")
    if outcome == "recovered":
        require(recovered_cause in RECOVERED_CAUSES, "invalid_recovered_cause")
    else:
        require(recovered_cause == "none", "invalid_recovered_cause")
    if zero_broxy_call:
        require(zero_read and not had_raw_fallback, "inconsistent_step_flags")
    if had_external_calls:
        require(state["bypass_observability"] == "controller_observed", "bypass_unobserved")
    if wall_duration_ms is not None:
        number(wall_duration_ms)
    if tokens is not None:
        require(state["token_truth"] != "unmeasured", "tokens_unmeasured")
        require(isinstance(tokens, tuple) and len(tokens) == 3, "invalid_tokens")
        for val in tokens:
            number(val)

    steps = state["steps"]
    steps["in_flight"] -= 1
    steps["finished"] += 1
    if zero_read:
        steps["zero_read"] += 1
        state["zero_read_by_verification"][verification] += 1
    if zero_broxy_call:
        steps["zero_broxy_call"] += 1
        state["zero_broxy_call_by_verification"][verification] += 1
    if had_raw_fallback:
        steps["with_raw_fallback"] += 1
    if had_external_calls:
        steps["with_external_calls"] += 1

    state["outcomes"][outcome] += 1
    state["ack"][ack] += 1
    state["verification"][verification] += 1
    state["outcome_by_verification"][outcome][verification] += 1
    if outcome == "recovered":
        state["recovered_causes"][recovered_cause] += 1
        state["recovered_causes_by_verification"][recovered_cause][verification] += 1

    timing = state["timing"]
    bucket = duration_bucket(wall_duration_ms)
    timing["step_buckets"][bucket] += 1
    if wall_duration_ms is None:
        timing["step_missing"] += 1
    else:
        timing["step_measured"] += 1
        timing["step_wall_ms_sum"] += wall_duration_ms
    if verification == "verified_correct":
        timing["verified_correct_buckets"][bucket] += 1
        if wall_duration_ms is None:
            timing["verified_correct_missing"] += 1
        else:
            timing["verified_correct_measured"] += 1
            timing["verified_correct_wall_ms_sum"] += wall_duration_ms

    tok = state["tokens"]
    if tokens is None:
        tok["missing_steps"] += 1
    else:
        tok["measured_steps"] += 1
        tok["prompt_uncached_tokens"] += tokens[0]
        tok["cached_input_tokens"] += tokens[1]
        tok["output_tokens"] += tokens[2]

    state["last"] = max(state["last"], day)


def apply_expire_step(state: dict[str, Any], day: int) -> None:
    require(day >= state["last"], "outside_window")
    require(day >= state["start"] + 30, "window_open")
    require(state["steps"]["in_flight"] > 0, "no_step_in_flight")
    state["steps"]["in_flight"] -= 1
    state["steps"]["expired"] += 1
    state["last"] = max(state["last"], day)
