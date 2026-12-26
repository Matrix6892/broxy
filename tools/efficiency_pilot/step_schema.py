"""Pure Sans-I/O schema, constants, and cross-table invariants for whole-step trials.

Stores only closed categories, integer counts, byte sums, elapsed millisecond
totals, coarse duration histogram buckets, and whole UTC day numbers.
Never stores IDs, commands, arguments, paths, handles, text, or exact timestamps.
"""

from __future__ import annotations

from collections.abc import Mapping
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
    "outcome_by_ack",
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
    "active_step",
))

ALL_CALL_GROUPS = (*GROUPS, "other")
ALL_CALL_CHANNELS = (*ALL_CALL_GROUPS, "external")
IN_FLIGHT_SLOT_KEYS = frozenset(("group", "purpose", "prior_ms"))
ACTIVE_STEP_OWNERS = ("manual", "controller")

ACTIVE_STEP_KEYS = frozenset((
    "step_seq",
    "owner",
    "accounting_complete",
    "call_seq",
    "in_flight_slots",
    "peak_in_flight_calls",
    "broxy_calls",
    "collected_calls",
    "eff_calls",
    "log_reads",
    "raw_calls",
    "raw_switch_calls",
    "other_broxy_calls",
    "in_flight_calls",
    "in_flight_by_group",
    "broxy_output_bytes",
    "broxy_unmeasured_output_calls",
    "broxy_duration_ms",
    "broxy_duration_missing_calls",
    "external_calls",
    "external_in_flight",
    "external_output_bytes",
    "external_unmeasured_output_calls",
    "external_duration_ms",
    "external_duration_missing_calls",
    "max_call_duration_ms",
    "min_wall_duration_ms",
))

EXPECTED_SNAPSHOT_KEYS = frozenset((
    "broxy_calls",
    "collected_calls",
    "eff_calls",
    "log_reads",
    "raw_calls",
    "raw_switch_calls",
    "other_broxy_calls",
    "external_calls",
    "observed_output_bytes",
    "unmeasured_output_calls",
    "broxy_duration_ms",
    "broxy_duration_missing_calls",
    "max_call_duration_ms",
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


def fresh_active_step(step_seq: int, *, owner: str = "manual") -> dict[str, Any]:
    require(number(step_seq) >= 1, "invalid_data")
    require(owner in ACTIVE_STEP_OWNERS, "invalid_config")
    return {
        "step_seq": step_seq,
        "owner": owner,
        "accounting_complete": True,
        "call_seq": 0,
        "in_flight_slots": {},
        "peak_in_flight_calls": 0,
        "broxy_calls": 0,
        "collected_calls": 0,
        "eff_calls": 0,
        "log_reads": 0,
        "raw_calls": 0,
        "raw_switch_calls": 0,
        "other_broxy_calls": 0,
        "in_flight_calls": 0,
        "in_flight_by_group": dict.fromkeys(ALL_CALL_GROUPS, 0),
        "broxy_output_bytes": 0,
        "broxy_unmeasured_output_calls": 0,
        "broxy_duration_ms": 0,
        "broxy_duration_missing_calls": 0,
        "external_calls": 0,
        "external_in_flight": 0,
        "external_output_bytes": 0,
        "external_unmeasured_output_calls": 0,
        "external_duration_ms": 0,
        "external_duration_missing_calls": 0,
        "max_call_duration_ms": 0,
        "min_wall_duration_ms": 0,
    }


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
        "outcome_by_ack": {
            o: dict.fromkeys(STEP_ACKS, 0) for o in STEPS
        },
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
        "active_step": None,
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
    require(steps["in_flight"] in (0, 1))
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
    require(ack["skipped_empty"] <= steps["zero_broxy_call"])

    oa = state["outcome_by_ack"]
    require(type(oa) is dict and oa.keys() == set(STEPS))
    for o in STEPS:
        _check_int_map(oa[o], set(STEP_ACKS))
        require(sum(oa[o].values()) == outcomes[o])
    for a in STEP_ACKS:
        require(sum(oa[o][a] for o in STEPS) == ack[a])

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

    active = state["active_step"]
    if steps["in_flight"] == 0:
        require(active is None, "invalid_data")
        if steps["expired"] == 0:
            for g in GROUPS:
                require(groups[g]["in_flight"] == 0)
            require(state["other_broxy"]["in_flight"] == 0)
    else:
        require(type(active) is dict and active.keys() == ACTIVE_STEP_KEYS, "invalid_data")
        require(steps["expired"] == 0, "invalid_data")
        require(active["owner"] in ACTIVE_STEP_OWNERS, "invalid_data")
        require(type(active["accounting_complete"]) is bool, "invalid_data")
        for key in ACTIVE_STEP_KEYS - frozenset(("in_flight_by_group", "in_flight_slots", "owner", "accounting_complete")):
            number(active[key])
        _check_int_map(active["in_flight_by_group"], set(ALL_CALL_GROUPS))
        require(active["step_seq"] == steps["started"] and active["step_seq"] >= 1)
        require(active["broxy_calls"] == active["eff_calls"] + active["other_broxy_calls"])
        require(active["call_seq"] == active["broxy_calls"] + active["external_calls"])
        require(active["collected_calls"] <= active["broxy_calls"])
        require(active["log_reads"] + active["raw_calls"] <= active["eff_calls"])
        require(active["raw_switch_calls"] <= active["eff_calls"])
        require(active["in_flight_calls"] == sum(active["in_flight_by_group"].values()))
        require(active["in_flight_calls"] <= active["broxy_calls"])
        for g in GROUPS:
            require(active["in_flight_by_group"][g] == groups[g]["in_flight"])
        require(active["in_flight_by_group"]["other"] == state["other_broxy"]["in_flight"])
        finished_active_broxy = active["broxy_calls"] - active["in_flight_calls"]
        require(active["broxy_unmeasured_output_calls"] <= finished_active_broxy)
        require(active["broxy_duration_missing_calls"] <= finished_active_broxy)
        if active["broxy_unmeasured_output_calls"] == finished_active_broxy:
            require(active["broxy_output_bytes"] == 0)
        if active["broxy_duration_missing_calls"] == finished_active_broxy:
            require(active["broxy_duration_ms"] == 0)
        require(active["external_in_flight"] <= active["external_calls"])
        require(active["external_in_flight"] <= active["external_unmeasured_output_calls"] <= active["external_calls"])
        require(active["external_in_flight"] <= active["external_duration_missing_calls"] <= active["external_calls"])
        if active["external_unmeasured_output_calls"] == active["external_calls"]:
            require(active["external_output_bytes"] == 0)
        if active["external_duration_missing_calls"] == active["external_calls"]:
            require(active["external_duration_ms"] == 0)
        total_in_flight = active["in_flight_calls"] + active["external_in_flight"]
        peak = active["peak_in_flight_calls"]
        require(total_in_flight <= peak <= active["call_seq"])
        if active["call_seq"] > 0:
            require(peak >= 1)
        broxy_measured = finished_active_broxy - active["broxy_duration_missing_calls"]
        ext_measured = active["external_calls"] - active["external_duration_missing_calls"]
        max_dur = active["max_call_duration_ms"]
        min_wall = active["min_wall_duration_ms"]
        total_dur = active["broxy_duration_ms"] + active["external_duration_ms"]
        require(max_dur <= max(active["broxy_duration_ms"], active["external_duration_ms"]))
        require(max_dur <= min_wall <= total_dur)
        # Helly + Dilworth on the call interval order: peak simultaneous calls * critical path >= total work.
        require(peak * min_wall >= total_dur)
        if broxy_measured == 0 and ext_measured == 0:
            require(max_dur == 0 and min_wall == 0)
        if broxy_measured > 0:
            require(max_dur * broxy_measured >= active["broxy_duration_ms"])
        if ext_measured > 0:
            require(max_dur * ext_measured >= active["external_duration_ms"])
        slots = active["in_flight_slots"]
        require(type(slots) is dict and len(slots) == total_in_flight, "invalid_data")
        slot_counts = dict.fromkeys(ALL_CALL_CHANNELS, 0)
        for raw_seq, slot in slots.items():
            require(
                type(raw_seq) is str
                and raw_seq.isascii()
                and raw_seq.isdigit()
                and not raw_seq.startswith("0"),
                "invalid_data",
            )
            seq = int(raw_seq)
            require(1 <= seq <= active["call_seq"], "invalid_data")
            require(type(slot) is dict and slot.keys() == IN_FLIGHT_SLOT_KEYS, "invalid_data")
            slot_group = slot["group"]
            slot_purpose = slot["purpose"]
            slot_prior = number(slot["prior_ms"])
            require(slot_group in ALL_CALL_CHANNELS, "invalid_data")
            if slot_group in GROUPS:
                require(slot_purpose in PURPOSE and state["purpose"][slot_purpose]["calls"] > 0, "invalid_data")
            else:
                require(slot_purpose == "none", "invalid_data")
            require(slot_prior <= min_wall, "invalid_data")
            slot_counts[slot_group] += 1
        for g in ALL_CALL_GROUPS:
            require(slot_counts[g] == active["in_flight_by_group"][g], "invalid_data")
        require(slot_counts["external"] == active["external_in_flight"], "invalid_data")
        if bypass == "unobserved":
            require(active["external_calls"] == 0)

    active_broxy = active["broxy_calls"] if active is not None else 0
    active_eff = active["eff_calls"] if active is not None else 0
    active_other = active["other_broxy_calls"] if active is not None else 0
    active_logs = active["log_reads"] if active is not None else 0
    active_raw = active["raw_calls"] if active is not None else 0
    active_raw_switch = active["raw_switch_calls"] if active is not None else 0
    active_ext = active["external_calls"] if active is not None else 0

    total_broxy_calls = total_eff_calls + state["other_broxy"]["calls"]
    total_broxy_bytes = total_eff_bytes + state["other_broxy"]["observed_output_bytes"]
    total_broxy_unmeasured = (
        sum(groups[g]["unmeasured_output_calls"] for g in GROUPS)
        + state["other_broxy"]["unmeasured_output_calls"]
    )
    total_broxy_dur_ms = (
        sum(groups[g]["broxy_duration_ms_sum"] for g in GROUPS)
        + state["other_broxy"]["broxy_duration_ms_sum"]
    )
    total_broxy_dur_missing = (
        sum(groups[g]["duration_missing_calls"] for g in GROUPS)
        + state["other_broxy"]["duration_missing_calls"]
    )

    if active is not None:
        require(active_eff <= total_eff_calls)
        require(active_other <= state["other_broxy"]["calls"])
        require(active_logs <= log_calls)
        require(active_raw <= groups["raw"]["calls"])
        require(active_raw_switch <= state["mode_switch"]["to_raw"])
        require(active["broxy_output_bytes"] <= total_broxy_bytes)
        require(active["broxy_unmeasured_output_calls"] <= total_broxy_unmeasured)
        require(active["broxy_duration_ms"] <= total_broxy_dur_ms)
        require(active["broxy_duration_missing_calls"] <= total_broxy_dur_missing)
        require(active_ext <= ext["calls"])
        require(active["external_output_bytes"] <= ext["observed_output_bytes"])
        require(active["external_unmeasured_output_calls"] <= ext["unmeasured_output_calls"])
        require(active["external_duration_ms"] <= ext["duration_ms_sum"])
        require(active["external_duration_missing_calls"] <= ext["duration_missing_calls"])

    # Conservation laws across finished steps + active step: prevent impossible zero/flag claims.
    require(total_broxy_calls >= (finished - steps["zero_broxy_call"]) + active_broxy)
    require(log_calls >= (finished - steps["zero_read"]) + active_logs)
    require(groups["raw"]["calls"] + state["mode_switch"]["to_raw"] >= steps["with_raw_fallback"])
    require(ext["calls"] >= steps["with_external_calls"] + active_ext)


def _require_active_step(
    state: dict[str, Any],
    *,
    expected_step_seq: int,
    expected_owner: str | None = None,
) -> dict[str, Any]:
    active = state["active_step"]
    require(active is not None and state["steps"]["in_flight"] == 1, "no_step_in_flight")
    require(active["step_seq"] == state["steps"]["started"], "invalid_data")
    require(expected_step_seq is not None, "missing_step_seq")
    require(number(expected_step_seq) == active["step_seq"], "stale_step_lease")
    if expected_owner is not None:
        require(expected_owner in ACTIVE_STEP_OWNERS, "invalid_config")
        require(active["owner"] == expected_owner, "step_owner_mismatch")
    return active


def apply_begin_step(state: dict[str, Any], day: int, *, owner: str = "manual") -> None:
    require(state["last"] <= day < state["start"] + 30, "outside_window")
    require(state["active_step"] is None and state["steps"]["in_flight"] == 0, "step_already_active")
    require(owner in ACTIVE_STEP_OWNERS, "invalid_config")
    state["steps"]["started"] += 1
    state["steps"]["in_flight"] = 1
    state["active_step"] = fresh_active_step(state["steps"]["started"], owner=owner)
    state["last"] = max(state["last"], day)


def _open_in_flight_slot(
    active: dict[str, Any],
    *,
    group: str,
    purpose: str,
) -> int:
    call_seq = active["call_seq"] + 1
    active["call_seq"] = call_seq
    active["in_flight_slots"][str(call_seq)] = {
        "group": group,
        "purpose": purpose,
        "prior_ms": active["min_wall_duration_ms"],
    }
    total_in_flight = active["in_flight_calls"] + active["external_in_flight"]
    if total_in_flight > active["peak_in_flight_calls"]:
        active["peak_in_flight_calls"] = total_in_flight
    return call_seq


def _lookup_in_flight_slot(
    active: dict[str, Any],
    *,
    expected_call_seq: int,
    expected_group: str,
) -> tuple[str, dict[str, Any]]:
    require(expected_call_seq is not None, "missing_call_seq")
    seq = number(expected_call_seq)
    require(seq >= 1, "invalid_number")
    slots = active["in_flight_slots"]
    key = str(seq)
    if key not in slots:
        if seq <= active["call_seq"]:
            raise Refusal("stale_call_lease")
        raise Refusal(
            "no_external_call_in_flight" if expected_group == "external" else "no_call_in_flight"
        )
    slot = slots[key]
    require(slot["group"] == expected_group, "call_group_mismatch")
    return key, slot


def apply_call_before(
    state: dict[str, Any],
    group: str,
    purpose: str,
    reason: str,
    switch: str,
    *,
    collected: bool,
    expected_step_seq: int,
    expected_owner: str = "manual",
    day: int,
) -> int:
    require(state["last"] <= day < state["start"] + 30, "outside_window")
    active = _require_active_step(
        state, expected_step_seq=expected_step_seq, expected_owner=expected_owner
    )
    require(group in ALL_CALL_GROUPS, "invalid_group")
    if group == "other":
        state["other_broxy"]["calls"] += 1
        state["other_broxy"]["in_flight"] += 1
        active["broxy_calls"] += 1
        if collected:
            active["collected_calls"] += 1
        active["other_broxy_calls"] += 1
        active["in_flight_calls"] += 1
        active["in_flight_by_group"]["other"] += 1
        call_seq = _open_in_flight_slot(active, group="other", purpose="none")
        state["last"] = max(state["last"], day)
        return call_seq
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
    active["broxy_calls"] += 1
    if collected:
        active["collected_calls"] += 1
    active["eff_calls"] += 1
    if group == "logs":
        active["log_reads"] += 1
    elif group == "raw":
        active["raw_calls"] += 1
    if switch == "to_raw":
        active["raw_switch_calls"] += 1
    active["in_flight_calls"] += 1
    active["in_flight_by_group"][group] += 1
    call_seq = _open_in_flight_slot(active, group=group, purpose=purpose)
    state["last"] = max(state["last"], day)
    return call_seq


def apply_call_after(
    state: dict[str, Any],
    group: str,
    outcome: str,
    *,
    purpose: str | None = None,
    output_bytes: int | None = None,
    duration_ms: int | None = None,
    expected_step_seq: int,
    expected_call_seq: int,
    expected_owner: str = "manual",
    day: int,
) -> None:
    require(day >= state["last"], "outside_window")
    active = _require_active_step(
        state, expected_step_seq=expected_step_seq, expected_owner=expected_owner
    )
    require(group in ALL_CALL_GROUPS, "invalid_group")
    require(outcome in OUTCOMES, "invalid_outcome")
    slot_key, slot = _lookup_in_flight_slot(
        active, expected_call_seq=expected_call_seq, expected_group=group
    )
    row = state["other_broxy"] if group == "other" else state["groups"][group]
    require(row["in_flight"] > 0 and active["in_flight_by_group"][group] > 0, "no_call_in_flight")
    if output_bytes is not None:
        number(output_bytes)
    if duration_ms is not None:
        number(duration_ms)
    if group != "other":
        if purpose is not None:
            require(
                purpose in PURPOSE
                and purpose == slot["purpose"]
                and state["purpose"][purpose]["calls"] > 0,
                "invalid_labels",
            )
        elif output_bytes is not None and output_bytes > 0:
            raise Refusal("invalid_labels")
    del active["in_flight_slots"][slot_key]
    row["in_flight"] -= 1
    row[outcome] += 1
    active["in_flight_calls"] -= 1
    active["in_flight_by_group"][group] -= 1
    if output_bytes is None:
        row["unmeasured_output_calls"] += 1
        active["broxy_unmeasured_output_calls"] += 1
    else:
        row["observed_output_bytes"] += output_bytes
        active["broxy_output_bytes"] += output_bytes
        if group != "other" and output_bytes > 0:
            assert purpose is not None
            state["purpose"][purpose]["observed_output_bytes"] += output_bytes
    if duration_ms is None:
        row["duration_missing_calls"] += 1
        active["broxy_duration_missing_calls"] += 1
    else:
        row["duration_measured_calls"] += 1
        row["broxy_duration_ms_sum"] += duration_ms
        active["broxy_duration_ms"] += duration_ms
        if duration_ms > active["max_call_duration_ms"]:
            active["max_call_duration_ms"] = duration_ms
        candidate_wall = slot["prior_ms"] + duration_ms
        if candidate_wall > active["min_wall_duration_ms"]:
            active["min_wall_duration_ms"] = candidate_wall
    state["last"] = max(state["last"], day)


def apply_external_call_before(
    state: dict[str, Any],
    *,
    expected_step_seq: int,
    expected_owner: str = "manual",
    day: int,
) -> int:
    require(state["bypass_observability"] == "controller_observed", "bypass_unobserved")
    require(state["last"] <= day < state["start"] + 30, "outside_window")
    active = _require_active_step(
        state, expected_step_seq=expected_step_seq, expected_owner=expected_owner
    )
    ext = state["external_calls"]
    ext["calls"] += 1
    ext["unmeasured_output_calls"] += 1
    ext["duration_missing_calls"] += 1
    active["external_calls"] += 1
    active["external_in_flight"] += 1
    active["external_unmeasured_output_calls"] += 1
    active["external_duration_missing_calls"] += 1
    call_seq = _open_in_flight_slot(active, group="external", purpose="none")
    state["last"] = max(state["last"], day)
    return call_seq


def apply_external_call_after(
    state: dict[str, Any],
    *,
    output_bytes: int | None = None,
    duration_ms: int | None = None,
    expected_step_seq: int,
    expected_call_seq: int,
    expected_owner: str = "manual",
    day: int,
) -> None:
    require(state["bypass_observability"] == "controller_observed", "bypass_unobserved")
    require(day >= state["last"], "outside_window")
    active = _require_active_step(
        state, expected_step_seq=expected_step_seq, expected_owner=expected_owner
    )
    slot_key, slot = _lookup_in_flight_slot(
        active, expected_call_seq=expected_call_seq, expected_group="external"
    )
    require(active["external_in_flight"] > 0, "no_external_call_in_flight")
    if output_bytes is not None:
        number(output_bytes)
    if duration_ms is not None:
        number(duration_ms)
    del active["in_flight_slots"][slot_key]
    ext = state["external_calls"]
    active["external_in_flight"] -= 1
    if output_bytes is not None:
        ext["unmeasured_output_calls"] -= 1
        ext["observed_output_bytes"] += output_bytes
        active["external_unmeasured_output_calls"] -= 1
        active["external_output_bytes"] += output_bytes
    if duration_ms is not None:
        ext["duration_missing_calls"] -= 1
        ext["duration_measured_calls"] += 1
        ext["duration_ms_sum"] += duration_ms
        active["external_duration_missing_calls"] -= 1
        active["external_duration_ms"] += duration_ms
        if duration_ms > active["max_call_duration_ms"]:
            active["max_call_duration_ms"] = duration_ms
        candidate_wall = slot["prior_ms"] + duration_ms
        if candidate_wall > active["min_wall_duration_ms"]:
            active["min_wall_duration_ms"] = candidate_wall
    state["last"] = max(state["last"], day)


def apply_mark_step_incomplete(
    state: dict[str, Any],
    *,
    expected_step_seq: int,
    expected_owner: str = "controller",
    day: int,
) -> None:
    """Durably taint the active step so neither in-process nor restarted callers may finish it."""
    require(day >= state["last"], "outside_window")
    active = _require_active_step(
        state, expected_step_seq=expected_step_seq, expected_owner=expected_owner
    )
    active["accounting_complete"] = False
    state["last"] = max(state["last"], day)


def _check_expected_snapshot(
    active: dict[str, Any],
    expected_snapshot: Mapping[str, Any],
) -> None:
    require(
        isinstance(expected_snapshot, Mapping)
        and set(expected_snapshot.keys()) == EXPECTED_SNAPSHOT_KEYS,
        "incomplete_step_accounting",
    )
    for key in (
        "broxy_calls",
        "collected_calls",
        "eff_calls",
        "log_reads",
        "raw_calls",
        "raw_switch_calls",
        "other_broxy_calls",
        "external_calls",
        "broxy_duration_missing_calls",
        "max_call_duration_ms",
    ):
        require(active[key] == number(expected_snapshot[key]), "incomplete_step_accounting")
    require(
        active["broxy_output_bytes"] + active["external_output_bytes"]
        == number(expected_snapshot["observed_output_bytes"]),
        "incomplete_step_accounting",
    )
    require(
        active["broxy_unmeasured_output_calls"] + active["external_unmeasured_output_calls"]
        == number(expected_snapshot["unmeasured_output_calls"]),
        "incomplete_step_accounting",
    )
    exp_dur = expected_snapshot["broxy_duration_ms"]
    if exp_dur is None:
        require(active["broxy_duration_missing_calls"] > 0, "incomplete_step_accounting")
    else:
        require(
            active["broxy_duration_missing_calls"] == 0
            and active["broxy_duration_ms"] == number(exp_dur),
            "incomplete_step_accounting",
        )


def apply_finish_step(
    state: dict[str, Any],
    *,
    outcome: str,
    verification: str,
    ack: str,
    recovered_cause: str = "none",
    zero_read: bool | None = None,
    zero_broxy_call: bool | None = None,
    had_raw_fallback: bool | None = None,
    had_external_calls: bool | None = None,
    wall_duration_ms: int | None = None,
    tokens: tuple[int, int, int] | None = None,
    expected_step_seq: int,
    expected_owner: str = "manual",
    expected_snapshot: Mapping[str, Any] | None = None,
    day: int,
) -> None:
    require(day >= state["last"], "outside_window")
    active = _require_active_step(
        state, expected_step_seq=expected_step_seq, expected_owner=expected_owner
    )
    require(active["accounting_complete"], "incomplete_step_accounting")
    require(
        active["in_flight_calls"] == 0 and active["external_in_flight"] == 0,
        "call_in_flight",
    )
    if active["owner"] == "controller":
        require(expected_snapshot is not None, "incomplete_step_accounting")
    if expected_snapshot is not None:
        _check_expected_snapshot(active, expected_snapshot)

    require(outcome in STEPS, "invalid_outcome")
    require(verification in VERIFICATIONS, "invalid_verification")
    require(ack in STEP_ACKS, "invalid_ack")
    if outcome == "recovered":
        require(recovered_cause in RECOVERED_CAUSES, "invalid_recovered_cause")
    else:
        require(recovered_cause == "none", "invalid_recovered_cause")

    actual_zero_broxy = active["broxy_calls"] == 0
    # An empty step can still be reported explicitly. The converse is invalid.
    require(ack != "skipped_empty" or actual_zero_broxy, "invalid_ack")
    actual_zero_read = active["log_reads"] == 0
    actual_raw_fallback = active["raw_calls"] > 0 or active["raw_switch_calls"] > 0
    actual_external_calls = active["external_calls"] > 0

    for passed, actual in (
        (zero_broxy_call, actual_zero_broxy),
        (zero_read, actual_zero_read),
        (had_raw_fallback, actual_raw_fallback),
        (had_external_calls, actual_external_calls),
    ):
        if passed is not None:
            require(isinstance(passed, bool) and passed is actual, "inconsistent_step_flags")

    if actual_external_calls:
        require(state["bypass_observability"] == "controller_observed", "bypass_unobserved")
    if wall_duration_ms is not None:
        number(wall_duration_ms)
        require(
            wall_duration_ms >= active["min_wall_duration_ms"],
            "inconsistent_step_duration",
        )
    if tokens is not None:
        require(state["token_truth"] != "unmeasured", "tokens_unmeasured")
        require(isinstance(tokens, tuple) and len(tokens) == 3, "invalid_tokens")
        for val in tokens:
            number(val)

    steps = state["steps"]
    steps["in_flight"] = 0
    steps["finished"] += 1
    if actual_zero_read:
        steps["zero_read"] += 1
        state["zero_read_by_verification"][verification] += 1
    if actual_zero_broxy:
        steps["zero_broxy_call"] += 1
        state["zero_broxy_call_by_verification"][verification] += 1
    if actual_raw_fallback:
        steps["with_raw_fallback"] += 1
    if actual_external_calls:
        steps["with_external_calls"] += 1

    state["outcomes"][outcome] += 1
    state["ack"][ack] += 1
    state["outcome_by_ack"][outcome][ack] += 1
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

    state["active_step"] = None
    state["last"] = max(state["last"], day)


def apply_expire_step(
    state: dict[str, Any],
    day: int,
    *,
    expected_step_seq: int,
) -> None:
    require(day >= state["last"], "outside_window")
    require(day >= state["start"] + 30, "window_open")
    _require_active_step(state, expected_step_seq=expected_step_seq)
    state["steps"]["in_flight"] = 0
    state["steps"]["expired"] += 1
    state["active_step"] = None
    state["last"] = max(state["last"], day)
