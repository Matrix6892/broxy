"""Локальный пилот Broxy. Команды исполняет владелец.

pilot.py live|lab init | open | expire | status | compare
pilot.py live|lab before pairs|logs|raw|local
pilot.py live|lab after complete|partial|failed|unknown
pilot.py live|lab step first_pass|recovered|unresolved|abandoned|unknown
pilot.py live|lab ack confirmed|failed|lost
pilot.py live|lab trial init|begin|status ...
pilot.py live|lab trial compare [--expected-steps N] [--expected-hard N] [--expected-strata SPEC] [--expected-work-units N] [--loss-class NAME]
pilot.py live|lab trial call-before|external-before|side-effect-repeat|finish|expire ... --step N
pilot.py live|lab trial call-after|external-after ... --step N --call M

Нужен отдельный XDG_STATE_HOME. Для init и compare задайте PILOT_BROXY.
Перед запуском прочтите README.md, включая восстановление после прерывания.
"""

import fcntl
import json
import math
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time


BUILD = "0.2.7-efficiency1"
FILE = "pilot-v1.json"
DETAILS = "pilot-rework-v1.json"
LIMIT = 100
GROUPS = ("pairs", "logs", "raw", "local")
OUTCOMES = ("complete", "partial", "failed", "unknown")
STEPS = ("first_pass", "recovered", "unresolved", "abandoned", "unknown")
ACKS = ("confirmed", "failed", "lost")
FORCED = ("missing_detail", "capture_gap", "reference_unavailable")
FORCED_REWORK = (*FORCED, "filter_failure")
PLANNED_REWORK = ("planned",)
TASK_FIX_REWORK = ("child_failure", "wrong_request", "changed_input")
UNKNOWN_REWORK = ("other", "unknown")
PURPOSE = ("initial", "verify", "drill", "retry", "unknown")
NON_DRILL_PURPOSE = ("initial", "verify", "retry")
UNKNOWN_DRILL_REASON = ("other", "unknown")
OTHER_DRILL_REASON = ("planned", "filter_failure", "child_failure", "wrong_request", "changed_input")
REASON = ("planned", *FORCED, "filter_failure", "child_failure", "wrong_request",
          "changed_input", "other", "unknown")
SWITCH = ("unchanged", "to_raw", "to_summary", "to_triage", "other", "unknown")
LOG_OPERATIONS = frozenset((
    "grep", "grep_raw", "slice", "slice_raw", "log_triage",
    "grep_view", "grep_view_raw", "slice_budget",
))
NON_LOG_OPERATIONS = frozenset((
    "run", "run_triage", "raw", "raw_stdin", "scan",
    "handoff", "project", "reconcile",
))
ALL_OPERATIONS = LOG_OPERATIONS | NON_LOG_OPERATIONS
LABELS = {"purpose": PURPOSE, "reason": REASON, "mode_switch": SWITCH,
          "log_purpose": PURPOSE, "log_drill": ("forced", "unknown", "other")}
LOG_ONLY = {"log_reason": REASON, "log_mode_switch": SWITCH}
REWORK_TABLES = {"retry_reason": REASON, "drill_reason": REASON,
                 "log_retry_reason": REASON, "log_drill_reason": REASON}
LEGACY_TABLES = {**dict.fromkeys(GROUPS, ("calls", *OUTCOMES)), **LABELS, **LOG_ONLY,
                 "steps": STEPS, "ack": ACKS}
TABLES = {**LEGACY_TABLES, **REWORK_TABLES}
META_KEYS = frozenset(("version", "sample", "start", "last", "phase"))
EXTRA_STATE_KEYS = frozenset(("expired_steps", "expired_uncertain"))
LEGACY_STATE_KEYS = frozenset(LEGACY_TABLES) | META_KEYS
FULL_STATE_KEYS = frozenset(TABLES) | META_KEYS | EXTRA_STATE_KEYS
LEGACY_DETAILS_KEYS = frozenset(("followups", "tables", "expired_steps"))
DETAILS_KEYS = LEGACY_DETAILS_KEYS | frozenset(("window_close", "close_steps"))
WINDOW_CLOSE = ("none", "expired", "ack")
NEW_METRIC_KEYS = frozenset((
    "attribution", "retry_bounds", "forced_retry_bounds", "forced_drill_bounds",
    "forced_rework_bounds", "planned_check_bounds", "task_fix_bounds",
    "log_forced_rework_bounds", "steps",
))


class Refusal(Exception):
    """Only constant, public diagnostics may reach the terminal."""


class Busy(Exception):
    """The directory lock was unavailable before reading or writing."""


def require(condition, message="invalid_data"):
    if not condition:
        raise Refusal(message)


def number(value):
    require(type(value) is int and 0 <= value < 2**64)
    return value


def has_rework_tables(state):
    return "retry_reason" in state


def fresh(sample, day):
    tables = {key: dict.fromkeys(fields, 0) for key, fields in TABLES.items()}
    return dict(tables, expired_steps=0, expired_uncertain=0, version=1, sample=sample,
                start=day, last=day, phase="idle")


def validate(state, sample):
    require(state.keys() in (LEGACY_STATE_KEYS, LEGACY_STATE_KEYS | EXTRA_STATE_KEYS, FULL_STATE_KEYS)
            and number(state["version"]) == 1)
    require(state["sample"] == sample, "wrong_sample")
    require(number(state["start"]) <= number(state["last"]))
    phase = state["phase"]
    require(phase in ("idle", "open", "feedback", *GROUPS))
    active_tables = TABLES if has_rework_tables(state) else LEGACY_TABLES
    for key, fields in active_tables.items():
        require(type(state[key]) is dict and state[key].keys() == set(fields))
        for value in state[key].values():
            number(value)
    for group in GROUPS:
        row = state[group]
        require(row["calls"] == sum(row[x] for x in OUTCOMES) + (phase == group))
    total = sum(state[x]["calls"] for x in GROUPS)
    logs = state["logs"]["calls"]
    require(logs <= LIMIT)
    for key in (*LABELS, *LOG_ONLY):
        require(sum(state[key].values()) == (logs if key.startswith("log_") else total))
    for key in LOG_ONLY:
        require(all(state[key][k] <= state[key.removeprefix("log_")][k] for k in state[key]))
    validate_labels(state)
    recorded_steps = sum(state["steps"].values())
    if "expired_steps" in state:
        exp = number(state["expired_steps"])
        unc = number(state["expired_uncertain"])
        require(exp + unc <= 1)
        require(not (exp or unc) or (phase == "idle" and state["last"] >= state["start"] + 30))
        require(not unc or recorded_steps > 0)
    if has_rework_tables(state):
        validate_rework_tables(state)
    require(recorded_steps == sum(state["ack"].values()) + (phase == "feedback"))


def validate_rework_tables(state):
    require(sum(state["retry_reason"].values()) == state["purpose"]["retry"])
    require(sum(state["drill_reason"].values()) == state["purpose"]["drill"])
    require(sum(state["log_retry_reason"].values()) == state["log_purpose"]["retry"])
    require(sum(state["log_drill_reason"].values()) == state["log_purpose"]["drill"])
    for r in REASON:
        require(state["log_retry_reason"][r] <= state["retry_reason"][r])
        require(state["log_drill_reason"][r] <= state["drill_reason"][r])
        all_followups = state["retry_reason"][r] + state["drill_reason"][r]
        log_followups = state["log_retry_reason"][r] + state["log_drill_reason"][r]
        require(log_followups <= state["log_reason"][r])
        require(all_followups - log_followups <= state["reason"][r] - state["log_reason"][r])
    d_forced, d_unk, d_other = drill_parts(state)
    require(sum(state["log_drill_reason"][r] for r in FORCED) == d_forced)
    require(sum(state["log_drill_reason"][r] for r in UNKNOWN_DRILL_REASON) == d_unk)
    require(sum(state["log_drill_reason"][r] for r in OTHER_DRILL_REASON) == d_other)


def drill_parts(rows):
    purpose, groups = rows["log_purpose"], rows["log_drill"]
    non_drill = sum(purpose[k] for k in NON_DRILL_PURPOSE)
    return (
        groups["forced"],
        groups["unknown"] - purpose["unknown"],
        groups["other"] - non_drill,
    )


def reason_groups(reasons):
    return (
        sum(reasons[k] for k in FORCED),
        sum(reasons[k] for k in UNKNOWN_DRILL_REASON),
        sum(reasons[k] for k in OTHER_DRILL_REASON),
    )


def validate_labels(rows, message="invalid_data"):
    purpose = rows["log_purpose"]
    require(all(purpose[k] <= rows["purpose"][k] for k in PURPOSE), message)
    drills = drill_parts(rows)
    reasons = reason_groups(rows.get("log_reason", rows["reason"]))
    require(all(0 <= part <= bound for part, bound in zip(drills, reasons)), message)
    require(sum(drills) == purpose["drill"], message)


def positive_bounds(pairs):
    nonzero = [(calls, size) for calls, size in pairs if size]
    # Every nonempty call contributes at least one whole byte to its bucket.
    return len(nonzero), sum(min(calls, size) for calls, size in nonzero)


def validate_volumes(rows, byte_rows):
    msg = "inconsistent_report"
    validate_labels(rows, msg)
    validate_labels(byte_rows, msg)
    nonlog_purposes = [
        (rows["purpose"][k] - rows["log_purpose"][k],
         byte_rows["purpose"][k] - byte_rows["log_purpose"][k])
        for k in PURPOSE
    ]
    require(all(calls or not size for calls, size in nonlog_purposes), msg)
    call_drills, byte_drills = drill_parts(rows), drill_parts(byte_rows)
    call_reasons, byte_reasons = reason_groups(rows["reason"]), reason_groups(byte_rows["reason"])
    require(all(calls or not size for calls, size in zip(call_drills, byte_drills)), msg)
    reason_residuals = [
        (r_calls - d_calls, r_size - d_size)
        for r_calls, d_calls, r_size, d_size in zip(
            call_reasons, call_drills, byte_reasons, byte_drills
        )
    ]
    require(all(calls or not size for calls, size in reason_residuals), msg)
    log_parts = [
        *((rows["log_purpose"][k], byte_rows["log_purpose"][k]) for k in (*NON_DRILL_PURPOSE, "unknown")),
        *zip(call_drills, byte_drills),
    ]
    log_low, log_calls = positive_bounds(log_parts)
    log_high = min(rows["logs"]["complete"], log_calls)
    require(log_low <= log_high, msg)
    nonlog_groups = [(rows[g]["complete"], rows[g]["output_bytes"]) for g in GROUPS if g != "logs"]
    nonlog_bounds = [positive_bounds(nonlog_groups), positive_bounds(nonlog_purposes)]
    nonlog_low = max(low for low, _ in nonlog_bounds)
    nonlog_high = min(high for _, high in nonlog_bounds)
    require(nonlog_low <= nonlog_high, msg)
    all_partitions = [
        [(rows["reason"][k], byte_rows["reason"][k]) for k in REASON],
        [(rows["mode_switch"][k], byte_rows["mode_switch"][k]) for k in SWITCH],
        [*zip(call_drills, byte_drills), *reason_residuals],
    ]
    all_bounds = [positive_bounds(part) for part in all_partitions]
    all_low = max(log_low + nonlog_low, *(low for low, _ in all_bounds))
    all_high = min(log_high + nonlog_high, *(high for _, high in all_bounds))
    require(all_low <= all_high, msg)


def drill(purpose, reason):
    if purpose == "unknown" or (purpose == "drill" and reason in ("unknown", "other")):
        return "unknown"
    return "forced" if purpose == "drill" and reason in FORCED else "other"


def reservation_labels(env):
    """Validate the owner's event independently, before admitting a measured call."""
    prefix = "BROXY_EFFICIENCY_"
    purpose, reason, switch = (env.get(prefix + name) for name in ("PURPOSE", "REASON", "SWITCH"))
    if prefix + "PURPOSE" not in env and prefix + "REASON" not in env:
        signal = env.get(prefix + "ACTION", "")
        require(isinstance(signal, str) and len(signal) <= 32, "invalid_labels")
        action, separator, detail = signal.partition(":")
        if action in ("read", "repeat"):
            purpose = "drill" if action == "read" else "retry"
            reason = detail if separator else "unknown"
        elif signal == "start":
            purpose, reason = "initial", "unknown"
        elif signal == "check":
            purpose, reason = "verify", "planned"
        switch = env.get(prefix + "SWITCH", "unknown")
    require(purpose in PURPOSE and reason in REASON and switch in SWITCH, "invalid_labels")
    return purpose, reason, switch


def reserve(state, group, env):
    purpose, reason, switch = reservation_labels(env)
    state[group]["calls"] += 1
    state["purpose"][purpose] += 1
    state["reason"][reason] += 1
    state["mode_switch"][switch] += 1
    if has_rework_tables(state):
        if purpose == "retry":
            state["retry_reason"][reason] += 1
        elif purpose == "drill":
            state["drill_reason"][reason] += 1
    if group == "logs":
        state["log_purpose"][purpose] += 1
        state["log_reason"][reason] += 1
        state["log_mode_switch"][switch] += 1
        state["log_drill"][drill(purpose, reason)] += 1
        if has_rework_tables(state):
            if purpose == "retry":
                state["log_retry_reason"][reason] += 1
            elif purpose == "drill":
                state["log_drill_reason"][reason] += 1
    state["phase"] = group


def transition(state, action, arg, env, day):
    phase = state["phase"]
    if action in ("init", "open", "before", "step"):
        require(env.get("BROXY_FEEDBACK") == env.get("BROXY_EFFICIENCY") == "1", "flags_off")
        require(state["last"] <= day < state["start"] + 30, "outside_window")
    elif action in ("after", "ack", "expire"):
        require(day >= state["last"], "outside_window")
    if action in ("open", "before"):
        require(state["logs"]["calls"] < LIMIT, "limit_reached")
    if action == "init" and arg is None:
        pass
    elif action == "open" and phase == "idle" and arg is None:
        state["phase"] = "open"
    elif action == "before" and phase == "open" and arg in GROUPS:
        reserve(state, arg, env)
    elif action == "after" and phase in GROUPS and arg in OUTCOMES:
        state[phase][arg] += 1
        state["phase"] = "open"
    elif action == "step" and phase == "open" and arg in STEPS:
        state["steps"][arg] += 1
        state["phase"] = "feedback"
    elif action == "expire" and phase == "open" and arg is None:
        require(day >= state["start"] + 30, "window_open")
        state["expired_steps"] = 1
        state["phase"] = "idle"
    elif action == "ack" and phase == "feedback" and arg in ACKS:
        state["ack"][arg] += 1
        state["phase"] = "idle"
    else:
        raise Refusal("invalid_transition")
    state["last"] = max(state["last"], day)


def ratio(n, d):
    return n / d if d else None


def bounds(guaranteed, uncertain, total):
    if total == 0:
        return {"lower": None, "upper": None}
    low = min(guaranteed, total)
    high = min(guaranteed + uncertain, total)
    return {"lower": low / total, "upper": high / total}


def rework_breakdown(expected_calls, reason_counts):
    if reason_counts is None:
        return {
            "calls": expected_calls, "forced": 0, "planned": 0,
            "task_fix": 0, "unknown_reason": 0, "unattributed": expected_calls,
        }, 0
    forced = sum(reason_counts[r] for r in FORCED_REWORK)
    planned = sum(reason_counts[r] for r in PLANNED_REWORK)
    task_fix = sum(reason_counts[r] for r in TASK_FIX_REWORK)
    unknown_reason = sum(reason_counts[r] for r in UNKNOWN_REWORK)
    attributed = forced + planned + task_fix + unknown_reason
    return {
        "calls": expected_calls, "forced": forced, "planned": planned,
        "task_fix": task_fix, "unknown_reason": unknown_reason,
        "unattributed": max(0, expected_calls - attributed),
    }, attributed


def classify_attribution_status(
    retry_exp, retry_attr, drill_exp, drill_attr,
    log_retry_exp, log_retry_attr, log_drill_exp, log_drill_attr,
):
    expected = retry_exp + drill_exp
    attributed = retry_attr + drill_attr
    if expected == 0 and attributed == 0:
        return "complete"
    if attributed == 0:
        return "unavailable"
    if (retry_attr == retry_exp and drill_attr == drill_exp
            and log_retry_attr == log_retry_exp and log_drill_attr == log_drill_exp):
        return "complete"
    return "partial"


def build_scope_attribution(total_calls, purpose, retry_bd, drill_bd):
    initial = purpose["initial"]
    verify = purpose["verify"]
    unknown_purpose = purpose["unknown"]
    return {
        "total_calls": total_calls,
        "initial_calls": initial,
        "verify_calls": verify,
        "unknown_purpose_calls": unknown_purpose,
        "retry": retry_bd,
        "drill": drill_bd,
        "forced_rework_calls": retry_bd["forced"] + drill_bd["forced"],
        "planned_check_calls": verify + retry_bd["planned"] + drill_bd["planned"],
        "task_fix_calls": retry_bd["task_fix"] + drill_bd["task_fix"],
        "unknown_rework_calls": retry_bd["unknown_reason"] + drill_bd["unknown_reason"],
        "unattributed_rework_calls": retry_bd["unattributed"] + drill_bd["unattributed"],
    }


def scope_uncertainty(scope):
    return (scope["unknown_rework_calls"]
            + scope["unattributed_rework_calls"]
            + scope["unknown_purpose_calls"])


def scope_bounds(scope):
    total = scope["total_calls"]
    unk_p = scope["unknown_purpose_calls"]
    rework_unk = scope_uncertainty(scope)
    r, d = scope["retry"], scope["drill"]
    return {
        "retry_bounds": bounds(r["calls"], unk_p, total),
        "forced_retry_bounds": bounds(r["forced"], r["unknown_reason"] + r["unattributed"] + unk_p, total),
        "forced_drill_bounds": bounds(d["forced"], d["unknown_reason"] + d["unattributed"] + unk_p, total),
        "forced_rework_bounds": bounds(scope["forced_rework_calls"], rework_unk, total),
        "planned_check_bounds": bounds(scope["planned_check_calls"], rework_unk, total),
        "task_fix_bounds": bounds(scope["task_fix_calls"], rework_unk, total),
    }


def build_attribution(all_calls, log_calls, purpose, log_purpose, rework):
    retry_exp, drill_exp = purpose["retry"], purpose["drill"]
    log_retry_exp, log_drill_exp = log_purpose["retry"], log_purpose["drill"]
    all_retry, retry_attr = rework_breakdown(retry_exp, rework["retry_reason"])
    all_drill, drill_attr = rework_breakdown(drill_exp, rework["drill_reason"])
    log_retry, log_retry_attr = rework_breakdown(log_retry_exp, rework["log_retry_reason"])
    log_drill, log_drill_attr = rework_breakdown(log_drill_exp, rework["log_drill_reason"])
    return {
        "status": classify_attribution_status(
            retry_exp, retry_attr, drill_exp, drill_attr,
            log_retry_exp, log_retry_attr, log_drill_exp, log_drill_attr,
        ),
        "all": build_scope_attribution(all_calls, purpose, all_retry, all_drill),
        "logs": build_scope_attribution(log_calls, log_purpose, log_retry, log_drill),
    }


def build_step_metrics(steps, pending_open=0, expired=0, expired_uncertain=0):
    first_pass = steps["first_pass"]
    recovered = steps["recovered"]
    unresolved = steps["unresolved"]
    abandoned = steps["abandoned"]
    unknown = steps["unknown"]
    solved = first_pass + recovered
    evaluable = solved + unresolved
    recorded = evaluable + abandoned + unknown
    max_total = recorded + pending_open + expired + expired_uncertain
    exact_total = None if expired_uncertain else max_total
    uncertain = abandoned + unknown + pending_open + expired + expired_uncertain
    out = {
        "total": exact_total,
        "evaluable": evaluable,
        "solved": solved,
        "first_pass": first_pass,
        "recovered": recovered,
        "unresolved": unresolved,
        "abandoned": abandoned,
        "unknown": unknown,
        "coverage": ratio(evaluable, exact_total),
        "abandoned_share": ratio(abandoned, exact_total),
        "unknown_share": ratio(unknown, exact_total),
        "first_pass_bounds": bounds(first_pass, uncertain, max_total),
    }
    if pending_open or expired or expired_uncertain:
        out["recorded"] = recorded
        out["pending_open"] = pending_open
        out["expired"] = None if expired_uncertain else expired
    if expired_uncertain:
        out["expired_uncertain"] = expired_uncertain
    return out


def compute_extended_metrics(rows, rework):
    all_calls = sum(rows[g]["calls"] for g in GROUPS)
    log_calls = rows["logs"]["calls"]
    attribution = build_attribution(
        all_calls, log_calls, rows["purpose"], rows["log_purpose"], rework
    )
    all_b = scope_bounds(attribution["all"])
    log_b = scope_bounds(attribution["logs"])
    return {
        "attribution": attribution,
        **all_b,
        "log_forced_rework_bounds": log_b["forced_rework_bounds"],
        "steps": build_step_metrics(rows["steps"]),
    }


def progress(state):
    calls = state["logs"]["calls"]
    return {"sample": state["sample"], "phase": state["phase"], "attempts": calls,
            "remaining": LIMIT - calls}


def local_rework_view(state):
    if not has_rework_tables(state):
        return {"present": False, "retry_reason": None, "drill_reason": None,
                "log_retry_reason": None, "log_drill_reason": None}
    return {"present": True, **{k: state[k] for k in REWORK_TABLES}}


def summary(state):
    steps = state["steps"]
    solved = steps["first_pass"] + steps["recovered"]
    known = solved + steps["unresolved"]
    logs = state["logs"]["calls"]
    all_calls = sum(state[g]["calls"] for g in GROUPS)
    pending_open = 1 if state["phase"] in ("open", *GROUPS) else 0
    expired = state.get("expired_steps", 0)
    expired_uncertain = state.get("expired_uncertain", 0)
    attribution = build_attribution(
        all_calls, logs, state["purpose"], state["log_purpose"], local_rework_view(state)
    )
    all_b = scope_bounds(attribution["all"])
    log_b = scope_bounds(attribution["logs"])
    active_tables = TABLES if has_rework_tables(state) else LEGACY_TABLES
    step_info = build_step_metrics(
        steps, pending_open=pending_open, expired=expired, expired_uncertain=expired_uncertain
    )
    step_info.setdefault("recorded", sum(steps.values()))
    step_info.setdefault("pending_open", pending_open)
    step_info.setdefault("expired", expired)
    step_info.setdefault("expired_uncertain", expired_uncertain)
    return {
        **progress(state),
        "counts": {k: state[k] for k in active_tables},
        "solved_steps": solved,
        "known_steps": known,
        "first_pass_rate": ratio(steps["first_pass"], known),
        "log_call_coverage": ratio(logs - state["log_drill"]["unknown"], logs),
        "planned_share": ratio(state["log_purpose"]["verify"], logs),
        "attribution": attribution,
        **all_b,
        "log_forced_rework_bounds": log_b["forced_rework_bounds"],
        "step_metrics": step_info,
    }


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


def storage_summary(report):
    """Keep the strict v1 root. Storage quality is scoped to each measured period."""
    periods = ("last_7_days", "last_30_days")
    require(all(type(report[p]) is dict for p in periods), "wrong_schema")
    if not any("storage" in report[p] for p in periods):
        return None
    raw = {}
    reasons = {"lock_timeout", "store_invalid", "clock_skew", "size_limit", "io_error"}
    for period in periods:
        stored = report[period].get("storage")
        require(type(stored) is dict and stored.keys() == {"status", "efficiency", "reasons"},
                "wrong_schema")
        window = {k: stored[k] for k in ("efficiency", "reasons")}
        raw[period] = window
        for row in window.values():
            require(type(row) is dict and row.keys() == {"fallback_writes", "dropped", "dropped_by_reason"},
                    "wrong_schema")
            drops = row["dropped_by_reason"]
            require(type(drops) is dict and drops.keys() <= reasons, "wrong_schema")
            require(sum(number(n) for n in drops.values()) == number(row["dropped"]),
                    "inconsistent_report")
            number(row["fallback_writes"])
        degraded = any(row["dropped"] for row in window.values())
        require(stored["status"] == ("degraded" if degraded else "best_effort"),
                "inconsistent_report")
    for key, week in raw["last_7_days"].items():
        month = raw["last_30_days"][key]
        require(week["fallback_writes"] <= month["fallback_writes"] and
                all(n <= month["dropped_by_reason"].get(k, 0) for k, n in week["dropped_by_reason"].items()),
                "inconsistent_report")
    raw["status"] = report["last_30_days"]["storage"]["status"]
    return raw


def efficiency_windows(root, env, day):
    cli = env.get("PILOT_BROXY", "")
    require(os.path.isabs(cli), "need_absolute_cli")
    result = subprocess.run(
        [cli, "feedback", "efficiency"], cwd=root, timeout=5,
        env={"XDG_STATE_HOME": str(root), "PATH": "/usr/bin:/bin",
             "BROXY_FEEDBACK": "0", "BROXY_EFFICIENCY": "0"},
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    )
    require(result.returncode == 0 and len(result.stdout) <= 128 * 1024, "report_unavailable")
    report = json.loads(result.stdout, object_pairs_hook=unique)
    required = {"build", "utc_day", "last_7_days", "last_30_days"}
    require(report.keys() == required, "wrong_schema")
    require(report["build"] == BUILD and number(report["utc_day"]) == day, "wrong_build_or_day")
    return report, storage_summary(report)


def efficiency(root, env, day):
    report, storage = efficiency_windows(root, env, day)
    return report["last_30_days"], storage


def parse_op_reason_matrix(raw):
    require(type(raw) is dict and raw.keys() <= ALL_OPERATIONS, "wrong_schema")
    all_r = dict.fromkeys(REASON, 0)
    log_r = dict.fromkeys(REASON, 0)
    nonlog_total = 0
    per_op = {}
    for op, entries in raw.items():
        require(type(entries) is dict and entries.keys() <= set(REASON), "wrong_schema")
        op_sum = 0
        for reason, count in entries.items():
            n = number(count)
            all_r[reason] += n
            op_sum += n
            if op in LOG_OPERATIONS:
                log_r[reason] += n
            else:
                nonlog_total += n
        per_op[op] = op_sum
    return all_r, log_r, nonlog_total, per_op


def read_rework(window, rows):
    counts = window["counts"]
    has_tables = "retry_reasons" in counts or "drill_reasons" in counts
    if not has_tables:
        return {"present": False, "retry_reason": None, "drill_reason": None,
                "log_retry_reason": None, "log_drill_reason": None}
    retry_raw = counts.get("retry_reasons", {})
    drill_raw = counts.get("drill_reasons", {})
    r_all, r_log, r_nonlog, r_ops = parse_op_reason_matrix(retry_raw)
    d_all, d_log, d_nonlog, d_ops = parse_op_reason_matrix(drill_raw)
    msg = "inconsistent_report"
    require(sum(r_log.values()) <= rows["log_purpose"]["retry"], msg)
    require(r_nonlog <= rows["purpose"]["retry"] - rows["log_purpose"]["retry"], msg)
    require(sum(d_log.values()) <= rows["log_purpose"]["drill"], msg)
    require(d_nonlog <= rows["purpose"]["drill"] - rows["log_purpose"]["drill"], msg)
    require(all(r_all[r] + d_all[r] <= rows["reason"][r] for r in REASON), msg)
    # The older log_drill totals include calls without an operation/reason entry.
    # Those calls must fit the reasons left after both detailed tables.
    groups = (FORCED, UNKNOWN_DRILL_REASON, OTHER_DRILL_REASON)
    for reasons, expected in zip(groups, drill_parts(rows)):
        remaining = sum(rows["reason"][r] - r_all[r] - d_all[r] for r in reasons)
        unassigned = expected - sum(d_log[r] for r in reasons)
        require(0 <= unassigned <= remaining, msg)
    if "operations" in counts:
        ops = counts["operations"]
        require(type(ops) is dict and ops.keys() <= ALL_OPERATIONS, "wrong_schema")
        op_calls = {}
        for op, entry in ops.items():
            require(type(entry) is dict and "calls" in entry, "wrong_schema")
            op_calls[op] = number(entry["calls"])
        for op in set(r_ops) | set(d_ops):
            require(r_ops.get(op, 0) + d_ops.get(op, 0) <= op_calls.get(op, 0), msg)
    return {
        "present": True, "retry_reason": r_all, "drill_reason": d_all,
        "log_retry_reason": r_log, "log_drill_reason": d_log,
    }


def check_partition(labels, totals):
    """A u64 ceiling on the smaller side may hide a larger counter."""
    left, right = sum(labels), sum(totals)
    if left != right:
        smaller = labels if left < right else totals
        require(2**64 - 1 not in smaller, "saturated_report")
        raise Refusal("inconsistent_report")


def read_counts(window):
    """Project only fixed keys. Sparse categories absent in efficiency1 mean zero."""
    metrics, counts = window["metrics"], window["counts"]
    rows, byte_rows = {}, {}
    for group in GROUPS:
        row = metrics[group]
        rows[group] = {k: number(row[k]) for k in ("calls", "complete", "input_bytes", "output_bytes")}
        require(rows[group]["complete"] <= rows[group]["calls"], "inconsistent_report")
        require(rows[group]["complete"] or rows[group]["input_bytes"] == rows[group]["output_bytes"] == 0,
                "inconsistent_report")
    require(rows["logs"]["input_bytes"] == 0, "inconsistent_report")
    for key, fields in LABELS.items():
        values = counts[key]
        require(type(values) is dict and values.keys() <= set(fields), "wrong_schema")
        calls_row, bytes_row = {}, {}
        for k in fields:
            if k in values:
                entry = values[k]
                require(type(entry) is dict and entry.keys() == {"calls", "output_bytes"}, "wrong_schema")
                calls_row[k] = number(entry["calls"])
                bytes_row[k] = number(entry["output_bytes"])
                require(calls_row[k] or not bytes_row[k], "inconsistent_report")
            else:
                calls_row[k] = bytes_row[k] = 0
        groups = ("logs",) if key.startswith("log_") else GROUPS
        check_partition(calls_row.values(), [rows[g]["calls"] for g in groups])
        check_partition(bytes_row.values(), [rows[g]["output_bytes"] for g in groups])
        rows[key], byte_rows[key] = calls_row, bytes_row
    validate_volumes(rows, byte_rows)
    steps = counts["steps"]
    require(type(steps) is dict and steps.keys() <= set(STEPS), "wrong_schema")
    rows["steps"] = {k: number(steps.get(k, 0)) for k in STEPS}
    return rows, byte_rows


def check_exact_tree(actual, expected):
    if isinstance(expected, dict):
        require(type(actual) is dict and actual.keys() == expected.keys(), "inconsistent_report")
        for key, exp_val in expected.items():
            check_exact_tree(actual[key], exp_val)
    elif expected is None or (type(expected) is int and expected >= 2**64):
        # Each source counter was checked by number(). Only derived sums can
        # exceed u64. Rust emits null for the sum and still computes the rate.
        require(actual is None, "inconsistent_report")
    elif type(expected) is float:
        require(type(actual) in (int, float) and math.isclose(actual, expected, rel_tol=1e-12),
                "inconsistent_report")
    else:
        require(type(actual) is type(expected) and actual == expected, "inconsistent_report")


def measured(window, rows, byte_rows, rework):
    logs = rows["logs"]
    calls, output = logs["calls"], logs["output_bytes"]
    inputs = rows["pairs"]["input_bytes"]
    forced = byte_rows["log_drill"]["forced"]
    unknown = byte_rows["log_drill"]["unknown"]
    steps = rows["steps"]
    rates = {
        "log_call_coverage": ratio(calls - rows["log_drill"]["unknown"], calls),
        "log_byte_coverage": ratio(output - unknown, output),
        "log_read_share": ratio(output, inputs),
        "forced_lower": ratio(forced, inputs),
        "forced_upper": ratio(forced + unknown, inputs),
        "first_pass_rate": ratio(steps["first_pass"], sum(steps[k] for k in STEPS[:3])),
    }
    if "retry_rate" in window["metrics"] or NEW_METRIC_KEYS & window["metrics"].keys():
        known = sum(v for k, v in rows["purpose"].items() if k != "unknown")
        rates["retry_rate"] = ratio(rows["purpose"]["retry"], known)
        require("retry_rate" in window["metrics"], "wrong_schema")
    for key, expected in rates.items():
        actual = window["metrics"][key]
        require(actual is None if expected is None else
                type(actual) in (int, float) and math.isclose(actual, expected, rel_tol=1e-12),
                "inconsistent_report")
    extended = compute_extended_metrics(rows, rework)
    present_new = NEW_METRIC_KEYS & window["metrics"].keys()
    if present_new:
        require(present_new == NEW_METRIC_KEYS, "wrong_schema")
        for key, exp_val in extended.items():
            check_exact_tree(window["metrics"][key], exp_val)
    out = {**rates, "I": inputs, "D": forced, "U": unknown,
           "planned_share": ratio(rows["log_purpose"]["verify"], calls)}
    for key, val in extended.items():
        out["step_metrics" if key == "steps" else key] = val
    return out


def reconcile_bounds(g_loc, u_loc, n_loc, g_eff, u_eff, n_eff, extra_min=0, missing_min=0):
    missing = max(missing_min, n_loc - n_eff)
    extra = max(extra_min, n_eff - n_loc)
    n_union = max(n_loc + extra, n_eff + missing)
    if n_union == 0:
        return {"lower": None, "upper": None}
    confirmed_eff = max(0, g_eff - extra)
    low = min(g_loc, confirmed_eff)
    high = min(n_union, max(g_loc + u_loc + extra, g_eff + u_eff + missing))
    return {"lower": low / n_union, "upper": high / n_union}


def reconcile_scope_bounds(loc_scope, eff_scope, calls):
    n_loc, n_eff = loc_scope["total_calls"], eff_scope["total_calls"]
    lr, ld = loc_scope["retry"], loc_scope["drill"]
    er, ed = eff_scope["retry"], eff_scope["drill"]
    lu, eu = scope_uncertainty(loc_scope), scope_uncertainty(eff_scope)

    def combined(local, local_unknown, remote, remote_unknown):
        return reconcile_bounds(local, local_unknown, n_loc, remote, remote_unknown, n_eff,
                                extra_min=calls["extra_calls"], missing_min=calls["missing_calls"])

    return {
        "retry_bounds": combined(
            lr["calls"], loc_scope["unknown_purpose_calls"],
            er["calls"], eff_scope["unknown_purpose_calls"],
        ),
        "forced_retry_bounds": combined(
            lr["forced"], lr["unknown_reason"] + lr["unattributed"] + loc_scope["unknown_purpose_calls"],
            er["forced"], er["unknown_reason"] + er["unattributed"] + eff_scope["unknown_purpose_calls"],
        ),
        "forced_drill_bounds": combined(
            ld["forced"], ld["unknown_reason"] + ld["unattributed"] + loc_scope["unknown_purpose_calls"],
            ed["forced"], ed["unknown_reason"] + ed["unattributed"] + eff_scope["unknown_purpose_calls"],
        ),
        **{key + "_bounds": combined(loc_scope[key + "_calls"], lu, eff_scope[key + "_calls"], eu)
           for key in ("forced_rework", "planned_check", "task_fix")},
    }


def reconcile_calls_row(loc_calls, loc_comp, loc_part, loc_fail, loc_unk, loc_flight, eff_calls, eff_comp):
    loc_inc = loc_part + loc_fail
    uncertain = loc_unk + loc_flight
    eff_inc = eff_calls - eff_comp
    missing = max(0, loc_calls - eff_calls, loc_comp - eff_comp, loc_inc - eff_inc)
    extra = eff_calls - loc_calls + missing
    return {
        "local_calls": loc_calls,
        "efficiency1_calls": eff_calls,
        "missing_calls": missing,
        "extra_calls": extra,
        "local_complete": loc_comp,
        "efficiency1_complete": eff_comp,
        "missing_complete": max(0, loc_comp - eff_comp),
        "extra_complete": max(0, eff_comp - loc_comp - uncertain),
        "local_incomplete": loc_inc,
        "efficiency1_incomplete": eff_inc,
        "missing_incomplete": max(0, loc_inc - eff_inc),
        "extra_incomplete": max(0, eff_inc - loc_inc - uncertain),
        "local_partial": loc_part,
        "local_failed": loc_fail,
        "local_unknown": loc_unk,
        "local_in_flight": loc_flight,
    }


def delivery_rates(row):
    uncertain = row["local_unknown"] + row["local_in_flight"]
    return {
        "complete_rate_local": bounds(row["local_complete"], uncertain, row["local_calls"]),
        "complete_rate_efficiency1": ratio(row["efficiency1_complete"], row["efficiency1_calls"]),
        "complete_rate_bounds": reconcile_bounds(
            row["local_complete"], uncertain, row["local_calls"],
            row["efficiency1_complete"], 0, row["efficiency1_calls"],
            row["extra_calls"], row["missing_calls"],
        ),
    }


def build_reconciliation(state, rows, local_sum, eff_rates, counter_differences):
    calls = {}
    for g in GROUPS:
        s, e = state[g], rows[g]
        calls[g] = reconcile_calls_row(
            s["calls"], s["complete"], s["partial"], s["failed"], s["unknown"],
            int(state["phase"] == g), e["calls"], e["complete"],
        )
    # Groups are disjoint. Sum the differences before computing ratios so
    # a missing log read cannot be cancelled by an extra raw command.
    calls["all"] = {key: sum(calls[g][key] for g in GROUPS) for key in calls["logs"]}
    for row in calls.values():
        row.update(delivery_rates(row))

    pending_open = int(state["phase"] in ("open", *GROUPS))
    expired = state.get("expired_steps", 0)
    expired_uncertain = state.get("expired_uncertain", 0)
    ack_pending = int(state["phase"] == "feedback")
    unconfirmed_acks = state["ack"]["failed"] + state["ack"]["lost"] + ack_pending
    local_recorded = sum(state["steps"].values())
    local_total_min = local_recorded + pending_open + expired
    local_total_max = local_total_min + expired_uncertain
    eff_total = sum(rows["steps"].values())
    outcome_diffs = {
        k: state["steps"][k] - rows["steps"][k]
        for k in STEPS if state["steps"][k] != rows["steps"][k]
    }
    # A failed acknowledgement and an absent outcome can describe the same step.
    absent = sum(max(0, diff) for diff in outcome_diffs.values())
    missing_steps = pending_open + expired + max(state["ack"]["failed"], absent)
    extra_steps = eff_total - local_total_min + missing_steps
    steps_rec = {
        "local_recorded": local_recorded,
        "local_pending_open": pending_open,
        "local_expired": None if expired_uncertain else expired,
        "local_expired_uncertain": expired_uncertain,
        "local_total": None if expired_uncertain else local_total_min,
        "efficiency1_total": eff_total,
        "missing_steps": missing_steps,
        "extra_steps": extra_steps,
        "ack_confirmed": state["ack"]["confirmed"],
        "ack_failed": state["ack"]["failed"],
        "ack_lost": state["ack"]["lost"],
        "ack_pending": ack_pending,
        "unconfirmed_acks": unconfirmed_acks,
        "outcome_diffs": outcome_diffs,
        "first_pass_bounds": reconcile_bounds(
            state["steps"]["first_pass"],
            state["steps"]["abandoned"] + state["steps"]["unknown"]
            + pending_open + expired + expired_uncertain,
            local_total_max,
            rows["steps"]["first_pass"],
            rows["steps"]["abandoned"] + rows["steps"]["unknown"],
            eff_total,
            extra_min=extra_steps,
            missing_min=missing_steps + expired_uncertain,
        ),
    }

    loc_attr, eff_attr = local_sum["attribution"], eff_rates["attribution"]
    all_rework = reconcile_scope_bounds(loc_attr["all"], eff_attr["all"], calls["all"])
    log_rework = reconcile_scope_bounds(loc_attr["logs"], eff_attr["logs"], calls["logs"])
    rework_rec = {
        "local_attribution_status": loc_attr["status"],
        "efficiency1_attribution_status": eff_attr["status"],
        **all_rework,
        "log_forced_rework_bounds": log_rework["forced_rework_bounds"],
    }

    # Equal totals can still hide different purpose or reason assignments.
    warnings = ["counter_difference"] if counter_differences else []
    if any(calls[g]["missing_calls"] for g in GROUPS):
        warnings.append("missing_calls")
    if any(calls[g]["extra_calls"] for g in GROUPS):
        warnings.append("extra_calls")
    if any(calls[g]["missing_incomplete"] or calls[g]["extra_incomplete"]
           or calls[g]["missing_complete"] or calls[g]["extra_complete"] for g in GROUPS):
        warnings.append("incomplete_outcome_mismatch")
    if calls["all"]["local_in_flight"]:
        warnings.append("in_flight_call")
    if calls["all"]["local_unknown"]:
        warnings.append("unknown_delivery")
    if missing_steps:
        warnings.append("missing_steps")
    if extra_steps:
        warnings.append("extra_steps")
    if outcome_diffs:
        warnings.append("step_outcome_mismatch")
    if unconfirmed_acks:
        warnings.append("unconfirmed_step_acks")
    if pending_open:
        warnings.append("open_unclosed_step")
    if expired:
        warnings.append("expired_steps")
    if expired_uncertain:
        warnings.append("uncertain_expired_step")
    if loc_attr["status"] != "complete" or eff_attr["status"] != "complete":
        warnings.append("unattributed_legacy_rework")
    if (loc_attr["all"]["unknown_purpose_calls"] or eff_attr["all"]["unknown_purpose_calls"]
            or loc_attr["all"]["unknown_rework_calls"] or eff_attr["all"]["unknown_rework_calls"]):
        warnings.append("unlabeled_calls")
    if (state["steps"]["abandoned"] or state["steps"]["unknown"]
            or rows["steps"]["abandoned"] or rows["steps"]["unknown"]):
        warnings.append("incomplete_or_unknown_steps")

    return {
        "calls": calls,
        "steps": steps_rec,
        "rework": rework_rec,
        "gaps_detected": bool(warnings),
        "warnings": warnings,
    }


def legacy_rework_excess(state, rework):
    # v1 knows a reason per group, but cannot assign it to a retry or a drill.
    # Both actions consume the same local allowance. Count each excess once.
    excess = {}
    for reason in REASON:
        observed = rework["retry_reason"][reason] + rework["drill_reason"][reason]
        logs = rework["log_retry_reason"][reason] + rework["log_drill_reason"][reason]
        local_logs = state["log_reason"][reason]
        local_other = state["reason"][reason] - local_logs
        if logs > local_logs:
            excess.setdefault("log_reason", {})[reason] = local_logs - logs
        if observed - logs > local_other:
            excess.setdefault("non_log_reason", {})[reason] = local_other - (observed - logs)
    return excess


def compare(state, report, day):
    window, storage = report
    rows, byte_rows = read_counts(window)
    rework = read_rework(window, rows)
    rates = measured(window, rows, byte_rows, rework)
    delta = {}
    for key, row in rows.items():
        diff = {k: state[key][k] - n for k, n in row.items() if k in state[key] and state[key][k] != n}
        if diff:
            delta[key] = diff
    if rework["present"] and not has_rework_tables(state):
        delta.update(legacy_rework_excess(state, rework))
    elif rework["present"]:
        if rates["attribution"]["status"] == "complete":
            for key in REWORK_TABLES:
                eff_row = rework[key]
                diff = {k: state[key][k] - n for k, n in eff_row.items() if state[key][k] != n}
                if diff:
                    delta[key] = diff
        else:
            # Partial tables cannot prove missing labels, so check only provable
            # excess in the two disjoint strata (logs and all-minus-logs) to avoid
            # masking a non-log overflow or counting one gap twice.
            for all_key, log_key in (("retry_reason", "log_retry_reason"),
                                     ("drill_reason", "log_drill_reason")):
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
    issues = []
    if delta:
        issues.append("counter_difference")
    if state["logs"]["calls"] != LIMIT or state["phase"] != "idle":
        issues.append("unfinished")
    if not state["last"] <= day < state["start"] + 30:
        issues.append("outside_window")
    if any(state[g]["unknown"] for g in GROUPS) or state["ack"]["lost"] or state["ack"]["failed"]:
        issues.append("unconfirmed")
    limits = []
    if any(rows[g]["complete"] < rows[g]["calls"] for g in GROUPS):
        limits.append("incomplete_measurements")
    for metric, code in (("forced_lower", "no_pair_input"), ("log_byte_coverage", "no_log_bytes"),
                         ("first_pass_rate", "no_evaluable_steps")):
        if rates[metric] is None:
            limits.append(code)
    local_sum = summary(state)
    reconciliation = build_reconciliation(state, rows, local_sum, rates, delta)
    if storage is not None:
        rates["storage"] = storage
        if storage["status"] == "degraded":
            issues.append("storage_drops")
            reconciliation["gaps_detected"] = True
            reconciliation["warnings"].append("storage_drops")
    return {
        **local_sum,
        "efficiency1": {**rates, **rows},
        "local_minus_efficiency1": delta,
        "issues": issues,
        "limits": limits,
        "reconciliation": reconciliation,
    }


def read_private(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
                info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o600,
                "unsafe_ledger")
        require(info.st_size <= 16384)
        return json.loads(source.read(16385), object_pairs_hook=unique)


def followups(state):
    return state["purpose"]["retry"] + state["purpose"]["drill"]


def load(root, sample):
    state = read_private(root / FILE)
    require(state.keys() == LEGACY_STATE_KEYS)
    validate(state, sample)
    recorded_steps = sum(state["steps"].values())
    try:
        details = read_private(root / DETAILS)
    except FileNotFoundError:
        details = {}
    else:
        require(details.keys() in (LEGACY_DETAILS_KEYS, DETAILS_KEYS))
        require(number(details["followups"]) <= followups(state))
        require(number(details["expired_steps"]) <= 1)
        require(type(details["tables"]) is dict and
                (not details["tables"] or details["tables"].keys() == REWORK_TABLES.keys()))
        if "window_close" in details:
            close = details["window_close"]
            require(close in WINDOW_CLOSE)
            close_steps = number(details["close_steps"])
            require((close == "expired") == (details["expired_steps"] == 1))
            require(close != "ack" or close_steps >= 1)
            require(close != "none" or close_steps == 0)
            require(close_steps <= recorded_steps)
    # A v1 writer or a crash between the two renames can leave stale detail.
    # Never attach it to later calls. The primary journal is authoritative.
    if followups(state) == 0:
        state.update({key: dict.fromkeys(fields, 0) for key, fields in REWORK_TABLES.items()})
    elif details.get("followups") == followups(state) and details["tables"]:
        state.update(details["tables"])
    committed_close = state["phase"] == "idle" and state["last"] >= state["start"] + 30
    if not committed_close:
        expired_steps, expired_uncertain = 0, 0
    elif recorded_steps == 0:
        # Late ack always records a step, so post-window idle with zero steps proves expire.
        expired_steps, expired_uncertain = 1, 0
    elif "window_close" in details:
        if details["window_close"] == "expired" and details["close_steps"] == recorded_steps:
            expired_steps, expired_uncertain = 1, 0
        elif details["window_close"] == "ack" and details["close_steps"] == recorded_steps:
            expired_steps, expired_uncertain = 0, 0
        else:
            expired_steps, expired_uncertain = 0, 1
    elif details.get("expired_steps") == 1:
        expired_steps, expired_uncertain = 1, 0
    else:
        expired_steps, expired_uncertain = 0, 1
    state["expired_steps"] = expired_steps
    state["expired_uncertain"] = expired_uncertain
    validate(state, sample)
    return state


def write_private(root, directory, name, data):
    with tempfile.NamedTemporaryFile(dir=root, prefix=".pilot-", delete=False) as tmp:
        try:
            tmp.write(json.dumps(data, sort_keys=True).encode("ascii"))
            tmp.flush()
            os.fsync(tmp.fileno())
            os.replace(tmp.name, root / name)
            os.fsync(directory)
        finally:
            Path(tmp.name).unlink(missing_ok=True)


def save(root, directory, state, action, previous):
    primary = {k: state[k] for k in LEGACY_STATE_KEYS}
    late_ack = action == "ack" and state["last"] >= state["start"] + 30
    if action == "expire":
        window_close = "expired"
        close_steps = sum(state["steps"].values())
    elif late_ack:
        window_close = "ack"
        close_steps = sum(state["steps"].values())
    else:
        window_close = "none"
        close_steps = 0
    details = {
        "followups": followups(state),
        "expired_steps": state["expired_steps"],
        "window_close": window_close,
        "close_steps": close_steps,
        "tables": {k: state[k] for k in REWORK_TABLES if k in state},
    }
    # Expiry is terminal. Prepare its marker while the v1 journal still shows
    # an open step, then commit by changing the authoritative phase to idle.
    if action == "expire":
        write_private(root, directory, DETAILS, details)
    write_private(root, directory, FILE, primary)
    if late_ack or (followups(state) > previous and has_rework_tables(state)):
        write_private(root, directory, DETAILS, details)


def execute(args, env, day):
    if len(args) >= 2 and args[0] in ("lab", "live") and args[1] == "trial":
        if __package__:
            from .trial_cli import execute_trial
        else:
            from trial_cli import execute_trial  # type: ignore[no-redef]
        return execute_trial(args[0], args[2:], env, day)
    require(len(args) in (2, 3) and args[0] in ("lab", "live"), "usage")
    sample, action = args[:2]
    arg = args[2] if len(args) == 3 else None
    root = Path(env.get("XDG_STATE_HOME", ""))
    require(root.is_absolute() and root.resolve(strict=True) == root and
            not any((p / ".git").exists() for p in (root, *root.parents)), "unsafe_root")
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(directory)
        require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700, "unsafe_root")
        try:
            fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise Busy from exc
        if action == "init":
            require(not os.listdir(directory), "root_not_empty")
            state = fresh(sample, day)
        else:
            state = load(root, sample)
        if action == "status" and arg is None:
            return summary(state)
        if action == "compare" and arg is None:
            return compare(state, efficiency(root, env, day), day)
        previous = followups(state)
        transition(state, action, arg, env, day)
        if action == "init":
            empty = compare(state, efficiency(root, env, day), day)
            require(not empty["local_minus_efficiency1"] and "storage_drops" not in empty["issues"]
                    and not os.listdir(directory),
                    "nonempty_baseline")
        validate(state, sample)
        save(root, directory, state, action, previous)
        return progress(state)
    finally:
        os.close(directory)


def main(args):
    if args in (["--help"], ["-h"]):
        print(__doc__)
        return 0
    try:
        result = execute(args, os.environ, int(time.time()) // 86400)
        print(json.dumps(result, sort_keys=True), flush=True)
        return 3 if result.get("issues") else 0
    except Busy:
        print("busy", file=sys.stderr)
        return 75
    except KeyboardInterrupt:
        print("interrupted: check status before any action", file=sys.stderr)
        return 130
    except Refusal as exc:
        print(exc, file=sys.stderr)
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError,
            AttributeError, RuntimeError, OverflowError):
        print("unavailable_or_invalid: check status before any action", file=sys.stderr)
    return 2


if __name__ == "__main__":
    # Isolated Python omits the script directory. Import only from the installed
    # bundle and let trial modules share this entry point's Busy and Refusal types.
    if not __package__:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
    sys.modules[f"{__package__}.pilot" if __package__ else "pilot"] = sys.modules[__name__]
    sys.exit(main(sys.argv[1:]))
