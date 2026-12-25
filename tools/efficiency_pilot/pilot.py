"""Локальный пилот Broxy. Команды исполняет владелец.

pilot.py live|lab init | open | expire | status | compare
pilot.py live|lab before pairs|logs|raw|local
pilot.py live|lab after complete|partial|failed|unknown
pilot.py live|lab step first_pass|recovered|unresolved|abandoned|unknown
pilot.py live|lab ack confirmed|failed|lost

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
LIMIT = 100
GROUPS = ("pairs", "logs", "raw", "local")
OUTCOMES = ("complete", "partial", "failed", "unknown")
STEPS = ("first_pass", "recovered", "unresolved", "abandoned", "unknown")
ACKS = ("confirmed", "failed", "lost")
FORCED = ("missing_detail", "capture_gap", "reference_unavailable")
PURPOSE = ("initial", "verify", "drill", "retry", "unknown")
NON_DRILL_PURPOSE = ("initial", "verify", "retry")
UNKNOWN_DRILL_REASON = ("other", "unknown")
OTHER_DRILL_REASON = ("planned", "filter_failure", "child_failure", "wrong_request", "changed_input")
REASON = ("planned", *FORCED, "filter_failure", "child_failure", "wrong_request",
          "changed_input", "other", "unknown")
SWITCH = ("unchanged", "to_raw", "to_summary", "to_triage", "other", "unknown")
LABELS = {"purpose": PURPOSE, "reason": REASON, "mode_switch": SWITCH,
          "log_purpose": PURPOSE, "log_drill": ("forced", "unknown", "other")}
LOG_ONLY = {"log_reason": REASON, "log_mode_switch": SWITCH}
TABLES = {**dict.fromkeys(GROUPS, ("calls", *OUTCOMES)), **LABELS, **LOG_ONLY,
          "steps": STEPS, "ack": ACKS}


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


def fresh(sample, day):
    tables = {key: dict.fromkeys(fields, 0) for key, fields in TABLES.items()}
    return dict(tables, version=1, sample=sample, start=day, last=day, phase="idle")


def validate(state, sample):
    require(state.keys() == fresh(sample, 0).keys() and number(state["version"]) == 1)
    require(state["sample"] == sample, "wrong_sample")
    require(number(state["start"]) <= number(state["last"]))
    phase = state["phase"]
    require(phase in ("idle", "open", "feedback", *GROUPS))
    for key, fields in TABLES.items():
        require(state[key].keys() == set(fields))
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
    require(sum(state["steps"].values()) == sum(state["ack"].values()) + (phase == "feedback"))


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
    return len(nonzero), sum(calls for calls, _ in nonzero)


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
    nonlog_groups = [(rows[g]["calls"], rows[g]["output_bytes"]) for g in GROUPS if g != "logs"]
    nonlog_complete = sum(rows[g]["complete"] for g in GROUPS if g != "logs")
    nonlog_bounds = [positive_bounds(nonlog_groups), positive_bounds(nonlog_purposes)]
    nonlog_low = max(low for low, _ in nonlog_bounds)
    nonlog_high = min(nonlog_complete, *(high for _, high in nonlog_bounds))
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


def reserve(state, group, env):
    purpose, reason, switch = (env.get("BROXY_EFFICIENCY_" + name)
                               for name in ("PURPOSE", "REASON", "SWITCH"))
    require(purpose in PURPOSE and reason in REASON and switch in SWITCH, "invalid_labels")
    state[group]["calls"] += 1
    state["purpose"][purpose] += 1
    state["reason"][reason] += 1
    state["mode_switch"][switch] += 1
    if group == "logs":
        state["log_purpose"][purpose] += 1
        state["log_reason"][reason] += 1
        state["log_mode_switch"][switch] += 1
        state["log_drill"][drill(purpose, reason)] += 1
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
        state["phase"] = "idle"
    elif action == "ack" and phase == "feedback" and arg in ACKS:
        state["ack"][arg] += 1
        state["phase"] = "idle"
    else:
        raise Refusal("invalid_transition")
    state["last"] = max(state["last"], day)


def ratio(n, d):
    return n / d if d else None


def progress(state):
    calls = state["logs"]["calls"]
    return {"sample": state["sample"], "phase": state["phase"], "attempts": calls,
            "remaining": LIMIT - calls}


def summary(state):
    steps = state["steps"]
    solved = steps["first_pass"] + steps["recovered"]
    known = solved + steps["unresolved"]
    logs = state["logs"]["calls"]
    return {**progress(state), "counts": {k: state[k] for k in TABLES},
            "solved_steps": solved, "known_steps": known,
            "first_pass_rate": ratio(steps["first_pass"], known),
            "log_call_coverage": ratio(logs - state["log_drill"]["unknown"], logs),
            "planned_share": ratio(state["log_purpose"]["verify"], logs)}


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


def efficiency(root, env, day):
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
    require(report.keys() == {"build", "utc_day", "last_7_days", "last_30_days"}, "wrong_schema")
    require(report["build"] == BUILD and number(report["utc_day"]) == day, "wrong_build_or_day")
    return report["last_30_days"]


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
        require(sum(calls_row.values()) == sum(rows[g]["calls"] for g in groups), "inconsistent_report")
        require(sum(bytes_row.values()) == sum(rows[g]["output_bytes"] for g in groups), "inconsistent_report")
        rows[key], byte_rows[key] = calls_row, bytes_row
    validate_volumes(rows, byte_rows)
    steps = counts["steps"]
    require(type(steps) is dict and steps.keys() <= set(STEPS), "wrong_schema")
    rows["steps"] = {k: number(steps.get(k, 0)) for k in STEPS}
    return rows, byte_rows


def measured(window, rows, byte_rows):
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
    for key, expected in rates.items():
        actual = window["metrics"][key]
        require(actual is None if expected is None else
                type(actual) in (int, float) and math.isclose(actual, expected, rel_tol=1e-12),
                "inconsistent_report")
    return {**rates, "I": inputs, "D": forced, "U": unknown,
            "planned_share": ratio(rows["log_purpose"]["verify"], calls)}


def compare(state, window, day):
    rows, byte_rows = read_counts(window)
    rates = measured(window, rows, byte_rows)
    delta = {}
    for key, row in rows.items():
        diff = {k: state[key][k] - n for k, n in row.items() if k in state[key] and state[key][k] != n}
        if diff:
            delta[key] = diff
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
    return {**summary(state), "efficiency1": {**rates, **rows},
            "local_minus_efficiency1": delta, "issues": issues, "limits": limits}


def load(root, sample):
    fd = os.open(root / FILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
                info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o600,
                "unsafe_ledger")
        require(info.st_size <= 16384)
        state = json.loads(source.read(16385), object_pairs_hook=unique)
    validate(state, sample)
    return state


def save(root, directory, state):
    with tempfile.NamedTemporaryFile(dir=root, prefix=".pilot-", delete=False) as tmp:
        try:
            tmp.write(json.dumps(state, sort_keys=True).encode("ascii"))
            tmp.flush()
            os.fsync(tmp.fileno())
            os.replace(tmp.name, root / FILE)
            os.fsync(directory)
        finally:
            Path(tmp.name).unlink(missing_ok=True)


def execute(args, env, day):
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
        transition(state, action, arg, env, day)
        if action == "init":
            empty = compare(state, efficiency(root, env, day), day)
            require(not empty["local_minus_efficiency1"] and not os.listdir(directory),
                    "nonempty_baseline")
        validate(state, sample)
        save(root, directory, state)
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
    sys.exit(main(sys.argv[1:]))
