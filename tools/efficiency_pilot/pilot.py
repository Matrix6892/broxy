"""Локальный пилот Broxy. Команды исполняет владелец.

pilot.py live|lab init | open | status | compare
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


def validate_labels(rows):
    purpose, groups = rows["log_purpose"], rows["log_drill"]
    require(all(purpose[k] <= rows["purpose"][k] for k in PURPOSE))
    require(groups["unknown"] >= purpose["unknown"])
    require(groups["forced"] + groups["unknown"] <= purpose["drill"] + purpose["unknown"])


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
    rows = {}
    for group in GROUPS:
        row = metrics[group]
        rows[group] = {k: number(row[k]) for k in ("calls", "complete", "input_bytes", "output_bytes")}
        require(row["complete"] <= row["calls"])
        require(row["complete"] or row["input_bytes"] == row["output_bytes"] == 0)
    require(rows["logs"]["input_bytes"] == 0)
    for key, fields in LABELS.items():
        values = counts[key]
        require(values.keys() <= set(fields))
        rows[key] = {k: number(values[k]["calls"]) if k in values else 0 for k in fields}
        groups = ("logs",) if key.startswith("log_") else GROUPS
        require(sum(rows[key].values()) == sum(rows[g]["calls"] for g in groups))
        volume = sum(number(v["output_bytes"]) for v in values.values())
        require(all(v["calls"] or not v["output_bytes"] for v in values.values()))
        require(volume == sum(rows[g]["output_bytes"] for g in groups))
    validate_labels(rows)
    require(counts["steps"].keys() <= set(STEPS))
    rows["steps"] = {k: number(counts["steps"].get(k, 0)) for k in STEPS}
    return rows


def measured(window, rows):
    logs = rows["logs"]
    calls, output = logs["calls"], logs["output_bytes"]
    inputs = rows["pairs"]["input_bytes"]
    volumes = window["counts"]["log_drill"]
    forced = volumes.get("forced", {}).get("output_bytes", 0)
    unknown = volumes.get("unknown", {}).get("output_bytes", 0)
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
    rows = read_counts(window)
    rates = measured(window, rows)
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
