#!/usr/bin/env bash
# Zero-Trace Broxy healthcheck probe for user systemd timer or manual checks.
# Emits exactly one compact structured JSON line and NEVER logs request text,
# tokens, secrets, or config contents.
set -euo pipefail
umask 077

quiet_ok=0
if (( $# == 1 )) && [[ $1 == --quiet-ok ]]; then
    quiet_ok=1
elif (( $# > 0 )); then
    ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    printf '{"reasons":["unexpected_args"],"status":"failed","ts":"%s"}\n' "$ts"
    exit 2
fi

exec python3 -IOB - "$quiet_ok" <<'PY'
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

UNITS = (
    ("broxy-gate2d.service", "gate2d"),
    ("broxy-proxy.service", "proxy"),
)
REQUIRED_PROPS = ("ActiveState", "SubState", "NRestarts", "MemoryCurrent", "MemoryMax")
UINT64_MAX = (1 << 64) - 1
ACTIVE_STATE_ALLOW = frozenset(
    (
        "active",
        "reloading",
        "inactive",
        "failed",
        "activating",
        "deactivating",
        "maintenance",
    )
)
SUB_STATE_ALLOW = frozenset(
    (
        "running",
        "dead",
        "exited",
        "start",
        "stop",
        "failed",
        "auto-restart",
        "waiting",
        "listening",
        "start-pre",
        "start-post",
        "stop-sigterm",
        "stop-sigkill",
        "stop-post",
    )
)
INT_RE = re.compile(r"^[0-9]+$")
POS_INT_RE = re.compile(r"^[1-9][0-9]*$")
GATE2_ALLOW = frozenset(
    ("ready", "disabled", "unreachable", "unsafe_permissions", "protocol_mismatch")
)
EGRESS_ALLOW = frozenset(("allowed", "refused"))
HEALTHY_JSON_STATUSES = frozenset(("ok", "healthy", "ready", "pass", "passed", "allowed"))
GATE2_KEYS = frozenset(("gate2_socket", "gate2"))
EGRESS_KEYS = frozenset(("egress_route", "egress"))
STATUS_FIELD_KEYS = frozenset(("status", "state", "code", "verdict", "substatus"))
BOOL_HEALTH_KEYS = frozenset(("ok", "healthy", "passed", "ready"))
NEG_HEALTH_KEYS = frozenset(("degraded", "failed", "unhealthy"))
ERROR_FIELD_KEYS = frozenset(("error", "errors"))
CHECK_CONTAINER_KEYS = frozenset(("checks", "subchecks", "results", "result", "components"))
CHECK_NAME_KEYS = frozenset(("name", "id", "check", "key"))
CHECK_STR_META_KEYS = frozenset(
    (
        "name",
        "id",
        "check",
        "key",
        "protocol",
        "socket",
        "mode",
        "upstream",
        "path",
        "version",
        "ts",
        "timestamp",
    )
)
CHECK_NUM_META_KEYS = frozenset(("duration_ms", "latency_ms"))
MAX_JSON_DEPTH = 32

CHECK_LINE_RE = re.compile(
    r"^Check\s+([A-Za-z0-9_.-]+)(?:\s*\([^)\n]*\))?\s*:\s*(.*)$"
)
EXACT_TOKEN_RE = re.compile(r"^[A-Za-z0-9_]+$")
KV_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.-]+=\S+$")
SUMMARY_META_KV_RE = re.compile(r"^[A-Za-z0-9_.-]+=[A-Za-z0-9_./:-]+$")
UNHEALTHY_MARKER_RE = re.compile(
    r"(?<![A-Za-z0-9])("
    r"DEGRADED|UNREACHABLE|DENIED|BLOCKED|FAILED|FAIL|ERROR|DISABLED|"
    r"REFUSED|UNSAFE_PERMISSIONS|PROTOCOL_MISMATCH|UNHEALTHY|"
    r"DOWN|CRITICAL|BROKEN|FALSE|OFFLINE|NOT_READY|NOT_OK"
    r")(?![A-Za-z0-9])",
    re.IGNORECASE,
)
GATE2_VERIFIER_LINE_RE = re.compile(r"^Gate 2 local verifier\s*:\s*(.*)$")
RU_CONTOUR_LINE_RE = re.compile(r"^RU-152FZ contour\s*:\s*(.*)$")
SUMMARY_VERDICT_LINE_RE = re.compile(
    r"^(?:(?:overall|health|doctor|final|global)\s+)?"
    r"(?:status|verdict|result|overall|health|summary|state)\s*:\s*(.*)$",
    re.IGNORECASE,
)
DOCTOR_BENIGN_FALSE_PREFIXES = (
    "PATH executable=",
    "CLI ",
    "Daemon IPC ",
    "Baseline ",
    "CA ",
    "Max locked memory",
    "Policy root-locked=",
    "RU-152FZ contour:",
)
BENIGN_FALSE_KV_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])(?:"
    r"system_trust|root-locked|clinical|wire_micro_tokens|"
    r"writable_by_caller|CONNECT_enabled|mitm|tool_guard|sessions|"
    r"cmd_ingest|vault_check|log_view|mlock|~/\.local/bin/broxy"
    r")=false(?![A-Za-z0-9_.-])"
)


def now_utc():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def map_allowlist(value, allow):
    norm = value.strip()
    return (norm, True) if norm in allow else ("unknown", False)


def resolve_broxy_bin():
    explicit = os.environ.get("BROXY_BIN")
    if explicit is not None:
        return explicit.strip()
    found = shutil.which("broxy")
    if found:
        return found
    fallback = Path.home() / ".local/bin/broxy"
    if fallback.is_file() and os.access(fallback, os.X_OK):
        return str(fallback)
    return "broxy"


def resolve_config_args():
    explicit = os.environ.get("BROXY_CONFIG")
    if explicit is not None:
        trimmed = explicit.strip()
        return ["--config", trimmed] if trimmed else []
    cfg_home = Path(os.environ.get("XDG_CONFIG_HOME") or (Path.home() / ".config"))
    default_cfg = cfg_home / "broxy/broxy.toml"
    if default_cfg.exists():
        return ["--config", str(default_cfg)]
    return []


def parse_json_strict_dict(raw_text):
    dup_found = False

    def no_dups(pairs):
        nonlocal dup_found
        out = {}
        seen_lower = set()
        for k, v in pairs:
            k_low = k.strip().lower()
            if k in out or k_low in seen_lower:
                dup_found = True
            seen_lower.add(k_low)
            out[k] = v
        return out

    try:
        obj = json.loads(raw_text, object_pairs_hook=no_dups)
    except (json.JSONDecodeError, RecursionError):
        return None, False
    if not isinstance(obj, dict):
        return None, False
    return obj, dup_found


def collect_check_values(val, bucket, state):
    if isinstance(val, str):
        norm = val.strip().lower()
        if norm:
            bucket.append(norm)
        else:
            state["contradiction"] = True
            bucket.append("__invalid__")
        return
    if isinstance(val, dict):
        found_status = False
        for sk, sv in val.items():
            sk_low = sk.strip().lower()
            if sk_low in STATUS_FIELD_KEYS:
                found_status = True
                if isinstance(sv, str) and sv.strip():
                    bucket.append(sv.strip().lower())
                else:
                    state["contradiction"] = True
                    bucket.append("__invalid__")
        if not found_status:
            has_nested_named = any(
                k.strip().lower() in (GATE2_KEYS | EGRESS_KEYS | CHECK_CONTAINER_KEYS)
                for k in val
            )
            if not has_nested_named:
                state["contradiction"] = True
                bucket.append("__invalid__")
        return
    state["contradiction"] = True
    bucket.append("__invalid__")


def is_healthy_container_scalar(val):
    if val is True:
        return True
    if isinstance(val, str):
        return val.strip().lower() in HEALTHY_JSON_STATUSES
    return False


def is_allowed_check_metadata(k_low, val):
    if k_low in CHECK_STR_META_KEYS:
        return isinstance(val, str) and bool(val.strip())
    if k_low in CHECK_NUM_META_KEYS:
        return isinstance(val, (int, float)) and not isinstance(val, bool) and val >= 0
    if k_low == "upstreams":
        return isinstance(val, list) and all(isinstance(u, str) and bool(u.strip()) for u in val)
    return False


def inspect_doctor_json(root):
    state = {
        "contradiction": False,
        "egress_vals": [],
        "gate2_vals": [],
        "unhealthy": False,
    }

    def walk(node, depth, in_check_container=False):
        if depth > MAX_JSON_DEPTH:
            state["contradiction"] = True
            state["unhealthy"] = True
            return
        if isinstance(node, list):
            for item in node:
                if isinstance(item, (dict, list)):
                    if in_check_container and not item:
                        state["unhealthy"] = True
                    else:
                        walk(item, depth + 1, in_check_container=in_check_container)
                elif in_check_container:
                    if not is_healthy_container_scalar(item):
                        state["unhealthy"] = True
            return
        if not isinstance(node, dict):
            if in_check_container and not is_healthy_container_scalar(node):
                state["unhealthy"] = True
            return

        check_name = None
        for nk, nv in node.items():
            if nk.strip().lower() in CHECK_NAME_KEYS and isinstance(nv, str):
                check_name = nv.strip().lower()
                break
        if check_name in GATE2_KEYS:
            collect_check_values(node, state["gate2_vals"], state)
        elif check_name in EGRESS_KEYS:
            collect_check_values(node, state["egress_vals"], state)

        is_structured_check = in_check_container and any(
            k.strip().lower() in (STATUS_FIELD_KEYS | BOOL_HEALTH_KEYS | {"result"})
            for k in node
        )

        for k, v in node.items():
            k_low = k.strip().lower()

            if k_low in GATE2_KEYS:
                collect_check_values(v, state["gate2_vals"], state)
            elif k_low in EGRESS_KEYS:
                collect_check_values(v, state["egress_vals"], state)

            if k_low in BOOL_HEALTH_KEYS:
                if v is not True:
                    state["unhealthy"] = True
            elif k_low in NEG_HEALTH_KEYS:
                if v not in (False, None, 0, ""):
                    state["unhealthy"] = True
            elif k_low in ERROR_FIELD_KEYS:
                if v not in (None, False, "", [], {}):
                    state["unhealthy"] = True
            elif k_low in STATUS_FIELD_KEYS:
                if not isinstance(v, str) or v.strip().lower() not in HEALTHY_JSON_STATUSES:
                    state["unhealthy"] = True
            elif k_low in CHECK_CONTAINER_KEYS:
                if isinstance(v, (dict, list)):
                    walk(v, depth + 1, in_check_container=True)
                elif k_low == "result":
                    if not is_healthy_container_scalar(v):
                        state["unhealthy"] = True
                else:
                    state["unhealthy"] = True
                continue
            elif in_check_container:
                if is_structured_check and is_allowed_check_metadata(k_low, v):
                    continue
                if isinstance(v, (dict, list)):
                    if not v:
                        state["unhealthy"] = True
                    else:
                        walk(v, depth + 1, in_check_container=True)
                elif not is_healthy_container_scalar(v):
                    state["unhealthy"] = True
                continue

            if isinstance(v, (dict, list)):
                child_container = in_check_container or (k_low in CHECK_CONTAINER_KEYS)
                walk(v, depth + 1, in_check_container=child_container)

    walk(root, 0, in_check_container=False)
    return state


def collapse_status_values(vals, allow):
    unique = set(vals)
    if len(unique) != 1:
        return "unknown", True
    only = next(iter(unique))
    if only in allow:
        return only, False
    return "unknown", True


def check_kv_token(tok):
    sk, _, sv = tok.partition("=")
    sk_low = sk.strip().lower()
    sv_low = sv.strip().lower()
    if sk_low in STATUS_FIELD_KEYS or sk_low == "result":
        if sv_low not in HEALTHY_JSON_STATUSES:
            return True
    elif sk_low in BOOL_HEALTH_KEYS:
        if sv_low != "true":
            return True
    elif sk_low in NEG_HEALTH_KEYS:
        if sv_low not in ("false", "0", "none", ""):
            return True
    elif sk_low in ERROR_FIELD_KEYS and sv_low not in ("", "none", "null", "false"):
        return True
    return False


def parse_doctor_text(stdout):
    gate2_vals = []
    egress_vals = []
    unhealthy = False

    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        cm = CHECK_LINE_RE.match(line)
        if cm:
            name = cm.group(1).strip().lower()
            rest = cm.group(2).strip()
            if not rest or UNHEALTHY_MARKER_RE.search(line):
                unhealthy = True
            segments = [seg.strip() for seg in rest.split("|")]
            verdict_part = segments[0] if segments else ""
            extra_segments = segments[1:]

            parts = verdict_part.split()
            first_tok = parts[0] if parts else ""
            tail_tokens = parts[1:]

            if name == "gate2_socket":
                if EXACT_TOKEN_RE.fullmatch(first_tok):
                    if tail_tokens and not all(KV_TOKEN_RE.fullmatch(t) for t in tail_tokens):
                        unhealthy = True
                        gate2_vals.append("__invalid__")
                    else:
                        gate2_vals.append(first_tok.lower())
                else:
                    unhealthy = True
                    gate2_vals.append("__invalid__")
            elif name == "egress_route":
                if EXACT_TOKEN_RE.fullmatch(first_tok):
                    if tail_tokens and not all(KV_TOKEN_RE.fullmatch(t) for t in tail_tokens):
                        unhealthy = True
                        egress_vals.append("__invalid__")
                    else:
                        egress_vals.append(first_tok.lower())
                else:
                    unhealthy = True
                    egress_vals.append("__invalid__")

            for tok in tail_tokens:
                if "=" in tok and check_kv_token(tok):
                    unhealthy = True
            for seg in extra_segments:
                for tok in re.findall(r"[^\s,;]+", seg):
                    if "=" in tok and check_kv_token(tok):
                        unhealthy = True
            continue

        if line.startswith("Check "):
            unhealthy = True
            continue

        gvm = GATE2_VERIFIER_LINE_RE.match(line)
        if gvm:
            grest = gvm.group(1).strip()
            ghead = re.split(r"[\s|(]", grest, maxsplit=1)[0]
            if ghead.lower() != "ready" or UNHEALTHY_MARKER_RE.search(line):
                unhealthy = True
            else:
                for tok in re.findall(r"[^\s|,;()]+", grest):
                    if "=" in tok and check_kv_token(tok):
                        unhealthy = True
            continue

        rcm = RU_CONTOUR_LINE_RE.match(line)
        if rcm:
            rrest = rcm.group(1).strip()
            rhead = re.split(r"[\s|(]", rrest, maxsplit=1)[0]
            sanitized_line = BENIGN_FALSE_KV_RE.sub("", line)
            if rhead.lower() != "active" or UNHEALTHY_MARKER_RE.search(sanitized_line):
                unhealthy = True
            else:
                for tok in re.findall(r"[^\s|,;()]+", BENIGN_FALSE_KV_RE.sub("", rrest)):
                    if "=" in tok and check_kv_token(tok):
                        unhealthy = True
            continue

        svm = SUMMARY_VERDICT_LINE_RE.match(line)
        if svm:
            srest = svm.group(1).strip()
            if not srest or UNHEALTHY_MARKER_RE.search(line):
                unhealthy = True
                continue
            head_match = re.match(r"^([A-Za-z0-9_]+)(?=$|\s|[|,;])(.*)$", srest)
            if not head_match or head_match.group(1).lower() not in HEALTHY_JSON_STATUSES:
                unhealthy = True
                continue
            meta_tail = head_match.group(2).strip()
            for tok in re.findall(r"[|,;]|[^\s|,;]+", meta_tail):
                if tok in ("|", ",", ";"):
                    continue
                if not SUMMARY_META_KV_RE.fullmatch(tok) or check_kv_token(tok):
                    unhealthy = True
                    break
            continue

        if line.startswith("WARNING [152-"):
            unhealthy = True
            continue

        scan_line = (
            BENIGN_FALSE_KV_RE.sub("", line)
            if line.startswith(DOCTOR_BENIGN_FALSE_PREFIXES)
            else line
        )
        if UNHEALTHY_MARKER_RE.search(scan_line):
            unhealthy = True

    gate2 = "unknown"
    if len(gate2_vals) == 1 and gate2_vals[0] in GATE2_ALLOW:
        gate2 = gate2_vals[0]
    else:
        unhealthy = True

    egress = "unknown"
    if len(egress_vals) == 1 and egress_vals[0] in EGRESS_ALLOW:
        egress = egress_vals[0]
    else:
        unhealthy = True

    if gate2 != "ready" or egress != "allowed":
        unhealthy = True

    return gate2, egress, unhealthy


def run_doctor(reasons):
    broxy_bin = resolve_broxy_bin()
    cfg_args = resolve_config_args()
    info = {
        "egress": "unknown",
        "gate2": "unknown",
        "mode": "json",
        "ok": False,
        "rc": None,
    }
    if not broxy_bin:
        info["rc"] = 127
        reasons.append("doctor_exec_missing")
        return info

    cmd_json = [broxy_bin, "doctor", "--json", *cfg_args]
    try:
        res = subprocess.run(
            cmd_json,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            timeout=20,
            check=False,
        )
    except FileNotFoundError:
        info["rc"] = 127
        reasons.append("doctor_exec_missing")
        return info
    except PermissionError:
        info["rc"] = 126
        reasons.append("doctor_exec_denied")
        return info
    except subprocess.TimeoutExpired:
        info["rc"] = 124
        reasons.append("doctor_timeout")
        return info
    except OSError:
        info["rc"] = 1
        reasons.append("doctor_exec_error")
        return info

    # Compatibility fallback for Broxy 0.2.7 binaries where `doctor --json` is not yet implemented.
    if res.returncode == 2 and "unknown option or command" in res.stderr.lower():
        info["mode"] = "text"
        cmd_text = [broxy_bin, "doctor", *cfg_args]
        try:
            res2 = subprocess.run(
                cmd_text,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                errors="replace",
                timeout=20,
                check=False,
            )
        except subprocess.TimeoutExpired:
            info["rc"] = 124
            reasons.append("doctor_timeout")
            return info
        except OSError:
            info["rc"] = 1
            reasons.append("doctor_exec_error")
            return info
        info["rc"] = res2.returncode
        gate2, egress, text_unhealthy = parse_doctor_text(res2.stdout)
        info["gate2"] = gate2
        info["egress"] = egress
        if res2.returncode != 0:
            reasons.append("doctor_failed")
        elif text_unhealthy:
            reasons.append("doctor_unhealthy")
        else:
            info["ok"] = True
        return info

    info["rc"] = res.returncode
    parsed = None
    dup_keys = False
    if res.stdout.strip():
        parsed, dup_keys = parse_json_strict_dict(res.stdout)

    json_state = None
    g2_bad = True
    eg_bad = True
    if parsed is not None:
        json_state = inspect_doctor_json(parsed)
        if not dup_keys:
            info["gate2"], g2_bad = collapse_status_values(json_state["gate2_vals"], GATE2_ALLOW)
            info["egress"], eg_bad = collapse_status_values(json_state["egress_vals"], EGRESS_ALLOW)

    if res.returncode != 0:
        reasons.append("doctor_failed")
        return info

    if parsed is None:
        reasons.append("doctor_invalid_json")
        return info

    unhealthy = (
        dup_keys
        or json_state["contradiction"]
        or json_state["unhealthy"]
        or g2_bad
        or eg_bad
        or info["gate2"] != "ready"
        or info["egress"] != "allowed"
    )

    if unhealthy:
        reasons.append("doctor_unhealthy")
        return info

    info["ok"] = True
    return info


def parse_systemd_blocks(text):
    blocks = []
    current = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            if current:
                blocks.append(current)
                current = {}
            continue
        key, sep, val = line.partition("=")
        if not sep:
            return None
        current[key.strip()] = val.strip()
    if current:
        blocks.append(current)
    return blocks


def inspect_units(max_mem_pct, reasons):
    systemctl_bin = os.environ.get("SYSTEMCTL_BIN", "systemctl").strip() or "systemctl"
    cmd = [
        systemctl_bin,
        "--user",
        "show",
        "broxy-gate2d.service",
        "broxy-proxy.service",
        "-p",
        "ActiveState",
        "-p",
        "SubState",
        "-p",
        "NRestarts",
        "-p",
        "MemoryCurrent",
        "-p",
        "MemoryMax",
    ]
    unit_reports = {}
    try:
        res = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            timeout=15,
            check=False,
        )
    except FileNotFoundError:
        reasons.append("systemctl_exec_missing")
        return unit_reports, False
    except subprocess.TimeoutExpired:
        reasons.append("systemctl_timeout")
        return unit_reports, False
    except OSError:
        reasons.append("systemctl_exec_error")
        return unit_reports, False

    if res.returncode != 0:
        reasons.append("systemctl_failed")
        return unit_reports, False

    blocks = parse_systemd_blocks(res.stdout)
    if blocks is None or len(blocks) != len(UNITS):
        reasons.append("systemctl_parse_error")
        return unit_reports, False

    all_ok = True
    for (unit_name, short_name), props in zip(UNITS, blocks, strict=True):
        if any(key not in props for key in REQUIRED_PROPS):
            reasons.append(f"{short_name}_props_missing")
            all_ok = False
            continue

        active_state, active_known = map_allowlist(props["ActiveState"], ACTIVE_STATE_ALLOW)
        sub_state, sub_known = map_allowlist(props["SubState"], SUB_STATE_ALLOW)
        is_active = active_state == "active"
        if not active_known:
            reasons.append(f"{short_name}_state_unknown")
            all_ok = False
        if not sub_known:
            reasons.append(f"{short_name}_substate_unknown")
            all_ok = False
        if not is_active:
            reasons.append(f"{short_name}_inactive")
            all_ok = False

        raw_restarts = props["NRestarts"]
        restarts = None
        if raw_restarts == "[not set]":
            restarts = None
        elif INT_RE.fullmatch(raw_restarts):
            restarts = int(raw_restarts)
        else:
            reasons.append(f"{short_name}_restarts_invalid")
            all_ok = False

        raw_cur = props["MemoryCurrent"]
        mem_cur = None
        mem_cur_valid = True
        if raw_cur == "[not set]":
            mem_cur = None
        elif INT_RE.fullmatch(raw_cur):
            parsed_cur = int(raw_cur)
            mem_cur = None if parsed_cur >= UINT64_MAX else parsed_cur
        else:
            mem_cur_valid = False

        raw_max = props["MemoryMax"]
        mem_max = None
        mem_max_valid = True
        if raw_max in ("infinity", "[not set]"):
            mem_max = None
        elif INT_RE.fullmatch(raw_max):
            parsed_max = int(raw_max)
            if parsed_max >= UINT64_MAX:
                mem_max = None
            elif parsed_max == 0:
                mem_max_valid = False
            else:
                mem_max = parsed_max
        else:
            mem_max_valid = False

        memory_pct = None
        memory_ok = True
        if not mem_cur_valid or not mem_max_valid:
            memory_ok = False
            reasons.append(f"{short_name}_mem_invalid")
            all_ok = False
        elif mem_max is not None:
            if mem_cur is None:
                memory_ok = False
                if is_active:
                    reasons.append(f"{short_name}_mem_unreadable")
                all_ok = False
            else:
                memory_pct = round((mem_cur * 100.0) / mem_max, 2)
                if not (mem_cur * 100 < mem_max * max_mem_pct):
                    memory_ok = False
                    reasons.append(f"{short_name}_mem_high")
                    all_ok = False

        unit_reports[unit_name] = {
            "active": is_active,
            "memory_current": mem_cur,
            "memory_max": mem_max,
            "memory_ok": memory_ok,
            "memory_pct": memory_pct,
            "restarts": restarts,
            "state": active_state,
            "substate": sub_state,
        }

    return unit_reports, all_ok


def main():
    quiet_ok = len(sys.argv) > 1 and sys.argv[1] == "1"
    raw_threshold = os.environ.get("BROXY_MAX_MEM_PCT", "85").strip()
    if not POS_INT_RE.fullmatch(raw_threshold):
        payload = {"reasons": ["invalid_threshold"], "status": "failed", "ts": now_utc()}
        print(json.dumps(payload, separators=(",", ":"), sort_keys=True))
        return 2
    max_mem_pct = int(raw_threshold)
    if max_mem_pct > 100:
        payload = {"reasons": ["invalid_threshold"], "status": "failed", "ts": now_utc()}
        print(json.dumps(payload, separators=(",", ":"), sort_keys=True))
        return 2

    reasons = []
    doctor_info = run_doctor(reasons)
    units_info, units_ok = inspect_units(max_mem_pct, reasons)
    healthy = bool(doctor_info["ok"] and units_ok and not reasons)
    if healthy:
        status = "ok"
    elif len(units_info) == len(UNITS) and all(
        u.get("active") and u.get("state") != "unknown" and u.get("substate") != "unknown"
        for u in units_info.values()
    ):
        status = "degraded"
    else:
        status = "failed"

    if healthy and quiet_ok:
        return 0

    payload = {
        "doctor": doctor_info,
        "max_mem_pct": max_mem_pct,
        "reasons": sorted(set(reasons)),
        "status": status,
        "ts": now_utc(),
        "units": units_info,
    }
    print(json.dumps(payload, separators=(",", ":"), sort_keys=True))
    return 0 if healthy else 1


try:
    rc = main()
except Exception:
    print(
        json.dumps(
            {"reasons": ["internal_error"], "status": "failed", "ts": now_utc()},
            separators=(",", ":"),
            sort_keys=True,
        )
    )
    rc = 1

sys.exit(rc)
PY
