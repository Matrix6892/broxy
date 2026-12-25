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
HEALTHY_JSON_STATUSES = frozenset(("ok", "healthy", "ready", "pass"))
GATE2_LINE_RE = re.compile(r"(?m)^Check gate2_socket:\s+([A-Z0-9_-]+)\b")
EGRESS_LINE_RE = re.compile(r"(?m)^Check egress_route\b[^:\n]*:\s+([A-Z0-9_-]+)\b")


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


def extract_allowlisted(obj, keys, allow):
    for key in keys:
        val = obj.get(key)
        if isinstance(val, str):
            norm = val.strip().lower()
            if norm in allow:
                return norm
        elif isinstance(val, dict):
            for sub in ("status", "state", "code"):
                sval = val.get(sub)
                if isinstance(sval, str):
                    norm = sval.strip().lower()
                    if norm in allow:
                        return norm
    return "unknown"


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
        gate2_matches = GATE2_LINE_RE.findall(res2.stdout)
        egress_matches = EGRESS_LINE_RE.findall(res2.stdout)
        if len(gate2_matches) == 1:
            g2_norm = gate2_matches[0].strip().lower()
            info["gate2"] = g2_norm if g2_norm in GATE2_ALLOW else "unknown"
        if len(egress_matches) == 1:
            eg_norm = egress_matches[0].strip().lower()
            info["egress"] = eg_norm if eg_norm in EGRESS_ALLOW else "unknown"
        if res2.returncode != 0:
            reasons.append("doctor_failed")
        elif info["gate2"] != "ready" or info["egress"] != "allowed":
            reasons.append("doctor_unhealthy")
        else:
            info["ok"] = True
        return info

    info["rc"] = res.returncode
    parsed = None
    if res.stdout.strip():
        try:
            candidate = json.loads(res.stdout)
            if isinstance(candidate, dict):
                parsed = candidate
        except json.JSONDecodeError:
            parsed = None

    if parsed is not None:
        info["gate2"] = extract_allowlisted(parsed, ("gate2_socket", "gate2"), GATE2_ALLOW)
        info["egress"] = extract_allowlisted(parsed, ("egress_route", "egress"), EGRESS_ALLOW)

    if res.returncode != 0:
        reasons.append("doctor_failed")
        return info

    if parsed is None:
        reasons.append("doctor_invalid_json")
        return info

    unhealthy = False
    if "ok" in parsed and parsed.get("ok") is not True:
        unhealthy = True
    if "healthy" in parsed and parsed.get("healthy") is not True:
        unhealthy = True
    if "status" in parsed:
        raw_status = parsed.get("status")
        if not (isinstance(raw_status, str) and raw_status.strip().lower() in HEALTHY_JSON_STATUSES):
            unhealthy = True
    if info["gate2"] != "ready" or info["egress"] != "allowed":
        unhealthy = True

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
