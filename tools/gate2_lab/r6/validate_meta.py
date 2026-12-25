#!/usr/bin/env python3
"""Strict JSON metadata & INT8 parity validator for Round 6 export and atomic promotion (P1-4 hardened).

Uses explicit ValueError checks (NEVER `assert`, so `python3 -O` cannot bypass checks).
Rejects NaN/Infinity/-Infinity AND float overflow (e.g. 1e309) at JSON parse time via both
`parse_constant` and `parse_float`, recursively verifies finite numbers across the entire JSON tree,
enforces strict Python int (not bool/float) for integer counters, strict finite numeric ranges
(rejecting bool) for threshold/conformal.safe_below/margin/RMSE/delta, and exact rate equality.
"""
import json
import math
import sys
from pathlib import Path


def _reject_const(val: str):
    raise ValueError(f"non-finite JSON constant: {val}")


def _strict_float(val: str) -> float:
    num = float(val)
    if not math.isfinite(num):
        raise ValueError(f"non-finite JSON float overflow: {val}")
    return num


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def _check_tree_finite(obj, loc: str = "$") -> None:
    if isinstance(obj, bool) or obj is None or isinstance(obj, str):
        return
    if isinstance(obj, int):
        return
    if isinstance(obj, float):
        require(math.isfinite(obj), f"{loc}: non-finite float")
        return
    if isinstance(obj, list):
        for idx, item in enumerate(obj):
            _check_tree_finite(item, f"{loc}[{idx}]")
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            _check_tree_finite(v, f"{loc}.{k}")
        return
    raise ValueError(f"{loc}: unexpected JSON value type {type(obj).__name__}")


def load_strict(path: str) -> dict:
    obj = json.loads(
        Path(path).read_text(encoding="utf-8"),
        parse_constant=_reject_const,
        parse_float=_strict_float,
    )
    require(isinstance(obj, dict), f"{path}: expected JSON object")
    _check_tree_finite(obj, path)
    return obj


def is_strict_int(v) -> bool:
    return type(v) is int


def is_finite_num(v) -> bool:
    # Strictly excludes bool (since isinstance(True, int) is True in Python, we check exact type!)
    return type(v) in (int, float) and math.isfinite(v)


def check_checkpoint(meta_path: str, expected_name: str, expected_epochs: int) -> None:
    m = load_strict(meta_path)
    require(m.get("name") == expected_name, "checkpoint name mismatch")
    require(is_strict_int(m.get("epoch")) and m["epoch"] + 1 == expected_epochs, "bad epoch")
    require(is_strict_int(m.get("steps")) and m["steps"] > 0, "bad steps")
    require(is_strict_int(m.get("updates")) and 0 < m["updates"] <= m["steps"], "bad updates")
    require(is_strict_int(m.get("peak_bytes")) and m["peak_bytes"] >= 0, "bad peak_bytes")
    require(is_finite_num(m.get("last_loss")) and m["last_loss"] >= 0.0, "bad last_loss")


def check_promote(
    meta_path: str,
    policy_path: str,
    parity_path: str,
    role: str,
    source: str,
    revision: str,
    expected_epochs: int,
) -> None:
    m = load_strict(meta_path)
    p = load_strict(policy_path)
    q = load_strict(parity_path)

    # 1. Checkpoint metadata checks
    require(m.get("role") == role and m.get("name") == source, "meta role/name mismatch")
    require(is_strict_int(m.get("epoch")) and m["epoch"] + 1 == expected_epochs, "meta epoch")
    require(is_strict_int(m.get("steps")) and m["steps"] > 0, "meta steps")
    require(is_strict_int(m.get("updates")) and 0 < m["updates"] <= m["steps"], "meta updates")
    require(is_strict_int(m.get("peak_bytes")) and m["peak_bytes"] > 0, "meta peak_bytes")
    require(is_finite_num(m.get("last_loss")) and m["last_loss"] >= 0.0, "meta last_loss")

    # 2. Policy header, counters & ALL numeric calibration fields (rejects bool, NaN, Inf, 1e309, out-of-range)
    require(p.get("model") == source and p.get("revision") == revision and p.get("quantizer") == "dynamic", "policy header")
    require(p.get("quantized") is True, "policy quantized must be true")
    require(p.get("exported_on_cpu") is True, "policy exported_on_cpu must be true")
    require(p.get("format") == "bio-v2", "policy format")
    require(is_strict_int(p.get("max_len")) and p["max_len"] == 512, "policy max_len")
    require(is_strict_int(p.get("validation")) and p["validation"] == 128, "policy validation")
    require(is_strict_int(p.get("examples")) and p["examples"] > 0, "policy examples")
    require(is_strict_int(p.get("pairs")) and p["pairs"] > 0, "policy pairs")
    require(is_strict_int(p.get("windows")) and p["windows"] > 0, "policy windows")
    require(is_strict_int(p.get("steps")) and p["steps"] == m["steps"], "policy steps")
    require(is_strict_int(p.get("peak_bytes")) and p["peak_bytes"] == m["peak_bytes"], "policy peak_bytes")
    require(is_finite_num(p.get("last_loss")) and p["last_loss"] == m["last_loss"], "policy last_loss")
    require(is_finite_num(p.get("max_float_delta")) and 0.0 <= p["max_float_delta"] <= 0.0005, "max_float_delta")
    require(is_finite_num(p.get("repeated_bos_delta")) and p["repeated_bos_delta"] >= 0.0, "repeated_bos_delta")
    require(is_finite_num(p.get("val_token_acc_float")) and 0.0 <= p["val_token_acc_float"] <= 1.0, "val_token_acc_float")
    require(is_finite_num(p.get("threshold")) and 0.0 < p["threshold"] < 1.0, "policy threshold")
    require(is_finite_num(p.get("margin")) and 0.0 <= p["margin"] <= 1.0, "policy margin")
    conf = p.get("conformal")
    require(isinstance(conf, dict), "policy conformal dict")
    require(is_finite_num(conf.get("alpha")) and 0.0 < conf["alpha"] < 1.0, "conformal alpha")
    require(is_strict_int(conf.get("groups")) and conf["groups"] > 0, "conformal groups")
    require(is_finite_num(conf.get("safe_below")) and 0.0 <= conf["safe_below"] <= 1.0, "conformal safe_below")

    # 3. Dynamic INT8 parity acceptance gate
    require(q.get("mode") == "export", "parity mode must be export")
    require(is_strict_int(q.get("sequences")) and q["sequences"] == 128, "sequences")
    require(is_strict_int(q.get("tokens")) and q["tokens"] > 0, "tokens")
    require(q.get("reduce_range") is True, "reduce_range")
    require(q.get("parity_gate_passed") is True, "parity_gate_passed")
    fails = q.get("parity_gate_failures")
    require(isinstance(fails, list) and len(fails) == 0, "parity_gate_failures")
    dyn = q.get("dynamic")
    require(isinstance(dyn, dict), "dynamic dict")
    require(is_strict_int(dyn.get("risk_changes")) and 0 <= dyn["risk_changes"] <= 2, "risk_changes")
    require(is_strict_int(dyn.get("token_changes")) and 0 <= dyn["token_changes"] <= q["tokens"], "token_changes")
    require(is_finite_num(dyn.get("token_change_rate")) and 0.0 <= dyn["token_change_rate"] <= 0.06, "token_change_rate")
    calc_rate = dyn["token_changes"] / q["tokens"]
    require(calc_rate <= 0.06, "calculated token_change_rate")
    require(dyn["token_change_rate"] == calc_rate, "token_change_rate exact mismatch")
    require(is_finite_num(dyn.get("token_rmse")) and 0.0 <= dyn["token_rmse"] <= 0.75, "token_rmse")
    require(is_finite_num(dyn.get("risk_rmse")) and 0.0 <= dyn["risk_rmse"] <= 1.25, "risk_rmse")


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "checkpoint":
        check_checkpoint(sys.argv[2], sys.argv[3], int(sys.argv[4]))
    elif cmd == "promote":
        check_promote(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6], sys.argv[7], int(sys.argv[8]))
    else:
        raise SystemExit("Usage: validate_meta.py checkpoint ... | promote ...")
