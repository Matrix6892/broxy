#!/usr/bin/env python3
"""Strict unified JSON metadata & Dynamic INT8 parity validator for Round 7 (Audit C3 + Astra P0/P1).

Zero `assert` statements (safe under `python3 -O`).
Rejects NaN/Infinity/-Infinity and float overflow (1e309) at parse time, recursively verifies
finiteness across the entire JSON tree, checks strict Python `int` (excluding `bool`), and
validates all R7-specific invariants against ACTUAL artifact files on disk:
- `selection_status == "selected"` and `1 <= selected_half_epoch <= 2 * expected_epochs`
- `canary_selected.decoder_errors == 0`
- `ablation_mode in ("recall-anchor", "warm-start-only")`
- `max_init_weight_delta == 0.0` and `init_dtypes == ["torch.float32"]` (FP32 warm-start!)
- `canary_dev_v2_sha256` (64-hex) matching ACTUAL `canary_dev_v2.jsonl` digest on disk!
- `checkpoint_sha256` (64-hex) matching ACTUAL `<role>.safetensors` digest on disk!
- Parity role (`q["role"] == role`) matching `"teacher"` vs `"student"`!
- Student `selected_teacher_sha256` and `selected_teacher_half_epoch` linked cryptographically
  to ACTUAL `teacher.safetensors` & `teacher.json` on disk (and null for `teacher`)!
- Strict Dynamic INT8 parity acceptance gates (`risk_changes <= 2`, `token_change_rate <= 0.06`,
  `token_rmse <= 0.75`, `risk_rmse <= 1.25`).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
from pathlib import Path

HEX64_RE = re.compile(r"^[a-f0-9]{64}$")
ALLOWED_ABLATIONS = frozenset({"recall-anchor", "warm-start-only"})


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


def load_strict(path: str | Path) -> dict:
    obj = json.loads(
        Path(path).read_text(encoding="utf-8"),
        parse_constant=_reject_const,
        parse_float=_strict_float,
    )
    require(isinstance(obj, dict), f"{path}: expected JSON object")
    _check_tree_finite(obj, str(path))
    return obj


def is_strict_int(v) -> bool:
    return type(v) is int


def is_finite_num(v) -> bool:
    return type(v) in (int, float) and math.isfinite(v)


def is_hex64(v) -> bool:
    return isinstance(v, str) and bool(HEX64_RE.match(v))


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def _verify_selected_teacher_linkage(
    m: dict,
    role: str,
    expected_epochs: int,
    meta_dir: Path,
    teacher_weights_path: str | Path | None = None,
    teacher_meta_path: str | Path | None = None,
    *,
    policy: dict | None = None,
) -> None:
    if role == "teacher":
        require(m.get("selected_teacher_sha256") is None, "teacher meta must not set selected_teacher_sha256")
        require(m.get("selected_teacher_half_epoch") is None, "teacher meta must not set selected_teacher_half_epoch")
        if policy is not None and "selected_teacher_sha256" in policy:
            require(policy.get("selected_teacher_sha256") is None, "teacher policy must not set selected_teacher_sha256")
        return

    require(is_hex64(m.get("selected_teacher_sha256")), "student meta missing valid selected_teacher_sha256")
    t_he = m.get("selected_teacher_half_epoch")
    require(is_strict_int(t_he) and 1 <= t_he <= 2 * expected_epochs, "student meta bad selected_teacher_half_epoch")

    tw_path = Path(teacher_weights_path) if teacher_weights_path is not None else (meta_dir / "teacher.safetensors")
    tm_path = Path(teacher_meta_path) if teacher_meta_path is not None else (meta_dir / "teacher.json")
    require(tw_path.is_file() and tw_path.stat().st_size > 0, f"missing teacher.safetensors on disk: {tw_path}")
    require(tm_path.is_file() and tm_path.stat().st_size > 0, f"missing teacher.json on disk: {tm_path}")

    actual_teacher_sha = sha256_file(tw_path)
    tm = load_strict(tm_path)
    require(tm.get("role") == "teacher", "linked teacher.json role mismatch")
    require(tm.get("selection_status") == "selected", "linked teacher.json not selected")
    require(tm.get("checkpoint_sha256") == actual_teacher_sha, "linked teacher.json checkpoint_sha256 mismatch vs teacher.safetensors")
    require(
        m["selected_teacher_sha256"] == actual_teacher_sha,
        "student selected_teacher_sha256 mismatch vs teacher.safetensors on disk",
    )
    require(
        t_he == tm.get("selected_half_epoch"),
        "student selected_teacher_half_epoch mismatch vs teacher.json",
    )
    if policy is not None and "selected_teacher_sha256" in policy:
        require(
            policy.get("selected_teacher_sha256") == actual_teacher_sha,
            "student policy selected_teacher_sha256 mismatch vs teacher.safetensors on disk",
        )


def check_checkpoint(
    meta_path: str | Path,
    expected_name: str,
    expected_epochs: int,
    weights_path: str | Path | None = None,
    *,
    canary_path: str | Path | None = None,
    teacher_weights_path: str | Path | None = None,
    teacher_meta_path: str | Path | None = None,
) -> None:
    mp = Path(meta_path)
    m = load_strict(mp)
    role = m.get("role")
    require(m.get("name") == expected_name, "checkpoint name mismatch")
    require(role in ("teacher", "student"), "bad role")
    require(m.get("selection_status") == "selected", f"checkpoint not selected: {m.get('selection_status')}")
    sel_he = m.get("selected_half_epoch")
    require(is_strict_int(sel_he) and 1 <= sel_he <= 2 * expected_epochs, "bad selected_half_epoch")
    require(m.get("ablation_mode") in ALLOWED_ABLATIONS, "bad ablation_mode")
    require(is_strict_int(m.get("steps")) and m["steps"] > 0, "bad steps")
    require(is_strict_int(m.get("updates")) and 0 < m["updates"] <= m["steps"], "bad updates")
    require(is_strict_int(m.get("peak_bytes")) and m["peak_bytes"] >= 0, "bad peak_bytes")
    require(is_finite_num(m.get("last_loss")) and m["last_loss"] >= 0.0, "bad last_loss")
    require(is_finite_num(m.get("max_init_weight_delta")) and m["max_init_weight_delta"] == 0.0, "init weight delta != 0.0")
    require(m.get("init_dtypes") == ["torch.float32"], f"init_dtypes must be FP32 only: {m.get('init_dtypes')}")
    require(is_hex64(m.get("init_weights_sha256")), "bad init_weights_sha256")
    require(is_hex64(m.get("canary_dev_v2_sha256")), "bad canary_dev_v2_sha256")
    require(is_hex64(m.get("checkpoint_sha256")), "bad checkpoint_sha256")

    canary_sel = m.get("canary_selected")
    if canary_sel is not None:
        require(isinstance(canary_sel, dict), "canary_selected must be dict")
        dec_err = canary_sel.get("decoder_errors")
        require(is_strict_int(dec_err) and dec_err == 0, f"checkpoint canary_selected.decoder_errors={dec_err!r} != 0")

    if weights_path is not None:
        wp = Path(weights_path)
        require(wp.is_file() and wp.stat().st_size > 0, f"missing weights file: {wp}")
        require(sha256_file(wp) == m["checkpoint_sha256"], "checkpoint_sha256 mismatch vs safetensors")
    if canary_path is not None:
        cp = Path(canary_path)
        require(cp.is_file() and cp.stat().st_size > 0, f"missing canary_dev_v2.jsonl: {cp}")
        require(sha256_file(cp) == m["canary_dev_v2_sha256"], "canary_dev_v2_sha256 mismatch vs file on disk")
    if role == "student" and (teacher_weights_path is not None or teacher_meta_path is not None):
        _verify_selected_teacher_linkage(
            m, role, expected_epochs, mp.parent,
            teacher_weights_path=teacher_weights_path,
            teacher_meta_path=teacher_meta_path,
        )


def check_promote(
    meta_path: str | Path,
    policy_path: str | Path,
    parity_path: str | Path,
    role: str,
    source: str,
    revision: str,
    expected_epochs: int,
    *,
    require_gpu_peak: bool = True,
    canary_path: str | Path | None = None,
    weights_path: str | Path | None = None,
    teacher_weights_path: str | Path | None = None,
    teacher_meta_path: str | Path | None = None,
) -> None:
    mp = Path(meta_path)
    meta_dir = mp.parent
    m = load_strict(mp)
    p = load_strict(policy_path)
    q = load_strict(parity_path)

    # 1. Checkpoint metadata & on-disk artifact linkage checks
    require(role in ("teacher", "student"), f"invalid promote role: {role!r}")
    require(m.get("role") == role and m.get("name") == source, "meta role/name mismatch")
    require(m.get("selection_status") == "selected", "meta selection_status")
    sel_he = m.get("selected_half_epoch")
    require(is_strict_int(sel_he) and 1 <= sel_he <= 2 * expected_epochs, "meta selected_half_epoch")
    require(m.get("ablation_mode") in ALLOWED_ABLATIONS, "meta ablation_mode")
    require(is_strict_int(m.get("steps")) and m["steps"] > 0, "meta steps")
    require(is_strict_int(m.get("updates")) and 0 < m["updates"] <= m["steps"], "meta updates")
    if require_gpu_peak:
        require(is_strict_int(m.get("peak_bytes")) and m["peak_bytes"] > 0, "meta peak_bytes")
    else:
        require(is_strict_int(m.get("peak_bytes")) and m["peak_bytes"] >= 0, "meta peak_bytes")
    require(is_finite_num(m.get("last_loss")) and m["last_loss"] >= 0.0, "meta last_loss")
    require(is_finite_num(m.get("max_init_weight_delta")) and m["max_init_weight_delta"] == 0.0, "meta init delta")
    require(m.get("init_dtypes") == ["torch.float32"], "meta init_dtypes")
    require(is_hex64(m.get("canary_dev_v2_sha256")), "meta canary_dev_v2_sha256")
    require(is_hex64(m.get("checkpoint_sha256")), "meta checkpoint_sha256")

    canary_sel = m.get("canary_selected")
    require(isinstance(canary_sel, dict), "meta missing canary_selected dict")
    dec_err = canary_sel.get("decoder_errors")
    require(is_strict_int(dec_err) and dec_err == 0, f"meta canary_selected.decoder_errors={dec_err!r} != 0")

    # Verify ACTUAL canary JSONL digest on disk (fail closed if missing or mismatched!)
    if canary_path is not None:
        c_path = Path(canary_path)
    elif (meta_dir / "canary_dev_r7_v2.jsonl").is_file():
        c_path = meta_dir / "canary_dev_r7_v2.jsonl"
    else:
        c_path = meta_dir / "canary_dev_v2.jsonl"
    require(c_path.is_file() and c_path.stat().st_size > 0, f"missing canary JSONL on disk: {c_path}")
    actual_canary_sha = sha256_file(c_path)
    require(m["canary_dev_v2_sha256"] == actual_canary_sha, "meta canary_dev_v2_sha256 mismatch vs canary file on disk")

    # Verify ACTUAL checkpoint weights digest on disk
    w_path = Path(weights_path) if weights_path is not None else (meta_dir / f"{role}.safetensors")
    require(w_path.is_file() and w_path.stat().st_size > 0, f"missing checkpoint weights on disk: {w_path}")
    require(sha256_file(w_path) == m["checkpoint_sha256"], f"{role} checkpoint_sha256 mismatch vs safetensors on disk")

    # Verify selected-teacher SHA-256 & half-epoch linkage on disk
    _verify_selected_teacher_linkage(
        m, role, expected_epochs, meta_dir,
        teacher_weights_path=teacher_weights_path,
        teacher_meta_path=teacher_meta_path,
        policy=p,
    )

    # 2. Policy checks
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
    require(is_strict_int(p.get("selected_half_epoch")) and p["selected_half_epoch"] == sel_he, "policy selected_half_epoch")
    require(p.get("ablation_mode") == m["ablation_mode"], "policy ablation_mode mismatch")
    require(is_finite_num(p.get("max_init_weight_delta")) and p["max_init_weight_delta"] == 0.0, "policy init delta")
    require(p.get("canary_dev_v2_sha256") == actual_canary_sha, "policy canary_dev_v2_sha256 mismatch vs canary_dev_v2.jsonl on disk")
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

    # 3. Dynamic INT8 parity acceptance gate (INCLUDING exact role parity check!)
    require(q.get("role") == role, f"parity role mismatch: expected {role!r}, got {q.get('role')!r}")
    require(q.get("mode") in ("export", "smoke"), "bad parity mode")
    if require_gpu_peak:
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


def main() -> None:
    parser = argparse.ArgumentParser(description="Round 7 strict metadata & parity validator")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_ckpt = sub.add_parser("checkpoint")
    p_ckpt.add_argument("meta")
    p_ckpt.add_argument("name")
    p_ckpt.add_argument("epochs", type=int)
    p_ckpt.add_argument("weights", nargs="?", default=None)
    p_ckpt.add_argument("--canary", default=None)
    p_ckpt.add_argument("--teacher-weights", default=None)
    p_ckpt.add_argument("--teacher-meta", default=None)

    p_prom = sub.add_parser("promote")
    p_prom.add_argument("meta")
    p_prom.add_argument("policy")
    p_prom.add_argument("parity")
    p_prom.add_argument("role", choices=["teacher", "student"])
    p_prom.add_argument("source")
    p_prom.add_argument("revision")
    p_prom.add_argument("epochs", type=int)
    p_prom.add_argument("--canary", default=None)
    p_prom.add_argument("--weights", default=None)
    p_prom.add_argument("--teacher-weights", default=None)
    p_prom.add_argument("--teacher-meta", default=None)
    p_prom.add_argument("--allow-smoke", action="store_true")

    args = parser.parse_args()
    if args.cmd == "checkpoint":
        check_checkpoint(
            args.meta, args.name, args.epochs, args.weights,
            canary_path=args.canary,
            teacher_weights_path=args.teacher_weights,
            teacher_meta_path=args.teacher_meta,
        )
    elif args.cmd == "promote":
        check_promote(
            args.meta, args.policy, args.parity, args.role, args.source, args.revision,
            args.epochs,
            require_gpu_peak=not args.allow_smoke,
            canary_path=args.canary,
            weights_path=args.weights,
            teacher_weights_path=args.teacher_weights,
            teacher_meta_path=args.teacher_meta,
        )


if __name__ == "__main__":
    main()
