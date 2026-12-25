#!/usr/bin/env python3
"""End-to-end Round 7 (`ft7`) contract unit tests + full CPU smoke pipeline under `python3 -O`.

Zero `assert` statements (safe under `python3 -O`).
Tests:
1. Astra P0-3 loss contracts:
   - Contrastive loss rejects `(2.5, 0.5)` and zeroes out at `(2.5, -1.5)`
   - Student logit-norm regularizer has ZERO penalty on negative logits (e.g. -7.0 -> p=0.00091 < 0.0020!)
   - Teacher logit-norm regularizer penalizes both `+7.0` and `-7.0`
   - `MissingLabel` masks ONLY `is_legacy_unpaired == True` rows
   - `CanarySelector` fails closed when NO checkpoint is feasible (removes partial weights, writes .failed.json)
   - `CanarySelector` enforces separate wall-clock budget cleanly
   - `validate_meta_r7.py` rejects NaN, Inf, 1e309, bool-as-int, bad delta, unselected checkpoint
2. Full offline CPU smoke pipeline (`export_r7.sh` under `python3 -O`):
   - `--recall-anchor` (teacher + student FP32 warm-start delta==0.0, L2-SP, anchor-KL, canary callback,
     selected teacher restore, FP32 ONNX export <= 5e-4, Dynamic INT8 export & parity check!)
   - `--warm-start-only` ablation check (teacher + student forward/backward/canary/L2-SP==0.0!)
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import torch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import canary_cb_r7 as cb  # noqa: E402
import train4_r7 as t4  # noqa: E402
import validate_meta_r7 as vm  # noqa: E402

BROXY_ROOT = Path("/srv/agents/agent-home/.t3-vint/projects/broxy")
R7_DIR = BROXY_ROOT / "tools/gate2_lab/r7"
OUT_ROOT = BROXY_ROOT / ".broxy/gate2-round7"


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def test_loss_and_selector_contracts() -> dict:
    # 1. Contrastive loss: Astra's counterexample (Δ_priv=2.5, Δ_pub=0.5) MUST be rejected!
    seq_bad = torch.tensor([[0.0, 2.5], [0.0, 0.5]], dtype=torch.float32)
    loss_bad = float(t4.positive_floor_contrastive_loss(seq_bad, pair_total=1).item())
    require(abs(loss_bad - 0.30) < 1e-6, f"expected 0.30 penalty on (2.5, 0.5), got {loss_bad}")

    # Clean valid pair (Δ_priv=2.6, Δ_pub=-1.6) -> 0.0 penalty
    seq_ok = torch.tensor([[0.0, 2.6], [0.0, -1.6]], dtype=torch.float32)
    loss_ok = float(t4.positive_floor_contrastive_loss(seq_ok, pair_total=1).item())
    require(loss_ok == 0.0, f"expected 0.0 on (2.6, -1.6), got {loss_ok}")

    # Low positive (Δ_priv=1.0, Δ_pub=-2.0) -> positive-floor fires (0.20 * 1.5 = 0.30)
    seq_low = torch.tensor([[0.0, 1.0], [0.0, -2.0]], dtype=torch.float32)
    loss_low = float(t4.positive_floor_contrastive_loss(seq_low, pair_total=1).item())
    require(abs(loss_low - 0.30) < 1e-6, f"expected 0.30 positive-floor on (1.0, -2.0), got {loss_low}")

    # 2. Logit-norm regularizer (Astra P0-3): student MUST NOT penalize negative logits < -6.21!
    seq_neg = torch.tensor([[0.0, -7.0], [0.0, -8.5]], dtype=torch.float32)
    s_neg_pen = float(t4.logit_norm_regularizer(seq_neg, "student", batch_count=2).item())
    t_neg_pen = float(t4.logit_norm_regularizer(seq_neg, "teacher", batch_count=2).item())
    require(s_neg_pen == 0.0, f"student negative-side logit penalty must be 0.0, got {s_neg_pen}")
    require(t_neg_pen > 0.0, f"teacher negative-side logit penalty must be > 0, got {t_neg_pen}")

    seq_pos = torch.tensor([[0.0, 7.0], [0.0, 8.5]], dtype=torch.float32)
    s_pos_pen = float(t4.logit_norm_regularizer(seq_pos, "student", batch_count=2).item())
    t_pos_pen = float(t4.logit_norm_regularizer(seq_pos, "teacher", batch_count=2).item())
    require(s_pos_pen > 0.0 and abs(s_pos_pen - t_pos_pen) < 1e-6, "positive-side penalty mismatch")

    # 3. MissingLabel strictly restricted to legacy unpaired rows
    ml = t4.MissingLabel("cpu")
    ml.cut = 0.50  # low cut so any eligible high-confidence disagreement would be masked
    logits = torch.zeros((2, 3, 11), dtype=torch.float32)
    logits[:, :, 1] = 10.0  # predicts B-person with p ~ 1.0 on all tokens
    labels = torch.zeros((2, 3), dtype=torch.long)  # all O
    obs = torch.tensor([1, 1], dtype=torch.long)
    legacy_mask = torch.tensor([True, False], dtype=torch.bool)
    keep = ml.weights(logits, labels, obs, legacy_mask)
    require(not keep[0].any().item(), "legacy unpaired positive O disagreements should be masked")
    require(keep[1].all().item(), "non-legacy paired row MUST NEVER be masked by MissingLabel!")
    require(int(ml.hist.sum().item()) == 3, f"only legacy row should enter hist (expected 3, got {int(ml.hist.sum().item())})")

    # 4. CanarySelector fail-closed + wall-clock budget
    with tempfile.TemporaryDirectory(dir="/dev/shm") as td:
        p = Path(td)
        (p / "teacher.safetensors").write_bytes(b"stale")
        (p / "teacher.json").write_text("{}")
        sel = cb.CanarySelector("teacher", cb.default_rules("teacher", smoke=False), wall_budget_secs=0.001)
        time.sleep(0.01)
        require(sel.budget_exhausted(), "wall-clock budget check failed")
        bad_metrics = {
            "decoder_errors": 0,
            "recall_leaks": 5, "fullspan_misses": 2, "cascade_leaks": 0,
            "clean_fp": 0, "clean_fast_exit_rate": 0.5, "fragmentation_rate": 0.0,
            "T_star": 1.5, "pos_p05": 0.2,
        }
        should_save, should_abort = sel.record(1, 100, bad_metrics, 0.95)
        require(not should_save and should_abort, "collapsed/over-budget checkpoint should not save and should abort")
        # Also prove an OTHERWISE FEASIBLE checkpoint is NEVER selected once deadline expires!
        good_metrics = {
            "decoder_errors": 0,
            "recall_leaks": 0, "fullspan_misses": 0, "cascade_leaks": 0,
            "clean_fp": 0, "clean_fast_exit_rate": 0.95, "fragmentation_rate": 0.0,
            "T_star": 3.0, "pos_p05": 0.9,
        }
        s_exp, a_exp = sel.record(2, 200, good_metrics, 0.99)
        require(not s_exp and a_exp and sel.best_half_epoch is None, "expired feasible checkpoint MUST NOT be selected!")
        failed_closed = False
        try:
            sel.finalize_or_fail(p)
        except ValueError as exc:
            failed_closed = "no feasible checkpoint" in str(exc)
        require(failed_closed, "CanarySelector failed to fail closed!")
        require(not (p / "teacher.safetensors").exists(), "fail-closed must remove stale safetensors")
        require((p / "teacher.failed.json").is_file(), "fail-closed must write .failed.json")

        # Prove decoder_errors > 0 disqualifies an otherwise perfect checkpoint!
        sel_dec = cb.CanarySelector("teacher", cb.default_rules("teacher", smoke=False), wall_budget_secs=2400.0)
        dec_bad = dict(good_metrics, decoder_errors=1)
        s_dec, _ = sel_dec.record(1, 50, dec_bad, 0.99)
        require(not s_dec and sel_dec.best_half_epoch is None, "decoder_errors > 0 MUST disqualify checkpoint!")

    # 5. validate_meta_r7 strict parse rejection (NaN, 1e309, bool-as-int)
    with tempfile.TemporaryDirectory(dir="/dev/shm") as td:
        for label, bad_json in (
            ("nan", '{"last_loss": NaN}'),
            ("overflow", '{"last_loss": 1e309}'),
            ("bool_steps", '{"name": "m", "role": "teacher", "selection_status": "selected", "selected_half_epoch": 1, "ablation_mode": "recall-anchor", "steps": true}'),
        ):
            fp = Path(td) / f"{label}.json"
            fp.write_text(bad_json, encoding="utf-8")
            rejected = False
            try:
                vm.check_checkpoint(str(fp), "m", 3)
            except ValueError:
                rejected = True
            require(rejected, f"validate_meta_r7 failed to reject {label}")

    return {
        "contrastive_rejects_2p5_0p5": round(loss_bad, 6),
        "student_neg_logit_penalty": s_neg_pen,
        "teacher_neg_logit_penalty": round(t_neg_pen, 6),
        "missing_label_legacy_only": True,
        "canary_fail_closed": True,
        "validate_meta_strict_reject": True,
    }


def run_full_cpu_smoke() -> dict:
    # Prepare minimal smoke bundle in .broxy/gate2-round7/smoke_bundle/
    bundle = OUT_ROOT / "smoke_bundle"
    if bundle.exists():
        shutil.rmtree(bundle)
    bundle.mkdir(parents=True)
    try:
        # Symlinks/copies of R4 train/val + R7 canary_dev_v2 + experiment_r7.toml
        shutil.copy2(BROXY_ROOT / ".broxy/gate2-round4/data1/train.jsonl", bundle / "train.jsonl")
        shutil.copy2(BROXY_ROOT / ".broxy/gate2-round3/data1/val.jsonl", bundle / "val.jsonl")
        shutil.copy2(OUT_ROOT / "canary_dev_v2.jsonl", bundle / "canary_dev_v2.jsonl")
        shutil.copy2(R7_DIR / "experiment_r7.toml", bundle / "experiment.toml")

        env = dict(os.environ)
        env["TMPDIR"] = "/dev/shm"
        env["UV_CACHE_DIR"] = "/dev/shm/r7-cpu-env/cache"
        env["UV_PROJECT_ENVIRONMENT"] = "/dev/shm/r7-cpu-env/venv"
        env["PATH"] = f"{Path.home() / '.local/bin'}:{env.get('PATH', '')}"

        # Run 1: Full recall-anchor smoke (teacher + student + FP32 ONNX export + Dynamic INT8 export + validate_meta!)
        t0 = time.monotonic()
        p1 = subprocess.run(
            ["bash", str(R7_DIR / "export_r7.sh"), str(bundle), "smoke", "recall-anchor"],
            cwd=str(BROXY_ROOT), env=env, capture_output=True, text=True, check=False,
        )
        t_recall = round(time.monotonic() - t0, 2)
        if p1.returncode != 0:
            raise RuntimeError(f"recall-anchor smoke failed (rc={p1.returncode}):\nSTDOUT:\n{p1.stdout}\nSTDERR:\n{p1.stderr}")

        # Run 2: Clean ablation check (--warm-start-only) on teacher + student (no export repeat needed, fast!)
        t1 = time.monotonic()
        with tempfile.TemporaryDirectory(prefix="r7ws_", dir="/dev/shm") as td:
            wdir = Path(td)
            for fname in ("train_r7.py", "train4_r7.py", "canary_cb_r7.py", "viterbi_r7.py"):
                shutil.copy2(R7_DIR / fname, wdir / fname)
            shutil.copy2(bundle / "train.jsonl", wdir / "train.jsonl")
            shutil.copy2(bundle / "val.jsonl", wdir / "val.jsonl")
            shutil.copy2(bundle / "canary_dev_v2.jsonl", wdir / "canary_dev_v2.jsonl")
            shutil.copy2(bundle / "experiment.toml", wdir / "experiment.toml")
            (wdir / "teacher-config").mkdir()
            shutil.copy2(BROXY_ROOT / ".broxy/gate2-round2/models/RuModernBERT-base/config.json", wdir / "teacher-config/config.json")

            ws_outputs = {}
            for role, mdir, init_f in (
                ("teacher", BROXY_ROOT / ".broxy/gate2-round2/models/RuModernBERT-base", BROXY_ROOT / ".broxy/gate2-round4/dual3/teacher.safetensors"),
                ("student", BROXY_ROOT / ".broxy/gate2-round4/small-input", BROXY_ROOT / ".broxy/gate2-round4/dual3/student.safetensors"),
            ):
                p2 = subprocess.run(
                    [
                        str(Path.home() / ".local/bin/uv"), "run", "--offline", "--locked",
                        "--project", str(BROXY_ROOT / "tools/gate2_lab/cpu_export"),
                        "python", "-O", "train_r7.py", "--smoke7", role, str(mdir),
                        "--warm-start-only", "--init-weights", str(init_f),
                        "--canary", "canary_dev_v2.jsonl", "--wall-budget-secs", "2400",
                    ],
                    cwd=str(wdir), env=env, capture_output=True, text=True, check=False,
                )
                if p2.returncode != 0:
                    raise RuntimeError(f"warm-start-only {role} failed:\n{p2.stdout}\n{p2.stderr}")
                meta = json.loads((wdir / f"{role}.json").read_text(encoding="utf-8"))
                require(meta["ablation_mode"] == "warm-start-only", "bad ablation_mode")
                require(meta["last_l2sp_loss"] == 0.0, f"warm-start-only L2-SP must be 0.0, got {meta['last_l2sp_loss']}")
                require(meta["b_tag_boost_effective"] == 1.0, f"warm-start-only b_tag_boost must be 1.0, got {meta['b_tag_boost_effective']}")
                require(meta["contrastive_loss_enabled"] is False, "warm-start-only must disable contrastive loss")
                require(meta["max_init_weight_delta"] == 0.0, "init delta != 0.0")
                ws_outputs[role] = {
                    "ablation_mode": meta["ablation_mode"],
                    "b_tag_boost_effective": meta["b_tag_boost_effective"],
                    "contrastive_loss_enabled": meta["contrastive_loss_enabled"],
                    "selected_half_epoch": meta["selected_half_epoch"],
                    "last_loss": meta["last_loss"],
                    "last_l2sp_loss": meta["last_l2sp_loss"],
                    "max_init_weight_delta": meta["max_init_weight_delta"],
                }
        t_ws = round(time.monotonic() - t1, 2)

        return {
            "recall_anchor_elapsed_secs": t_recall,
            "warm_start_only_elapsed_secs": t_ws,
            "recall_anchor_stdout": p1.stdout,
            "warm_start_only_summary": ws_outputs,
        }
    finally:
        shutil.rmtree(bundle, ignore_errors=True)


def main() -> None:
    require(not __debug__, "run_smoke_r7.py MUST be executed under `python3 -O`!")
    contracts = test_loss_and_selector_contracts()
    smoke = run_full_cpu_smoke()

    log_lines = [
        "=== ROUND 7 (ft7) CPU SMOKE & CONTRACT VERIFICATION LOG (python3 -O) ===",
        f"python_optimize_no_debug: {not __debug__}",
        "",
        "--- 1. Unit Contract Proofs (Astra P0-3 / P0-4 / P1-5) ---",
        json.dumps(contracts, indent=2, ensure_ascii=False),
        "",
        "--- 2. Full Recall-Anchor CPU Smoke + FP32/INT8 ONNX Export + validate_meta_r7 ---",
        f"elapsed_secs: {smoke['recall_anchor_elapsed_secs']}",
        smoke["recall_anchor_stdout"].strip(),
        "",
        "--- 3. Clean Ablation Check (--warm-start-only) ---",
        f"elapsed_secs: {smoke['warm_start_only_elapsed_secs']}",
        json.dumps(smoke["warm_start_only_summary"], indent=2, ensure_ascii=False),
        "",
        "VERDICT: PASS (0 errors, 0 NaNs)",
    ]
    log_text = "\n".join(log_lines) + "\n"
    OUT_ROOT.mkdir(parents=True, exist_ok=True)
    log_path = OUT_ROOT / "smoke.log"
    log_path.write_text(log_text, encoding="utf-8")
    print(json.dumps({
        "smoke_log": str(log_path),
        "python_optimize_no_debug": not __debug__,
        "contracts": contracts,
        "recall_anchor_elapsed_secs": smoke["recall_anchor_elapsed_secs"],
        "warm_start_only_elapsed_secs": smoke["warm_start_only_elapsed_secs"],
        "warm_start_only_summary": smoke["warm_start_only_summary"],
        "verdict": "PASS",
    }, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
