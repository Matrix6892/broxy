#!/usr/bin/env python3
"""Unified Dynamic INT8 quantization, parity acceptance gate, and calibration for Round 7 (Audit C3).

Zero `assert` statements (safe under `python3 -O`).
Separates FP32 PyTorch<->ONNX parity (checked in `train_r7.py --resume-export`) from
FP32 ONNX<->Dynamic INT8 ONNX parity (checked here under B4 thresholds).
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np
import onnxruntime as ort
from onnxruntime.quantization import QuantType, quantize_dynamic
from tokenizers import Tokenizer

MAX_RISK_CHANGES = 2
MAX_TOKEN_CHANGE_RATE = 0.06
MAX_TOKEN_RMSE = 0.75
MAX_RISK_RMSE = 1.25


def load_jsonl(path: Path) -> list[dict]:
    return [json.loads(row) for row in path.read_bytes().splitlines() if row.strip()]


def measure(path: Path, batches: list[list[int]]) -> tuple[np.ndarray, np.ndarray]:
    options = ort.SessionOptions()
    options.intra_op_num_threads = 4
    options.inter_op_num_threads = 1
    session = ort.InferenceSession(str(path), sess_options=options, providers=["CPUExecutionProvider"])
    scores, risks = [], []
    for ids in batches:
        logits, risk = session.run(None, {"ids": np.asarray([ids], dtype=np.int64)})
        if logits.shape != (1, len(ids), 11) or risk.shape != (1, 2):
            raise ValueError("bad ONNX output shapes")
        scores.append(logits[0])
        risks.append(risk[0])
    cat_scores = np.concatenate(scores)
    cat_risks = np.stack(risks)
    if not np.isfinite(cat_scores).all() or not np.isfinite(cat_risks).all():
        raise ValueError("nonfinite ONNX outputs")
    return cat_scores, cat_risks


def compare(ref: tuple[np.ndarray, np.ndarray], candidate: tuple[np.ndarray, np.ndarray]) -> dict:
    logits, risks = candidate
    tokens = int(len(ref[0]))
    token_changes = int((ref[0].argmax(-1) != logits.argmax(-1)).sum())
    risk_changes = int((ref[1].argmax(-1) != risks.argmax(-1)).sum())
    return {
        "token_changes": token_changes,
        "token_change_rate": float(token_changes / max(tokens, 1)),
        "risk_changes": risk_changes,
        "token_rmse": float(np.mean((ref[0] - logits) ** 2) ** 0.5),
        "risk_rmse": float(np.mean((ref[1] - risks) ** 2) ** 0.5),
    }


def evaluate_gate(dyn: dict, sequences: int, tokens: int) -> tuple[bool, list[str]]:
    failures = []
    if sequences != 128 or tokens <= 0:
        failures.append(f"unexpected validation size sequences={sequences} tokens={tokens}")
    if dyn["risk_changes"] > MAX_RISK_CHANGES:
        failures.append(f"risk_changes {dyn['risk_changes']} > {MAX_RISK_CHANGES}")
    if dyn["token_change_rate"] > MAX_TOKEN_CHANGE_RATE:
        failures.append(f"token_change_rate {dyn['token_change_rate']:.4f} > {MAX_TOKEN_CHANGE_RATE}")
    if dyn["token_rmse"] > MAX_TOKEN_RMSE:
        failures.append(f"token_rmse {dyn['token_rmse']:.4f} > {MAX_TOKEN_RMSE}")
    if dyn["risk_rmse"] > MAX_RISK_RMSE:
        failures.append(f"risk_rmse {dyn['risk_rmse']:.4f} > {MAX_RISK_RMSE}")
    return (not failures), failures


def calibrate(target: Path, scores: tuple[np.ndarray, np.ndarray], policy: dict, val: list[dict], kind: str) -> None:
    risk = scores[1].astype(np.float64)
    p = np.exp(risk - risk.max(axis=1, keepdims=True))
    p_list = (p[:, 1] / p.sum(axis=1)).tolist()
    truth = [bool(row["gold_spans"]) for row in val]
    policy["threshold"] = min(
        (i / 100 for i in range(5, 96)),
        key=lambda t: (sum((8 if y else 1) for y, r in zip(truth, p_list) if y != (r >= t)), abs(t - 0.5)),
    )
    floors = [
        min(score for score, y in zip(p_list[i : i + 8], truth[i : i + 8]) if y)
        for i in range(0, len(val), 8)
        if any(truth[i : i + 8])
    ]
    rank = int((len(floors) + 1) * 0.2)
    policy["conformal"]["safe_below"] = sorted(floors)[rank - 1] if rank else 0.0
    policy.pop("val_token_acc_export", None)
    policy.update(quantizer=kind, quantized=True)
    (target / "policy.json").write_text(json.dumps(policy, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def run_export(
    work_dir: Path,
    role: str,
    mode: str,
    *,
    val_path: Path | None = None,
    float_onnx: Path | None = None,
    out_onnx: Path | None = None,
    float_policy: Path | None = None,
) -> dict:
    tok_path = work_dir / "tokenizer.json"
    val_file = val_path if val_path is not None else (work_dir / "val.jsonl")
    f_onnx = float_onnx if float_onnx is not None else (work_dir / "float.onnx")
    q_onnx = out_onnx if out_onnx is not None else (work_dir / "model.onnx")
    f_pol = float_policy if float_policy is not None else (work_dir / "float.json")

    tok = Tokenizer.from_file(str(tok_path))
    tok.no_padding()
    tok.no_truncation()
    val = load_jsonl(val_file)
    if len(val) != 128:
        raise ValueError(f"expected 128 validation rows, got {len(val)}")
    batches = [tok.encode(row["text"]).ids for row in val]

    quantize_dynamic(
        str(f_onnx),
        str(q_onnx),
        weight_type=QuantType.QInt8,
        op_types_to_quantize=["MatMul", "Gather"],
        reduce_range=True,
    )
    ref = measure(f_onnx, batches)
    dynamic = measure(q_onnx, batches)
    dyn = compare(ref, dynamic)
    passed, failures = evaluate_gate(dyn, len(val), len(ref[0]))
    metrics = {
        "role": role,
        "mode": mode,
        "dynamic": dyn,
        "sequences": len(val),
        "tokens": len(ref[0]),
        "reduce_range": True,
        "thresholds": {
            "max_risk_changes": MAX_RISK_CHANGES,
            "max_token_change_rate": MAX_TOKEN_CHANGE_RATE,
            "max_token_rmse": MAX_TOKEN_RMSE,
            "max_risk_rmse": MAX_RISK_RMSE,
        },
        "parity_gate_passed": passed,
        "parity_gate_failures": failures,
    }
    policy = json.loads(f_pol.read_bytes())
    calibrate(work_dir, dynamic, policy, val, "dynamic")
    (work_dir / "parity4.json").write_text(json.dumps(metrics, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if mode == "export" and not passed:
        raise ValueError("Dynamic INT8 parity acceptance gate failed: " + "; ".join(failures))
    return metrics


def main() -> None:
    parser = argparse.ArgumentParser(description="Round 7 unified Dynamic INT8 export & parity gate")
    parser.add_argument("role", choices=["teacher", "student"])
    parser.add_argument("--mode", choices=["smoke", "export"], default="export")
    parser.add_argument("--work-dir", type=Path, default=Path("."))
    args = parser.parse_args()
    metrics = run_export(args.work_dir, args.role, args.mode)
    print(json.dumps(metrics))


if __name__ == "__main__":
    main()
