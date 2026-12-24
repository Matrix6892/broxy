"""Verify dynamic INT8 against the floating point export and calibrate on synthetic validation.

Enforces explicit INT8 parity acceptance gates during trained checkpoint export (`--mode export`).
"""
import argparse
import json
from pathlib import Path

import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer

# Explicit acceptance thresholds for trained Dynamic INT8 checkpoints (B4 gate):
MAX_RISK_CHANGES = 2        # <= 2 / 128 sequences (1.56%); historical R4/R4.5: 0 / 128
MAX_TOKEN_CHANGE_RATE = 0.06  # <= 6.0% token argmax flips; historical R4/R4.5: 1.15% - 4.41%
MAX_TOKEN_RMSE = 0.75       # historical R4/R4.5: 0.35 - 0.45
MAX_RISK_RMSE = 1.25        # historical R4/R4.5: 0.47 - 0.81


def load(split):
    return [json.loads(row) for row in Path(split + ".jsonl").read_bytes().splitlines()]


def measure(path, batches):
    options = ort.SessionOptions()
    options.intra_op_num_threads = 4
    options.inter_op_num_threads = 1
    session = ort.InferenceSession(path, sess_options=options, providers=["CPUExecutionProvider"])
    scores, risks = [], []
    for ids in batches:
        logits, risk = session.run(None, {"ids": np.asarray([ids], dtype=np.int64)})
        if logits.shape != (1, len(ids), 11) or risk.shape != (1, 2):
            raise ValueError("bad shapes")
        scores.append(logits[0])
        risks.append(risk[0])
    if not np.isfinite(np.concatenate(scores)).all() or not np.isfinite(risks).all():
        raise ValueError("nonfinite outputs")
    return np.concatenate(scores), np.stack(risks)


def compare(ref, candidate):
    logits, risks = candidate
    tokens = int(len(ref[0]))
    token_changes = int((ref[0].argmax(-1) != logits.argmax(-1)).sum())
    risk_changes = int((ref[1].argmax(-1) != risks.argmax(-1)).sum())
    return dict(
        token_changes=token_changes,
        token_change_rate=float(token_changes / max(tokens, 1)),
        risk_changes=risk_changes,
        token_rmse=float(np.mean((ref[0] - logits) ** 2) ** 0.5),
        risk_rmse=float(np.mean((ref[1] - risks) ** 2) ** 0.5),
    )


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


def calibrate(target, scores, policy, val, kind):
    risk = scores[1].astype(np.float64)
    p = np.exp(risk - risk.max(axis=1, keepdims=True))
    p = (p[:, 1] / p.sum(axis=1)).tolist()
    truth = [bool(row["gold_spans"]) for row in val]
    policy["threshold"] = min(
        (i / 100 for i in range(5, 96)),
        key=lambda t: (sum((8 if y else 1) for y, r in zip(truth, p) if y != (r >= t)), abs(t - 0.5)),
    )
    floors = [
        min(score for score, y in zip(p[i : i + 8], truth[i : i + 8]) if y)
        for i in range(0, len(val), 8)
        if any(truth[i : i + 8])
    ]
    rank = int((len(floors) + 1) * 0.2)
    policy["conformal"]["safe_below"] = sorted(floors)[rank - 1] if rank else 0.0
    policy.pop("val_token_acc_export", None)
    policy.update(quantizer=kind, quantized=True)
    (target / "policy.json").write_text(json.dumps(policy))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("role", choices=["teacher", "student"])
    parser.add_argument("--mode", choices=["smoke", "export"], default="export")
    args = parser.parse_args()

    tok = Tokenizer.from_file("tokenizer.json")
    tok.no_padding()
    tok.no_truncation()
    val = load("val")
    if len(val) != 128:
        raise ValueError("expected 128 validation rows")
    batches = [tok.encode(row["text"]).ids for row in val]
    from onnxruntime.quantization import QuantType, quantize_dynamic

    quantize_dynamic(
        "float.onnx",
        "model.onnx",
        weight_type=QuantType.QInt8,
        op_types_to_quantize=["MatMul", "Gather"],
        reduce_range=True,
    )
    ref = measure("float.onnx", batches)
    dynamic = measure("model.onnx", batches)
    dyn = compare(ref, dynamic)
    passed, failures = evaluate_gate(dyn, len(val), len(ref[0]))
    metrics = dict(
        mode=args.mode,
        dynamic=dyn,
        sequences=len(val),
        tokens=len(ref[0]),
        reduce_range=True,
        thresholds=dict(
            max_risk_changes=MAX_RISK_CHANGES,
            max_token_change_rate=MAX_TOKEN_CHANGE_RATE,
            max_token_rmse=MAX_TOKEN_RMSE,
            max_risk_rmse=MAX_RISK_RMSE,
        ),
        parity_gate_passed=passed,
        parity_gate_failures=failures,
    )
    policy = json.loads(Path("float.json").read_bytes())
    calibrate(Path("."), dynamic, policy, val, "dynamic")
    Path("parity4.json").write_text(json.dumps(metrics))
    print(json.dumps(metrics))
    if args.mode == "export" and not passed:
        raise ValueError("Dynamic INT8 parity acceptance gate failed: " + "; ".join(failures))


if __name__ == "__main__":
    main()
