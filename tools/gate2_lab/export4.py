"""Calibrate static INT8 from training only, compare both exports against FP32."""
import json
import sys
from pathlib import Path

import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer
from qdq4.qdq import quantize_bio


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
    return dict(token_changes=int((ref[0].argmax(-1) != logits.argmax(-1)).sum()),
                risk_changes=int((ref[1].argmax(-1) != risks.argmax(-1)).sum()),
                token_rmse=float(np.mean((ref[0]-logits)**2)**.5),
                risk_rmse=float(np.mean((ref[1]-risks)**2)**.5))


def main(role):
    if role not in ("teacher", "student"):
        raise ValueError("bad role")
    tok = Tokenizer.from_file("tokenizer.json")
    tok.no_padding()
    tok.no_truncation()
    train = load("train")
    val = load("val")
    calibration = []
    for index in np.linspace(0, len(train)-1, num=128, dtype=int):
        ids = tok.encode(train[index]["text"]).ids
        calibration.append(ids[:511] + [ids[-1]] if len(ids) > 512 else ids)
    if max(map(max, calibration)) >= tok.get_vocab_size():
        raise ValueError("vocabulary")
    static = Path("static")
    static.mkdir()
    path = static / "model.onnx"
    metrics = quantize_bio("float.onnx", path, calibration, scratch=".",
                           layers=22 if role == "teacher" else 12, reduce_range=True)
    batches = [tok.encode(row["text"]).ids for row in val]
    from onnxruntime.quantization import QuantType, quantize_dynamic
    quantize_dynamic("float.onnx", "model.onnx", weight_type=QuantType.QInt8,
                     op_types_to_quantize=["MatMul", "Gather"], reduce_range=True)
    ref = measure("float.onnx", batches)
    dynamic = measure("model.onnx", batches)
    qdq = measure(str(path), batches)
    metrics.update(dynamic=compare(ref, dynamic), static=compare(ref, qdq),
                   sequences=len(val), tokens=len(ref[0]), reduce_range=True)
    policy = json.loads(Path("float.json").read_bytes())
    for target, scores, kind in [(static, qdq, "static-qdq-reduced"), (Path("."), dynamic, "dynamic")]:
        calibrate(target, scores, policy, val, kind)
    (static/"tokenizer.json").write_bytes(Path("tokenizer.json").read_bytes())
    Path("parity4.json").write_text(json.dumps(metrics))
    print(json.dumps(metrics))


def calibrate(target, scores, policy, val, kind):
    risk = scores[1].astype(np.float64)
    p = np.exp(risk - risk.max(axis=1, keepdims=True))
    p = (p[:, 1]/p.sum(axis=1)).tolist()
    truth = [bool(row["gold_spans"]) for row in val]
    policy["threshold"] = min((i/100 for i in range(5, 96)), key=lambda t:
        (sum((8 if y else 1) for y, r in zip(truth, p) if y != (r >= t)), abs(t-.5)))
    floors = [min(score for score, y in zip(p[i:i+8],truth[i:i+8]) if y)
              for i in range(0,len(val),8) if any(truth[i:i+8])]
    rank = int((len(floors)+1)*.2)
    policy["conformal"]["safe_below"] = sorted(floors)[rank-1] if rank else 0.
    policy.pop("val_token_acc_export", None)
    policy.update(quantizer=kind, quantized=True)
    (target/"policy.json").write_text(json.dumps(policy))


if __name__ == "__main__":
    main(sys.argv[1])
