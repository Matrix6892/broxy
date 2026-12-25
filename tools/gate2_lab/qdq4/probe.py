"""One short-lived process per stage to bound ONNX/protobuf peak memory."""
import hashlib
import json
import os
import resource
import sys
from collections import Counter
from importlib.metadata import version
from pathlib import Path

import numpy as np
import onnx
import onnxruntime as ort


def read(name):
    return json.loads(Path(name).read_text())


def save(name, data):
    Path(name).write_text(json.dumps(data, indent=2, allow_nan=False) + "\n")


def identity(path):
    with path.open("rb") as src:
        return {"bytes": path.stat().st_size, "sha256": hashlib.file_digest(src, "sha256").hexdigest()}


def inspect_fp32():
    onnx.checker.check_model("float.onnx", full_check=True)
    graph = onnx.load("float.onnx").graph
    names = [n.name for n in graph.node if n.op_type == "MatMul"]
    print("MatMul count", len(names), "sample", names[:6], flush=True)
    return {"matmul": len(names)}


def dynamic():
    from onnxruntime.quantization import QuantType, quantize_dynamic

    # Same arguments as train.py, including Gather's global per-tensor scale.
    quantize_dynamic("float.onnx", "dynamic.onnx", weight_type=QuantType.QInt8,
                     op_types_to_quantize=["MatMul", "Gather"], reduce_range=True)
    onnx.checker.check_model("dynamic.onnx")
    graph = onnx.load("dynamic.onnx").graph
    counts = Counter(n.op_type for n in graph.node)
    rows = read("source.json")["compact_rows"]
    table, = [t for t in graph.initializer if list(t.dims) == [rows, 768]]
    params = {p.name: p for p in graph.initializer}
    scale = onnx.numpy_helper.to_array(params[table.name.removesuffix("_quantized") + "_scale"])
    if (table.data_type not in (onnx.TensorProto.INT8, onnx.TensorProto.UINT8)
            or scale.size != 1 or not scale.item() > 0 or counts["MatMulInteger"] != 88):
        raise ValueError("unexpected Dynamic INT8 graph")
    return {"matmul_integer": counts["MatMulInteger"], "table_dtype": onnx.TensorProto.DataType.Name(
        table.data_type), "table_scale": float(scale.item())}


def infer(name, sequences):
    opts = ort.SessionOptions()
    opts.intra_op_num_threads = 3
    opts.inter_op_num_threads = 1
    model = name
    if name == "noopt":
        opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_DISABLE_ALL
        model = "float"
    session = ort.InferenceSession(model + ".onnx", sess_options=opts, providers=["CPUExecutionProvider"])
    if session.get_providers() != ["CPUExecutionProvider"]:
        raise RuntimeError("unexpected execution provider")
    for i, seq in enumerate(sequences):
        output, = session.run(["embeddings"], {"ids": np.array([seq], dtype=np.int64)})
        if output.shape != (1, len(seq), 768) or not np.isfinite(output).all():
            raise ValueError("invalid embedding")
        np.save(f"{name}-{i}.npy", output)


def errors(reference, candidate):
    ref, actual = np.vstack(reference).astype(np.float64), np.vstack(candidate).astype(np.float64)
    diff = actual - ref
    norms = np.linalg.norm(actual, axis=1) * np.linalg.norm(ref, axis=1)
    if (norms <= 0).any():
        raise ValueError("zero embedding")
    distance = 1 - np.clip((actual * ref).sum(1) / norms, -1.0, 1.0)
    return dict(vectors=len(ref), mae=float(np.abs(diff).mean()), max_abs=float(np.abs(diff).max()),
                rmse=float(np.sqrt(np.square(diff).mean())),
                relative_l2=float(np.linalg.norm(diff) / np.linalg.norm(ref)),
                cosine_distance_mean=float(distance.mean()), cosine_distance_p95=float(np.quantile(distance, .95)),
                cosine_distance_max=float(distance.max()))


def compare(sequences, *, baseline=False):
    def load(name):
        return [np.load(f"{name}-{i}.npy", allow_pickle=False)[0] for i in range(len(sequences))]

    def pool(items):
        return [a.mean(axis=0, dtype=np.float64) for a in items]

    fp = load("float")
    variants = ["dynamic"] if baseline else ["dynamic", "static"]
    report = dict(source=read("source.json"), provider="CPUExecutionProvider", max_cpus=len(os.sched_getaffinity(0)),
                  versions={name: version(name) for name in ("numpy", "torch", "transformers", "onnx", "onnxruntime")},
                  graphs={n: read(n + ".json") for n in ["float", *variants]})
    eager = load("eager")
    for key, series in (("fp32", fp), ("fp32_noopt", load("noopt"))):
        stats = errors(eager, series)
        # train.py applies this tolerance to BIO logits. Record it as a
        # diagnostic on raw embeddings even when it fails, retaining all rows.
        stats["within_5e_4"] = stats["max_abs"] <= 5e-4
        stats["max_abs_by_length"] = {
            str(len(x)): float(np.abs(x - y).max()) for x, y in zip(eager, series, strict=True)}
        report[key + "_vs_full_eager"] = stats
        print(key, "vs_eager", stats["max_abs"], stats["relative_l2"], flush=True)
    for name in variants:
        other = load(name)
        report[name + "_vs_fp32"] = dict(
            token=errors(fp, other),
            interior=errors([x[1:-1] for x in fp], [x[1:-1] for x in other]),
            mean_pool=errors(pool(fp), pool(other)),
            by_length=[dict(length=len(x), **errors([x], [y])) for x, y in zip(fp, other, strict=True)])
    save("baseline.json" if baseline else "report.json", report)


def main(stage):
    data = read("sequences.json")
    if stage == "float":
        detail = inspect_fp32()
    elif stage == "dynamic":
        detail = dynamic()
    elif stage == "static":
        from qdq import _convert
        detail = _convert("float.onnx", "static.onnx", data["fit"], ".", ("embeddings",), discard_probe=True)
    elif stage.startswith("infer-"):
        infer(stage.removeprefix("infer-"), data["test"])
        return
    elif stage in {"baseline", "compare"}:
        compare(data["test"], baseline=stage == "baseline")
        return
    else:
        raise ValueError("unknown stage")
    save(stage + ".json", {**identity(Path(stage + ".onnx")), **detail})


if __name__ == "__main__":
    if len(os.sched_getaffinity(0)) > 4:
        raise RuntimeError("CPU limit")
    main(sys.argv[1])
    print("ok", sys.argv[1], "peak_kib", resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
