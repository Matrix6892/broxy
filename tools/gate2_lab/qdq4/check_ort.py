"""Run the same static graph with and without ORT optimizations, against the original FP32."""
from pathlib import Path
import sys

import numpy as np
import onnxruntime as ort

from probe import errors, identity, read, save


def measure(model, cases, level):
    options = ort.SessionOptions()
    options.intra_op_num_threads = 3
    options.inter_op_num_threads = 1
    options.graph_optimization_level = level
    session = ort.InferenceSession(model, options, providers=["CPUExecutionProvider"])
    return [session.run(["embeddings"], {"ids": np.array([seq], np.int64)})[0][0] for seq in cases]


if __name__ == "__main__":
    report = read(sys.argv[1])
    if read("source.json") != report["source"]:
        raise ValueError("changed source data")
    cases = read("sequences.json")["test"]
    reference = [np.load(f"float-{i}.npy", allow_pickle=False)[0] for i in range(len(cases))]
    optimized = measure("static.onnx", cases, ort.GraphOptimizationLevel.ORT_ENABLE_ALL)
    plain = measure("static.onnx", cases, ort.GraphOptimizationLevel.ORT_DISABLE_ALL)
    result = dict(
        fp32_sha256=read("float.json")["sha256"],
        static_sha256=identity(Path("static.onnx"))["sha256"],
        same_fp32_graph=read("float.json")["sha256"] == report["graphs"]["float"]["sha256"],
        same_static_graph=identity(Path("static.onnx"))["sha256"] == report["graphs"]["static"]["sha256"],
        optimized_vs_float=errors(reference, optimized), noopt_vs_float=errors(reference, plain),
        noopt_vs_optimized=errors(optimized, plain),
    )
    save("ort-check.json", result)
