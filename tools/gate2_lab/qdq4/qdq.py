"""Static INT8 export from a full FP32 mmBERT-base train.py graph (opset 17)."""
import gc
import re
import shutil
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

import numpy as np
import onnx
import onnxruntime as ort
from onnxruntime.quantization import CalibrationDataReader, QuantType
from onnxruntime.quantization.calibrate import MinMaxCalibrater
from onnxruntime.quantization.qdq_quantizer import QDQQuantizer
from onnxruntime.quantization.quant_utils import load_model_with_shape_infer
from onnxruntime.quantization.shape_inference import quant_pre_process


class IdsReader(CalibrationDataReader):
    """Replay unpadded sequences, one complete window at a time, including both special IDs."""

    def __init__(self, rows):
        self.rows = []
        for row in rows:
            ids = np.asarray(row)
            if (ids.ndim != 1 or not 2 <= ids.size <= 512 or ids.dtype.kind not in "iu"
                    or ids.min() < 0 or ids.max() >= 256000):
                raise ValueError("expected a window of 2..512 mmBERT token IDs")
            self.rows.append(ids.astype(np.int64, copy=True)[None, :])
        if not self.rows:
            raise ValueError("empty calibration set")
        self.rewind()

    def get_next(self):
        row = next(self.iterator, None)
        return None if row is None else {"ids": row}

    def rewind(self):
        self.iterator = iter(self.rows)

    def __len__(self):
        return len(self.rows)


_PROJECTION = re.compile(r"(?:^|/)layers[./](\d+)/(attn/Wqkv|attn/Wo|mlp/Wi|mlp/Wo)/MatMul$")


def _targets(path, outputs, layers=22):
    graph = onnx.load(path, load_external_data=False).graph
    if ([i.name for i in graph.input] != ["ids"]
            or graph.input[0].type.tensor_type.elem_type != onnx.TensorProto.INT64
            or [o.name for o in graph.output] != list(outputs)
            or any(o.type.tensor_type.elem_type != onnx.TensorProto.FLOAT for o in graph.output)):
        raise ValueError("unexpected graph interface")
    if any(n.op_type in {"QuantizeLinear", "DequantizeLinear", "MatMulInteger", "QLinearMatMul"}
           for n in graph.node):
        raise ValueError("expected original FP32 graph")
    weights = {p.name for p in graph.initializer if p.data_type == onnx.TensorProto.FLOAT}
    projections = {}
    for node in graph.node:
        match = _PROJECTION.search(node.name)
        if match and node.op_type == "MatMul" and node.input[1] in weights:
            key = int(match[1]), match[2]
            if key in projections:
                raise ValueError("ambiguous encoder projection")
            projections[key] = node.name
    if layers not in (12, 22) or (layers != 22 and outputs != ("logits", "risk")):
        raise ValueError("unreviewed projection layout")
    expected = {(i, kind) for i in range(layers) for kind in ("attn/Wqkv", "attn/Wo", "mlp/Wi", "mlp/Wo")}
    if projections.keys() != expected:
        raise ValueError(f"unrecognized encoder export: found {len(projections)} of {layers * 4} projections")
    # Only constant-weight projections inside intermediate blocks. Keep the embedding table,
    # first and last blocks, attention products, softmax, norms and both heads FP32.
    return [v for (i, _), v in projections.items() if 0 < i < layers - 1]


def _audit(path, targets):
    graph = onnx.load(path, load_external_data=False).graph
    tensors = {p.name: p for p in graph.initializer}
    producers = {out: n for n in graph.node for out in n.output}
    counts = Counter(n.op_type for n in graph.node)
    found = set()
    for node in graph.node:
        if node.op_type != "MatMul":
            continue
        weight = producers.get(node.input[1])
        if weight is None or weight.op_type != "DequantizeLinear":
            continue
        activation = producers.get(node.input[0])
        if (activation is None or activation.op_type != "DequantizeLinear"
                or tensors[weight.input[0]].data_type != onnx.TensorProto.INT8
                or tensors[activation.input[2]].data_type != onnx.TensorProto.INT8
                or len(tensors[weight.input[1]].dims) != 1):
            raise ValueError("expected signed INT8 activations and per-channel INT8 weights")
        found.add(node.name)
    if found != set(targets) or not counts["QuantizeLinear"] or counts["DynamicQuantizeLinear"]:
        raise ValueError("QDQ coverage mismatch")
    return dict(quantized_projections=len(found), fp32_boundary_projections=8,
                quantize_linear=counts["QuantizeLinear"], dequantize_linear=counts["DequantizeLinear"])


def _calibrate(prep, reader, temp):
    # Same MinMax and QDQ stages as ORT 1.23.2 quantize_static. Calibrate first,
    # so the quantizer does not retain another FP32 graph during inference.
    augmented = Path(temp) / "ranges.onnx"
    calibrator = MinMaxCalibrater(prep, ["MatMul"], augmented_model_path=str(augmented),
                                  use_external_data_format=True)
    calibrator.augment_graph()
    del calibrator.model  # collect_data uses only the session and the output names
    gc.collect()
    options = ort.SessionOptions()
    options.intra_op_num_threads = 2
    options.inter_op_num_threads = 1
    options.graph_optimization_level = ort.GraphOptimizationLevel.ORT_DISABLE_ALL
    calibrator.infer_session = ort.InferenceSession(
        str(augmented), options, providers=["CPUExecutionProvider"])
    calibrator.collect_data(reader)
    return calibrator.compute_data()


def _static_qdq(prep, candidate, targets, ranges, reduce_range=False):
    quantizer = QDQQuantizer(
        load_model_with_shape_infer(prep), per_channel=True, reduce_range=reduce_range,
        weight_qType=QuantType.QInt8, activation_qType=QuantType.QInt8, tensors_range=ranges,
        nodes_to_quantize=targets, nodes_to_exclude=[], op_types_to_quantize=["MatMul"],
        extra_options={"WeightSymmetric": True, "MatMulConstBOnly": True},
    )
    quantizer.quantize_model()
    quantizer.model.save_model_to_file(str(candidate), False)


def _convert(source, output, rows, scratch, outputs, *, discard_probe=False, layers=22, reduce_range=False):
    source, output = Path(source).resolve(strict=True), Path(output)
    if output.exists() or output.is_symlink():
        raise FileExistsError(output)
    reader = IdsReader(rows)
    with TemporaryDirectory(dir=scratch, prefix="mmbert-qdq-") as temp:
        prep, candidate = Path(temp) / "prep.onnx", Path(temp) / "candidate.onnx"
        # Standard ONNX shape inference. Keep exporter node names and prevent
        # fusing protected projections into attention before choosing targets.
        quant_pre_process(str(source), str(prep), skip_optimization=True, skip_symbolic_shape=True)
        targets = _targets(prep, outputs, layers)
        if discard_probe and outputs == ("embeddings",):
            source.unlink()  # disposable compact trace only, never the full BIO graph
        gc.collect()
        with TemporaryDirectory(dir=temp, prefix="calibration-") as folder:
            ranges = _calibrate(prep, reader, folder)
        gc.collect()
        _static_qdq(prep, candidate, targets, ranges, reduce_range)
        prep.unlink()
        gc.collect()
        onnx.checker.check_model(str(candidate))
        report = _audit(candidate, targets)
        report["calibration_windows"] = len(reader)
        if outputs == ("logits", "risk"):
            _check_bio(candidate, reader.rows)
        with candidate.open("rb") as src, output.open("xb") as dest:
            try:
                shutil.copyfileobj(src, dest, length=1024 * 1024)
                dest.flush()
            except BaseException:
                output.unlink()
                raise
        return report


def _check_bio(path, rows):
    options = ort.SessionOptions()
    options.intra_op_num_threads = 2
    options.inter_op_num_threads = 1
    session = ort.InferenceSession(str(path), options, providers=["CPUExecutionProvider"])
    for row in (min(rows, key=lambda a: a.size), max(rows, key=lambda a: a.size)):
        logits, risk = session.run(["logits", "risk"], {"ids": row})
        if (logits.shape != (1, row.size, 11) or risk.shape != (1, 2)
                or not np.isfinite(logits).all() or not np.isfinite(risk).all()):
            raise ValueError("invalid BIO outputs")


def quantize_bio(float_onnx, output_onnx, calibration_ids, *, scratch=None, layers=22, reduce_range=False):
    """Convert train.py float.onnx before dynamic quantization. Never overwrite the input.

    Pass original, unpadded train/calibration windows with special tokens, no labels.
    Returns graph counts. Thresholds and model policy must be calibrated separately.
    """
    return _convert(float_onnx, output_onnx, calibration_ids, scratch, ("logits", "risk"), layers=layers, reduce_range=reduce_range)
