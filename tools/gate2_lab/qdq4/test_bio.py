"""Small synthetic train.py interface, for exporter checks only. No learned outputs."""
import tempfile
import unittest
from pathlib import Path

import numpy as np
import onnx
from onnx import TensorProto as T, helper as h, numpy_helper

from qdq import IdsReader, quantize_bio


def fixture(path):
    def param(name, values):
        return numpy_helper.from_array(np.asarray(values, dtype=np.float32), name=name)

    tensors = [param("table", np.arange(64).reshape(16, 4) / 64)]
    nodes = [h.make_node("Gather", ["table", "ids"], ["s0"], name="/base/embeddings/Gather")]
    for i in range(88):
        part = ("attn/Wqkv", "attn/Wo", "mlp/Wi", "mlp/Wo")[i % 4]
        name = f"/base/layers.{i // 4}/{part}/MatMul"
        tensors.append(param(f"w{i}", np.eye(4)))
        nodes.append(h.make_node("MatMul", [f"s{i}", f"w{i}"], [f"s{i+1}"], name=name))
    tensors.extend([param("bio", np.ones((4, 11))), param("risk_w", np.ones((4, 2)))])
    nodes.extend([
        h.make_node("MatMul", ["s88", "bio"], ["logits"], name="/bio/MatMul"),
        h.make_node("ReduceMean", ["s88"], ["mean"], axes=[1], keepdims=0, name="/ReduceMean"),
        h.make_node("MatMul", ["mean", "risk_w"], ["risk"], name="/risk/MatMul"),
    ])
    graph = h.make_graph(nodes, "fixture", [h.make_tensor_value_info("ids", T.INT64, [1, "tokens"])],
                         [h.make_tensor_value_info("logits", T.FLOAT, [1, "tokens", 11]),
                          h.make_tensor_value_info("risk", T.FLOAT, [1, 2])], tensors)
    onnx.save(h.make_model(graph, opset_imports=[h.make_opsetid("", 17)], ir_version=8), path)


class BioExport(unittest.TestCase):
    def test_reader(self):
        for bad in ([], [[1]], [[1] * 513], [[1.1, 2]], [[-1, 2]], [[256000, 0]], [[[2, 1]]]):
            with self.assertRaises(ValueError):
                IdsReader(bad)
        reader = IdsReader([[2, 1]])
        self.assertEqual(reader.get_next()["ids"].shape, (1, 2))
        self.assertIsNone(reader.get_next())
        reader.rewind()
        self.assertEqual(reader.get_next()["ids"].dtype, np.int64)

    def test_heads_and_boundaries(self):
        with tempfile.TemporaryDirectory() as root:
            src, dst = Path(root) / "fp.onnx", Path(root) / "qdq.onnx"
            fixture(src)
            before = src.read_bytes()
            self.assertEqual(quantize_bio(src, dst, [[2, 1], [2] + [4, 7] * 255 + [1]],
                                          scratch=root)["quantized_projections"], 80)
            self.assertEqual(src.read_bytes(), before)
            fp = {t.name: t for t in onnx.load(src).graph.initializer}
            q = {t.name: t for t in onnx.load(dst).graph.initializer}
            for name in ["table", "w0", "w3", "w84", "w87", "bio", "risk_w"]:
                self.assertEqual(q[name], fp[name])
            with self.assertRaises(FileExistsError):
                quantize_bio(src, src, [[2, 1]], scratch=root)
            with self.assertRaises(ValueError):
                quantize_bio(dst, Path(root) / "bad.onnx", [[2, 1]], scratch=root)
            self.assertFalse((Path(root) / "bad.onnx").exists())


if __name__ == "__main__":
    unittest.main()
