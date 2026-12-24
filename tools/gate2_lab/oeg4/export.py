"""OEG 0.1.0 CPU export. No Hub loader, remote code, benchmarks or training."""
import json
import re
import struct
from pathlib import Path

import numpy as np
import onnx
import onnxruntime as ort
import torch
import transformers
from safetensors.torch import load_file
from transformers import BertConfig, BertForTokenClassification, BertTokenizerFast

SOURCE = Path("input/model.safetensors")
GRAPH = "model.onnx"
ATOL = 5e-4
WORD = re.compile(r"@?\w+(?:[-'.@/:_]\w+)*/?|[^\w\s]")
CASES = [
    "Да.",
    "Запускаем повторную проверку после обеда.",
    "Меня зовут Марина Лунная, живу в Туле на улице Садовой, дом 7.",
    "Телефон восемь девятьсот ноль ноль один два три четыре пять.",
    "Почта test-user@example.invalid, телеграм @demo_example.",
    "🧪  Обращайтесь к\tАнне-Луизе\nИней. Адрес: г. Казань.",
    "Номер паспорта 00 00 123456, выдан вчера.",
    "Минск Минск, затем Минск. Сайт https://example.invalid/a/.",
    "Готово. " * 270 + "Меня зовут Ирина Снежная.",
]


def bert_keys(tensors):
    # The published checkpoint uses the original BERT gamma/beta names.
    # Use the same bijection for PyTorch and the ONNX external byte ranges.
    mapped = {k.replace(".LayerNorm.gamma", ".LayerNorm.weight")
              .replace(".LayerNorm.beta", ".LayerNorm.bias"): v for k, v in tensors.items()}
    if len(mapped) != len(tensors):
        raise ValueError("duplicate LayerNorm key")
    return mapped


class Graph(torch.nn.Module):
    def __init__(self, net):
        super().__init__()
        self.net = net

    def forward(self, ids):
        return self.net(input_ids=ids, attention_mask=torch.ones_like(ids)).logits


def export(net):
    # Keep tensors in the original verified file. The ONNX standard supports
    # byte ranges in a local external data file, independent of its header.
    torch.onnx.export(
        Graph(net).eval(), (torch.ones((1, 13), dtype=torch.int64),), "structure.onnx",
        export_params=False, do_constant_folding=False, opset_version=17, dynamo=False,
        input_names=["ids"], output_names=["logits"],
        dynamic_axes={"ids": {1: "tokens"}, "logits": {1: "tokens"}},
    )
    with SOURCE.open("rb") as f:
        size, = struct.unpack("<Q", f.read(8))
        tensors = bert_keys(json.loads(f.read(size)))
    model = onnx.load("structure.onnx")
    graph = model.graph
    used = set()
    for arg in list(graph.input)[1:]:
        key = arg.name.removeprefix("net.")
        desc = tensors[key]
        start, end = desc["data_offsets"]
        shape = [d.dim_value for d in arg.type.tensor_type.shape.dim]
        if (desc["dtype"] != "F32" or desc["shape"] != shape
                or arg.type.tensor_type.elem_type != onnx.TensorProto.FLOAT
                or end - start != 4 * int(np.prod(shape))):
            raise ValueError("parameter mismatch")
        value = graph.initializer.add(name=arg.name, data_type=onnx.TensorProto.FLOAT,
                                      dims=shape, raw_data=b"")
        onnx.external_data_helper.set_external_data(
            value, location=str(SOURCE), offset=8 + size + start, length=end - start,
        )
        value.ClearField("raw_data")
        used.add(key)
    del graph.input[1:]
    if used != set(net.state_dict()) or graph.input[0].name != "ids":
        raise ValueError("incomplete graph")
    onnx.save(model, GRAPH)
    onnx.checker.check_model(GRAPH, full_check=True)
    return len(used)


def decisions(scores):
    probs = torch.from_numpy(scores).softmax(-1)
    return torch.where(probs[:, 0] <= 0.5, probs[:, 1:].argmax(-1) + 1, 0).tolist()


def spans(text, matches, labels, id2label):
    result = []
    previous = None
    for word, idx in zip(matches, labels, strict=True):
        if idx == 0:
            previous = None
            continue
        kind = id2label[idx].split("-", 1)[1]
        if previous == kind:
            result[-1][1] = word.end()
        else:
            result.append([word.start(), word.end(), kind])
        previous = kind
    addresses = {"CITY", "COUNTRY", "DISTRICT", "HOUSE", "REGION", "STREET"}
    return [dict(substring=text[a:b], kind="address" if k in addresses else "person")
            for a, b, k in result]


def parity(net, tok, params):
    opts = ort.SessionOptions()
    opts.intra_op_num_threads = 4
    opts.inter_op_num_threads = 1
    opts.add_session_config_entry("session.intra_op.allow_spinning", "0")
    session = ort.InferenceSession(GRAPH, opts, providers=["CPUExecutionProvider"])
    maximum, tokens, windows = 0.0, 0, 0
    fixtures = []
    for text in CASES:
        matches = list(WORD.finditer(text))
        words = [m.group() for m in matches]
        enc = tok(words, is_split_into_words=True, return_overflowing_tokens=True,
                  truncation=True, max_length=512, stride=128, padding=True, return_tensors="pt")
        # The reference processes a padded batch. Rust processes one unpadded window at a time.
        expected = net(input_ids=enc.input_ids, attention_mask=enc.attention_mask).logits.numpy()
        labels = [None] * len(words)
        for i, row in enumerate(enc.input_ids):
            n = int(enc.attention_mask[i].sum())
            gold = expected[i, :n]
            actual = session.run(["logits"], {"ids": row[:n].numpy()[None, :]})[0][0]
            if actual.dtype != np.float32 or not np.isfinite(actual).all() or not np.isfinite(gold).all():
                raise ValueError("non-finite or non-FP32 output")
            np.testing.assert_allclose(actual, gold, atol=ATOL, rtol=0)
            np.testing.assert_array_equal(actual.argmax(-1), gold.argmax(-1))
            classes = decisions(gold)
            np.testing.assert_array_equal(decisions(actual), classes)
            maximum = max(maximum, float(np.abs(actual - gold).max()))
            tokens += n
            windows += 1
            for pos, word in enumerate(enc.word_ids(i)[:n]):
                if word is not None and labels[word] is None:
                    labels[word] = classes[pos]
        if None in labels:
            raise ValueError("missing word")
        hits = spans(text, matches, labels, net.config.id2label)
        fixtures.append(dict(text=text, words=words, labels=labels, hits=hits))
    if windows <= len(CASES) or not any(x["hits"] for x in fixtures) or all(x["hits"] for x in fixtures):
        raise ValueError("missing long, positive or negative case")
    report = dict(cases=len(CASES), windows=windows, tokens=tokens, parameters=params,
                  words=sum(len(x["words"]) for x in fixtures), max_abs_error=maximum,
                  atol=ATOL, rtol=0, argmax_mismatches=0, label_mismatches=0,
                  opset=17, device="cpu", dtype="float32", threads=4, torch=torch.__version__,
                  transformers=transformers.__version__, onnx=onnx.__version__, runtime=ort.__version__)
    Path("synthetic.json").write_text(json.dumps(fixtures, ensure_ascii=False) + "\n")
    Path("parity.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report))


torch.set_num_threads(4)
torch.set_num_interop_threads(1)
config = BertConfig.from_json_file("input/config.json")
if config.model_type != "bert" or config.num_labels != 57 or config.id2label[0] != "O":
    raise ValueError("unknown model")
config._attn_implementation = "eager"
with torch.device("meta"):
    model = BertForTokenClassification(config)
# Non-persistent BERT buffers are not in the checkpoint. Build them on CPU.
model.bert.embeddings.position_ids = torch.arange(config.max_position_embeddings)[None, :]
model.bert.embeddings.token_type_ids = torch.zeros_like(model.bert.embeddings.position_ids)
model.load_state_dict(bert_keys(load_file(SOURCE, device="cpu")), strict=True, assign=True)
model.eval()
tokenizer = BertTokenizerFast.from_pretrained("input", local_files_only=True)
with torch.no_grad():
    count = export(model)
    parity(model, tokenizer, count)
