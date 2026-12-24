"""CPU, batch one, entities only. No checkpoint code, hub access or quantisation."""
import gc
from unittest.mock import patch
import json
import os
from pathlib import Path
import resource
import sys

import gliner2
from gliner2 import AutoExtractor
from gliner2.inference.overlap import resolve_overlaps
import numpy as np
import onnx
import onnxruntime as ort
from safetensors import safe_open
import torch
from torch import nn
from torch.nn import functional as F
from torch.onnx import symbolic_helper
import transformers

LABELS = ["ru_pii_person", "ru_pii_location", "ru_pii_date", "ru_pii_phone", "ru_pii_email", "ru_pii"]
INPUT = Path(".broxy/gate2-round4/gliner4/input")
NAMES = ["ids", "words", "queries"]
OUTPUTS = ["hidden", "indices", "valid", "logits", "null_logits"]


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


# The legacy exporter omits the stable= argument. ONNX TopK sorts equal
# values by the lower input index, as needed for GLiNER's stable pool sorts.
@symbolic_helper.parse_args("v", "b", "i", "b")
def stable_sort(graph, value, stable, axis, descending):
    require(stable and axis == -1, "unexpected sort")
    length = graph.op("Shape", value, start_i=-1)
    return graph.op("TopK", value, length, axis_i=-1, largest_i=int(descending), sorted_i=1, outputs=2)


def stable_argsort(graph, *args):
    return stable_sort(graph, *args)[1]


class Extractor(nn.Module):
    def __init__(self, model):
        super().__init__()
        self.encoder = model.encoder
        self.head = model.boundary_head

    def boundaries(self, text):
        # One unpadded example. Concatenate BOS/EOS without indexed writes.
        enc = self.head.boundary_encoder
        left = enc.left_projection(torch.cat((enc.bos_state.view(1, 1, -1), text), 1))
        right = enc.right_projection(torch.cat((text, enc.eos_state.view(1, 1, -1)), 1))
        states = enc.layer_norm(enc.output_projection(torch.cat((left, right), -1)))
        n = states.shape[1]
        pos = torch.arange(n)
        for block in enc.attention_blocks:
            # For an all-valid sequence the local window already includes
            # the diagonal. Avoid exporting an unsupported boolean EyeLike.
            local = (pos[:, None] - pos[None, :]).abs() <= block.window
            qkv = block.qkv_projection(block.norm(states)).view(1, n, 3, block.num_heads, block.head_dim)
            q, k, v = qkv.permute(2, 0, 3, 1, 4).unbind(0)
            attn = F.scaled_dot_product_attention(q, k, v, attn_mask=local.view(1, 1, n, n))
            states = states + block.output_projection(attn.transpose(1, 2).reshape(1, n, -1))
        for layer in enc.refinement_blocks:
            states = layer(states)
        return states

    def forward(self, ids, words, queries):
        hidden = self.encoder(input_ids=ids, attention_mask=torch.ones_like(ids)).last_hidden_state
        text = hidden.index_select(1, words[0])
        query = hidden.index_select(1, queries[0])
        tmask = torch.ones_like(words, dtype=torch.bool)
        qmask = torch.ones_like(queries, dtype=torch.bool)
        states = self.boundaries(text)
        bmask = torch.ones_like(states[:, :, 0], dtype=torch.bool)
        marg = self.head.boundary_query_head(states, bmask, text, tmask, query, qmask)
        # Make the pool's min(64, n) and min(8, k*k) trace-invariant. Only
        # the proposer sees padding. Its mask excludes every added boundary.
        pool = self.head.shared_pool_builder(
            F.pad(states, (0, 0, 0, 64)), F.pad(bmask, (0, 64), value=False), qmask,
            F.pad(marg.start_logits, (0, 64)), F.pad(marg.end_logits, (0, 64)))
        scores, _ = self.head.shared_pool_scorer(
            states, query, qmask, pool, marg.start_logits, marg.end_logits,
            marg.inside_prefix, tmask.sum(1), text, tmask, inside_prefix_mean=marg.inside_prefix_mean)
        null = self.head.null_projection(query).squeeze(-1)
        return hidden, pool.indices, pool.mask, scores.transpose(1, 2), null


def model_cpu():
    require(torch.version.cuda is None and os.environ["HF_HUB_OFFLINE"] == "1", "offline CPU only")
    require((INPUT / "model.safetensors").is_file(), "safetensors required")
    config = json.loads((INPUT / "config.json").read_text())
    require(config["architecture"] == "boundary" and config["token_pooling"] == "first", "routing")
    head = config["boundary_head"]
    for key, value in dict(candidate_pool="shared", pool_boundary_top_k=64, pool_size=512,
                           boundary_attention_window=128, adaptive_threshold=False,
                           pair_temperature=1.0, overlap_policy="flat", abstention_threshold=0.5).items():
        require(head[key] == value, key)
    for filename in ("config.json", "encoder_config/config.json", "tokenizer_config.json"):
        require("auto_map" not in json.loads((INPUT / filename).read_text()), "dynamic code forbidden")
    # GLiNER's internal helper defaults to trust_remote_code even when given
    # a local config. Only allow Transformers' compiled-in DeBERTa loader.
    from_config = transformers.AutoModel.from_config

    def builtin_only(config, **kwargs):
        require(type(config) is transformers.DebertaV2Config, "encoder class")
        kwargs["trust_remote_code"] = False
        return from_config(config, **kwargs)

    with patch.object(transformers.AutoModel, "from_config", side_effect=builtin_only):
        model = AutoExtractor.from_pretrained(str(INPUT), map_location="cpu").float().eval()
    require(type(model.encoder) is transformers.DebertaV2Model, "encoder implementation")
    # Check all parameters, including embeddings, against the actual saved
    # FP32 tensors. A silent half-precision round trip invalidates the oracle.
    weights = model.state_dict()
    with safe_open(INPUT / "model.safetensors", framework="pt", device="cpu") as checkpoint:
        require(set(weights) == set(checkpoint.keys()), "checkpoint keys")
        for name, value in weights.items():
            saved = checkpoint.get_tensor(name)
            require(saved.dtype == value.dtype == torch.float32 and torch.equal(saved, value), name)
    return model


def trace(model, folder):
    torch.onnx.register_custom_op_symbolic("aten::sort", stable_sort, 17)
    torch.onnx.register_custom_op_symbolic("aten::argsort", stable_argsort, 17)
    net = Extractor(model).eval()
    dest = folder / "model.onnx"
    # Keep the 768 MB table out of the exporter's protobuf copies. Trace
    # only the lookup operation, restore every row before running ONNX.
    table = model.encoder.get_input_embeddings()
    values = table.weight.detach().numpy()
    require(values.shape == (250112, 768) and values.dtype == np.float32, "embedding")
    tiny = nn.Embedding.from_pretrained(table.weight[:3].detach().contiguous().clone())
    sample = (torch.ones((1, 64), dtype=torch.long), torch.arange(32, 64)[None], torch.arange(6)[None])
    model.encoder.set_input_embeddings(tiny)
    try:
        torch.onnx.export(net, sample, str(dest), opset_version=17, dynamo=False,
                          input_names=NAMES, output_names=OUTPUTS,
                          dynamic_axes={"ids": {1: "tokens"}, "words": {1: "n_words"},
                                        "queries": {1: "n_queries"}, "hidden": {1: "tokens"},
                                        "logits": {1: "n_queries"}, "null_logits": {1: "n_queries"}})
    finally:
        model.encoder.set_input_embeddings(table)
        torch.onnx.unregister_custom_op_symbolic("aten::sort", 17)
        torch.onnx.unregister_custom_op_symbolic("aten::argsort", 17)
    gc.collect()
    graph = onnx.load(dest)
    embedding, = [v for v in graph.graph.initializer if v.name.endswith("word_embeddings.weight")]
    np.testing.assert_array_equal(onnx.numpy_helper.to_array(embedding), values[:3])
    values.tofile(folder / "embedding.bin")
    embedding.dims[:] = values.shape
    onnx.external_data_helper.set_external_data(embedding, location="embedding.bin", length=values.nbytes)
    embedding.ClearField("raw_data")
    onnx.save(graph, dest)
    del graph, embedding
    gc.collect()
    onnx.checker.check_model(str(dest), full_check=True)
    model.processor.tokenizer.backend_tokenizer.save(str(folder / "tokenizer.json"))


def session(folder):
    opts = ort.SessionOptions()
    opts.intra_op_num_threads = 4
    opts.inter_op_num_threads = 1
    opts.add_session_config_entry("session.intra_op.allow_spinning", "0")
    return ort.InferenceSession(str(folder / "model.onnx"), sess_options=opts, providers=["CPUExecutionProvider"])


def cases():
    probes = [
        ".",
        "Текст без персональных данных.",
        "Иван Петров, телефон +7 999 123-45-67",
        "Получатель: Анна Ивановна Тестова. Дата рождения 09.11.2001. Адрес: г. Самара, улица Тестовая, д. 2.",
        "Контакт demo+test@example.invalid и @example_4. Документ: АБ-123/45!",
        "Петров Пётр, паспорт 0000 000000. Петров Пётр расписался.",
        "Имя: Алена\u0308, фамилия: Южная-Северная. 🙂\nİzmir, ко\u0301д\tTEST_8?",
        "https://example.invalid/ru?id=1\n\twww.example.invalid",
        "Заявление. " * 30 + "Заявитель Иван Петров",
        "Акт. " * 32 + "Врач Мария Белова.",
        "Без изменений. " * 45 + "Почта demo@example.invalid",
        "Приказ утверждён. " * 86 + "Секретарь Ирина Петрова.",
    ]
    for text in probes:
        yield text, LABELS
    yield probes[2], ["ru_pii"]
    yield probes[3], ["ru_pii_date", "ru_pii_person", "ru_pii_location"]
    yield probes[4], [*LABELS, "номер документа"]


def reference(model, text, labels):
    # Observe the public extractor itself, including its schema and decoder.
    captured = {}

    def encoder_hook(module, args, kwargs, output):
        captured["ids"] = kwargs["input_ids"]
        captured["hidden"] = output.last_hidden_state

    def head_hook(module, args, output):
        captured["text"], _, captured["query"], _ = args
        captured["candidates"] = output.candidates
        captured["null"] = output.null_logits

    encoder = model.encoder.register_forward_hook(encoder_hook, with_kwargs=True)
    head = model.boundary_head.register_forward_hook(head_hook)
    try:
        result = model.extract_entities(text, labels, threshold=0.5, include_spans=True, include_confidence=True)
    finally:
        encoder.remove()
        head.remove()
    schema = model.create_schema().entities(labels).build()
    batch = model.processor.collate_fn_inference([(text, schema)], error_policy="raise", architecture="boundary")
    words, queries = batch.text_word_indices, batch.query_marker_indices
    hidden = captured["hidden"]
    require(torch.equal(batch.input_ids, captured["ids"]), "input ids")
    require(torch.equal(hidden.index_select(1, words[0]), captured["text"]), "word routing")
    require(torch.equal(hidden.index_select(1, queries[0]), captured["query"]), "query routing")
    candidates = captured["candidates"]
    require(candidates.valid_mask.all(1).equal(candidates.valid_mask[:, 0]), "shared mask")
    require(candidates.indices.eq(candidates.indices[:, :1]).all(), "shared candidates")
    inputs = [batch.input_ids, words, queries]
    outputs = [hidden, candidates.indices[:, 0], candidates.valid_mask[:, 0],
               candidates.pair_logits, captured["null"]]
    spans = sorted((i, item["start"], item["end"]) for i, label in enumerate(labels)
                   for item in result["entities"][label])
    return batch, [t.numpy() for t in inputs], [t.numpy() for t in outputs], spans


def decode(batch, outputs):
    _, indices, valid, logits, null = outputs
    spans = []
    text = batch.original_texts[0]
    for i, scores in enumerate(torch.from_numpy(logits[0]).sigmoid().numpy()):
        if torch.sigmoid(torch.tensor(null[0, i])).item() > 0.5:
            continue
        pairs = [(float(p), int(s), int(e)) for p, (s, e), use in zip(scores, indices[0], valid[0], strict=True)
                 if use and p >= 0.5]
        for _, start, end in resolve_overlaps(pairs, "flat", score=lambda x: x[0],
                                              start=lambda x: x[1], end=lambda x: x[2]):
            a, b = batch.start_mappings[0][start], batch.end_mappings[0][end - 1]
            if text[a:b].strip():
                spans.append((i, a, b))
    return sorted(spans)


def compare(actual, expected):
    def ordered(outputs):
        _, indices, valid, logits, _ = outputs
        mask = valid[0]
        pairs = indices[0][mask]
        order = np.lexsort((pairs[:, 1], pairs[:, 0]))
        return pairs[order], logits[0][:, mask][:, order]

    for a, e in zip(actual, expected, strict=True):
        require(a.shape == e.shape and a.dtype == e.dtype and np.isfinite(a).all() and np.isfinite(e).all(),
                "invalid output shape, dtype, or non-finite value")
    got, scores = ordered(actual)
    wanted, ref_scores = ordered(expected)
    np.testing.assert_array_equal(got, wanted)
    errors = {}
    for name, a, e, tol in [("hidden", actual[0], expected[0], 5e-4),
                             ("logits", scores, ref_scores, 2e-3),
                             ("null_logits", actual[-1], expected[-1], 5e-4)]:
        errors[name] = float(np.max(np.abs(a - e)))
        np.testing.assert_allclose(a, e, atol=tol, rtol=0.0, equal_nan=False, err_msg=name)
    return errors


def verify(model, folder):
    sess = session(folder)
    facts, fixtures = [], []
    oracle = bytearray()
    for i, (text, labels) in enumerate(cases()):
        batch, inputs, expected, spans = reference(model, text, labels)
        actual = sess.run(OUTPUTS, dict(zip(NAMES, inputs, strict=True)))
        n, w, q = (v.shape[1] for v in inputs)
        print("parity", i, n, w, q, len(spans), flush=True)
        require(decode(batch, expected) == spans, "oracle decoder mismatch")
        errors = compare(actual, expected)
        require(decode(batch, actual) == spans, "ONNX decoder mismatch")
        facts.append(dict(tokens=n, words=w, queries=q, spans=len(spans),
                          candidates=int(actual[2].sum()), max_abs=errors))

        def byte(pos):
            return len(text[:pos].encode("utf-8"))

        offsets = [(byte(start), byte(end)) for start, end in
                   zip(batch.start_mappings[0], batch.end_mappings[0], strict=True)]
        # Keep reference tensors for the separate Rust ORT build. Store
        # scores in lexicographic (start,end) order, independent of pool rank.
        hidden, pairs, mask, scores, null = expected
        keys = pairs[0][mask[0]]
        order = np.lexsort((keys[:, 1], keys[:, 0]))
        for tensor in (hidden, null, scores[0][:, mask[0]][:, order].T):
            oracle.extend(tensor.astype("<f4", copy=False).tobytes())
        fixtures.append(dict(text=text, labels=labels, offsets=offsets, keys=keys[order].tolist(),
                             spans=[(k, byte(s), byte(e)) for k, s, e in spans],
                             **{key: array[0].tolist() for key, array in zip(NAMES, inputs, strict=True)}))
    require(any(row["spans"] == 0 for row in facts) and any(row["spans"] > 1 for row in facts)
            and max(row["tokens"] for row in facts) > 512 and max(row["words"] for row in facts) > 128,
            "missing boundary or positive/negative probes")
    versions = {module.__name__: module.__version__ for module in (gliner2, torch, transformers, onnx, ort, np)}
    report = dict(versions=versions, labels=LABELS, threshold=0.5, cases=facts, device="cpu",
                  max_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    (folder / "fp32.bin").write_bytes(oracle)
    (folder / "fixtures.json").write_text(json.dumps(fixtures, ensure_ascii=False))
    (folder / "parity.json").write_text(json.dumps(report, indent=2) + "\n")
    print("verified", len(facts), "cases", report["max_rss_kib"], "KiB", flush=True)


if __name__ == "__main__":
    torch.set_num_threads(4)
    torch.set_num_interop_threads(1)
    output = Path(sys.argv[1])
    output.mkdir()
    checkpoint_model = model_cpu()
    with torch.no_grad():
        trace(checkpoint_model, output)
        verify(checkpoint_model, output)
