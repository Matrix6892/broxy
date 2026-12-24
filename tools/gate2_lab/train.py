"""Training and CPU export only. The approved Colab bundle never includes the holdout."""
import json
import random
import sys
import tomllib
from pathlib import Path

import numpy as np
import onnx
import onnxruntime as ort
import torch
from onnxruntime.quantization import QuantType, quantize_dynamic
from safetensors.torch import save_model
from torch import nn
from transformers import AutoModel, AutoTokenizer, set_seed


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def stage(label):
    # Only these fixed labels may cross the diagnostic channel.
    Path("stage.txt").write_text(label + "\n")


stage("tokenizer")
cfg = tomllib.loads(Path("experiment.toml").read_text())
classes = ["outside", "person", "address", "patient", "employee", "commercial_secret"]
round4 = "student" in cfg
smoke = round4 and len(sys.argv) == 4 and sys.argv[1] == "--smoke4"
fit4 = round4 and (smoke or (len(sys.argv) == 3 and sys.argv[1] == "--fit4"))
role = sys.argv[2] if fit4 else "teacher"
if round4:
    import train4
    require(role in ("teacher", "student") and cfg["model"] == "deepvk/RuModernBERT-base"
            and cfg["student"] == "deepvk/RuModernBERT-small" and cfg["method"] == "full"
            and cfg["loss"] == "focal_margin" and not cfg["jepa"]
            and cfg["error_reweight"] == "missing_positive"
            and 1 <= cfg["temperature"] <= 5 and 0 < cfg["distillation_weight"] <= .5, "R4 study")
name, length = cfg["student" if role=="student" else "model"], cfg["max_len"]
families = ("cointegrated/rubert-tiny2", "deepvk/RuModernBERT-base", "deepvk/RuModernBERT-small",
            "jhu-clsp/mmBERT-small", "jhu-clsp/mmBERT-base", "microsoft/mdeberta-v3-base")
gpu, mode = cfg.get("gpu", "T4"), cfg.get("loss", "weighted")
hybrid = cfg.get("jepa", False)
require(name in families and mode in ("weighted", "focal_margin"), "unreviewed study")
require(cfg["method"] in {"head", "full"} and length == 512, "configuration")
require(cfg["batch"] in (8, 16, 32) and 1 <= cfg["epochs"] <= 6, "GPU budget")
require(len(cfg["class_weights"]) == len(classes) and min(cfg["class_weights"]) > 0, "loss")
resume = len(sys.argv) == 3 and sys.argv[1] == "--resume-export"
probe = smoke or resume or (len(sys.argv) == 3 and sys.argv[1] == "--export-probe")
require((round4 and fit4) or (not round4 and (probe or len(sys.argv)==1)), "unknown mode")
if not probe:
    require(gpu in ("T4", "L4", "A100") and torch.cuda.is_available(), "GPU required")
    require(gpu in torch.cuda.get_device_name(0), "different accelerator")
require(not hybrid or (gpu != "T4" and name.endswith("-base") and mode == "focal_margin"), "JEPA budget")
dtype = torch.float16 if gpu == "T4" else torch.bfloat16
require(probe or gpu == "T4" or torch.cuda.is_bf16_supported(), "BF16 required")
set_seed(cfg["seed"])
torch.set_num_threads(2)
revision = cfg["revisions"][name]
source = sys.argv[3] if smoke else (sys.argv[2] if probe else name)
device = "cpu" if probe else "cuda"
tok = AutoTokenizer.from_pretrained(source, local_files_only=probe, revision=revision, use_fast=True, trust_remote_code=False)
require(tok.is_fast and tok.pad_token_id is not None and tok.mask_token_id is not None, "tokenizer")
if round4:
    import hashlib
    from huggingface_hub import hf_hub_download
    origin = Path(source)/"tokenizer.json" if smoke else Path(hf_hub_download(name, "tokenizer.json", revision=revision))
    require(hashlib.sha256(origin.read_bytes()).hexdigest() == cfg["tokenizer_sha256"], "tokenizer digest")
    effective = tok.backend_tokenizer.to_str().encode()
    if role == "teacher":
        Path("tokenizer.sha256").write_text(hashlib.sha256(effective).hexdigest())
    else:
        require(Path("tokenizer.sha256").read_text()==hashlib.sha256(effective).hexdigest(), "tokenizer mismatch")
edges = tok("", add_special_tokens=True).input_ids
require(len(edges) == 2 and tok("текст").input_ids[::len(tok("текст").input_ids)-1] == edges, "edges")


def encode(row):
    text = row["text"]
    # Work in Unicode characters here. Rust uses the same tokenizer with UTF-8 byte offsets.
    owners = [None] * len(text)
    for hit in row["gold_spans"]:
        value = hit["substring"]
        kind = classes.index(hit["kind"])
        require(kind and value.strip(), "empty span")
        i = text.index(value)
        while i >= 0:
            for p in range(i, i + len(value)):
                require(owners[p] in (None, (i, kind)), "conflicting labels")
                owners[p] = (i, kind)
            i = text.find(value, i + 1)
    enc = tok(text, return_offsets_mapping=True, truncation=False)
    require(len(enc.input_ids) <= 4096, "oversize training row")
    target, seen, covered = [], set(), set()
    pieces = enc.tokens()
    for index, (a, b) in enumerate(enc.offset_mapping):
        if pieces[index] == "▁" and index + 1 < len(enc.offset_mapping):
            c, d = enc.offset_mapping[index+1]
            if a == c and b <= d:
                target.append(-100)
                continue
        if a == b:
            target.append(-100)
            continue
        # Byte-level BPE can include a leading space or multiple pieces of one character.
        chars = [j for j in range(a, b) if not text[j].isspace()]
        if not chars:
            target.append(-100)
            continue
        marks = {owners[j] for j in chars}
        if len(marks) > 1:
            # A BPE token can join the final dot of an initial to the next comma.
            require(None in marks and all(owners[j] or not text[j].isalnum() for j in chars),
                    "token straddles a lexical boundary")
            marks.remove(None)
        require(len(marks) == 1, "label crosses token")
        mark = marks.pop()
        covered.update(chars)
        if mark is None:
            target.append(0)
        else:
            target.append(mark[1] * 2 - int(mark not in seen))
            seen.add(mark)
    require(all(not x or i in covered or text[i].isspace() for i, x in enumerate(owners)), "uncovered")
    return enc.input_ids, target, int(bool(seen))


def windows(row):
    ids, tags, truth = encode(row)
    require(ids[0] == edges[0] and ids[-1] == edges[-1], "special token mismatch")
    # Keep the same deployment windows on all architectures.
    if len(ids) <= length:
        return [(ids, tags, truth)]
    start = 1
    result = []
    while start < len(ids)-1:
        end = min(len(ids)-1, start+length-2)
        labels = tags[start:end]
        # The risk head sees the complete window. BIO loss owns each source token once.
        skip = cfg["overlap"] if start > 1 else 0
        supervised = [-100]*skip + labels[skip:]
        result.append(([ids[0]]+ids[start:end]+[ids[-1]], [-100]+supervised+[-100], int(max(labels) > 0)))
        if end == len(ids)-1:
            break
        start = end - cfg["overlap"]
    return result


def load(split, inventory):
    rows = [json.loads(s) for s in Path(split + ".jsonl").read_text().splitlines()]
    variants = cfg["variants"] if split == "train" else 8
    require(variants > 0 and len(rows) % variants == 0, "variant count")
    expected = [f"{split}-{i}-{j}" for i in range(len(rows)//variants) for j in range(variants)]
    require(expected and [r["id"] for r in rows] == expected, "split order")
    for r in rows:
        require(r["text"] not in inventory, "duplicate")
        inventory.add(r["text"])
    encoded = []
    for row in rows:
        try:
            encoded.append(windows(row))
        except (ValueError, IndexError):
            stage(row["id"])
            raise
    return encoded


def groups(rows):
    # Each pair shares variable substitutions. Never infer pairhood from adjacent random rows.
    v = cfg["variants"]
    first = cfg.get("paired_from", len(rows)//v)*v
    require(first <= len(rows) and (len(rows)-first) % (2*v) == 0, "pair structure")
    units = [(sample,) for row in rows[:first] for sample in row]
    for i in range(first, len(rows), 2*v):
        for j in range(v):
            a, c = rows[i+j], rows[i+v+j]
            if len(a) == len(c) == 1:
                require(a[0][2] == 1 and c[0][2] == 0, "counterfactual labels")
                units.append((a[0], c[0]))
            else:
                raise ValueError("counterfactual pair exceeds one window")
    return units


def batches(units):
    buckets = {}
    for unit in units:
        width = max(len(row[0]) for row in unit)
        key = (len(unit), (width+63)//64)
        buckets.setdefault(key, []).append(unit)
    blocks = []
    for (size, bucket), data in buckets.items():
        random.shuffle(data)
        stride = cfg["batch"] // size
        for i in range(0, len(data), stride):
            blocks.append((size, bucket*64, [row for group in data[i:i+stride] for row in group]))
    random.shuffle(blocks)
    return blocks


def pool(hidden, mask):
    if name.startswith("jhu-clsp/"):
        return (hidden * mask.unsqueeze(-1)).sum(1) / mask.sum(1, keepdim=True).clamp_min(1)
    return hidden[:, 0]


class Guard(nn.Module):
    def __init__(self, frozen=False):
        super().__init__()
        if frozen:
            from transformers import AutoConfig
            config_source = Path("teacher-config") if smoke else cfg["model"]
            config = AutoConfig.from_pretrained(config_source, revision=cfg["revisions"][cfg["model"]],
                                                 local_files_only=smoke, trust_remote_code=False)
            self.base = AutoModel.from_config(config, trust_remote_code=False, attn_implementation="eager")
        elif resume:
            # Restore a complete model from the verified checkpoint. No second
            # download of the underlying pretraining weights is necessary.
            from transformers import AutoConfig
            base_config = AutoConfig.from_pretrained(source, local_files_only=True, trust_remote_code=False)
            self.base = AutoModel.from_config(base_config, trust_remote_code=False, attn_implementation="eager")
        else:
            self.base = AutoModel.from_pretrained(source, local_files_only=probe, revision=revision,
                use_safetensors=not name.startswith(("jhu-clsp/", "microsoft/")),
                weights_only=True, trust_remote_code=False, attn_implementation="eager")
        if self.base.config.model_type == "modernbert":
            self.base.config.reference_compile = False
        require(length <= self.base.config.max_position_embeddings, "context")
        if cfg["method"] == "head":
            self.base.requires_grad_(False)
        self.bio = nn.Linear(self.base.config.hidden_size, 2 * len(classes) - 1)
        self.risk = nn.Linear(self.base.config.hidden_size, 2)

    def forward(self, ids, mask=None):
        mask = torch.ones_like(ids) if mask is None else mask
        hidden = self.base(ids, attention_mask=mask)[0]
        return self.bio(hidden), self.risk(pool(hidden, mask))


def batch(chunk):
    width = max(len(x) for x, _, _ in chunk)
    inputs = [x + [tok.pad_token_id] * (width - len(x)) for x, _, _ in chunk]
    targets = [y + [-100] * (width - len(y)) for _, y, _ in chunk]
    return (torch.tensor(inputs, device=device), torch.tensor(targets, device=device),
            torch.tensor([r for _, _, r in chunk], device=device))


stage("alignment")
inventory = set()
raw = load("train", inventory)
units = groups(raw)
pair_count = sum(len(u) == 2 for u in units)
require("paired_from" not in cfg or pair_count == (len(raw)-cfg["paired_from"]*cfg["variants"])//2, "missing pairs")
val_groups = load("val", inventory)
require(all(len(row) == 1 and len(row[0][0]) <= length for row in val_groups), "windowed calibration")
val = [row[0] for row in val_groups]
require(10000 <= len(raw) <= 30000 and len(val) >= 80, "dataset size")
def order_branches(path):
    """Quantization can reorder If before tensors captured by either branch."""
    from graphlib import TopologicalSorter

    def used(node):
        names = set(node.input)
        for attr in node.attribute:
            if attr.type == onnx.AttributeProto.GRAPH:
                branch = attr.g
                local = {v.name for v in (*branch.input, *branch.initializer)}
                local.update(output for child in branch.node for output in child.output)
                names.update({v for child in branch.node for v in used(child)} - local)
        return names - {""}

    model = onnx.load(path)
    nodes = model.graph.node
    owners = {v: idx for idx, node in enumerate(nodes) for v in node.output if v}
    graph = {i: sorted({owners[v] for v in used(node) if v in owners}) for i, node in enumerate(nodes)}
    ordered = [nodes[i] for i in TopologicalSorter(graph).static_order()]
    require(len(ordered) == len(nodes), "missing node")
    del nodes[:]
    nodes.extend(ordered)
    onnx.save(model, path)
    onnx.checker.check_model(path, full_check=True)


stage("weights")
if smoke:
    units = [next(u for u in units if len(u)==1 and len(u[0][0]) < 64),
             next(u for u in units if len(u)==2 and max(len(r[0]) for r in u) < 64)]
    cfg["epochs"] = 1
if fit4:
    noisy = train4.MissingLabel(device)
if fit4 and role == "student":
    frozen = train4.restore(Guard(frozen=True), "teacher", cfg["epochs"]).to(device)
    cache = train4.targets(frozen, units, batches, batch, tok.pad_token_id, device, dtype)
    del frozen
    torch.cuda.empty_cache()
net = Guard()
if resume:
    from safetensors.torch import load_model
    load_model(net, "epoch.safetensors", strict=True, device="cpu")
if not probe:
    net.cuda()
params = list(net.parameters())
if hybrid and not probe:
    # The auxiliary modules have no registration on Guard. Export sees only the two heads.
    from copy import deepcopy
    ema = deepcopy(net.base).requires_grad_(False).eval()
    h = net.base.config.hidden_size
    with torch.random.fork_rng(devices=[0]):
        predictor = nn.Sequential(nn.Linear(h, h), nn.GELU(), nn.Linear(h, h)).cuda()
    params += list(predictor.parameters())
optim = torch.optim.AdamW(params, lr=cfg["learning_rate"])
weights = [cfg["class_weights"][0]] + [w for w in cfg["class_weights"][1:] for _ in range(2)]
weights = torch.tensor(weights, device="cpu" if probe else "cuda", dtype=torch.float32)
scale = torch.amp.GradScaler("cuda", enabled=not probe and dtype == torch.float16,
                             init_scale=64. if round4 or name == "microsoft/mdeberta-v3-base" else 65536.)
F = nn.functional


def objective(chunk, paired, denom, count, valid_total):
    canonical, y, risk = batch(chunk)
    mask = canonical.ne(tok.pad_token_id).long()
    # The same token gets the same perturbation on both sides of a pair,
    # irrespective of position, target or polarity. Refresh each epoch.
    interior = mask.bool() & canonical.ne(edges[0]) & canonical.ne(edges[-1])
    attack = interior & ((canonical * 31 + cfg["seed"] + epoch) % 11 == 0)
    x = canonical.masked_fill(attack, tok.mask_token_id) if paired else canonical
    state = net.base(x, attention_mask=mask)[0]
    logits, seq = net.bio(state), net.risk(pool(state, mask))
    per_tok = F.cross_entropy(logits.flatten(0, 1), y.flatten(), reduction="none")
    valid = y.flatten() != -100
    w = weights[y.flatten().clamp_min(0)] * valid
    if mode == "focal_margin":
        per_tok = per_tok * (1. - torch.exp(-per_tok)).square()
    if fit4:
        w = w * noisy.weights(logits, y, risk).flatten()
    share = len(chunk) / count
    result = (per_tok*w).sum() / denom
    result += cfg["risk_weight"] * share * F.cross_entropy(seq, risk)
    if paired and mode == "focal_margin":
        delta = seq[:, 1].float() - seq[:, 0].float()
        result = result + share*0.15*F.relu(1.5 - delta[::2] + delta[1::2]).mean()
    if fit4 and role=="student":
        return result + cfg["distillation_weight"] * train4.distill(
            logits, seq, y, chunk, cache, cfg["temperature"], valid_total, share)
    if paired and hybrid:
        with torch.no_grad():
            target = pool(ema(canonical, attention_mask=mask)[0], mask).float()
        predicted = predictor(pool(state, mask)).float()
        match = F.cosine_similarity(predicted, target)
        opposite = F.cosine_similarity(predicted, target.reshape(-1,2,target.size(-1)).flip(1).flatten(0,1))
        variance = F.relu(1. - (predicted.var(0, unbiased=False)+1e-4).sqrt()).mean()
        result = result + share*0.1*((1.-match).mean()+F.relu(0.2+opposite-match).mean()+variance)
    return result


label_weights = weights.cpu().tolist()
steps = 0
updates = 0
for epoch in range(0 if probe and not smoke else cfg["epochs"]):
    stage(f"epoch-{epoch}")
    net.train()
    for size, width, chunk in batches(units):
        # Keep a pair in the same microbatch. Bound quadratic attention at long lengths.
        ceiling = {"T4": 12, "L4": 24, "A100": 32}[gpu]
        if name.startswith(("jhu-clsp/", "microsoft/")) and gpu != "A100":
            ceiling = min(ceiling, 6)
        budget = {"T4": 1300, "L4": 2400, "A100": 5500}[gpu]
        quadratic = {"T4": 2, "L4": 4, "A100": 8}[gpu]*512**2
        micro = max(size, min(ceiling, budget//width, quadratic//width**2)//size*size)
        denom = sum(label_weights[y] for _, labels, _ in chunk for y in labels if y >= 0)
        require(denom > 0, "empty batch")
        valid_total = sum(y>=0 for _, labels, _ in chunk for y in labels)
        optim.zero_grad(set_to_none=True)
        for offset in range(0, len(chunk), micro):
            part = chunk[offset:offset + micro]
            with torch.autocast(device, dtype=dtype, enabled=not probe):
                loss = objective(part, size == 2, denom, len(chunk), valid_total)
            require(torch.isfinite(loss), "nonfinite loss")
            scale.scale(loss).backward()
        scale.unscale_(optim)
        nn.utils.clip_grad_norm_(params, 1.0)
        before = scale.get_scale() if fit4 else 0
        scale.step(optim)
        scale.update()
        if fit4 and scale.get_scale() >= before:
            updates += 1
        if hybrid:
            with torch.no_grad():
                torch._foreach_lerp_(list(ema.parameters()), list(net.base.parameters()), 0.01)
        steps += 1
        if not probe and steps == 1:
            require(torch.cuda.max_memory_allocated() < torch.cuda.get_device_properties(0).total_memory * 0.95, "memory budget")
    if fit4:
        noisy.finish()
        require(updates>=steps*.95, "skipped gradient steps")
        train4.checkpoint(net, role, dict(epoch=epoch, steps=steps, updates=updates, role=role, name=name,
            kl_weight=cfg["distillation_weight"] if role=="student" else 0., reweight=noisy.history,
            last_loss=float(loss.detach()), peak_bytes=0 if smoke else torch.cuda.max_memory_allocated()))
        continue
    save_model(net, "epoch.safetensors")
    Path("epoch.json").write_text(json.dumps(dict(epoch=epoch, steps=steps, last_loss=float(loss.detach()),
                                                     peak_bytes=torch.cuda.max_memory_allocated())))
if fit4:
    stage("trained-" + role)
    raise SystemExit(0)
del optim, params
if hybrid and not probe:
    del ema, predictor
torch.cuda.empty_cache()

stage("export")
net.cpu().eval()
if name == "microsoft/mdeberta-v3-base":
    # Keep CPU reference reductions reproducible on the long stress sample.
    torch.set_num_threads(1)
    torch.backends.mkldnn.enabled = False
sample = torch.tensor([val[0][0]])
torch.onnx.export(net, (sample,), "float.onnx", dynamo=False, opset_version=17,
                  input_names=["ids"], output_names=["logits", "risk"],
                  dynamic_axes={"ids": {1: "tokens"}, "logits": {1: "tokens"}})
onnx.checker.check_model("float.onnx", full_check=True)
options = ort.SessionOptions()
options.intra_op_num_threads = 2


def open_model(path):
    # Keep graph fusions out of the PyTorch/ONNX reference comparison only.
    # R4.5 separately measures optimized FP32 vs optimized INT8 on validation.
    if resume and cfg.get("onnx_reference") == "basic" and path == "float.onnx":
        ref = ort.SessionOptions()
        ref.intra_op_num_threads = 2
        ref.inter_op_num_threads = 1
        ref.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_BASIC
        return ort.InferenceSession(path, sess_options=ref, providers=["CPUExecutionProvider"])
    if name == "microsoft/mdeberta-v3-base" and path == "float.onnx":
        ref = ort.SessionOptions()
        ref.intra_op_num_threads = 2
        ref.inter_op_num_threads = 1
        ref.graph_optimization_level = ort.GraphOptimizationLevel.ORT_DISABLE_ALL
        return ort.InferenceSession(path, sess_options=ref, providers=["CPUExecutionProvider"])
    return ort.InferenceSession(path, sess_options=options, providers=["CPUExecutionProvider"])


stage("parity")
session = open_model("float.onnx")
# Probe real token sequences at fixed lengths, including attention boundaries.
# Hundreds of BOS markers never occur in an encoded user document. Preserve
# those pathological cases separately as shape and finite-output diagnostics.
interior = [n for ids, _, _ in val for n in ids[1:-1]]
require(len(interior) >= length, "short validation inventory")
artificial = [[edges[0]]*(n-1)+[edges[-1]] for n in (127, length)]
edges = [edges] + [[edges[0]] + interior[:n-2] + [edges[-1]] for n in (127,length)]
max_delta = 0.
stress_delta = 0.
with torch.no_grad():
    for i, ids in enumerate([r[0] for r in val] + edges):
        stage(f"parity-{i}-{len(ids)}")
        x = torch.tensor([ids])
        outputs = session.run(None, {"ids": x.numpy()})
        for actual, ref in zip(outputs, net(x), strict=True):
            require(np.isfinite(actual).all(), "invalid logits")
            expected = ref.numpy()
            delta = float(np.max(np.abs(actual - expected)))
            max_delta = max(max_delta, delta)
            if probe:
                print("parity", i, len(ids), actual.shape, delta, flush=True)
            if np.isfinite(delta):
                stage(f"parity-{i}-{len(ids)}-{int(delta*1e6)}")
            np.testing.assert_allclose(actual, expected, atol=5e-4, rtol=0.0)
    stage("parity-stress")
    for ids in artificial:
        x = torch.tensor([ids])
        outputs = session.run(None, {"ids": x.numpy()})
        for actual, ref in zip(outputs, net(x), strict=True):
            require(actual.shape == tuple(ref.shape) and np.isfinite(actual).all(), "invalid stress output")
            stress_delta = max(stress_delta, float(np.max(np.abs(actual-ref.numpy()))))
    stage("parity-validation")


def accuracy(model):
    correct, total = 0, 0
    for ids, labels, _ in val:
        logits, _ = model.run(None, {"ids": np.array([ids], dtype=np.int64)})
        expected = np.array(labels)
        valid = expected != -100
        correct += int(((logits[0].argmax(-1) == expected) & valid).sum())
        total += int(valid.sum())
    return correct / total


float_acc = accuracy(session)
del session
stage("quantize")
if cfg["quantize_int8"]:
    quantize_dynamic("float.onnx", "model.onnx", weight_type=QuantType.QInt8,
                     op_types_to_quantize=["MatMul", "Gather"], reduce_range=True)
else:
    Path("float.onnx").rename("model.onnx")
if name == "microsoft/mdeberta-v3-base":
    order_branches("model.onnx")
onnx.checker.check_model("model.onnx")
stage("calibrate")
session = open_model("model.onnx")
# Fit the abstention boundary on the exported model, never on test or holdout text.
for ids in edges:
    logits, risk = session.run(None, {"ids": np.array([ids], dtype=np.int64)})
    require(logits.shape == (1, len(ids), 11) and risk.shape == (1, 2), "invalid shape")
    require(np.isfinite(logits).all() and np.isfinite(risk).all(), "invalid edges")
export_acc = accuracy(session)
if probe and not resume:
    print("validation", float_acc, export_acc, max_delta, stress_delta)
    raise SystemExit(0)
risks, truth = [], []
for ids, _, expected in val:
    logits, risk = session.run(None, {"ids": np.array([ids], dtype=np.int64)})
    require(np.isfinite(logits).all() and np.isfinite(risk).all(), "invalid export")
    risks.append(float(torch.from_numpy(risk).softmax(-1)[0, 1]))
    truth.append(expected)
candidates = [i / 100 for i in range(5, 96)]
threshold = min(candidates, key=lambda t: (
    sum((8 if y else 1) for y, p in zip(truth, risks) if y != int(p >= t)), abs(t - 0.5)))
# Split conformal quantile on one worst positive score per calibration family.
# Diagnostic only. No claim of exchangeability under adaptive attacks.
floors = [min(p for p,y in zip(risks[i:i+8],truth[i:i+8]) if y)
          for i in range(0,len(val),8) if any(truth[i:i+8])]
rank = int((len(floors)+1) * 0.20)
conformal = sorted(floors)[rank-1] if rank else 0.
training = json.loads(Path("epoch.json").read_text())
require(training["epoch"] == cfg["epochs"]-1, "incomplete training")
policy = dict(exported_on_cpu=resume, max_float_delta=max_delta, repeated_bos_delta=stress_delta, conformal=dict(alpha=0.2, groups=len(floors), safe_below=conformal), format="bio-v2", classes=classes, max_len=length, threshold=threshold,
              margin=0.04, model=name, revision=revision, quantized=cfg["quantize_int8"],
              peak_bytes=training["peak_bytes"], last_loss=training["last_loss"],
              examples=len(raw), pairs=pair_count, windows=sum(map(len, raw)), steps=training["steps"], gpu=gpu, jepa=hybrid, loss=mode, validation=len(val), val_token_acc_float=float_acc,
              val_token_acc_export=export_acc)
Path("policy.json").write_text(json.dumps(policy))
tok.backend_tokenizer.save("tokenizer.json")
print("export complete", flush=True)
