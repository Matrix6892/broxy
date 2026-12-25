"""Round 7 (`ft7`) warm-start training, independent `canary-dev-v2` selection, and FP32 ONNX export.

Incorporates ALL Astra 6.3 XHigh P0 & P1 adjustments:
- FP32 warm-start from sealed `R4 dual3` master weights (`max_init_weight_delta == 0.0`, no FP16 loss!).
- Two-tier FP32 L2-SP computed ONCE per optimizer step (`weight_decay=0.0`).
- Clean mutually exclusive ablation flags: `--warm-start-only` vs `--recall-anchor`.
- Fixed Astra P0-3 logit-norm conflict: two-sided cap on `teacher` (`base`), positive-side ONLY cap
  on `student` (`small`) preserving `Stage::Cascade` `t_safe_low = 0.002` (`logit < -6.21`).
- Fixed positive-floor + clean-ceiling contrastive loss (`ReLU(2.5 - Δ_priv) + ReLU(Δ_pub - (-1.5))`
  so `(2.5, 0.5)` is rejected!).
- Viterbi-compensated `1.35×` `B-*` BIO class weight + `MissingLabel` strictly on legacy unpaired rows.
- Replay ID & metadata tracking through bucketing + input-aligned live teacher/R4 targets on masked `x`
  + batch-normalized positive losses across microbatches (skipping empty masks, zero NaNs).
- Independent `canary-dev-v2` mid-training callback every 0.5 epoch (exact PyTorch-Rust Viterbi,
  restores `train()` mode, separate `40-min` wall-clock budget, fails closed if no feasible checkpoint,
  restores selected teacher before distillation, keeps legacy `R3 val` strictly for reporting!).

Zero `assert` statements (safe under `python3 -O`).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import random
import sys
import time
import tomllib
from pathlib import Path

import numpy as np
import onnx
import onnxruntime as ort
import torch
from safetensors.torch import load_file
from tokenizers import Tokenizer
from torch import nn
from torch.nn import functional as F
from transformers import AutoConfig, AutoModel, AutoTokenizer, set_seed

sys.path.insert(0, str(Path(__file__).resolve().parent))
import canary_cb_r7 as canary_cb  # noqa: E402
import train4_r7 as t4  # noqa: E402

CLASSES = ["outside", "person", "address", "patient", "employee", "commercial_secret"]
HARD_BUCKETS = frozenset({
    "icd10_and_short_patient",
    "short_and_procurement_commercial",
    "informal_and_regional_address",
    "addr_city_fullspan",
    "unparenthesized_employee_quasi",
    "typo_and_split_doc_ids",
})


def require(ok: bool, reason: str) -> None:
    if not ok:
        raise ValueError(reason)


def stage(label: str) -> None:
    Path("stage.txt").write_text(label + "\n", encoding="utf-8")


def parse_args(argv: list[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Round 7 (ft7) training and CPU export")
    mode_grp = p.add_mutually_exclusive_group(required=True)
    mode_grp.add_argument("--fit7", choices=["teacher", "student"], help="Full GPU training for role")
    mode_grp.add_argument("--smoke7", nargs=2, metavar=("ROLE", "MODEL_DIR"), help="Offline CPU smoke test")
    mode_grp.add_argument("--resume-export", metavar="MODEL_DIR", help="CPU FP32 ONNX export from checkpoint")

    abl_grp = p.add_mutually_exclusive_group()
    abl_grp.add_argument("--recall-anchor", dest="ablation", action="store_const", const="recall-anchor")
    abl_grp.add_argument("--warm-start-only", dest="ablation", action="store_const", const="warm-start-only")
    p.set_defaults(ablation="recall-anchor")

    p.add_argument("--init-weights", type=str, default=None, help="Path to FP32 R4 dual3 master safetensors")
    p.add_argument(
        "--r4-teacher-fallback", type=str, default=None,
        help="Optional verified FP32 init_teacher.safetensors path for student distillation when teacher failed closed",
    )
    p.add_argument("--canary", type=str, default="canary_dev_v2.jsonl", help="Disjoint canary-dev-v2 JSONL")
    p.add_argument("--wall-budget-secs", type=float, default=2400.0, help="Cumulative 40-min training wall-clock budget")
    p.add_argument(
        "--deadline-monotonic", type=float, default=None,
        help="Shared cumulative time.monotonic() deadline across teacher and student (overrides wall-budget start)",
    )
    p.add_argument("--smoke-steps", type=int, default=2, help="Optimizer steps in --smoke7 mode")
    return p.parse_args(argv)


def resolve_row_bucket(row: dict) -> str:
    """Resolve hard-stratum bucket from either `bucket` or `stratum` metadata field."""
    for key in ("bucket", "stratum"):
        val = row.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def compute_risk_weight_mult(
    row: dict,
    truth: int,
    w_pos_std: float,
    w_pos_hard: float,
    *,
    is_replay: bool = False,
    w_pos_replay: float = 1.0,
) -> float:
    if truth == 0:
        return 1.0
    if is_replay:
        return float(w_pos_replay)
    if resolve_row_bucket(row) in HARD_BUCKETS:
        return float(w_pos_hard)
    return float(w_pos_std)


def step_with_scaler(
    optim: torch.optim.Optimizer,
    scheduler: torch.optim.lr_scheduler.LRScheduler,
    scaler: torch.amp.GradScaler,
    all_params: list[torch.nn.Parameter],
    max_norm: float = 1.0,
) -> tuple[float, bool]:
    """Unscale, clip gradients, and step optimizer/scheduler while preserving native AMP GradScaler backoff.

    Only fails closed on nonfinite `grad_norm` when `not scaler.is_enabled()` (CPU / BF16);
    when FP16 GradScaler IS enabled, allows `scaler.step(optim)` + `scaler.update()` to skip
    the overflowed step and halve scale without advancing `scheduler.step()` or `updates`.
    """
    scaler.unscale_(optim)
    grad_norm = nn.utils.clip_grad_norm_(all_params, max_norm)
    scaler_enabled = bool(scaler.is_enabled())
    if not scaler_enabled:
        require(torch.isfinite(grad_norm).item(), "nonfinite grad norm")
    before = float(scaler.get_scale()) if scaler_enabled else 1.0
    scaler.step(optim)
    scaler.update()
    did_update = (not scaler_enabled) or (float(scaler.get_scale()) >= before)
    if did_update:
        scheduler.step()
    return float(grad_norm.item()), did_update


def effective_b_tag_boost(cfg: dict, ablation: str) -> float:
    """Return 1.0 under `--warm-start-only` (clean baseline ablation), else configured `b_tag_boost`."""
    return float(cfg.get("b_tag_boost", 1.35)) if ablation == "recall-anchor" else 1.0


def build_bio_weights(class_weights: list[float], b_boost: float) -> list[float]:
    require(len(class_weights) == len(CLASSES) and min(class_weights) > 0, "invalid class_weights")
    require(b_boost >= 1.0, "b_tag_boost must be >= 1.0")
    out = [float(class_weights[0])]
    for w in class_weights[1:]:
        out.append(round(float(w) * float(b_boost), 6))  # B-*
        out.append(float(w))                             # I-*
    require(len(out) == 11, "bio weight width")
    return out


class Guard(nn.Module):
    def __init__(self, model_name: str, cfg: dict, source: str, *, local_only: bool, from_config_only: bool = False):
        super().__init__()
        self.model_name = model_name
        revision = cfg["revisions"][model_name]
        if from_config_only:
            config = AutoConfig.from_pretrained(
                source, revision=revision, local_files_only=local_only, trust_remote_code=False,
            )
            self.base = AutoModel.from_config(config, trust_remote_code=False, attn_implementation="eager")
        else:
            self.base = AutoModel.from_pretrained(
                source,
                local_files_only=local_only,
                revision=revision,
                use_safetensors=True,
                weights_only=True,
                trust_remote_code=False,
                attn_implementation="eager",
            )
        if self.base.config.model_type == "modernbert":
            self.base.config.reference_compile = False
        require(cfg["max_len"] <= self.base.config.max_position_embeddings, "context")
        self.bio = nn.Linear(self.base.config.hidden_size, 2 * len(CLASSES) - 1)
        self.risk = nn.Linear(self.base.config.hidden_size, 2)

    def forward(self, ids: torch.Tensor, mask: torch.Tensor | None = None):
        mask = torch.ones_like(ids) if mask is None else mask
        hidden = self.base(ids, attention_mask=mask)[0]
        return self.bio(hidden), self.risk(hidden[:, 0])


def encode_row(row: dict, tok, edges: list[int], length: int, overlap: int) -> list[tuple[list[int], list[int], int]]:
    text = row["text"]
    owners: list[tuple[int, int] | None] = [None] * len(text)
    for hit in row["gold_spans"]:
        value = hit["substring"]
        kind = CLASSES.index(hit["kind"])
        require(kind > 0 and bool(value.strip()), "empty span")
        i = text.index(value)
        while i >= 0:
            for p in range(i, i + len(value)):
                require(owners[p] in (None, (i, kind)), "conflicting labels")
                owners[p] = (i, kind)
            i = text.find(value, i + 1)
    enc = tok(text, return_offsets_mapping=True, truncation=False)
    require(len(enc.input_ids) <= 4096, "oversize training row")
    target: list[int] = []
    seen: set[tuple[int, int]] = set()
    covered: set[int] = set()
    pieces = enc.tokens()
    for index, (a, b) in enumerate(enc.offset_mapping):
        if pieces[index] == "▁" and index + 1 < len(enc.offset_mapping):
            c, d = enc.offset_mapping[index + 1]
            if a == c and b <= d:
                target.append(-100)
                continue
        if a == b:
            target.append(-100)
            continue
        chars = [j for j in range(a, b) if not text[j].isspace()]
        if not chars:
            target.append(-100)
            continue
        marks = {owners[j] for j in chars}
        if len(marks) > 1:
            require(
                None in marks and all(owners[j] or not text[j].isalnum() for j in chars),
                "token straddles a lexical boundary",
            )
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

    ids = list(enc.input_ids)
    truth = int(bool(seen))
    require(ids[0] == edges[0] and ids[-1] == edges[-1], "special token mismatch")
    if len(ids) <= length:
        return [(ids, target, truth)]
    start = 1
    result: list[tuple[list[int], list[int], int]] = []
    while start < len(ids) - 1:
        end = min(len(ids) - 1, start + length - 2)
        labels = target[start:end]
        skip = overlap if start > 1 else 0
        supervised = [-100] * skip + labels[skip:]
        result.append((
            [ids[0]] + ids[start:end] + [ids[-1]],
            [-100] + supervised + [-100],
            int(max(labels) > 0),
        ))
        if end == len(ids) - 1:
            break
        start = end - overlap
    return result


def load_train_units(
    cfg: dict,
    tok,
    edges: list[int],
    ablation: str,
    inventory: set[str],
) -> tuple[list[tuple[t4.WindowRecord, ...]], int, int]:
    rows = [json.loads(s) for s in Path("train.jsonl").read_text(encoding="utf-8").splitlines() if s.strip()]
    variants = cfg["variants"]
    require(variants > 0 and len(rows) % variants == 0, "variant count")
    expected_ids = [f"train-{i}-{j}" for i in range(len(rows) // variants) for j in range(variants)]
    require(bool(expected_ids) and [r["id"] for r in rows] == expected_ids, "split order")
    replay_count = int(cfg.get("replay_count", len(rows)))
    legacy_paired_from = int(cfg.get("legacy_paired_from", cfg.get("paired_from", len(rows))))
    paired_from = int(cfg.get("paired_from", len(rows) // variants)) * variants
    data7_oversample = int(cfg.get("data7_oversample", 1))
    require(1 <= data7_oversample <= 10, f"bad data7_oversample={data7_oversample}")
    require(0 <= legacy_paired_from <= replay_count <= len(rows), "bad replay/legacy boundaries")
    require(paired_from <= len(rows) and (len(rows) - paired_from) % (2 * variants) == 0, "pair structure")

    replay_texts: set[str] = set()
    data7_text_counts: dict[str, int] = {}
    for idx, r in enumerate(rows):
        txt = r["text"]
        if idx < replay_count:
            require(txt not in inventory, "duplicate train row")
            inventory.add(txt)
            replay_texts.add(txt)
        else:
            require(txt not in replay_texts, "data7 row duplicates replay row")
            c = data7_text_counts.get(txt, 0) + 1
            require(c <= data7_oversample, "duplicate train row")
            if data7_oversample > 1 and "oversample_copy" in r:
                require(r["oversample_copy"] == c - 1, f"bad oversample_copy for {r['id']}")
            data7_text_counts[txt] = c
            inventory.add(txt)

    w_pos_replay = float(cfg.get("risk_replay_pos_weight", 1.0)) if ablation == "recall-anchor" else 1.0
    w_pos_std = float(cfg.get("risk_pos_weight", 2.5)) if ablation == "recall-anchor" else 1.0
    w_pos_hard = float(cfg.get("risk_hard_pos_weight", 3.5)) if ablation == "recall-anchor" else 1.0

    encoded_rows: list[list[t4.WindowRecord]] = []
    next_win_id = 0
    for idx, row in enumerate(rows):
        is_replay = idx < replay_count
        is_legacy_unpaired = idx < legacy_paired_from
        try:
            wins = encode_row(row, tok, edges, cfg["max_len"], cfg["overlap"])
        except (ValueError, IndexError):
            stage(row["id"])
            raise
        recs: list[t4.WindowRecord] = []
        for ids, labels, truth in wins:
            rmult = compute_risk_weight_mult(
                row, truth, w_pos_std, w_pos_hard,
                is_replay=is_replay, w_pos_replay=w_pos_replay,
            )
            recs.append(t4.WindowRecord(
                win_id=next_win_id,
                row_id=row["id"],
                ids=ids,
                labels=labels,
                truth=truth,
                is_replay=is_replay,
                is_legacy_unpaired=is_legacy_unpaired,
                risk_weight_mult=rmult,
            ))
            next_win_id += 1
        encoded_rows.append(recs)

    units: list[tuple[t4.WindowRecord, ...]] = [
        (rec,) for recs in encoded_rows[:paired_from] for rec in recs
    ]
    for i in range(paired_from, len(encoded_rows), 2 * variants):
        for j in range(variants):
            a, c = encoded_rows[i + j], encoded_rows[i + variants + j]
            require(len(a) == 1 and len(c) == 1, "counterfactual pair exceeds one window")
            require(a[0].truth == 1 and c[0].truth == 0, "counterfactual labels")
            units.append((a[0], c[0]))

    pair_count = sum(1 for u in units if len(u) == 2)
    require(pair_count == (len(rows) - paired_from) // 2, "missing pairs")
    return units, len(rows), pair_count


def load_val_windows(tok, edges: list[int], length: int, overlap: int, inventory: set[str]):
    rows = [json.loads(s) for s in Path("val.jsonl").read_text(encoding="utf-8").splitlines() if s.strip()]
    require(len(rows) >= 80 and len(rows) % 8 == 0, "val size")
    expected = [f"val-{i}-{j}" for i in range(len(rows) // 8) for j in range(8)]
    require([r["id"] for r in rows] == expected, "val split order")
    out = []
    for r in rows:
        require(r["text"] not in inventory, "val duplicate with train")
        inventory.add(r["text"])
        wins = encode_row(r, tok, edges, length, overlap)
        require(len(wins) == 1 and len(wins[0][0]) <= length, "windowed val")
        out.append(wins[0])
    return out


def make_batches(units: list[tuple[t4.WindowRecord, ...]], batch_size: int):
    """Bucket units by (unit_size, length_bucket) while preserving WindowRecord replay metadata."""
    buckets: dict[tuple[int, int], list[tuple[t4.WindowRecord, ...]]] = {}
    for unit in units:
        width = max(len(rec.ids) for rec in unit)
        key = (len(unit), (width + 63) // 64)
        buckets.setdefault(key, []).append(unit)
    blocks = []
    for (size, bucket), data in buckets.items():
        random.shuffle(data)
        stride = max(1, batch_size // size)
        for i in range(0, len(data), stride):
            blocks.append((size, bucket * 64, [rec for group in data[i : i + stride] for rec in group]))
    random.shuffle(blocks)
    return blocks


def collate_chunk(chunk: list[t4.WindowRecord], pad_id: int, device: str):
    width = max(len(rec.ids) for rec in chunk)
    inputs = [rec.ids + [pad_id] * (width - len(rec.ids)) for rec in chunk]
    targets = [rec.labels + [-100] * (width - len(rec.labels)) for rec in chunk]
    return (
        torch.tensor(inputs, device=device, dtype=torch.long),
        torch.tensor(targets, device=device, dtype=torch.long),
        torch.tensor([rec.truth for rec in chunk], device=device, dtype=torch.long),
        torch.tensor([rec.is_replay for rec in chunk], device=device, dtype=torch.bool),
        torch.tensor([rec.is_legacy_unpaired for rec in chunk], device=device, dtype=torch.bool),
        torch.tensor([rec.risk_weight_mult for rec in chunk], device=device, dtype=torch.float32),
    )


def make_cosine_lr_lambda(total_steps: int, warmup_frac: float = 0.10, min_lr_frac: float = 0.10):
    warmup_steps = max(1, int(round(total_steps * warmup_frac)))

    def lr_lambda(step: int) -> float:
        if step < warmup_steps:
            return float(step + 1) / float(warmup_steps)
        denom = max(1, total_steps - warmup_steps)
        progress = min(1.0, float(step - warmup_steps) / float(denom))
        cosine = 0.5 * (1.0 + math.cos(math.pi * progress))
        return min_lr_frac + (1.0 - min_lr_frac) * cosine

    return lr_lambda


def run_resume_export(cfg: dict, model_dir: str) -> None:
    stage("export")
    name = cfg["model"]
    length = cfg["max_len"]
    revision = cfg["revisions"][name]
    set_seed(cfg["seed"])
    torch.set_num_threads(2)

    tok = AutoTokenizer.from_pretrained(model_dir, local_files_only=True, revision=revision, use_fast=True, trust_remote_code=False)
    require(tok.is_fast and tok.pad_token_id is not None and tok.mask_token_id is not None, "tokenizer")
    edges = tok("", add_special_tokens=True).input_ids
    require(len(edges) == 2, "edges")

    inventory: set[str] = set()
    units, raw_count, pair_count = load_train_units(cfg, tok, edges, "recall-anchor", inventory)
    val = load_val_windows(tok, edges, length, cfg["overlap"], inventory)

    net = Guard(name, cfg, model_dir, local_only=True, from_config_only=True)
    ckpt_path = Path("epoch.safetensors")
    state = load_file(str(ckpt_path), device="cpu")
    for k, tensor in state.items():
        require(tensor.dtype == torch.float32 and torch.isfinite(tensor).all().item(), f"bad export tensor {k}")
    net.load_state_dict(state, strict=True)
    net.cpu().eval()

    sample = torch.tensor([val[0][0]], dtype=torch.long)
    torch.onnx.export(
        net, (sample,), "float.onnx", dynamo=False, opset_version=17,
        input_names=["ids"], output_names=["logits", "risk"],
        dynamic_axes={"ids": {1: "tokens"}, "logits": {1: "tokens"}},
    )
    onnx.checker.check_model("float.onnx", full_check=True)

    stage("parity")
    ref_opts = ort.SessionOptions()
    ref_opts.intra_op_num_threads = 2
    ref_opts.inter_op_num_threads = 1
    if cfg.get("onnx_reference") == "basic":
        ref_opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_BASIC
    session = ort.InferenceSession("float.onnx", sess_options=ref_opts, providers=["CPUExecutionProvider"])

    interior = [n for ids, _, _ in val for n in ids[1:-1]]
    require(len(interior) >= length, "short validation inventory")
    artificial = [[edges[0]] * (n - 1) + [edges[-1]] for n in (127, length)]
    edge_seqs = [edges] + [[edges[0]] + interior[: n - 2] + [edges[-1]] for n in (127, length)]

    max_delta = 0.0
    stress_delta = 0.0
    with torch.no_grad():
        for i, ids in enumerate([r[0] for r in val] + edge_seqs):
            stage(f"parity-{i}-{len(ids)}")
            x = torch.tensor([ids], dtype=torch.long)
            outputs = session.run(None, {"ids": x.numpy()})
            for actual, ref in zip(outputs, net(x), strict=True):
                require(bool(np.isfinite(actual).all()), "nonfinite ONNX logits")
                expected = ref.numpy()
                delta = float(np.max(np.abs(actual - expected)))
                max_delta = max(max_delta, delta)
                require(delta <= 5e-4, f"PyTorch vs ONNX float parity failed at seq {i} (len={len(ids)}): delta={delta}")
        stage("parity-stress")
        for ids in artificial:
            x = torch.tensor([ids], dtype=torch.long)
            outputs = session.run(None, {"ids": x.numpy()})
            for actual, ref in zip(outputs, net(x), strict=True):
                require(actual.shape == tuple(ref.shape) and bool(np.isfinite(actual).all()), "invalid stress output")
                stress_delta = max(stress_delta, float(np.max(np.abs(actual - ref.numpy()))))

    # Validation token accuracy on float ONNX
    correct, total = 0, 0
    risks, truth = [], []
    for ids, labels, expected in val:
        logits, risk = session.run(None, {"ids": np.array([ids], dtype=np.int64)})
        exp = np.array(labels)
        valid = exp != -100
        correct += int(((logits[0].argmax(-1) == exp) & valid).sum())
        total += int(valid.sum())
        risks.append(float(torch.from_numpy(risk).softmax(-1)[0, 1]))
        truth.append(expected)
    float_acc = float(correct / max(1, total))

    candidates = [i / 100 for i in range(5, 96)]
    threshold = min(
        candidates,
        key=lambda th: (sum((8 if y else 1) for y, p in zip(truth, risks) if y != int(p >= th)), abs(th - 0.5)),
    )
    floors = [
        min(p for p, y in zip(risks[i : i + 8], truth[i : i + 8]) if y)
        for i in range(0, len(val), 8)
        if any(truth[i : i + 8])
    ]
    rank = int((len(floors) + 1) * 0.20)
    conformal = sorted(floors)[rank - 1] if rank else 0.0

    training = json.loads(Path("epoch.json").read_text(encoding="utf-8"))
    require(training.get("selection_status") == "selected", "cannot export unselected checkpoint")
    sel_he = training.get("selected_half_epoch")
    require(type(sel_he) is int and 1 <= sel_he <= 2 * int(cfg["epochs"]), "bad selected_half_epoch")
    require(training.get("max_init_weight_delta") == 0.0, "warm-start delta != 0.0")

    Path("float.onnx").rename("model.onnx")
    policy = {
        "exported_on_cpu": True,
        "max_float_delta": max_delta,
        "repeated_bos_delta": stress_delta,
        "conformal": {"alpha": 0.2, "groups": len(floors), "safe_below": conformal},
        "format": "bio-v2",
        "classes": CLASSES,
        "max_len": length,
        "threshold": threshold,
        "margin": 0.04,
        "model": name,
        "revision": revision,
        "quantized": False,
        "peak_bytes": training["peak_bytes"],
        "last_loss": training["last_loss"],
        "examples": raw_count,
        "pairs": pair_count,
        "windows": sum(len(u) for u in units),
        "steps": training["steps"],
        "selected_half_epoch": sel_he,
        "ablation_mode": training["ablation_mode"],
        "max_init_weight_delta": training["max_init_weight_delta"],
        "canary_dev_v2_sha256": training["canary_dev_v2_sha256"],
        "selected_teacher_sha256": training.get("selected_teacher_sha256"),
        "selected_teacher_half_epoch": training.get("selected_teacher_half_epoch"),
        "gpu": cfg.get("gpu", "T4"),
        "jepa": False,
        "loss": cfg["loss"],
        "validation": len(val),
        "val_token_acc_float": float_acc,
        "val_token_acc_export": float_acc,
    }
    Path("policy.json").write_text(json.dumps(policy, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tok.backend_tokenizer.save("tokenizer.json")
    print("export complete", flush=True)


def run_train(args: argparse.Namespace, cfg: dict) -> None:
    smoke = args.smoke7 is not None
    role = args.smoke7[0] if smoke else args.fit7
    require(role in ("teacher", "student"), "invalid role")
    require(cfg["model"] == "deepvk/RuModernBERT-base" and cfg["student"] == "deepvk/RuModernBERT-small", "R7 models")
    require(cfg["method"] == "full" and cfg["loss"] == "focal_margin" and not cfg.get("jepa", False), "R7 study")
    require(cfg["max_len"] == 512 and cfg["batch"] in (8, 16, 32) and 1 <= cfg["epochs"] <= 6, "R7 budget")
    require(1.0 <= cfg["temperature"] <= 5.0 and 0.0 < cfg["distillation_weight"] <= 0.5, "R7 distill")

    name = cfg["student" if role == "student" else "model"]
    gpu = cfg.get("gpu", "T4")
    device = "cpu" if smoke else "cuda"
    dtype = torch.float16 if gpu == "T4" else torch.bfloat16
    use_autocast = not smoke
    if not smoke:
        require(gpu in ("T4", "L4", "A100") and torch.cuda.is_available(), "GPU required")
        require(gpu in torch.cuda.get_device_name(0), "different accelerator")
        require(gpu == "T4" or torch.cuda.is_bf16_supported(), "BF16 required")

    stage("tokenizer")
    set_seed(cfg["seed"])
    torch.set_num_threads(2)
    revision = cfg["revisions"][name]
    source = args.smoke7[1] if smoke else name
    tok = AutoTokenizer.from_pretrained(source, local_files_only=smoke, revision=revision, use_fast=True, trust_remote_code=False)
    require(tok.is_fast and tok.pad_token_id is not None and tok.mask_token_id is not None, "tokenizer")
    if smoke:
        origin = Path(source) / "tokenizer.json"
    else:
        from huggingface_hub import hf_hub_download
        origin = Path(hf_hub_download(name, "tokenizer.json", revision=revision))
    require(hashlib.sha256(origin.read_bytes()).hexdigest() == cfg["tokenizer_sha256"], "tokenizer digest")
    rust_tok = Tokenizer.from_file(str(origin))
    rust_tok.no_padding()
    rust_tok.no_truncation()

    edges = tok("", add_special_tokens=True).input_ids
    require(len(edges) == 2 and tok("текст").input_ids[:: len(tok("текст").input_ids) - 1] == edges, "edges")

    stage("alignment")
    inventory: set[str] = set()
    units, raw_count, pair_count = load_train_units(cfg, tok, edges, args.ablation, inventory)
    val = load_val_windows(tok, edges, cfg["max_len"], cfg["overlap"], inventory)
    require(10000 <= raw_count <= 30000 and len(val) >= 80, "dataset size")

    canary_path = Path(args.canary)
    require(canary_path.is_file() and canary_path.stat().st_size > 0, f"missing canary-dev-v2: {canary_path}")
    canary_sha = t4.sha256_file(canary_path)
    canary_rows = [json.loads(line) for line in canary_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    require(len(canary_rows) >= 16, "canary-dev-v2 too small")
    # Verify canary rows are strictly disjoint from train and legacy val!
    for cr in canary_rows:
        require(cr["text"] not in inventory, f"canary row overlaps train/val: {cr.get('id')}")

    if smoke:
        # Pick 1 legacy-unpaired positive, 1 replay pair, and 1 non-replay pair (or fallback replay pair)
        # so smoke exercises ALL loss branches: BIO, asymmetric risk, contrastive, MissingLabel, L2-SP, anchor-KL!
        u_leg = next(u for u in units if len(u) == 1 and u[0].is_legacy_unpaired and u[0].truth == 1 and len(u[0].ids) < 64)
        u_leg_clean = next(u for u in units if len(u) == 1 and u[0].is_legacy_unpaired and u[0].truth == 0 and len(u[0].ids) < 64)
        u_pair_a = next(u for u in units if len(u) == 2 and u[0].is_replay and max(len(r.ids) for r in u) < 64)
        u_pair_b = next(
            (u for u in units if len(u) == 2 and not u[0].is_replay and max(len(r.ids) for r in u) < 64),
            next(u for u in units if len(u) == 2 and u is not u_pair_a and max(len(r.ids) for r in u) < 64),
        )
        units = [u_leg, u_leg_clean, u_pair_a, u_pair_b]
        # Stratified 20-row canary slice (2 per stratum across all 10 strata = 12 pos + 8 clean) for fast CPU smoke
        by_st: dict[str, list[dict]] = {}
        for r in canary_rows:
            by_st.setdefault(r.get("stratum", "other"), []).append(r)
        canary_rows = [r for st in sorted(by_st) for r in by_st[st][:2]]
        val = val[:16]
        epochs = 1
    else:
        epochs = int(cfg["epochs"])

    stage("weights")
    init_path = Path(args.init_weights) if args.init_weights else Path(f"init_{role}.safetensors")
    # Build net from config ONLY (no redundant HF weight download!) and load sealed FP32 R4 master weights!
    net = Guard(name, cfg, source, local_only=smoke, from_config_only=True)
    need_r4_ref = args.ablation == "recall-anchor"
    r4_ref = Guard(name, cfg, source, local_only=smoke, from_config_only=True) if need_r4_ref else None
    init_info = t4.load_fp32_warm_start(net, init_path, ref_net=r4_ref)
    require(init_info["max_init_weight_delta"] == 0.0, "FP32 warm-start delta must be 0.0")

    selected_teacher = None
    selected_teacher_meta = None
    if role == "student":
        t_src = str(Path("teacher-config")) if smoke else cfg["model"]
        t_net = Guard(cfg["model"], cfg, t_src, local_only=smoke, from_config_only=True)
        if args.r4_teacher_fallback:
            selected_teacher, selected_teacher_meta = t4.load_r4_fallback_teacher(
                t_net, Path(args.r4_teacher_fallback),
            )
        else:
            selected_teacher, selected_teacher_meta = t4.restore_selected_teacher(t_net, expected_epochs=epochs)
        selected_teacher.to(device)

    net.to(device)
    if r4_ref is not None:
        r4_ref.to(device)

    # Differential LR parameter groups with weight_decay=0.0 (L2-SP anchors to R4, NEVER to 0!)
    lr_base = float(cfg.get(f"lr_base_{role}", 8e-6))
    lr_head = float(cfg.get(f"lr_head_{role}", 2.0e-5))
    base_params = [p for n, p in net.named_parameters() if not n.startswith(("bio.", "risk."))]
    head_params = [p for n, p in net.named_parameters() if n.startswith(("bio.", "risk."))]
    all_params = base_params + head_params
    optim = torch.optim.AdamW(
        [{"params": base_params, "lr": lr_base}, {"params": head_params, "lr": lr_head}],
        weight_decay=0.0,
    )

    b_boost = effective_b_tag_boost(cfg, args.ablation)
    contrastive_enabled = args.ablation == "recall-anchor"
    bio_w_list = build_bio_weights(cfg["class_weights"], b_boost)
    bio_weights = torch.tensor(bio_w_list, device=device, dtype=torch.float32)
    scaler = torch.amp.GradScaler("cuda", enabled=use_autocast and dtype == torch.float16, init_scale=64.0)
    noisy = t4.MissingLabel(device)

    lam_base = float(cfg.get("l2sp_base", 1e-2))
    lam_head = float(cfg.get("l2sp_head", 2e-3))
    m_cap = float(cfg.get(f"logit_m_cap_{role}", cfg.get("logit_m_cap", 10.5 if role == "teacher" else 5.5)))
    beta_cal = float(cfg.get(f"logit_beta_cal_{role}", cfg.get("logit_beta_cal", 0.002 if role == "teacher" else 0.01)))
    r4_risk_w = float(cfg.get("r4_pos_risk_weight", 0.25))
    r4_clean_risk_w = float(cfg.get("r4_clean_risk_weight", 0.10))
    r4_bio_w = float(cfg.get("r4_pos_bio_weight", 0.15))
    cascade_floor_w = float(cfg.get("cascade_floor_weight", 0.20))
    temp_kl = float(cfg["temperature"])
    distill_w = float(cfg["distillation_weight"])

    # Compute exact step count for cosine schedule & 0.5-epoch canary schedule
    probe_blocks = make_batches(units, cfg["batch"])
    steps_per_epoch = max(1, len(probe_blocks))
    total_planned_steps = args.smoke_steps if smoke else steps_per_epoch * epochs
    scheduler = torch.optim.lr_scheduler.LambdaLR(optim, make_cosine_lr_lambda(total_planned_steps))

    rules = canary_cb.default_rules(role, smoke=smoke)
    selector = canary_cb.CanarySelector(
        role, rules, wall_budget_secs=args.wall_budget_secs, deadline_monotonic=args.deadline_monotonic,
    )
    if selector.budget_exhausted():
        selector.aborted_reason = "wall_clock_budget_reached"
        selector.finalize_or_fail(Path("."))

    def objective(
        part: list[t4.WindowRecord],
        paired: bool,
        epoch_idx: int,
        denom: float,
        batch_count: int,
        valid_total: int,
        risk_weight_total: float,
        pair_total: int,
        replay_pos_rows_total: int,
        replay_clean_rows_total: int,
        replay_pos_toks_total: int,
    ) -> torch.Tensor:
        canonical, y, risk, is_replay, is_legacy_unp, risk_mult = collate_chunk(part, tok.pad_token_id, device)
        mask = canonical.ne(tok.pad_token_id).long()
        interior = mask.bool() & canonical.ne(edges[0]) & canonical.ne(edges[-1])
        attack = interior & ((canonical * 31 + cfg["seed"] + epoch_idx) % 11 == 0)
        x = canonical.masked_fill(attack, tok.mask_token_id) if paired else canonical

        state = net.base(x, attention_mask=mask)[0]
        logits = net.bio(state)
        seq = net.risk(state[:, 0])

        # 1. Viterbi-compensated 1.35x B-* Focal BIO loss (gamma=1.5 on pos, 2.0 on O)
        y_flat = y.flatten()
        per_tok = F.cross_entropy(logits.flatten(0, 1), y_flat, reduction="none")
        valid = y_flat != -100
        gamma = torch.where(y_flat > 0, 1.5, 2.0)
        per_tok = per_tok * (1.0 - torch.exp(-per_tok)).clamp_min(0.0).pow(gamma)
        tok_w = bio_weights[y_flat.clamp_min(0)] * valid.float()
        # MissingLabel strictly restricted to legacy unpaired rows!
        tok_w = tok_w * noisy.weights(logits, y, risk, is_legacy_unp).flatten().float()
        loss = (per_tok * tok_w).sum() / float(denom)

        # 2. Asymmetric FN-penalized Risk CE normalized across microbatches
        per_row_risk = F.cross_entropy(seq, risk, reduction="none")
        loss = loss + float(cfg["risk_weight"]) * (per_row_risk * risk_mult).sum() / float(risk_weight_total)

        # 3. Fixed positive-floor + clean-ceiling contrastive pair loss (disabled under --warm-start-only!)
        if contrastive_enabled and paired and pair_total > 0:
            loss = loss + t4.positive_floor_contrastive_loss(seq, pair_total)

        # 4. Fixed Astra P0-3 / Diagnosis §4.2 Logit-Norm Regularizer (teacher m_cap=10.5/beta=0.002; student 5.5/0.01)
        if args.ablation == "recall-anchor":
            loss = loss + t4.logit_norm_regularizer(seq, role, batch_count, m_cap=m_cap, beta_cal=beta_cal)

        # 5. Input-aligned R4 Replay Anchor (evaluated live on EXACT masked `x`!)
        if args.ablation == "recall-anchor" and r4_ref is not None:
            if role == "teacher":
                need_pos = replay_pos_rows_total > 0
                need_cln = r4_clean_risk_w > 0.0 and replay_clean_rows_total > 0
                if (need_pos or need_cln) and is_replay.any().item():
                    with torch.no_grad():
                        r4_bio_rep, r4_seq_rep = r4_ref(x[is_replay], mask[is_replay])
                    loss = loss + t4.r4_teacher_replay_risk_anchor_loss(
                        seq[is_replay],
                        r4_seq_rep,
                        risk[is_replay],
                        replay_pos_rows_total=replay_pos_rows_total,
                        replay_clean_rows_total=replay_clean_rows_total,
                        m_cap=m_cap,
                        r4_pos_risk_weight=r4_risk_w,
                        r4_clean_risk_weight=r4_clean_risk_w,
                    )
                    if replay_pos_toks_total > 0:
                        pos_in_rep = risk[is_replay].eq(1)
                        if pos_in_rep.any().item():
                            pos_tok_mask = y[is_replay][pos_in_rep].gt(0)
                            if pos_tok_mask.any().item():
                                bio_kl = t4.softened_kl(logits[is_replay][pos_in_rep], r4_bio_rep[pos_in_rep], temp_kl)
                                loss = loss + r4_bio_w * (bio_kl * pos_tok_mask.float()).sum() / float(replay_pos_toks_total)
            elif replay_pos_rows_total > 0:
                rpos = is_replay & risk.eq(1)
                if rpos.any().item():
                    with torch.no_grad():
                        _, r4_seq = r4_ref(x[rpos], mask[rpos])
                    d_r4 = r4_seq[:, 1].float() - r4_seq[:, 0].float()
                    d_cur = seq[rpos, 1].float() - seq[rpos, 0].float()
                    # Student Cascade-Safe One-Sided R4-small Positive Floor (preserves 0/304 fast-exit!)
                    loss = loss + cascade_floor_w * F.relu(d_r4.clamp_max(4.5) - d_cur).pow(2).sum() / float(replay_pos_rows_total)

        # 6. Student Distillation from SELECTED Teacher (input-aligned on EXACT masked `x`!)
        if role == "student" and selected_teacher is not None:
            with torch.no_grad():
                t_bio, t_seq = selected_teacher(x, mask)
            tok_kl = t4.softened_kl(logits, t_bio, temp_kl)
            risk_kl = t4.softened_kl(seq, t_seq, temp_kl)
            share = float(len(part)) / float(batch_count)
            d_loss = (tok_kl * y.ne(-100).float()).sum() / float(max(1, valid_total))
            d_loss = d_loss + 0.35 * share * risk_kl.mean()
            loss = loss + distill_w * d_loss

        return loss

    steps = 0
    updates = 0
    half_epoch_counter = 0
    last_loss_val = 0.0
    last_l2sp_val = 0.0
    stopped_early = False

    def run_canary_checkpoint(epoch_idx: int) -> bool:
        nonlocal half_epoch_counter
        half_epoch_counter += 1
        require(net.training, "net must be in train() mode before canary callback")
        cm = canary_cb.evaluate_canary(
            net, rust_tok, canary_rows, device, dtype,
            use_autocast=use_autocast, capacity=cfg["max_len"], overlap=cfg["overlap"],
        )
        require(net.training, "canary callback FAILED to restore net.train() mode!")
        val_acc_rep = canary_cb.report_legacy_val_acc(net, val, device, dtype, use_autocast=use_autocast)
        require(net.training, "val reporting FAILED to restore net.train() mode!")

        should_save, should_abort = selector.record(half_epoch_counter, steps, cm, val_acc_rep)
        if should_save:
            meta = {
                "role": role,
                "name": name,
                "epoch": epoch_idx,
                "expected_epochs": epochs,
                "selected_half_epoch": half_epoch_counter,
                "selection_status": "selected",
                "ablation_mode": args.ablation,
                "b_tag_boost_effective": b_boost,
                "contrastive_loss_enabled": contrastive_enabled,
                "steps": steps,
                "updates": updates,
                "kl_weight": distill_w if role == "student" else 0.0,
                "reweight": list(noisy.history),
                "last_loss": float(last_loss_val),
                "last_l2sp_loss": float(last_l2sp_val),
                "peak_bytes": 0 if smoke else int(torch.cuda.max_memory_allocated()),
                "max_init_weight_delta": init_info["max_init_weight_delta"],
                "init_weights_sha256": init_info["init_sha256"],
                "init_dtypes": init_info["init_dtypes"],
                "canary_dev_v2_sha256": canary_sha,
                "canary_selected": cm,
                "val_token_acc_report_only": round(val_acc_rep, 6),
                "wall_budget_secs": args.wall_budget_secs,
                "deadline_monotonic": round(selector.deadline_monotonic, 3),
                "elapsed_secs": round(selector.elapsed_secs(), 2),
                "remaining_secs": round(selector.remaining_secs(), 2),
                "selected_teacher_half_epoch": selected_teacher_meta["selected_half_epoch"] if selected_teacher_meta else None,
                "selected_teacher_sha256": selected_teacher_meta["checkpoint_sha256"] if selected_teacher_meta else None,
                "teacher_source": selected_teacher_meta.get("teacher_source", "trained") if selected_teacher_meta else None,
                "canary_trace": selector.trace,
            }
            t4.checkpoint(net, role, meta)
        print(
            json.dumps({
                "event": "canary_eval", "role": role, "half_epoch": half_epoch_counter,
                "step": steps, "feasible": selector.trace[-1]["feasible"],
                "selected": should_save, "decoder_errors": cm["decoder_errors"],
                "recall_leaks": cm["recall_leaks"],
                "fullspan_misses": cm["fullspan_misses"], "cascade_leaks": cm["cascade_leaks"],
                "clean_fp": cm["clean_fp"], "T_star": cm["T_star"], "pos_p05": cm["pos_p05"],
                "remaining_secs": round(selector.remaining_secs(), 2),
                "val_acc_report": round(val_acc_rep, 4),
            }),
            flush=True,
        )
        return should_abort

    for epoch_idx in range(epochs):
        if stopped_early:
            break
        stage(f"epoch-{epoch_idx}")
        net.train()
        epoch_blocks = make_batches(units, cfg["batch"])
        half_point = max(1, len(epoch_blocks) // 2)
        did_half = False

        for b_idx, (size, width, chunk) in enumerate(epoch_blocks):
            if smoke and steps >= args.smoke_steps:
                break
            if selector.budget_exhausted():
                selector.aborted_reason = "wall_clock_budget_reached"
                stopped_early = True
                break

            ceiling = {"T4": 12, "L4": 24, "A100": 32}[gpu]
            budget = {"T4": 1300, "L4": 2400, "A100": 5500}[gpu]
            quadratic = {"T4": 2, "L4": 4, "A100": 8}[gpu] * 512 ** 2
            micro = max(size, min(ceiling, budget // width, quadratic // (width ** 2)) // size * size)
            if smoke:
                # Force >= 2 microbatches in smoke mode to exercise microbatch normalization & empty-mask skipping!
                micro = size

            denom = sum(bio_w_list[lab] for rec in chunk for lab in rec.labels if lab >= 0)
            require(denom > 0.0, "empty batch")
            valid_total = sum(1 for rec in chunk for lab in rec.labels if lab >= 0)
            risk_weight_total = sum(rec.risk_weight_mult for rec in chunk)
            pair_total = (len(chunk) // 2) if (size == 2) else 0
            replay_pos_rows_total = sum(1 for rec in chunk if rec.is_replay and rec.truth == 1)
            replay_clean_rows_total = sum(1 for rec in chunk if rec.is_replay and rec.truth == 0)
            replay_pos_toks_total = sum(
                1 for rec in chunk if rec.is_replay and rec.truth == 1 for lab in rec.labels if lab > 0
            )

            optim.zero_grad(set_to_none=True)
            step_loss_accum = 0.0
            for offset in range(0, len(chunk), micro):
                part = chunk[offset : offset + micro]
                with torch.autocast(device, dtype=dtype, enabled=use_autocast):
                    loss = objective(
                        part, size == 2, epoch_idx, denom, len(chunk), valid_total,
                        risk_weight_total, pair_total, replay_pos_rows_total,
                        replay_clean_rows_total, replay_pos_toks_total,
                    )
                require(torch.isfinite(loss).item(), "nonfinite microbatch loss")
                step_loss_accum += float(loss.detach().item())
                scaler.scale(loss).backward()

            # Two-tier FP32 L2-SP computed ONCE per optimizer step (NOT per microbatch!)
            if args.ablation == "recall-anchor" and r4_ref is not None:
                with torch.autocast(device, enabled=False):
                    l2sp = t4.compute_fp32_l2sp_loss(net, r4_ref, lam_base, lam_head)
                require(torch.isfinite(l2sp).item(), "nonfinite FP32 L2-SP loss")
                last_l2sp_val = float(l2sp.detach().item())
                scaler.scale(l2sp).backward()
            else:
                last_l2sp_val = 0.0

            _, did_update = step_with_scaler(optim, scheduler, scaler, all_params, max_norm=1.0)
            if did_update:
                updates += 1
            steps += 1
            last_loss_val = step_loss_accum

            if not smoke and steps == 1:
                require(
                    torch.cuda.max_memory_allocated() < torch.cuda.get_device_properties(0).total_memory * 0.95,
                    "memory budget",
                )

            if not smoke and not did_half and (b_idx + 1) >= half_point and (b_idx + 1) < len(epoch_blocks):
                did_half = True
                if selector.budget_exhausted():
                    selector.aborted_reason = "wall_clock_budget_reached"
                    stopped_early = True
                    break
                if run_canary_checkpoint(epoch_idx):
                    stopped_early = True
                    break

        noisy.finish()
        require(updates >= steps * 0.95, "skipped gradient steps")
        if not stopped_early:
            if selector.budget_exhausted():
                selector.aborted_reason = "wall_clock_budget_reached"
                stopped_early = True
            elif run_canary_checkpoint(epoch_idx):
                stopped_early = True

    selected_he = selector.finalize_or_fail(Path("."))
    # Refresh final trace metadata on the selected checkpoint JSON without overwriting selected weights!
    meta_path = Path(f"{role}.json")
    final_meta = json.loads(meta_path.read_text(encoding="utf-8"))
    final_meta["total_steps_run"] = steps
    final_meta["total_updates_run"] = updates
    final_meta["aborted_reason"] = selector.aborted_reason
    final_meta["canary_trace"] = selector.trace
    final_meta["elapsed_secs"] = round(selector.elapsed_secs(), 2)
    meta_path.write_text(json.dumps(final_meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    stage("trained-" + role)
    print(
        json.dumps({
            "status": "trained", "role": role, "ablation_mode": args.ablation,
            "selected_half_epoch": selected_he, "steps": steps, "updates": updates,
            "max_init_weight_delta": init_info["max_init_weight_delta"],
            "last_loss": round(last_loss_val, 6), "last_l2sp_loss": round(last_l2sp_val, 8),
        }),
        flush=True,
    )


def main() -> None:
    args = parse_args(sys.argv[1:])
    cfg = tomllib.loads(Path("experiment.toml").read_text(encoding="utf-8"))
    if args.resume_export is not None:
        run_resume_export(cfg, args.resume_export)
    else:
        run_train(args, cfg)


if __name__ == "__main__":
    main()
