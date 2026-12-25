"""Round 7 training helpers: FP32 warm-start, two-tier FP32 L2-SP, legacy-only MissingLabel,
selected-teacher restore, and input-aligned microbatch-normalized recall anchor losses.

Zero `assert` statements (safe under `python3 -O`).
"""
from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
import torch
from safetensors.torch import load_file, save_model
from torch import nn
from torch.nn import functional as F


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


@dataclass(frozen=True)
class WindowRecord:
    """Explicit metadata carried cleanly through pairing and length bucketing (Astra P0-3)."""
    win_id: int
    row_id: str
    ids: list[int]
    labels: list[int]
    truth: int
    is_replay: bool
    is_legacy_unpaired: bool
    risk_weight_mult: float


def threshold_beta_mixture(hist: np.ndarray) -> float:
    """Fit two beta components to a bounded histogram of legacy-unpaired disagreements.

    Floor raised from R4/R6's 0.80 -> 0.92 (clip [0.92, 0.98]) per ft7 strategy.
    """
    if hist.sum() < 64 or np.count_nonzero(hist) < 4:
        return 0.95
    x = (np.arange(len(hist)) + 0.5) / len(hist)
    means, concentration, mix = np.array([0.35, 0.82]), np.array([10.0, 12.0]), np.array([0.7, 0.3])
    for _ in range(15):
        a, b = means * concentration, (1.0 - means) * concentration
        z = np.array([math.lgamma(u + v) - math.lgamma(u) - math.lgamma(v) for u, v in zip(a, b)])
        score = np.log(mix) + z + np.outer(np.log(x), a - 1.0) + np.outer(np.log1p(-x), b - 1.0)
        resp = np.exp(score - score.max(1, keepdims=True))
        resp /= resp.sum(1, keepdims=True)
        w = resp * hist[:, None]
        mass = w.sum(0)
        if mass.min() < 5:
            return 0.95
        mix = mass / mass.sum()
        means = (x @ w) / mass
        variance = (w * (x[:, None] - means) ** 2).sum(0) / mass
        concentration = np.clip(means * (1.0 - means) / np.maximum(variance, 1e-5) - 1.0, 2.0, 100.0)
    if np.ptp(means) < 0.1:
        return 0.95
    candidates = x[(resp[:, means.argmax()] >= 0.9) & (x > means.mean())]
    return float(np.clip(candidates.min(), 0.92, 0.98)) if len(candidates) else 0.95


class MissingLabel:
    """L_missing restricted STRICTLY to legacy unpaired positive windows (Astra P0-3).

    Paired rows and new R7 rows NEVER contribute to the disagreement histogram and NEVER
    have their O tokens masked.
    """

    def __init__(self, device: str):
        self.cut = 1.0
        self.hist = torch.zeros(100, device=device)
        self.removed = torch.zeros((), device=device, dtype=torch.long)
        self.history: list[dict[str, Any]] = []

    @torch.no_grad()
    def weights(
        self,
        logits: torch.Tensor,
        labels: torch.Tensor,
        observed: torch.Tensor,
        legacy_unpaired_mask: torch.Tensor,
    ) -> torch.Tensor:
        if not legacy_unpaired_mask.any().item():
            return torch.ones_like(labels, dtype=torch.bool)
        p, predicted = logits.detach().float().softmax(-1).max(-1)
        eligible = (
            legacy_unpaired_mask[:, None]
            & labels.eq(0)
            & predicted.ne(0)
            & observed[:, None].eq(1)
        )
        if eligible.any().item():
            self.hist.scatter_add_(0, (p * 100.0).long().clamp(0, 99).flatten(), eligible.float().flatten())
        rejected = eligible & p.gt(self.cut)
        self.removed += rejected.sum()
        return ~rejected

    def finish(self) -> None:
        hist = self.hist.cpu().numpy().astype(np.float64)
        self.history.append({
            "cut": float(self.cut),
            "disagreements": int(hist.sum()),
            "skipped": int(self.removed.item()),
        })
        self.cut = threshold_beta_mixture(hist)
        self.hist.zero_()
        self.removed.zero_()


def load_fp32_warm_start(
    net: nn.Module,
    ckpt_path: Path,
    ref_net: nn.Module | None = None,
) -> dict[str, Any]:
    """Load sealed FP32 R4 dual3 master weights with ZERO precision loss (`max_weight_delta == 0.0`)."""
    require(ckpt_path.is_file() and not ckpt_path.is_symlink(), f"missing FP32 warm-start checkpoint: {ckpt_path}")
    state = load_file(str(ckpt_path), device="cpu")
    require(len(state) > 0, "empty warm-start checkpoint")
    dtypes = sorted({str(t.dtype) for t in state.values()})
    for k, t in state.items():
        require(t.dtype == torch.float32, f"warm-start tensor {k} is {t.dtype}, expected FP32 (Astra P1-5)!")
        require(torch.isfinite(t).all().item(), f"non-finite tensor in warm-start checkpoint: {k}")

    missing, unexpected = net.load_state_dict(state, strict=True)
    require(not missing and not unexpected, f"state dict mismatch: missing={missing}, unexpected={unexpected}")

    if ref_net is not None:
        m2, u2 = ref_net.load_state_dict(state, strict=True)
        require(not m2 and not u2, "ref_net state dict mismatch")
        ref_net.eval().requires_grad_(False)

    # Verify EXACT bit-for-bit FP32 equality (`max_weight_delta == 0.0`) against master safetensors!
    max_delta = 0.0
    for k, p in net.named_parameters():
        delta = float((p.detach().cpu().float() - state[k]).abs().max().item())
        if delta > max_delta:
            max_delta = delta
    require(max_delta == 0.0, f"FP32 warm-start max_weight_delta={max_delta} != 0.0")

    if ref_net is not None:
        max_ref_delta = 0.0
        for (k1, p1), (k2, p2) in zip(net.named_parameters(), ref_net.named_parameters(), strict=True):
            require(k1 == k2, f"param name mismatch: {k1} vs {k2}")
            d = float((p1.detach().cpu().float() - p2.detach().cpu().float()).abs().max().item())
            if d > max_ref_delta:
                max_ref_delta = d
        require(max_ref_delta == 0.0, f"ref_net max_weight_delta={max_ref_delta} != 0.0")

    return {
        "init_path": str(ckpt_path),
        "init_sha256": sha256_file(ckpt_path),
        "init_tensor_count": len(state),
        "init_dtypes": dtypes,
        "max_init_weight_delta": max_delta,
    }


def compute_fp32_l2sp_loss(
    net: nn.Module,
    ref_net: nn.Module,
    lam_base: float,
    lam_head: float,
) -> torch.Tensor:
    """Two-tier FP32 L2-SP anchor computed ONCE per optimizer step (Astra P0-3).

    Always runs in FP32 (`float()`) to avoid FP16 underflow of `(p - p0)^2`.
    """
    device = next(net.parameters()).device
    base_sq = torch.zeros((), device=device, dtype=torch.float32)
    head_sq = torch.zeros((), device=device, dtype=torch.float32)
    for (name, p), (ref_name, p0) in zip(net.named_parameters(), ref_net.named_parameters(), strict=True):
        require(name == ref_name, f"L2-SP param mismatch: {name} vs {ref_name}")
        if not p.requires_grad:
            continue
        diff_sq = (p.float() - p0.detach().float()).pow(2).sum()
        if name.startswith(("bio.", "risk.")):
            head_sq = head_sq + diff_sq
        else:
            base_sq = base_sq + diff_sq
    return 0.5 * float(lam_base) * base_sq + 0.5 * float(lam_head) * head_sq


def softened_kl(student: torch.Tensor, teacher: torch.Tensor, temp: float) -> torch.Tensor:
    t = float(temp)
    return F.kl_div(
        F.log_softmax(student.float() / t, dim=-1),
        F.softmax(teacher.float() / t, dim=-1),
        reduction="none",
    ).sum(-1) * (t * t)


def positive_floor_contrastive_loss(
    seq_logits: torch.Tensor,
    pair_total: int,
    *,
    margin_pair: float = 2.0,
    floor_priv: float = 2.5,
    ceil_pub: float = -1.5,
    w_margin: float = 0.12,
    w_floor: float = 0.20,
    w_ceil: float = 0.15,
) -> torch.Tensor:
    """Fixed positive-floor + clean-ceiling contrastive loss (Astra P0-3).

    Rejects `(Δ_priv=2.5, Δ_pub=0.5)` because `ReLU(0.5 - (-1.5)) = 2.0 > 0`!
    Normalized by full batch `pair_total` so microbatch splitting is mathematically exact.
    """
    if pair_total <= 0 or seq_logits.size(0) < 2:
        return torch.zeros((), device=seq_logits.device, dtype=torch.float32)
    require(seq_logits.size(0) % 2 == 0, "paired microbatch must have even row count")
    delta = seq_logits[:, 1].float() - seq_logits[:, 0].float()
    d_priv = delta[0::2]
    d_pub = delta[1::2]
    term_margin = w_margin * F.relu(margin_pair - (d_priv - d_pub))
    term_floor = w_floor * F.relu(floor_priv - d_priv)
    term_ceil = w_ceil * F.relu(d_pub - ceil_pub)
    return (term_margin + term_floor + term_ceil).sum() / float(pair_total)


def logit_norm_regularizer(
    seq_logits: torch.Tensor,
    role: str,
    batch_count: int,
    *,
    m_cap: float = 5.5,
    beta_cal: float = 0.02,
) -> torch.Tensor:
    """Astra P0-3 fixed logit-magnitude regularizer:

    - `teacher` (`base`): two-sided `ReLU(|Δ| - m_cap)^2` keeps `T_base` in `[2.25, 3.50]`.
    - `student` (`small`): POSITIVE-SIDE ONLY `ReLU(Δ - m_cap)^2` so negative logits are
      NEVER penalized, preserving `Stage::Cascade` `t_safe_low = 0.002` (`logit < -6.21`)!
    """
    if beta_cal <= 0.0 or batch_count <= 0 or seq_logits.size(0) == 0:
        return torch.zeros((), device=seq_logits.device, dtype=torch.float32)
    delta = seq_logits[:, 1].float() - seq_logits[:, 0].float()
    if role == "student":
        excess = F.relu(delta - m_cap)
    elif role == "teacher":
        excess = F.relu(delta.abs() - m_cap)
    else:
        raise ValueError(f"unknown role for logit_norm_regularizer: {role}")
    return beta_cal * excess.pow(2).sum() / float(batch_count)


def checkpoint(net: nn.Module, role: str, meta: dict[str, Any], out_dir: Path | None = None) -> dict[str, Any]:
    """Atomically save checkpoint weights + metadata with exact embedded SHA-256 digest."""
    base = Path(".") if out_dir is None else out_dir
    state = base / f"{role}.safetensors"
    report = base / f"{role}.json"
    tmp_w = base / f".{role}.safetensors.tmp"
    tmp_m = base / f".{role}.json.tmp"
    save_model(net, str(tmp_w))
    ckpt_sha = sha256_file(tmp_w)
    full_meta = dict(meta)
    full_meta["checkpoint_sha256"] = ckpt_sha
    tmp_m.write_text(json.dumps(full_meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp_w.replace(state)
    tmp_m.replace(report)
    return full_meta


def restore_selected_teacher(
    net: nn.Module,
    expected_epochs: int,
    base_dir: Path | None = None,
) -> tuple[nn.Module, dict[str, Any]]:
    """Restore the SELECTED feasible teacher checkpoint before student distillation (Astra P0-4).

    Never blindly assumes `epoch == epochs - 1`; verifies `selection_status == "selected"`,
    `1 <= selected_half_epoch <= 2 * expected_epochs`, and exact SHA-256 of `teacher.safetensors`.
    """
    root = Path(".") if base_dir is None else base_dir
    report = root / "teacher.json"
    weights = root / "teacher.safetensors"
    require(report.is_file() and weights.is_file(), "missing selected teacher checkpoint")
    meta = json.loads(report.read_text(encoding="utf-8"))
    require(meta.get("role") == "teacher", "teacher.json role mismatch")
    require(meta.get("selection_status") == "selected", f"teacher not selected: {meta.get('selection_status')}")
    sel_he = meta.get("selected_half_epoch")
    require(
        type(sel_he) is int and 1 <= sel_he <= 2 * expected_epochs,
        f"invalid selected_half_epoch={sel_he} for expected_epochs={expected_epochs}",
    )
    actual_sha = sha256_file(weights)
    require(meta.get("checkpoint_sha256") == actual_sha, "selected teacher safetensors sha256 mismatch")

    state = load_file(str(weights), device="cpu")
    for k, t in state.items():
        require(t.dtype == torch.float32 and torch.isfinite(t).all().item(), f"bad teacher tensor: {k}")
    net.load_state_dict(state, strict=True)
    net.eval().requires_grad_(False)
    return net, meta
