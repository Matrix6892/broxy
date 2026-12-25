"""Round 4 training. Local preflight accepts only labels and held-out probabilities."""
import json
import sys
from pathlib import Path


def audit_training(path):
    import numpy as np
    from cleanlab.count import compute_confident_joint
    from cleanlab.filter import find_label_issues

    base = Path(path)
    report = json.loads((base / "report.json").read_bytes())
    rows = [json.loads(line) for line in (base / "predictions.jsonl").read_bytes().splitlines()]
    if not rows or len(rows) != report["prediction_rows"] or any(set(r) != {"id", "probs", "y"} for r in rows):
        raise ValueError("prediction schema")
    y = np.array([r["y"] for r in rows], dtype=np.int64)
    probabilities = np.array([r["probs"] for r in rows], dtype=np.float64)
    if set(y) != {0, 1} or probabilities.shape != (len(rows), 2) or not np.allclose(probabilities.sum(1), 1):
        raise ValueError("invalid probability")
    _, off = compute_confident_joint(labels=y, pred_probs=probabilities, return_indices_of_off_diagonals=True)
    mask = find_label_issues(labels=y, pred_probs=probabilities, filter_by="confident_learning", n_jobs=1)
    issues = np.flatnonzero(mask).tolist()
    if off.tolist() != report["off_diagonal_indices"] or issues != report["suspicious_indices"]:
        raise ValueError("confidence decisions differ")
    print(json.dumps(dict(predictions=len(rows), off_diagonal=len(off), suspicious=len(issues),
                          rust_cleanlab_agree=True)))


if len(sys.argv) == 3 and sys.argv[1] == "--quality":
    audit_training(sys.argv[2])
    sys.exit(0)

# Imports below are part of the GPU and CPU export environment only.
import math
import numpy as np
import torch
from torch.nn import functional as F
from safetensors.torch import load_model, save_model


def threshold(hist):
    """Fit two beta components to a bounded histogram of training disagreements."""
    if hist.sum() < 64 or np.count_nonzero(hist) < 4:
        return 0.95
    x = (np.arange(len(hist)) + 0.5) / len(hist)
    means, concentration, mix = np.array([.35, .82]), np.array([10., 12.]), np.array([.7, .3])
    for _ in range(15):
        a, b = means * concentration, (1 - means) * concentration
        z = np.array([math.lgamma(u + v) - math.lgamma(u) - math.lgamma(v) for u, v in zip(a, b)])
        score = np.log(mix) + z + np.outer(np.log(x), a-1) + np.outer(np.log1p(-x), b-1)
        resp = np.exp(score-score.max(1, keepdims=True))
        resp /= resp.sum(1, keepdims=True)
        w = resp * hist[:, None]
        mass = w.sum(0)
        if mass.min() < 5:
            return 0.95
        mix = mass / mass.sum()
        means = (x @ w) / mass
        variance = (w*(x[:, None]-means)**2).sum(0) / mass
        concentration = np.clip(means*(1-means)/np.maximum(variance, 1e-5)-1, 2, 100)
    # Only trust a high-confidence disagreement. The clean synthetic O controls
    # stay supervised even when both encoders confidently disagree with them.
    if np.ptp(means) < 0.1:
        return 0.95
    candidates = x[(resp[:, means.argmax()] >= .9) & (x > means.mean())]
    return float(np.clip(candidates.min(), .8, .98)) if len(candidates) else .95


class MissingLabel:
    """L_missing on O tokens *within positive windows*, after warm-up."""
    def __init__(self, device):
        self.cut = 1.
        self.hist = torch.zeros(100, device=device)
        self.removed = torch.zeros((), device=device, dtype=torch.long)
        self.history = []

    @torch.no_grad()
    def weights(self, logits, labels, observed):
        p, predicted = logits.detach().float().softmax(-1).max(-1)
        missing = labels.eq(0) & predicted.ne(0) & observed[:, None].eq(1)
        self.hist.scatter_add_(0, (p*100).long().clamp(0, 99).flatten(), missing.float().flatten())
        rejected = missing & p.gt(self.cut)
        self.removed += rejected.sum()
        return ~rejected

    def finish(self):
        hist = self.hist.cpu().numpy().astype(np.float64)
        self.history.append(dict(cut=self.cut, disagreements=int(hist.sum()), skipped=int(self.removed.item())))
        self.cut = threshold(hist)
        self.hist.zero_()
        self.removed.zero_()


@torch.no_grad()
def targets(net, units, batches, batch, pad, device, dtype):
    """Cache the frozen teacher once. Stable keys refer to windows retained by units."""
    net.eval().requires_grad_(False)
    out = {}
    for _, width, rows in batches(units):
        step = min(12, max(1, 1024//width))
        for offset in range(0, len(rows), step):
            chunk = rows[offset:offset+step]
            ids, _, _ = batch(chunk)
            with torch.autocast(device, dtype=dtype, enabled=device=="cuda"):
                bio, risk = net(ids, ids.ne(pad).long())
            bio, risk = bio.float().cpu(), risk.float().cpu()
            if not torch.isfinite(bio).all() or not torch.isfinite(risk).all():
                raise ValueError("teacher logits")
            for j, row in enumerate(chunk):
                out[id(row)] = (bio[j,:len(row[0])].clone(), risk[j].clone())
    if len(out) != sum(map(len, units)):
        raise ValueError("teacher window mismatch")
    return out


def softened(student, teacher, t):
    return F.kl_div(F.log_softmax(student.float()/t, dim=-1),
                    F.softmax(teacher.float()/t, dim=-1), reduction="none").sum(-1) * t*t


def distill(logits, seq, labels, chunk, cache, temp, valid_total, share):
    bio, risk = zip(*(cache[id(row)] for row in chunk))
    target = torch.nn.utils.rnn.pad_sequence(bio, batch_first=True).to(logits.device)
    if target.shape != logits.shape:
        raise ValueError("teacher alignment")
    token_kl = softened(logits, target, temp)
    risk_kl = softened(seq, torch.stack(risk).to(seq.device), temp)
    return (token_kl * labels.ne(-100)).sum()/valid_total + 0.35*share*risk_kl.mean()


def checkpoint(net, role, meta):
    state = Path(role + ".safetensors")
    report = Path(role + ".json")
    temp = state.with_suffix(".tmp")
    save_model(net, str(temp))
    temp.replace(state)
    temp.write_text(json.dumps(meta))
    temp.replace(report)


def restore(net, role, epochs):
    meta = json.loads(Path(role + ".json").read_text())
    if meta["epoch"] != epochs - 1 or meta["role"] != role:
        raise ValueError("incomplete teacher")
    load_model(net, role + ".safetensors", strict=True, device="cpu")
    return net
