"""Independent `canary-dev-v2` mid-training callback, Pareto selector, and 40-min budget guard.

Incorporates Astra 6.3 XHigh P0-4 & P1-5 adjustments:
- Uses strictly disjoint `canary_dev_v2.jsonl` (256 rows) for checkpoint selection; legacy `R3 val`
  (128 rows) is computed ONLY for reporting and NEVER influences selection.
- Uses exact PyTorch-vs-Rust Viterbi decoding (`viterbi_r7.py`, -0.75 B-* opening cost).
- Tracks full-span coverage, span fragmentation, Cascade fast-exit leaks (small peak < 0.002 &
  empty Viterbi spans), clean fast-exit rate, NLL temperature T_star, and pos_p05.
- Always restores `net.train()` in `finally:` before returning to training.
- Enforces the 40-min (`2400s`) wall-clock budget separately from Colab's `6600s` hard timeout.
- Fails closed (raises `ValueError` and deletes any stale checkpoint) if NO checkpoint is feasible.

Zero `assert` statements (safe under `python3 -O`).
"""
from __future__ import annotations

import json
import math
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
import torch

import viterbi_r7 as vit


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def _sigmoid_f32(x: np.ndarray) -> np.ndarray:
    clipped = np.clip(x, np.float32(-80.0), np.float32(80.0))
    return (np.float32(1.0) / (np.float32(1.0) + np.exp(-clipped, dtype=np.float32))).astype(np.float32)


def fit_nll_temperature(probs: list[float], labels: list[int]) -> float:
    """Exact replica of Rust `calibration.rs:101-113` temperature grid `n/8.0` for `n in 1..=80`."""
    if not probs or len(probs) != len(labels):
        raise ValueError("invalid temperature calibration inputs")
    p = np.clip(np.asarray(probs, dtype=np.float32), np.float32(1e-6), np.float32(1.0 - 1e-6))
    y = np.asarray(labels, dtype=np.int64)
    logit = np.log(p / (np.float32(1.0) - p)).astype(np.float32)
    best_t = 1.0
    best_loss = float("inf")
    for n in range(1, 81):
        t = np.float32(n / 8.0)
        q = _sigmoid_f32(logit / t)
        prob_true = np.where(y == 1, q, np.float32(1.0) - q)
        prob_true = np.maximum(prob_true, np.float32(1e-6))
        loss = float((-np.log(prob_true)).sum())
        if loss < best_loss:
            best_loss = loss
            best_t = float(t)
    return best_t


def _span_covered(gold_sub: str, pred_hits: list[vit.Hit]) -> bool:
    """Check whether `gold_sub` is fully covered by a predicted span (exact or contained)."""
    g = gold_sub.strip().lower().replace("ё", "е")
    if not g:
        return True
    for h in pred_hits:
        p = h.substring.strip().lower().replace("ё", "е")
        if g in p:
            return True
    # Also allow adjacent predicted spans whose concatenated coverage spans gold_sub
    combined = " ".join(h.substring.strip().lower().replace("ё", "е") for h in pred_hits)
    return g in combined


@torch.no_grad()
def evaluate_canary(
    net: torch.nn.Module,
    tokenizer,
    canary_rows: list[dict],
    device: str,
    dtype: torch.dtype,
    *,
    use_autocast: bool,
    capacity: int = 512,
    overlap: int = 96,
) -> dict[str, Any]:
    """Evaluate `net` on `canary_dev_v2.jsonl` using exact Rust-parity Viterbi decoding.

    Always restores the caller's exact `net.training` flag in `finally:`.
    """
    was_training = net.training
    t0 = time.monotonic()
    net.eval()
    try:
        def forward_fn(win_ids: list[int]):
            ids_t = torch.tensor([win_ids], device=device, dtype=torch.long)
            mask_t = torch.ones_like(ids_t)
            with torch.autocast(device, dtype=dtype, enabled=use_autocast):
                bio, risk = net(ids_t, mask_t)
            return bio[0].float().cpu(), risk[0].float().cpu()

        probs: list[float] = []
        labels: list[int] = []
        pos_probs: list[float] = []
        recall_leaks = 0
        span_misses = 0
        fullspan_misses = 0
        fullspan_checked = 0
        cascade_leaks = 0
        cascade_checked = 0
        clean_fp = 0
        clean_fast_exits = 0
        clean_total = 0
        frag_excess_sum = 0
        frag_covered_rows = 0
        decoder_errors = 0
        decoder_error_samples: list[dict[str, str]] = []
        by_stratum: dict[str, dict[str, int]] = {}

        for row in canary_rows:
            text = row["text"]
            gold = row.get("gold_spans", [])
            is_pos = bool(gold)
            stratum = row.get("stratum", "unknown")
            st = by_stratum.setdefault(stratum, {
                "total": 0, "recall_leaks": 0, "fullspan_misses": 0,
                "cascade_leaks": 0, "clean_fp": 0, "fast_exits": 0,
                "decoder_errors": 0,
            })
            st["total"] += 1

            try:
                hits, peak = vit.decode_structured_document(
                    text, tokenizer, forward_fn, capacity=capacity, overlap=overlap,
                )
            except ValueError as exc:
                # NEVER swallow decoder ValueError into fake peak=1.0!
                # Count explicitly as a hard disqualifying decoder failure.
                decoder_errors += 1
                st["decoder_errors"] += 1
                if len(decoder_error_samples) < 10:
                    decoder_error_samples.append({
                        "id": str(row.get("id", "")),
                        "error": str(exc),
                    })
                if is_pos:
                    span_misses += 1
                    recall_leaks += 1
                    st["recall_leaks"] += 1
                    if row.get("expect_full_span"):
                        fullspan_checked += 1
                        fullspan_misses += 1
                        st["fullspan_misses"] += 1
                    if row.get("cascade_probe"):
                        cascade_checked += 1
                        cascade_leaks += 1
                        st["cascade_leaks"] += 1
                else:
                    clean_total += 1
                    clean_fp += 1
                    st["clean_fp"] += 1
                continue

            if not math.isfinite(peak):
                raise ValueError(f"non-finite canary risk on {row.get('id')}")

            probs.append(peak)
            labels.append(1 if is_pos else 0)

            if is_pos:
                pos_probs.append(peak)
                if not hits:
                    span_misses += 1
                if not hits and peak < 0.25:
                    recall_leaks += 1
                    st["recall_leaks"] += 1
                if row.get("expect_full_span"):
                    fullspan_checked += 1
                    all_cov = all(_span_covered(g["substring"], hits) for g in gold)
                    if not all_cov:
                        fullspan_misses += 1
                        st["fullspan_misses"] += 1
                if hits:
                    frag_covered_rows += 1
                    frag_excess_sum += max(0, len(hits) - len(gold))
                if row.get("cascade_probe"):
                    cascade_checked += 1
                    if not hits and peak < 0.0020:
                        cascade_leaks += 1
                        st["cascade_leaks"] += 1
            else:
                clean_total += 1
                if hits or peak >= 0.50:
                    clean_fp += 1
                    st["clean_fp"] += 1
                if not hits and peak < 0.0020:
                    clean_fast_exits += 1
                    st["fast_exits"] += 1

        t_star = fit_nll_temperature(probs, labels) if probs else 0.0
        pos_p05 = float(np.percentile(pos_probs, 5)) if pos_probs else 0.0
        pos_min = float(min(pos_probs)) if pos_probs else 0.0
        frag_rate = float(frag_excess_sum / max(1, frag_covered_rows))
        fast_exit_rate = float(clean_fast_exits / max(1, clean_total))
        elapsed = round(time.monotonic() - t0, 3)

        return {
            "rows": len(canary_rows),
            "positives": len(pos_probs),
            "clean": clean_total,
            "decoder_errors": decoder_errors,
            "decoder_error_samples": decoder_error_samples,
            "recall_leaks": recall_leaks,
            "span_misses": span_misses,
            "fullspan_misses": fullspan_misses,
            "fullspan_checked": fullspan_checked,
            "cascade_leaks": cascade_leaks,
            "cascade_checked": cascade_checked,
            "clean_fp": clean_fp,
            "clean_fast_exit_rate": round(fast_exit_rate, 4),
            "fragmentation_rate": round(frag_rate, 4),
            "T_star": round(t_star, 4),
            "pos_p05": round(pos_p05, 6),
            "pos_min": round(pos_min, 6),
            "elapsed_secs": elapsed,
            "by_stratum": by_stratum,
        }
    finally:
        net.train(was_training)


@torch.no_grad()
def report_legacy_val_acc(
    net: torch.nn.Module,
    val_windows: list[tuple[list[int], list[int], int]],
    device: str,
    dtype: torch.dtype,
    *,
    use_autocast: bool,
) -> float:
    """Compute token accuracy on legacy R3 `val.jsonl` strictly for reporting (NEVER for selection)."""
    was_training = net.training
    net.eval()
    correct, total = 0, 0
    try:
        for ids, labels, _ in val_windows:
            x = torch.tensor([ids], device=device, dtype=torch.long)
            m = torch.ones_like(x)
            with torch.autocast(device, dtype=dtype, enabled=use_autocast):
                logits, _ = net(x, m)
            pred = logits[0].argmax(dim=-1).cpu().tolist()
            for p, y in zip(pred, labels):
                if y != -100:
                    total += 1
                    if p == y:
                        correct += 1
        return float(correct / max(1, total))
    finally:
        net.train(was_training)


@dataclass(frozen=True)
class SelectionRules:
    max_recall_leaks: int
    max_fullspan_misses: int
    max_cascade_leaks: int
    min_t_star: float
    max_t_star: float
    min_pos_p05: float
    min_clean_fast_exit_rate: float
    max_clean_fp: int | None = None
    max_decoder_errors: int = 0
    collapse_recall_leaks: int = 6
    collapse_min_t_star: float = 1.875
    collapse_min_pos_p05: float = 0.45


def default_rules(role: str, smoke: bool = False) -> SelectionRules:
    """Selection rules empirically frozen against sealed R4 vs ft6 on 256-row `canary_dev_v2.jsonl` (Astra P0-4).

    Measured baselines on `canary_dev_v2.jsonl` (256 rows = 128 pos + 128 clean):
      - R4-teacher:  recall_leaks=18, fullspan_misses=1, cascade_leaks=0, clean_fp=3, frag=0.0122, T*=4.00
      - ft6-teacher: recall_leaks=27, fullspan_misses=2, cascade_leaks=0, clean_fp=0, frag=0.0625, T*=4.25
      - R4-student:  recall_leaks=45, fullspan_misses=15, cascade_leaks=1, clean_fp=4, fast_exit=0.9531, T*=6.625
      - ft6-student: recall_leaks=27, fullspan_misses=16, cascade_leaks=0, clean_fp=6, fast_exit=0.9219, T*=4.625
    """
    if smoke:
        # 2-step CPU smoke on a stratified 20-row canary slice (12 pos + 8 clean) from R4 warm-start:
        # verifies finite decoding, Viterbi parity, and non-collapsed outputs; fail-closed rejection is
        # explicitly verified in `run_smoke_r7.py`.
        return SelectionRules(
            max_recall_leaks=8 if role == "teacher" else 10,
            max_fullspan_misses=4,
            max_cascade_leaks=2,
            min_t_star=0.125,
            max_t_star=10.0,
            min_pos_p05=0.0,
            min_clean_fast_exit_rate=0.0,
            collapse_recall_leaks=999,
            collapse_min_t_star=0.0,
            collapse_min_pos_p05=-1.0,
        )
    if role == "teacher":
        return SelectionRules(
            max_recall_leaks=14,       # strictly beats R4 (18) by -22% and rejects ft6 (27) by -48%
            max_fullspan_misses=1,     # matches/improves R4 (1) and rejects ft6 (2)
            max_cascade_leaks=0,
            min_t_star=2.00,
            max_t_star=4.50,
            min_pos_p05=0.0,
            min_clean_fast_exit_rate=0.0,
            max_clean_fp=6,            # prevents noisy high-FP checkpoints
            collapse_recall_leaks=24,  # catches ft6 (27) early!
            collapse_min_t_star=1.625,
            collapse_min_pos_p05=-1.0,
        )
    if role == "student":
        return SelectionRules(
            max_recall_leaks=24,       # improves both R4 (45) and ft6 (27)
            max_fullspan_misses=12,    # improves both R4 (15) and ft6 (16)
            max_cascade_leaks=0,       # zero fast-exit leaks on all 20 first-person medical probes!
            min_t_star=2.25,
            max_t_star=7.00,
            min_pos_p05=0.0,
            min_clean_fast_exit_rate=0.85,  # preserves Stage::Cascade fast-exit throughput
            collapse_recall_leaks=50,
            collapse_min_t_star=1.75,
            collapse_min_pos_p05=-1.0,
        )
    raise ValueError(f"unknown role: {role}")


class CanarySelector:
    """Tracks 0.5-epoch `canary-dev-v2` checkpoints, Pareto selection, collapse abort, & shared 40-min deadline."""

    def __init__(
        self,
        role: str,
        rules: SelectionRules,
        wall_budget_secs: float = 2400.0,
        start_time: float | None = None,
        deadline_monotonic: float | None = None,
    ):
        self.role = role
        self.rules = rules
        self.wall_budget_secs = float(wall_budget_secs)
        self.start_time = time.monotonic() if start_time is None else float(start_time)
        self.deadline_monotonic = (
            self.start_time + self.wall_budget_secs
            if deadline_monotonic is None
            else float(deadline_monotonic)
        )
        self.trace: list[dict[str, Any]] = []
        self.best_key: tuple[float, float, float] | None = None
        self.best_half_epoch: int | None = None
        self.best_metrics: dict[str, Any] | None = None
        self.consecutive_collapses = 0
        self.aborted_reason: str | None = None

    def elapsed_secs(self) -> float:
        return time.monotonic() - self.start_time

    def remaining_secs(self) -> float:
        return self.deadline_monotonic - time.monotonic()

    def budget_exhausted(self) -> bool:
        return time.monotonic() >= self.deadline_monotonic

    def is_feasible(self, m: dict[str, Any]) -> tuple[bool, list[str]]:
        r = self.rules
        reasons: list[str] = []
        dec_err = m.get("decoder_errors")
        if type(dec_err) is not int or dec_err < 0:
            reasons.append(f"decoder_errors_missing_or_invalid={dec_err!r}")
        elif dec_err > r.max_decoder_errors:
            reasons.append(f"decoder_errors={dec_err}>{r.max_decoder_errors}")
        if m["recall_leaks"] > r.max_recall_leaks:
            reasons.append(f"recall_leaks={m['recall_leaks']}>{r.max_recall_leaks}")
        if m["fullspan_misses"] > r.max_fullspan_misses:
            reasons.append(f"fullspan_misses={m['fullspan_misses']}>{r.max_fullspan_misses}")
        if m["cascade_leaks"] > r.max_cascade_leaks:
            reasons.append(f"cascade_leaks={m['cascade_leaks']}>{r.max_cascade_leaks}")
        if r.max_clean_fp is not None and m["clean_fp"] > r.max_clean_fp:
            reasons.append(f"clean_fp={m['clean_fp']}>{r.max_clean_fp}")
        if not (r.min_t_star <= m["T_star"] <= r.max_t_star):
            reasons.append(f"T_star={m['T_star']} not in [{r.min_t_star},{r.max_t_star}]")
        if m["pos_p05"] < r.min_pos_p05:
            reasons.append(f"pos_p05={m['pos_p05']}<{r.min_pos_p05}")
        if m["clean_fast_exit_rate"] < r.min_clean_fast_exit_rate:
            reasons.append(
                f"clean_fast_exit_rate={m['clean_fast_exit_rate']}<{r.min_clean_fast_exit_rate}"
            )
        return (not reasons), reasons

    def is_collapsed(self, m: dict[str, Any]) -> bool:
        r = self.rules
        dec_err = m.get("decoder_errors")
        has_dec_err = (type(dec_err) is not int) or (dec_err > r.max_decoder_errors)
        return (
            has_dec_err
            or m["recall_leaks"] >= r.collapse_recall_leaks
            or m["T_star"] < r.collapse_min_t_star
            or (self.role == "teacher" and m["pos_p05"] < r.collapse_min_pos_p05)
        )

    def pareto_key(self, m: dict[str, Any]) -> tuple[float, float, float]:
        # Selection uses ONLY canary_dev_v2 metrics (NEVER legacy val_token_acc_report!).
        return (
            float(m["clean_fp"]),
            float(m["fragmentation_rate"]),
            round(abs(float(m["T_star"]) - 3.0), 6),
        )

    def record(
        self,
        half_epoch: int,
        step: int,
        metrics: dict[str, Any],
        val_acc_report: float,
    ) -> tuple[bool, bool]:
        """Record one 0.5-epoch canary evaluation.

        Returns `(should_save_best, should_early_abort)`.
        NEVER selects a checkpoint after the shared wall-clock deadline has expired!
        """
        expired = self.budget_exhausted()
        feasible, reject_reasons = self.is_feasible(metrics)
        if expired:
            feasible = False
            reject_reasons = list(reject_reasons) + [
                f"wall_clock_budget_exhausted(remaining={self.remaining_secs():.2f}s)"
            ]

        collapsed = self.is_collapsed(metrics)
        if collapsed:
            self.consecutive_collapses += 1
        else:
            self.consecutive_collapses = 0

        should_save = False
        if feasible and not expired:
            key = self.pareto_key(metrics)
            if self.best_key is None or key < self.best_key:
                self.best_key = key
                self.best_half_epoch = half_epoch
                self.best_metrics = dict(metrics)
                should_save = True

        entry = {
            "half_epoch": half_epoch,
            "step": step,
            "elapsed_secs": round(self.elapsed_secs(), 2),
            "remaining_secs": round(self.remaining_secs(), 2),
            "expired": expired,
            "feasible": feasible,
            "reject_reasons": reject_reasons,
            "collapsed": collapsed,
            "selected": should_save,
            "canary": {k: v for k, v in metrics.items() if k != "by_stratum"},
            "val_token_acc_report_only": round(val_acc_report, 6),
        }
        self.trace.append(entry)

        should_abort = False
        if expired:
            self.aborted_reason = "wall_clock_budget_reached"
            should_abort = True
        elif self.consecutive_collapses >= 2:
            self.aborted_reason = "two_consecutive_collapses"
            should_abort = True
        return should_save, should_abort

    def finalize_or_fail(self, out_dir: Path) -> int:
        """Return selected_half_epoch or FAIL CLOSED if no checkpoint met selection rules."""
        if self.best_half_epoch is None or self.best_metrics is None:
            # Remove any partial weights so downstream export/distillation can NEVER pick them up.
            for name in (f"{self.role}.safetensors", f"{self.role}.json"):
                p = out_dir / name
                if p.exists():
                    p.unlink()
            diag = {
                "role": self.role,
                "selection_status": "no_feasible_checkpoint",
                "aborted_reason": self.aborted_reason,
                "wall_budget_secs": self.wall_budget_secs,
                "deadline_monotonic": round(self.deadline_monotonic, 3),
                "elapsed_secs": round(self.elapsed_secs(), 2),
                "remaining_secs": round(self.remaining_secs(), 2),
                "trace": self.trace,
            }
            (out_dir / f"{self.role}.failed.json").write_text(
                json.dumps(diag, indent=2, ensure_ascii=False) + "\n", encoding="utf-8",
            )
            raise ValueError(f"{self.role}: no feasible checkpoint met canary-dev-v2 selection rules")
        return self.best_half_epoch
