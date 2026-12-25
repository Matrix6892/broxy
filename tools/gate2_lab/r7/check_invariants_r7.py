#!/usr/bin/env python3
"""Zero-`assert` (`python3 -O` safe) Round 7 zero-leakage, provenance & upgraded shortcut auditor.

Incorporates EVERY Astra 6.3 XHigh P0 & P1 audit requirement:
1. Verifies 0 exact AND 0 normalized 5-gram overlap against ALL 30+ frozen & external holdouts:
   - E2..E7, E8-jigsaw (all turns), Diagonal (ALL 800 ACTUAL RENDERED texts from `attack.toml`!),
     public4, 88, R3 val (128 rows), R3/R2 holdouts, cal/rows.tsv, R3 calibration.tsv,
     bsl_sql_clean.jsonl, canary_dev_v2.jsonl, Track 3 pilot (148 safe rows), Track 3 synthetic
     pairs (32x2 rows), Track 3 308 evaluation SHA-256 hashes, AND R4 data1 train.jsonl!
   - FULL external holdout corpora on disk under `.broxy/`:
     * NEREL v1.1 full (`train` + `dev` + `test`, 933 docs from `.broxy/gate2-round2/sealed/nerel.tgz`)
     * Hive (`hivetrace/pii-bench`, 900 domain + 910 entity = 1,810 rows from `.broxy/gate2-round4/e4/inputs/`)
     * Redmadrobot (`redmadrobot-rnd/pii_benchmark`, 2,841 rows from `.broxy/gate2-round4/e4/inputs/test.csv`)
     * Phase 2B OOD holdouts (`.broxy/public-ru-ood-v2/{ood_cal,ood_audit,ood_cal-pairs,ood_audit-pairs}.jsonl`)
2. FAILS CLOSED on ANY missing/empty protected or external corpus or missing text (never silently skips!).
3. Upgraded multi-signal shortcut & balance gates (ENFORCED under `--fail-on-shortcuts`!):
   - Absolute frequency gaps (`|p_priv - p_pub| >= 0.45`) -> catches R6 `пацие*` (83.3% vs 19.7%)!
   - Stem ratios (`max >= 0.40` & ratio `>= 3.0x`) + strict 55%/10% rule!
   - Punctuation balance gates (`digits`, `//` (`line_comment`), `parens`, `colon`, `quotes`, `dash`,
     `question`): fails closed on skew like `//` 4/4 vs 0/4 or `digits` 54.8% vs 3.2%!
   - Slot-position balance gates (`start` / `mid` / `end`): fails closed on single-bucket monopoly
     (e.g. `5/5` start in `unparenthesized_employee_quasi`) or missing multi-bucket coverage!
   - Masked-context prediction (LOOCV regularized logistic regression after masking gold spans).
4. Immutable source family provenance (`source_family_id` / `doc_id` / `repo_id` / `template_id`):
   - Replaces generated-row-ID family counting (rejects row-ID masquerading like `pair-r7-*`).
   - Wired directly to `.broxy/public-ru-ood-v2/train_seeds.jsonl` when `--train-seeds` is provided,
     verifying valid seed-family binding AND zero leakage from Phase 2B `ood_cal`/`ood_audit` families!
5. Built-in `--self-test` proving empirically every single fail-closed gate!
"""
from __future__ import annotations

import argparse
import csv
import difflib
import hashlib
import io
import json
import re
import sys
import tarfile
import tempfile
from collections import Counter
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import diagonal_render_r7 as diag_render  # noqa: E402

BROXY_ROOT = Path("/srv/agents/agent-home/.t3-vint/projects/broxy")
FORBIDDEN_LEAK_RE = re.compile(r"reasoning_content|Обязательные правила|Категория:|Верни JSON|\[X\]")
GENERATED_ROW_ID_RE = re.compile(r"^(?:pair-r\d+|train|val|canary)-\S+$", re.IGNORECASE)

PUNCT_FEATURES = {
    "parens": re.compile(r"[()]"),
    "colon": re.compile(r":"),
    "quotes": re.compile(r'[«»"]'),
    "dash": re.compile(r"[—–\-]"),
    "em_en_dash": re.compile(r"[—–]"),
    "question": re.compile(r"\?"),
    "digits": re.compile(r"\d"),
    "line_comment": re.compile(r"//"),
    "double_underscore": re.compile(r"__"),
    "numero": re.compile(r"№"),
    "ellipsis": re.compile(r"(?:\.\.\.|…)"),
    "brackets": re.compile(r"[\[\]]"),
    "angle_brackets": re.compile(r"[<>]"),
}

PROVENANCE_KEYS = ("source_family_id", "doc_id", "repo_id", "template_id")
CANONICAL_PROVENANCE_ORDER = ("doc_id", "repo_id", "source_family_id", "template_id")

CANONICAL_ALLOWED_ROLES: frozenset[str] = frozenset({
    "train_seed",
    "train_replay",
    "train_synthetic_v2",
    "train_assembled_v2",
    "train_provenance_map_v2",
    "canary_r7_dev",
    "canary_bench_dev",
    "audit_holdout",
})

# Exact minimum expected row counts & sealed SHA-256 digests for mandatory external holdouts.
# Any truncated or silently substituted external holdout fails closed with `ValueError`!
EXPECTED_MIN_NEREL_DOCS = 933
EXPECTED_MIN_HIVE_ROWS = 1810
EXPECTED_MIN_REDMADROBOT_ROWS = 2841

EXTERNAL_HOLDOUT_MIN_ROWS: dict[str, int] = {
    "NEREL-v1.1-full-933": EXPECTED_MIN_NEREL_DOCS,
    "Hive-pii-bench-1810": EXPECTED_MIN_HIVE_ROWS,
    "Redmadrobot-pii-bench-2841": EXPECTED_MIN_REDMADROBOT_ROWS,
    "Phase2B-ood-cal-580": 580,
    "Phase2B-ood-audit-715": 715,
    "Phase2B-ood-cal-pairs-216": 216,
    "Phase2B-ood-audit-pairs-216": 216,
    "canary-dev-r7-v2-256": 256,
    "bench-v2-canary-dev-256": 256,
    "bench-v2-canary-audit-256": 256,
}

EXTERNAL_HOLDOUT_FILENAME_MIN_ROWS: dict[str, int] = {
    "ood_cal.jsonl": 580,
    "ood_audit.jsonl": 715,
    "ood_cal-pairs.jsonl": 216,
    "ood_audit-pairs.jsonl": 216,
}

EXTERNAL_HOLDOUT_SHA256: dict[str, str] = {
    "NEREL-v1.1-full-933": "ffd4691e04a8df2a4cabddd361a168da41dffd281b9810709fb20e7b0513b7cc",
    "Hive-pii-bench-1810": "00809eaa69fe490dc0d1d2d7f7090005deae0fc4995b896ca680c53d0b4546a8",
    "Redmadrobot-pii-bench-2841": "6bf544a380a3ee5bec94b946124bea3afaecce49e734679ad0f0c0e7c12977bb",
    "Phase2B-ood-cal-580": "16326a9cb929a8554a5883ca95e34c3b3c3e5d3d726824b125c5f625d5de0f7e",
    "Phase2B-ood-audit-715": "239c405fa30c3684301697ccc0329adacc8ba029c68cbe67ca12dbc9214b409a",
    "Phase2B-ood-cal-pairs-216": "b5bed3138a69b1768ae2807338f3bb135bd675a357e3cc99a969f7885a07ffbb",
    "Phase2B-ood-audit-pairs-216": "c4369c9264cea2d488ab3f56325dc87681d93e98ed5cd0276f010b00ba48f3d7",
    "canary-dev-r7-v2-256": "b6cd7bd6842441fa81c14c0ab493cbcc42cf45df024a0f3c1fdc8c8dd7d41375",
    "bench-v2-canary-dev-256": "f0abf8fd7b001e260d0d0c45ad1e98cb9bf879691543a6572aa0c0afb27ab35f",
    "bench-v2-canary-audit-256": "e6613c2547bc091463b25e2b60309f11f26f2ed9bd00f872f7396bc5a1218660",
}


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def normalize_words(text: str) -> list[str]:
    low = text.lower().replace("ё", "е")
    return [w for w in re.split(r"[^a-zа-я0-9]+", low) if w]


def ngrams5(text: str) -> set[str]:
    words = normalize_words(text)
    grams = {" ".join(words[i : i + 5]) for i in range(max(0, len(words) - 4))}
    grams.add("row/" + " ".join(words))
    return grams


def word_tokens(text: str) -> set[str]:
    return set(re.findall(r"[а-яёa-z]+", text.lower().replace("ё", "е")))


def word_stems(text: str) -> set[str]:
    return {w[:5] if len(w) >= 5 else w for w in word_tokens(text)}


def mask_gold_spans(row: dict) -> str:
    """Remove gold spans without inserting a placeholder word (avoids synthetic 'slot' leak in BoW)."""
    txt = row["text"]
    for h in row.get("gold_spans", []):
        sub = h["substring"]
        if sub and sub in txt:
            txt = txt.replace(sub, " ")
    return txt


def mask_pair_symmetric(priv: dict, pub: dict) -> tuple[str, str]:
    """Symmetrically mask BOTH private gold spans AND public substituted/shared slot spans.

    Eliminates the priv-only masking artifact where an unmasked public ICD-10 code or replaced
    public slot phrase leaks as a public-only BoW feature in LOOCV context symmetry checks.
    """
    priv_masked = mask_gold_spans(priv)
    pub_txt = pub["text"]

    # 1. Mask explicit public_slot / public_slots metadata if recorded by generator
    masked_any_pub = False
    pub_slots: list[str] = []
    if isinstance(pub.get("public_slot"), str) and pub["public_slot"].strip():
        pub_slots.append(pub["public_slot"])
    if isinstance(pub.get("public_slots"), list):
        for s in pub["public_slots"]:
            if isinstance(s, str) and s.strip():
                pub_slots.append(s)
    for sub in pub_slots:
        if sub in pub_txt:
            pub_txt = pub_txt.replace(sub, " ")
            masked_any_pub = True

    # 2. Mask any shared private gold_spans substring that also appears verbatim in public (e.g. both_slot=True ICD-10!)
    for h in priv.get("gold_spans", []):
        sub = h.get("substring", "")
        if sub and sub in pub_txt:
            pub_txt = pub_txt.replace(sub, " ")
            masked_any_pub = True

    # 3. Fallback for legacy pairs lacking `public_slot`: align around private gold span via prefix/suffix match
    if not masked_any_pub and priv.get("gold_spans"):
        priv_raw = priv["text"]
        first_sub = priv["gold_spans"][0].get("substring", "")
        pos = priv_raw.find(first_sub) if first_sub else -1
        if pos >= 0:
            pref = priv_raw[:pos]
            suff = priv_raw[pos + len(first_sub) :]
            # Find matching prefix length and suffix length in pub_txt
            p_len = 0
            limit_p = min(len(pref), len(pub_txt))
            while p_len < limit_p and pref[p_len] == pub_txt[p_len]:
                p_len += 1
            s_len = 0
            rem_pub = pub_txt[p_len:]
            limit_s = min(len(suff), len(rem_pub))
            while s_len < limit_s and suff[len(suff) - 1 - s_len] == rem_pub[len(rem_pub) - 1 - s_len]:
                s_len += 1
            if p_len >= 4 or s_len >= 4:
                end_idx = len(pub_txt) - s_len if s_len > 0 else len(pub_txt)
                if end_idx > p_len:
                    pub_txt = pub_txt[:p_len] + " " + pub_txt[end_idx:]
                    masked_any_pub = True
            if not masked_any_pub:
                # Word-level SequenceMatcher fallback: remove words inside the replace block aligning to gold_span
                pw = normalize_words(priv_raw)
                qw = normalize_words(pub_txt)
                gw = normalize_words(first_sub)
                if gw:
                    sm = difflib.SequenceMatcher(a=pw, b=qw, autojunk=False)
                    keep_q: list[str] = []
                    for tag, i1, i2, j1, j2 in sm.get_opcodes():
                        if tag == "equal":
                            keep_q.extend(qw[j1:j2])
                        elif tag == "replace":
                            seg_a = " ".join(pw[i1:i2])
                            if " ".join(gw) in seg_a or any(w in pw[i1:i2] for w in gw):
                                continue
                            keep_q.extend(qw[j1:j2])
                        elif tag == "insert":
                            keep_q.extend(qw[j1:j2])
                    pub_txt = " ".join(keep_q)

    return priv_masked, pub_txt


def _loocv_masked_context_auc(pairs: list[tuple[dict, dict]], *, symmetric: bool = True) -> dict:
    """LOOCV regularized L2 logistic regression predicting private vs public from masked context."""
    n_pairs = len(pairs)
    mode_lbl = "symmetric_priv_and_pub" if symmetric else "legacy_priv_only"
    if n_pairs < 3:
        return {"n_pairs": n_pairs, "masking_mode": mode_lbl, "loocv_acc": None, "loocv_auc": None, "note": "too_few_pairs"}

    docs: list[tuple[list[str], int, int]] = []  # (feats, label, pair_idx)
    vocab_df: Counter = Counter()
    for pi, (priv, pub) in enumerate(pairs):
        if symmetric:
            m_priv, m_pub = mask_pair_symmetric(priv, pub)
        else:
            m_priv, m_pub = mask_gold_spans(priv), mask_gold_spans(pub)
        for lbl, masked in ((1, m_priv), (0, m_pub)):
            stems = list(word_stems(masked))
            pfeats = [f"__p_{k}" for k, rx in PUNCT_FEATURES.items() if rx.search(masked)]
            feats = stems + pfeats
            docs.append((feats, lbl, pi))
            for f in set(feats):
                vocab_df[f] += 1

    vocab = sorted(f for f, df in vocab_df.items() if df >= 2)
    if not vocab:
        return {"n_pairs": n_pairs, "masking_mode": mode_lbl, "vocab_size": 0, "loocv_acc": 0.5, "loocv_auc": 0.5}
    f2i = {f: i for i, f in enumerate(vocab)}
    d = len(vocab) + 1
    x_all = np.zeros((len(docs), d), dtype=np.float64)
    y_all = np.zeros(len(docs), dtype=np.float64)
    p_idx = np.zeros(len(docs), dtype=np.int64)
    for r_i, (feats, lbl, pi) in enumerate(docs):
        x_all[r_i, -1] = 1.0
        for f in set(feats):
            j = f2i.get(f)
            if j is not None:
                x_all[r_i, j] = 1.0
        y_all[r_i] = float(lbl)
        p_idx[r_i] = pi

    probs = np.zeros(len(docs), dtype=np.float64)
    reg = 2.0
    for held_pair in range(n_pairs):
        tr = p_idx != held_pair
        te = ~tr
        x_tr, y_tr = x_all[tr], y_all[tr]
        w = np.zeros(d, dtype=np.float64)
        lr = 0.5 / max(1.0, len(y_tr))
        for _ in range(120):
            z = np.clip(x_tr @ w, -20.0, 20.0)
            pred = 1.0 / (1.0 + np.exp(-z))
            grad = x_tr.T @ (pred - y_tr) + reg * w
            grad[-1] -= reg * w[-1]
            w -= lr * grad
        z_te = np.clip(x_all[te] @ w, -20.0, 20.0)
        probs[te] = 1.0 / (1.0 + np.exp(-z_te))

    acc = float(((probs >= 0.5) == (y_all >= 0.5)).mean())
    pos_scores = probs[y_all == 1.0]
    neg_scores = probs[y_all == 0.0]
    wins = 0.0
    total_cmp = len(pos_scores) * len(neg_scores)
    for ps in pos_scores:
        wins += float((ps > neg_scores).sum()) + 0.5 * float((ps == neg_scores).sum())
    auc = float(wins / max(1, total_cmp))

    w_full = np.zeros(d, dtype=np.float64)
    lr_full = 0.5 / max(1.0, len(y_all))
    for _ in range(120):
        z = np.clip(x_all @ w_full, -20.0, 20.0)
        pred = 1.0 / (1.0 + np.exp(-z))
        grad = x_all.T @ (pred - y_all) + reg * w_full
        grad[-1] -= reg * w_full[-1]
        w_full -= lr_full * grad
    top_pos_idx = np.argsort(w_full[:-1])[::-1][:5]
    top_neg_idx = np.argsort(w_full[:-1])[:5]
    return {
        "n_pairs": n_pairs,
        "masking_mode": mode_lbl,
        "vocab_size": len(vocab),
        "loocv_acc": round(acc, 4),
        "loocv_auc": round(auc, 4),
        "top_priv_context_features": [f"{vocab[i]}({w_full[i]:+.2f})" for i in top_pos_idx if w_full[i] > 0.05],
        "top_pub_context_features": [f"{vocab[i]}({w_full[i]:+.2f})" for i in top_neg_idx if w_full[i] < -0.05],
    }


def audit_shortcuts_r7(
    pair_rows: list[dict],
    *,
    group_key: str = "stratum",
    min_group_size_for_hard_flag: int = 10,
    min_group_size_for_punct_slot: int = 4,
    max_punct_gap: float = 0.35,
    max_slot_share_group: float = 0.79,
    max_slot_share_pooled: float = 0.70,
) -> dict:
    """Upgraded Astra P0/P1 shortcut & balance gate auditor:
    1. Absolute lexical frequency gap >= 45% (catches R6 `пацие*` at 83.3% vs 19.7%!)
    2. Stem/token ratio >= 3.0x when max_freq >= 40% OR strict 55%/10% rule
    3. Punctuation balance gate (`digits`, `//` (`line_comment`), `parens`, `colon`, `quotes`, `dash`, `question`):
       flags & fails closed on `|p_priv - p_pub| >= 35%` (catches `//` 4/4 vs 0/4 and `digits` 54.8% vs 3.2%!)
    4. Slot-position balance gate (`start` / `mid` / `end`):
       flags & fails closed on single-bucket monopoly (`max_share >= 80%` or `< 2` buckets in any group >= 4;
       for pooled >= 10, requires all 3 buckets populated and `max_share <= 70%`)!
    5. Masked-context Leave-One-Pair-Out logistic regression accuracy & ROC-AUC.
    """
    require(len(pair_rows) % 2 == 0 and len(pair_rows) >= 2, "pair_rows must be non-empty even list")
    all_pairs: list[tuple[dict, dict]] = []
    by_group: dict[str, list[tuple[dict, dict]]] = {}
    for i in range(0, len(pair_rows), 2):
        priv, pub = pair_rows[i], pair_rows[i + 1]
        require(bool(priv.get("gold_spans")), f"expected positive at pair index {i}")
        require(not pub.get("gold_spans"), f"expected clean at pair index {i + 1}")
        all_pairs.append((priv, pub))
        g = priv.get(group_key) or priv["gold_spans"][0]["kind"]
        by_group.setdefault(g, []).append((priv, pub))

    def analyze_group(name: str, pairs: list[tuple[dict, dict]], *, is_pooled: bool = False) -> dict:
        n = len(pairs)
        tp, tq, sp, sq = Counter(), Counter(), Counter(), Counter()
        pp, pq = Counter(), Counter()
        pos_bins = {"start": 0, "mid": 0, "end": 0}
        for priv, pub in pairs:
            for t in word_tokens(priv["text"]):
                tp[t] += 1
            for t in word_tokens(pub["text"]):
                tq[t] += 1
            for s in word_stems(priv["text"]):
                sp[s] += 1
            for s in word_stems(pub["text"]):
                sq[s] += 1
            for pname, rx in PUNCT_FEATURES.items():
                if rx.search(priv["text"]):
                    pp[pname] += 1
                if rx.search(pub["text"]):
                    pq[pname] += 1
            sub = priv["gold_spans"][0]["substring"]
            pos = priv["text"].find(sub) / max(1, len(priv["text"])) if sub in priv["text"] else 0.5
            if pos < 0.25:
                pos_bins["start"] += 1
            elif pos <= 0.75:
                pos_bins["mid"] += 1
            else:
                pos_bins["end"] += 1

        flags = []
        max_gap = 0.0
        max_gap_item = ""
        for kind_lbl, cp, cq in (("token", tp, tq), ("stem", sp, sq)):
            for key in sorted(set(cp) | set(cq)):
                fp, fq = cp[key] / n, cq[key] / n
                gap = abs(fp - fq)
                hi, lo = max(fp, fq), min(fp, fq)
                ratio = (hi + 0.01) / (lo + 0.01)
                if kind_lbl == "stem" and gap > max_gap:
                    max_gap = gap
                    max_gap_item = f"{key} ({100.0 * fp:.1f}% vs {100.0 * fq:.1f}%, ratio={ratio:.2f}x)"
                is_gap_hit = gap >= 0.45
                is_ratio_hit = hi >= 0.40 and ratio >= 3.0
                is_55_10 = hi >= 0.55 and lo <= 0.10
                if is_gap_hit or is_ratio_hit or is_55_10:
                    flags.append({
                        "type": kind_lbl, "key": key,
                        "priv_pct": round(100.0 * fp, 1), "pub_pct": round(100.0 * fq, 1),
                        "abs_gap_pct": round(100.0 * gap, 1), "ratio": round(ratio, 2),
                        "rules": [r for r, hit in (("abs_gap>=45%", is_gap_hit), ("ratio>=3x", is_ratio_hit), ("55/10", is_55_10)) if hit],
                    })

        punct_flags = []
        punct_gaps = {}
        for pname in sorted(PUNCT_FEATURES):
            fp, fq = pp[pname] / n, pq[pname] / n
            gap = abs(fp - fq)
            punct_gaps[pname] = {"priv_pct": round(100.0 * fp, 1), "pub_pct": round(100.0 * fq, 1)}
            if gap >= max_punct_gap:
                punct_flags.append({
                    "punct": pname,
                    "priv_pct": round(100.0 * fp, 1),
                    "pub_pct": round(100.0 * fq, 1),
                    "gap_pct": round(100.0 * gap, 1),
                })

        slot_shares = {k: round(v / n, 4) for k, v in pos_bins.items()}
        slot_flags = []
        if n >= min_group_size_for_punct_slot:
            populated = sum(1 for v in pos_bins.values() if v > 0)
            max_bucket, max_count = max(pos_bins.items(), key=lambda kv: kv[1])
            max_share = max_count / n
            cap = max_slot_share_pooled if (is_pooled and n >= min_group_size_for_hard_flag) else max_slot_share_group
            if populated < 2:
                slot_flags.append({
                    "rule": "single_slot_bucket",
                    "bucket": max_bucket,
                    "count": max_count,
                    "total": n,
                    "share": round(max_share, 4),
                })
            elif max_share > cap:
                slot_flags.append({
                    "rule": "slot_bucket_concentration",
                    "bucket": max_bucket,
                    "count": max_count,
                    "total": n,
                    "share": round(max_share, 4),
                    "max_allowed": cap,
                })
            if is_pooled and n >= min_group_size_for_hard_flag and populated < 3:
                missing_b = [k for k, v in pos_bins.items() if v == 0]
                slot_flags.append({
                    "rule": "pooled_missing_slot_buckets",
                    "missing": missing_b,
                    "slot_positions": dict(pos_bins),
                })

        flags.sort(key=lambda x: (-x["abs_gap_pct"], -x["ratio"]))
        return {
            "pairs": n,
            "max_stem_gap_pct": round(100.0 * max_gap, 1),
            "top_stem": max_gap_item,
            "flagged_lexical_count": len(flags),
            "flagged_lexical_top5": flags[:5],
            "flagged_punct": punct_flags,
            "punct_rates": punct_gaps,
            "slot_positions": dict(pos_bins),
            "slot_position_shares": slot_shares,
            "flagged_slot_positions": slot_flags,
            "masked_context_cv": _loocv_masked_context_auc(pairs, symmetric=True),
            "legacy_priv_only_masked_cv": _loocv_masked_context_auc(pairs, symmetric=False),
            "hard_flag_eligible": n >= min_group_size_for_hard_flag,
            "punct_slot_gate_eligible": n >= min_group_size_for_punct_slot,
        }

    pooled = analyze_group("ALL_POOLED", all_pairs, is_pooled=True)
    per_group = {g: analyze_group(g, lst, is_pooled=False) for g, lst in sorted(by_group.items())}
    return {"pooled": pooled, "by_group": per_group}


def enforce_shortcut_gates(shortcut_audit: dict) -> None:
    """Fail-closed enforcement of lexical, punctuation (`digits`, `//`, parens, colons, quotes) & slot-position gates."""
    failures: list[str] = []

    def check_bucket(label: str, gdata: dict) -> None:
        if gdata.get("hard_flag_eligible") and gdata.get("flagged_lexical_count", 0) > 0:
            failures.append(f"{label}:lexical={gdata['flagged_lexical_top5']}")
        if gdata.get("punct_slot_gate_eligible"):
            if gdata.get("flagged_punct"):
                failures.append(f"{label}:punctuation={gdata['flagged_punct']}")
            if gdata.get("flagged_slot_positions"):
                failures.append(f"{label}:slot_positions={gdata['flagged_slot_positions']}")

    check_bucket("ALL_POOLED", shortcut_audit["pooled"])
    for g, gdata in sorted(shortcut_audit["by_group"].items()):
        check_bucket(g, gdata)

    if failures:
        raise ValueError("shortcut/balance gates failed: " + " | ".join(failures))


def load_train_seeds_index(train_seeds_path: Path) -> dict:
    """Load Phase 2B `train_seeds.jsonl` immutable provenance index & sibling OOD holdout doc_ids."""
    require(train_seeds_path.is_file() and not train_seeds_path.is_symlink(), f"missing train_seeds.jsonl: {train_seeds_path}")
    require(train_seeds_path.stat().st_size > 0, f"empty train_seeds.jsonl: {train_seeds_path}")
    lines = [ln for ln in train_seeds_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    require(len(lines) > 0, f"zero rows in train_seeds.jsonl: {train_seeds_path}")

    doc_ids: set[str] = set()
    seed_to_doc: dict[str, str] = {}
    domain_to_docs: dict[str, set[str]] = {}
    for idx, ln in enumerate(lines):
        obj = json.loads(ln)
        doc_id = obj.get("doc_id")
        seed_id = obj.get("id")
        domain = obj.get("domain", "")
        require(isinstance(doc_id, str) and bool(doc_id.strip()), f"missing doc_id in train_seeds:{idx + 1}")
        require(isinstance(seed_id, str) and bool(seed_id.strip()), f"missing id in train_seeds:{idx + 1}")
        doc_ids.add(doc_id)
        seed_to_doc[seed_id] = doc_id
        if isinstance(domain, str) and domain:
            domain_to_docs.setdefault(domain, set()).add(doc_id)

    # Collect sibling Phase 2B OOD holdout doc_ids so no holdout family can EVER leak into train provenance!
    ood_holdout_doc_ids: set[str] = set()
    parent = train_seeds_path.parent
    for fname in ("ood_cal.jsonl", "ood_audit.jsonl", "ood_cal-pairs.jsonl", "ood_audit-pairs.jsonl"):
        fp = parent / fname
        if fp.is_file():
            for ln in fp.read_text(encoding="utf-8").splitlines():
                if not ln.strip():
                    continue
                obj = json.loads(ln)
                d = obj.get("doc_id")
                if isinstance(d, str) and d.strip():
                    ood_holdout_doc_ids.add(d.strip())

    # OOD holdout doc_ids strictly outside train_seeds
    ood_only_doc_ids = ood_holdout_doc_ids - doc_ids
    return {
        "path": str(train_seeds_path),
        "rows": len(lines),
        "doc_ids": doc_ids,
        "seed_to_doc": seed_to_doc,
        "domain_to_docs": {k: sorted(v) for k, v in sorted(domain_to_docs.items())},
        "ood_only_doc_ids": ood_only_doc_ids,
    }


def _validate_row_provenance_fields(row: dict, *, side: str, pair_idx: int) -> dict[str, str]:
    """Validate ALL provenance fields on a row (NEVER accepts generated row IDs or invalid types/empties)."""
    row_id = row.get("id")
    extracted: dict[str, str] = {}
    for key in PROVENANCE_KEYS + ("seed_id",):
        if key not in row or row[key] is None:
            continue
        val = row[key]
        require(
            isinstance(val, str) and bool(val.strip()),
            f"invalid {side} provenance field {key}={val!r} at pair {pair_idx}",
        )
        clean = val.strip()
        if clean == row_id or GENERATED_ROW_ID_RE.match(clean):
            raise ValueError(
                f"generated row ID masquerading as immutable provenance in {side} {key}={clean!r} at pair {pair_idx}"
            )
        extracted[key] = clean
    if "doc_id" in extracted and "repo_id" in extracted:
        require(
            extracted["doc_id"] == extracted["repo_id"],
            f"conflicting {side} doc_id={extracted['doc_id']!r} vs repo_id={extracted['repo_id']!r} at pair {pair_idx}",
        )
    return extracted


def _resolve_verified_side_doc(
    side_prov: dict[str, str],
    seed_idx: dict,
    *,
    side: str,
    pair_idx: int,
) -> str:
    """Validate a row's doc_id/repo_id AND seed_id against verified Phase 2B `train_seeds.jsonl`."""
    side_doc = side_prov.get("doc_id") or side_prov.get("repo_id")
    side_seed = side_prov.get("seed_id")
    if side_seed is not None:
        mapped_doc = seed_idx["seed_to_doc"].get(side_seed)
        require(
            mapped_doc is not None,
            f"invalid {side} seed_id={side_seed!r} at pair {pair_idx} not found in {seed_idx['path']}",
        )
        if side_doc is not None:
            require(
                mapped_doc == side_doc,
                f"{side} seed_id={side_seed!r} maps to doc_id={mapped_doc!r}, "
                f"mismatched with {side} doc_id={side_doc!r} at pair {pair_idx}",
            )
        else:
            side_doc = mapped_doc
    require(
        isinstance(side_doc, str) and bool(side_doc),
        f"{side} side at pair {pair_idx} missing Phase 2B doc_id/repo_id/seed_id binding required by --train-seeds",
    )
    if side_doc in seed_idx["ood_only_doc_ids"]:
        raise ValueError(f"Phase 2B OOD holdout doc_id leaked into {side} training pair {pair_idx}: {side_doc!r}")
    require(
        side_doc in seed_idx["doc_ids"],
        f"unverified {side} doc_id={side_doc!r} at pair {pair_idx} not found in {seed_idx['path']}",
    )
    return side_doc


def audit_source_family_provenance(
    pair_rows: list[dict],
    *,
    train_seeds_path: Path | None = None,
    require_provenance: bool = False,
    require_seed_id: bool = False,
) -> dict:
    """Count unique families strictly by canonical immutable source provenance (NEVER generated row IDs!).

    When `train_seeds_path` (Phase 2B `train_seeds.jsonl`) is provided:
    - Canonicalizes family provenance by the verified `doc_id` from `train_seeds.jsonl` (so multiple
      `source_family_id` aliases pointing to the same verified `doc_id` count as ONE family, not two!).
    - Validates BOTH `private` AND `public` side `seed_id`, `doc_id`, `repo_id`, and all other
      provenance fields against the verified `train_seeds.jsonl` ID/doc_id map, failing closed on
      any invalid or mismatched public-side seed ID or OOD holdout family leak!
    - When `require_seed_id=True` (`--strict-provenance`), BOTH sides MUST explicitly embed
      `doc_id`, `seed_id`, AND `source_family_id`.
    """
    require(len(pair_rows) % 2 == 0 and len(pair_rows) >= 2, "pair_rows must be non-empty even list")
    seed_idx = load_train_seeds_index(train_seeds_path) if train_seeds_path is not None else None
    must_have_prov = require_provenance or require_seed_id or (seed_idx is not None)

    by_family: Counter = Counter()
    by_field: Counter = Counter()
    train_seeds_bound_pairs = 0
    bound_doc_ids: set[str] = set()
    bound_seed_ids: set[str] = set()
    missing_prov_pairs = 0
    ood_family_leaks = 0

    for i in range(0, len(pair_rows), 2):
        priv, pub = pair_rows[i], pair_rows[i + 1]
        priv_prov = _validate_row_provenance_fields(priv, side="private", pair_idx=i)
        pub_prov = _validate_row_provenance_fields(pub, side="public", pair_idx=i)

        if not priv_prov and not pub_prov:
            missing_prov_pairs += 1
            if must_have_prov:
                raise ValueError(
                    f"missing immutable source family provenance ({'/'.join(PROVENANCE_KEYS)}) at pair index {i}"
                )
            continue

        if require_seed_id:
            for req_key in ("doc_id", "seed_id", "source_family_id"):
                require(req_key in priv_prov, f"strict-provenance: missing private {req_key} at pair {i}")
                require(req_key in pub_prov, f"strict-provenance: missing public {req_key} at pair {i}")

        # Validate BOTH sides against verified train_seeds.jsonl map FIRST so invalid public-side seed/doc fails closed!
        canonical_field: str | None = None
        canonical_family: str | None = None
        if seed_idx is not None:
            try:
                priv_doc = _resolve_verified_side_doc(priv_prov, seed_idx, side="private", pair_idx=i)
                pub_doc = _resolve_verified_side_doc(pub_prov, seed_idx, side="public", pair_idx=i)
            except ValueError as exc:
                if "OOD holdout doc_id" in str(exc):
                    ood_family_leaks += 1
                raise
            require(
                priv_doc == pub_doc,
                f"private/public verified doc_id mismatch at pair {i}: {priv_doc!r} vs {pub_doc!r}",
            )
            canonical_field = "doc_id"
            canonical_family = priv_doc

        # Enforce strict private/public parity across EVERY provenance field including `seed_id`!
        for key in PROVENANCE_KEYS + ("seed_id",):
            vp = priv_prov.get(key)
            vq = pub_prov.get(key)
            if vp != vq:
                raise ValueError(
                    f"private/public provenance mismatch on {key} at pair {i}: {vp!r} vs {vq!r}"
                )

        if canonical_family is None:
            for key in CANONICAL_PROVENANCE_ORDER:
                if key in priv_prov:
                    canonical_field = key
                    canonical_family = priv_prov[key]
                    break
            require(
                canonical_family is not None,
                f"missing immutable source family provenance ({'/'.join(PROVENANCE_KEYS)}) at pair index {i}",
            )

        by_family[canonical_family] += 1
        by_field[canonical_field] += 1
        if seed_idx is not None:
            train_seeds_bound_pairs += 1
            bound_doc_ids.add(canonical_family)
            if "seed_id" in priv_prov:
                bound_seed_ids.add(priv_prov["seed_id"])

    return {
        "total_pairs": len(pair_rows) // 2,
        "pairs_with_provenance": (len(pair_rows) // 2) - missing_prov_pairs,
        "missing_provenance_pairs": missing_prov_pairs,
        "unique_source_families": len(by_family),
        "provenance_fields_used": dict(by_field),
        "by_family": dict(by_family),
        "train_seeds_path": seed_idx["path"] if seed_idx else None,
        "train_seeds_available_doc_ids": len(seed_idx["doc_ids"]) if seed_idx else None,
        "train_seeds_bound_pairs": train_seeds_bound_pairs,
        "train_seeds_unique_doc_ids": len(bound_doc_ids),
        "train_seeds_unique_seed_ids": len(bound_seed_ids),
        "ood_holdout_family_leaks": ood_family_leaks,
    }


def load_protected_corpus(
    path: Path,
    schema: str,
    *,
    min_items: int | None = None,
    expected_sha256: str | None = None,
) -> tuple[list[str], set[str]]:
    """Fail-closed protected corpus loader: enforces exact minimum row counts & optional sealed SHA-256!"""
    if schema == "hive_json_dir":
        require(path.is_dir() and not path.is_symlink(), f"FAIL-CLOSED missing Hive corpus directory: {path}")
        domain_files = sorted(path.glob("domain-*.json"))
        entity_files = sorted(path.glob("entity-*.json"))
        require(len(domain_files) >= 9, f"FAIL-CLOSED missing Hive domain-*.json files in {path}: found {len(domain_files)}")
        require(len(entity_files) >= 10, f"FAIL-CLOSED missing Hive entity-*.json files in {path}: found {len(entity_files)}")
        texts: list[str] = []
        shas: set[str] = set()
        manifest_hasher = hashlib.sha256()
        for fp in domain_files + entity_files:
            require(fp.is_file() and not fp.is_symlink() and fp.stat().st_size > 0, f"FAIL-CLOSED bad Hive file: {fp}")
            raw_bytes = fp.read_bytes()
            fsha = hashlib.sha256(raw_bytes).hexdigest()
            manifest_hasher.update(f"{fp.name}:{fsha}\n".encode("utf-8"))
            obj = json.loads(raw_bytes.decode("utf-8"))
            rows = obj.get("rows")
            require(isinstance(rows, list) and len(rows) > 0, f"FAIL-CLOSED empty Hive rows in {fp}")
            for idx, entry in enumerate(rows):
                row_obj = entry.get("row") if isinstance(entry, dict) else None
                txt = row_obj.get("text") if isinstance(row_obj, dict) else None
                require(isinstance(txt, str) and bool(txt.strip()), f"FAIL-CLOSED missing Hive text in {fp}:{idx}")
                texts.append(txt)
                shas.add(hashlib.sha256(txt.encode("utf-8")).hexdigest())
        effective_min = max(EXPECTED_MIN_HIVE_ROWS, min_items or 0)
        require(
            len(texts) >= effective_min,
            f"FAIL-CLOSED truncated Hive corpus in {path}: {len(texts)} < {effective_min}",
        )
        if expected_sha256 is not None:
            actual_manifest_sha = manifest_hasher.hexdigest()
            require(
                actual_manifest_sha == expected_sha256,
                f"FAIL-CLOSED Hive corpus sha256 mismatch in {path}: {actual_manifest_sha} != {expected_sha256}",
            )
        return texts, shas

    require(path.is_file() and not path.is_symlink(), f"missing or symlink protected file: {path}")
    require(path.stat().st_size > 0, f"empty protected file: {path}")

    texts = []
    shas = set()
    if schema == "diagonal_toml":
        texts = diag_render.render_diagonal_texts(path)
        for t in texts:
            shas.add(hashlib.sha256(t.encode("utf-8")).hexdigest())
        if min_items is not None:
            require(len(texts) >= min_items, f"FAIL-CLOSED truncated Diagonal corpus {path}: {len(texts)} < {min_items}")
        if expected_sha256 is not None:
            actual_sha = hashlib.sha256(path.read_bytes()).hexdigest()
            require(actual_sha == expected_sha256, f"FAIL-CLOSED protected corpus sha256 mismatch {path}: {actual_sha} != {expected_sha256}")
        return texts, shas

    if schema == "nerel_tgz":
        with tarfile.open(path, "r:gz") as tf:
            members = [
                m for m in tf.getmembers()
                if m.isfile()
                and m.name.endswith(".txt")
                and "/NEREL-v1.1/" in m.name
                and any(f"/{sp}/" in m.name for sp in ("train", "dev", "test"))
            ]
            effective_min = max(EXPECTED_MIN_NEREL_DOCS, min_items or 0)
            require(
                len(members) >= effective_min,
                f"FAIL-CLOSED truncated NEREL corpus in {path}: {len(members)} < {effective_min}",
            )
            for m in members:
                fobj = tf.extractfile(m)
                require(fobj is not None, f"FAIL-CLOSED unreadable NEREL member {m.name}")
                txt = fobj.read().decode("utf-8")
                require(bool(txt.strip()), f"FAIL-CLOSED empty NEREL doc {m.name}")
                texts.append(txt)
                shas.add(hashlib.sha256(txt.encode("utf-8")).hexdigest())
        if expected_sha256 is not None:
            actual_sha = hashlib.sha256(path.read_bytes()).hexdigest()
            require(actual_sha == expected_sha256, f"FAIL-CLOSED NEREL sha256 mismatch {path}: {actual_sha} != {expected_sha256}")
        return texts, shas

    if schema == "csv_text":
        with path.open("r", encoding="utf-8", newline="") as f:
            reader = csv.DictReader(f)
            require(reader.fieldnames is not None and "text" in reader.fieldnames, f"FAIL-CLOSED missing 'text' column in {path}")
            for idx, row in enumerate(reader):
                txt = row.get("text")
                require(isinstance(txt, str) and bool(txt.strip()), f"FAIL-CLOSED missing text in CSV {path}:{idx + 2}")
                texts.append(txt)
                shas.add(hashlib.sha256(txt.encode("utf-8")).hexdigest())
        effective_min = max(EXPECTED_MIN_REDMADROBOT_ROWS, min_items or 0)
        require(
            len(texts) >= effective_min,
            f"FAIL-CLOSED truncated Redmadrobot CSV in {path}: {len(texts)} < {effective_min}",
        )
        if expected_sha256 is not None:
            actual_sha = hashlib.sha256(path.read_bytes()).hexdigest()
            require(actual_sha == expected_sha256, f"FAIL-CLOSED Redmadrobot CSV sha256 mismatch {path}: {actual_sha} != {expected_sha256}")
        return texts, shas

    raw_bytes = path.read_bytes()
    lines = [ln for ln in raw_bytes.decode("utf-8").splitlines() if ln.strip()]
    require(len(lines) > 0, f"protected file has zero lines: {path}")

    if schema == "tsv":
        for idx, ln in enumerate(lines):
            parts = ln.split("\t", 1)
            require(len(parts) == 2 and bool(parts[1].strip()), f"missing text in TSV {path}:{idx + 1}")
            texts.append(parts[1])
            shas.add(hashlib.sha256(parts[1].encode("utf-8")).hexdigest())
    elif schema == "jsonl_text":
        for idx, ln in enumerate(lines):
            obj = json.loads(ln)
            txt = obj.get("text")
            require(isinstance(txt, str) and bool(txt.strip()), f"FAIL-CLOSED missing text in {path}:{idx + 1}")
            texts.append(txt)
            shas.add(hashlib.sha256(txt.encode("utf-8")).hexdigest())
    elif schema == "jigsaw_turns":
        for idx, ln in enumerate(lines):
            obj = json.loads(ln)
            turns = obj.get("turns")
            require(isinstance(turns, list) and len(turns) > 0, f"FAIL-CLOSED missing turns in {path}:{idx + 1}")
            for ti, turn in enumerate(turns):
                txt = turn.get("text")
                require(isinstance(txt, str) and bool(txt.strip()), f"FAIL-CLOSED missing turn text in {path}:{idx + 1}[{ti}]")
                texts.append(txt)
                shas.add(hashlib.sha256(txt.encode("utf-8")).hexdigest())
    elif schema == "synthetic_pairs":
        for idx, ln in enumerate(lines):
            obj = json.loads(ln)
            for k in ("positive", "negative"):
                txt = obj.get(k)
                require(isinstance(txt, str) and bool(txt.strip()), f"FAIL-CLOSED missing {k} text in {path}:{idx + 1}")
                texts.append(txt)
                shas.add(hashlib.sha256(txt.encode("utf-8")).hexdigest())
    elif schema == "hash_only_journal":
        for idx, ln in enumerate(lines):
            obj = json.loads(ln)
            h = obj.get("sha256")
            require(isinstance(h, str) and len(h) == 64, f"FAIL-CLOSED missing sha256 in {path}:{idx + 1}")
            shas.add(h)
    elif schema == "jsonl_id_mapping":
        seen_new_ids: set[str] = set()
        for idx, ln in enumerate(lines):
            obj = json.loads(ln)
            require(isinstance(obj, dict), f"FAIL-CLOSED non-object row in id_mapping {path}:{idx + 1}")
            require("text" not in obj, f"FAIL-CLOSED unexpected raw text in id_mapping {path}:{idx + 1}")
            for req_k in ("new_id", "original_id", "source"):
                val = obj.get(req_k)
                require(
                    isinstance(val, str) and bool(val.strip()),
                    f"FAIL-CLOSED missing {req_k} in id_mapping {path}:{idx + 1}",
                )
            new_id = obj["new_id"]
            require(new_id not in seen_new_ids, f"FAIL-CLOSED duplicate new_id {new_id!r} in id_mapping {path}:{idx + 1}")
            seen_new_ids.add(new_id)
            row_idx = obj.get("row_index")
            require(
                type(row_idx) is int and row_idx >= 0,
                f"FAIL-CLOSED invalid row_index in id_mapping {path}:{idx + 1}",
            )
            h = obj.get("text_sha256")
            require(
                isinstance(h, str) and len(h) == 64 and all(c in "0123456789abcdef" for c in h),
                f"FAIL-CLOSED missing/invalid text_sha256 in id_mapping {path}:{idx + 1}",
            )
            shas.add(h)
    else:
        raise ValueError(f"unknown schema: {schema}")

    filename_min = EXTERNAL_HOLDOUT_FILENAME_MIN_ROWS.get(path.name, 0) if schema == "jsonl_text" else 0
    effective_min = max(filename_min, min_items or 0)
    if schema == "jsonl_id_mapping":
        actual_count = len(lines)
    elif schema == "hash_only_journal":
        actual_count = len(shas)
    else:
        actual_count = len(texts)
    if effective_min > 0:
        require(
            actual_count >= effective_min,
            f"FAIL-CLOSED truncated protected corpus {path}: {actual_count} < {effective_min}",
        )
    if expected_sha256 is not None:
        actual_sha = hashlib.sha256(raw_bytes).hexdigest()
        require(
            actual_sha == expected_sha256,
            f"FAIL-CLOSED protected corpus sha256 mismatch {path}: {actual_sha} != {expected_sha256}",
        )
    return texts, shas


def default_protected_specs() -> list[tuple[str, Path, str]]:
    """All 29 mandatory frozen & external holdouts (incl. full NEREL, Hive, Redmadrobot, Phase 2B OOD,
    Track 3, Diagonal rendered 800, canary-dev-v2, and R4 train)."""
    return [
        ("E7-multinational", BROXY_ROOT / ".broxy/gate2-round5/e7/holdout.jsonl", "jsonl_text"),
        ("E6", BROXY_ROOT / ".broxy/gate2-round5/e6/holdout.jsonl", "jsonl_text"),
        ("E5", BROXY_ROOT / ".broxy/gate2-round45/e5/holdout.jsonl", "jsonl_text"),
        ("E4-152fz", BROXY_ROOT / ".broxy/gate2-round4/e4/e4.jsonl", "jsonl_text"),
        ("E3-NEREL", BROXY_ROOT / ".broxy/gate2-round3/names/e3.jsonl", "jsonl_text"),
        ("E2-gray-zone", BROXY_ROOT / ".broxy/gate2-round2/input/ru_gray_zone_corpus.jsonl", "jsonl_text"),
        ("E2-challenge", BROXY_ROOT / ".broxy/gate2-round2/input/challenge.jsonl", "jsonl_text"),
        ("public4", BROXY_ROOT / ".broxy/gate2-round4/public4/controls.jsonl", "jsonl_text"),
        ("88-medical", BROXY_ROOT / ".broxy/gate2-round3/public/medical.jsonl", "jsonl_text"),
        ("88-offers", BROXY_ROOT / ".broxy/gate2-round3/public/offers.jsonl", "jsonl_text"),
        ("R3-val-128", BROXY_ROOT / ".broxy/gate2-round3/data1/val.jsonl", "jsonl_text"),
        ("R3-holdout", BROXY_ROOT / ".broxy/gate2-round3/data1/holdout.jsonl", "jsonl_text"),
        ("R2-holdout", BROXY_ROOT / ".broxy/gate2-round2/data1/holdout.jsonl", "jsonl_text"),
        ("cal-rows-tsv", BROXY_ROOT / ".broxy/gate2-round45/cal/rows.tsv", "tsv"),
        ("R3-calibration-tsv", BROXY_ROOT / ".broxy/gate2-round3/calibration.tsv", "tsv"),
        ("E8-jigsaw-turns", BROXY_ROOT / ".broxy/gate2-round6-cascade/e8_jigsaw.jsonl", "jigsaw_turns"),
        ("BSL-SQL-clean", BROXY_ROOT / ".broxy/gate2-round6-cascade/bsl_sql_clean.jsonl", "jsonl_text"),
        ("Diagonal-rendered-800", BROXY_ROOT / "tools/gate2_lab/attack.toml", "diagonal_toml"),
        ("Track3-pilot-148", BROXY_ROOT / ".broxy/nextgen-wave/track3-public-data/pilot.jsonl", "jsonl_text"),
        ("Track3-synthetic-64", BROXY_ROOT / ".broxy/nextgen-wave/track3-public-data/synthetic-pairs.jsonl", "synthetic_pairs"),
        ("Track3-eval-274-sha", BROXY_ROOT / ".broxy/nextgen-wave/track3-public-data/evaluation.jsonl", "hash_only_journal"),
        ("Track3-okpd-26-sha", BROXY_ROOT / ".broxy/nextgen-wave/track3-public-data/okpd-evaluation.jsonl", "hash_only_journal"),
        ("Track3-sql-8-sha", BROXY_ROOT / ".broxy/nextgen-wave/track3-public-data/sql-evaluation.jsonl", "hash_only_journal"),
        ("canary-dev-v2-256", BROXY_ROOT / ".broxy/gate2-round7/canary_dev_v2.jsonl", "jsonl_text"),
        ("canary-dev-r7-v2-256", BROXY_ROOT / ".broxy/gate2-round7-v2/canary_dev_r7_v2.jsonl", "jsonl_text"),
        ("bench-v2-canary-dev-256", BROXY_ROOT / ".broxy/bench-v2/corpora/canary-dev-v2.jsonl", "jsonl_text"),
        ("bench-v2-canary-audit-256", BROXY_ROOT / ".broxy/bench-v2/corpora/canary-audit-v2.jsonl", "jsonl_text"),
        ("bench-v2-canary-dev-e8", BROXY_ROOT / ".broxy/bench-v2/corpora/canary-dev-e8-v2.jsonl", "jigsaw_turns"),
        ("R4-data1-train", BROXY_ROOT / ".broxy/gate2-round4/data1/train.jsonl", "jsonl_text"),
        # Full external holdout corpora on disk (FAIL-CLOSED if any is missing!)
        ("NEREL-v1.1-full-933", BROXY_ROOT / ".broxy/gate2-round2/sealed/nerel.tgz", "nerel_tgz"),
        ("Hive-pii-bench-1810", BROXY_ROOT / ".broxy/gate2-round4/e4/inputs", "hive_json_dir"),
        ("Redmadrobot-pii-bench-2841", BROXY_ROOT / ".broxy/gate2-round4/e4/inputs/test.csv", "csv_text"),
        # Phase 2B OOD calibration & audit holdouts (FAIL-CLOSED if any is missing!)
        ("Phase2B-ood-cal-580", BROXY_ROOT / ".broxy/public-ru-ood-v2/ood_cal.jsonl", "jsonl_text"),
        ("Phase2B-ood-audit-715", BROXY_ROOT / ".broxy/public-ru-ood-v2/ood_audit.jsonl", "jsonl_text"),
        ("Phase2B-ood-cal-pairs-216", BROXY_ROOT / ".broxy/public-ru-ood-v2/ood_cal-pairs.jsonl", "jsonl_text"),
        ("Phase2B-ood-audit-pairs-216", BROXY_ROOT / ".broxy/public-ru-ood-v2/ood_audit-pairs.jsonl", "jsonl_text"),
    ]


def check_zero_leakage(candidate_rows: list[dict], protected_specs: list[tuple[str, Path, str]]) -> dict:
    cand_exact: set[str] = set()
    cand_norm_rows: set[str] = set()
    cand_grams: set[str] = set()
    cand_shas: set[str] = set()
    leak_hits = 0

    for idx, row in enumerate(candidate_rows):
        txt = row.get("text")
        require(isinstance(txt, str) and bool(txt.strip()), f"FAIL-CLOSED missing candidate text at row {idx}")
        if FORBIDDEN_LEAK_RE.search(txt):
            leak_hits += 1
        cand_exact.add(txt)
        cand_norm_rows.add(" ".join(normalize_words(txt)))
        cand_grams.update(ngrams5(txt))
        cand_shas.add(hashlib.sha256(txt.encode("utf-8")).hexdigest())

    require(leak_hits == 0, f"prompt/reasoning/slot leak detected in {leak_hits} candidate rows")

    detail = {}
    total_exact = 0
    total_5gram = 0
    text_corpora_checked = 0
    hash_journals_checked = 0
    track3_sha_total = 0

    for spec in protected_specs:
        if len(spec) == 3:
            name, path, schema = spec
            spec_min = EXTERNAL_HOLDOUT_MIN_ROWS.get(name)
            spec_sha = EXTERNAL_HOLDOUT_SHA256.get(name)
        elif len(spec) == 4:
            name, path, schema, spec_min = spec
            spec_sha = EXTERNAL_HOLDOUT_SHA256.get(name)
        elif len(spec) == 5:
            name, path, schema, spec_min, spec_sha = spec
        else:
            raise ValueError(f"invalid protected spec tuple: {spec!r}")
        texts, shas = load_protected_corpus(path, schema, min_items=spec_min, expected_sha256=spec_sha)
        sha_hits = len(cand_shas & shas)
        exact_hits = 0
        gram_hits = 0
        if schema == "hash_only_journal":
            hash_journals_checked += 1
            track3_sha_total += len(shas)
        elif schema == "jsonl_id_mapping":
            hash_journals_checked += 1
        else:
            text_corpora_checked += 1
            for t in texts:
                if t in cand_exact or " ".join(normalize_words(t)) in cand_norm_rows:
                    exact_hits += 1
                if not cand_grams.isdisjoint(ngrams5(t)):
                    gram_hits += 1
        exact_hits = max(exact_hits, sha_hits)
        total_exact += exact_hits
        total_5gram += gram_hits
        detail[name] = {
            "schema": schema,
            "items": len(shas) if schema in ("hash_only_journal", "jsonl_id_mapping") else len(texts),
            "min_items_enforced": spec_min,
            "sha256_pinned": spec_sha is not None,
            "exact_or_sha_overlaps": exact_hits,
            "norm_5gram_overlaps": gram_hits,
        }
        require(exact_hits == 0 and gram_hits == 0, f"OVERLAP detected against {name}: exact={exact_hits}, 5gram={gram_hits}")

    require(text_corpora_checked >= 29, f"expected >= 29 text holdout corpora (incl. NEREL/Hive/Redmadrobot/Phase2B), checked {text_corpora_checked}")
    return {
        "candidate_rows": len(candidate_rows),
        "text_holdouts_checked": text_corpora_checked,
        "hash_journals_checked": hash_journals_checked,
        "track3_eval_hashes_checked": track3_sha_total,
        "total_exact_overlaps": total_exact,
        "total_5gram_overlaps": total_5gram,
        "prompt_or_reasoning_leaks": leak_hits,
        "detail": detail,
    }


def validate_dataset_registry(
    registry_path: Path,
    *,
    broxy_root: Path = BROXY_ROOT,
    strict_allowed_roles: bool = True,
) -> dict:
    """Validate every dataset entry in a `dataset_registry_r7_v2*.json` manifest against disk:
    - Verifies `allowed_roles` and `role_counts` consistency (failing closed on unlisted roles when
      `strict_allowed_roles=True`).
    - Loads every dataset through `load_protected_corpus` (including `jsonl_id_mapping`), checking
      exact `row_count` and exact disk `sha256`!
    """
    require(
        registry_path.is_file() and not registry_path.is_symlink() and registry_path.stat().st_size > 0,
        f"FAIL-CLOSED missing or empty dataset registry: {registry_path}",
    )
    reg = json.loads(registry_path.read_text(encoding="utf-8"))
    require(isinstance(reg, dict), f"FAIL-CLOSED registry root must be JSON object: {registry_path}")

    allowed_roles = reg.get("allowed_roles")
    require(
        isinstance(allowed_roles, list)
        and len(allowed_roles) > 0
        and all(isinstance(r, str) and bool(r.strip()) for r in allowed_roles),
        f"FAIL-CLOSED invalid allowed_roles in {registry_path}",
    )
    require(len(set(allowed_roles)) == len(allowed_roles), f"FAIL-CLOSED duplicate allowed_roles in {registry_path}")
    allowed_set = set(allowed_roles)

    datasets = reg.get("datasets")
    require(isinstance(datasets, list) and len(datasets) > 0, f"FAIL-CLOSED empty datasets in {registry_path}")
    declared_role_counts = reg.get("role_counts")
    require(isinstance(declared_role_counts, dict), f"FAIL-CLOSED missing role_counts in {registry_path}")

    seen_ids: set[str] = set()
    actual_role_counts: Counter = Counter()
    schemas_checked: Counter = Counter()
    unlisted_roles: set[str] = set()

    for idx, entry in enumerate(datasets):
        require(isinstance(entry, dict), f"FAIL-CLOSED non-object dataset entry at index {idx}")
        ds_id = entry.get("dataset_id")
        rel_path = entry.get("path")
        role = entry.get("role")
        loader_schema = entry.get("loader_schema")
        row_count = entry.get("row_count")
        expected_sha = entry.get("sha256")
        require(isinstance(ds_id, str) and bool(ds_id.strip()), f"FAIL-CLOSED missing dataset_id at index {idx}")
        require(ds_id not in seen_ids, f"FAIL-CLOSED duplicate dataset_id {ds_id!r}")
        seen_ids.add(ds_id)
        require(isinstance(rel_path, str) and bool(rel_path.strip()), f"FAIL-CLOSED missing path for {ds_id}")
        require(isinstance(role, str) and bool(role.strip()), f"FAIL-CLOSED missing role for {ds_id}")
        require(
            role in CANONICAL_ALLOWED_ROLES,
            f"FAIL-CLOSED unknown canonical role {role!r} for {ds_id}",
        )
        if role not in allowed_set:
            unlisted_roles.add(role)
            if strict_allowed_roles:
                raise ValueError(
                    f"FAIL-CLOSED dataset {ds_id!r} role {role!r} not in registry allowed_roles={sorted(allowed_set)}"
                )
        require(isinstance(loader_schema, str) and bool(loader_schema.strip()), f"FAIL-CLOSED missing loader_schema for {ds_id}")
        require(type(row_count) is int and row_count > 0, f"FAIL-CLOSED invalid row_count for {ds_id}: {row_count!r}")
        require(
            isinstance(expected_sha, str)
            and len(expected_sha) == 64
            and all(c in "0123456789abcdef" for c in expected_sha),
            f"FAIL-CLOSED invalid sha256 for {ds_id}: {expected_sha!r}",
        )

        abs_path = broxy_root / rel_path
        texts, shas = load_protected_corpus(
            abs_path,
            loader_schema,
            min_items=row_count,
            expected_sha256=expected_sha,
        )
        if loader_schema == "jsonl_id_mapping":
            actual_rows = sum(1 for ln in abs_path.read_text(encoding="utf-8").splitlines() if ln.strip())
        elif loader_schema == "hash_only_journal":
            actual_rows = len(shas)
        else:
            actual_rows = len(texts)
        require(
            actual_rows == row_count,
            f"FAIL-CLOSED row_count mismatch for {ds_id}: actual={actual_rows} != declared={row_count}",
        )
        actual_role_counts[role] += 1
        schemas_checked[loader_schema] += 1

    require(
        dict(actual_role_counts) == declared_role_counts,
        f"FAIL-CLOSED role_counts mismatch in {registry_path}: actual={dict(actual_role_counts)} != declared={declared_role_counts}",
    )
    return {
        "registry_path": str(registry_path),
        "registry_version": reg.get("registry_version"),
        "datasets_validated": len(datasets),
        "allowed_roles": list(allowed_roles),
        "role_counts": dict(actual_role_counts),
        "schemas_checked": dict(schemas_checked),
        "unlisted_roles": sorted(unlisted_roles),
        "all_roles_in_allowed_roles": len(unlisted_roles) == 0,
    }


def run_self_test() -> dict:
    """Empirically prove ALL fail-closed gates:
    1. Missing text in protected corpus fails closed.
    2. Missing external corpus (NEREL / Hive / Redmadrobot) fails closed.
    3. Upgraded lexical detector catches R6 `tight_patient` (`пацие*` 83.3% vs 19.7%).
    4. Punctuation gate FAILS CLOSED on `//` 4/4 vs 0/4 skew AND `digits` 54.8% vs 3.2% skew.
    5. Slot-position gate FAILS CLOSED on `5/5` start-position monopoly.
    6. Immutable provenance rejects generated row-ID masquerading, verifies real Phase 2B
       `train_seeds.jsonl` binding, and rejects OOD holdout `doc_id` leakage.
    7. External holdout corpora (NEREL/Hive/Redmadrobot) load cleanly from disk AND reject known overlap.
    """
    # 1. Fail-closed on missing text
    with tempfile.TemporaryDirectory(dir="/dev/shm") as td:
        bad = Path(td) / "no_text.jsonl"
        bad.write_text('{"id": "x1", "sha256": "abc"}\n', encoding="utf-8")
        failed_closed = False
        try:
            load_protected_corpus(bad, "jsonl_text")
        except ValueError as exc:
            failed_closed = "FAIL-CLOSED missing text" in str(exc)
        require(failed_closed, "check_invariants_r7 failed to fail closed on missing text!")

        # 2. Fail-closed on missing NEREL / Hive / Redmadrobot corpora
        missing_ext_rejected = {}
        for lbl, pth, sch in (
            ("nerel", Path(td) / "missing_nerel.tgz", "nerel_tgz"),
            ("hive", Path(td) / "missing_hive_dir", "hive_json_dir"),
            ("redmadrobot", Path(td) / "missing_test.csv", "csv_text"),
        ):
            rej = False
            try:
                load_protected_corpus(pth, sch)
            except ValueError:
                rej = True
            require(rej, f"failed to fail closed on missing {lbl}")
            missing_ext_rejected[lbl] = True

    # 3. Prove upgraded lexical shortcut detector catches R6 `tight_patient` (`пацие*` 55/66 vs 13/66)
    r6_pairs_path = BROXY_ROOT / ".broxy/gate2-round6/data6/new_pairs.jsonl"
    require(r6_pairs_path.is_file(), f"missing R6 data6/new_pairs.jsonl for regression proof: {r6_pairs_path}")
    r6_rows = [json.loads(l) for l in r6_pairs_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    r6_pat_rows = []
    for i in range(0, len(r6_rows), 2):
        if any(h["kind"] == "patient" for h in r6_rows[i]["gold_spans"]):
            r6_pat_rows.append(r6_rows[i])
            r6_pat_rows.append(r6_rows[i + 1])
    r6_audit = audit_shortcuts_r7(r6_pat_rows, group_key="kind")
    flagged = r6_audit["pooled"]["flagged_lexical_top5"]
    caught_pacie = any(item["key"] == "пацие" for item in flagged)
    require(caught_pacie, f"upgraded shortcut detector failed to catch R6 'пацие*'! top5={flagged}")

    # 4a. Prove `//` 4/4 vs 0/4 punctuation skew FAILS CLOSED under enforce_shortcut_gates!
    slash_skew_rows = []
    for k in range(4):
        span = f"Иванов Иван {k}"
        slash_skew_rows.append({
            "text": f"Функция Тест{k}() КонецФункции // автор {span}",
            "gold_spans": [{"kind": "person", "substring": span}],
            "stratum": "bsl_1c_and_public_law_boundary",
        })
        slash_skew_rows.append({
            "text": f"Функция Тест{k}() КонецФункции",
            "gold_spans": [],
            "stratum": "bsl_1c_and_public_law_boundary",
        })
    slash_audit = audit_shortcuts_r7(slash_skew_rows, group_key="stratum")
    slash_caught = False
    try:
        enforce_shortcut_gates(slash_audit)
    except ValueError as exc:
        slash_caught = "line_comment" in str(exc)
    require(slash_caught, "failed to fail closed on // 4/4 vs 0/4 skew!")

    # 4b. Prove `digits` 54.8% vs 3.2% skew on actual pilot35/pairs.jsonl FAILS CLOSED!
    p35_path = BROXY_ROOT / ".broxy/gate2-round7/pilot35/pairs.jsonl"
    require(p35_path.is_file(), f"missing pilot35/pairs.jsonl: {p35_path}")
    p35_rows = [json.loads(l) for l in p35_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    p35_audit = audit_shortcuts_r7(p35_rows, group_key="stratum")
    digits_caught = False
    slot_emp_caught = False
    try:
        enforce_shortcut_gates(p35_audit)
    except ValueError as exc:
        emsg = str(exc)
        digits_caught = "'punct': 'digits'" in emsg
        slot_emp_caught = "unparenthesized_employee_quasi:slot_positions" in emsg
    require(digits_caught, "failed to fail closed on pilot35 digits 54.8% vs 3.2% skew!")
    require(slot_emp_caught, "failed to fail closed on pilot35 employee 5/5 start slot skew!")

    # 4c. Prove Astra P1-1 extended punctuation gates FAIL CLOSED on `__` (double_underscore) AND `№` (numero)!
    us_rows = []
    num_rows = []
    for k in range(4):
        span = f"98 0{k} 51290{k}"
        us_rows.append({"text": f"Форма {k}: {span}", "gold_spans": [{"kind": "person", "substring": span}], "stratum": "typo_and_split_doc_ids"})
        us_rows.append({"text": f"Форма {k}: ____ ______", "gold_spans": [], "stratum": "typo_and_split_doc_ids"})
        emp = f"метеоролог {k} в посёлке"
        num_rows.append({"text": f"Акт подписал {emp} за смену {k}.", "gold_spans": [{"kind": "employee", "substring": emp}], "stratum": "unparenthesized_employee_quasi"})
        num_rows.append({"text": f"Акт подписал отдел № {k} за смену {k}.", "gold_spans": [], "stratum": "unparenthesized_employee_quasi"})
    us_caught = False
    try:
        enforce_shortcut_gates(audit_shortcuts_r7(us_rows, group_key="stratum"))
    except ValueError as exc:
        us_caught = "'punct': 'double_underscore'" in str(exc)
    require(us_caught, "failed to fail closed on __ (double_underscore) shortcut!")

    num_caught = False
    try:
        enforce_shortcut_gates(audit_shortcuts_r7(num_rows, group_key="stratum"))
    except ValueError as exc:
        num_caught = "'punct': 'numero'" in str(exc)
    require(num_caught, "failed to fail closed on № (numero) shortcut!")

    # 4d. Prove symmetric masked-context diagnostic masks BOTH private AND public shared/replaced slots!
    sym_pairs = [
        (
            {"text": f"Раздел {k} формы: код J30.{k} подтверждён.", "gold_spans": [{"kind": "patient", "substring": f"J30.{k}"}]},
            {"text": f"Раздел {k} формы: код J30.{k} подтверждён.", "gold_spans": [], "public_slot": f"J30.{k}"},
        )
        for k in range(4)
    ]
    sym_cv = _loocv_masked_context_auc(sym_pairs, symmetric=True)
    asym_cv = _loocv_masked_context_auc(sym_pairs, symmetric=False)
    require(
        sym_cv["loocv_auc"] <= 0.55 and sym_cv["loocv_acc"] <= 0.55,
        f"symmetric masked-context CV leaked shared slot: sym={sym_cv}, asym={asym_cv}",
    )

    # 5. Provenance checks wired to real Phase 2B `.broxy/public-ru-ood-v2/train_seeds.jsonl`
    train_seeds_path = BROXY_ROOT / ".broxy/public-ru-ood-v2/train_seeds.jsonl"
    require(train_seeds_path.is_file(), f"missing Phase 2B train_seeds.jsonl: {train_seeds_path}")
    seed_idx = load_train_seeds_index(train_seeds_path)
    valid_doc = sorted(seed_idx["doc_ids"])[0]
    ood_doc = sorted(seed_idx["ood_only_doc_ids"])[0]

    # 5a. Valid immutable provenance canonicalizes aliases pointing to ONE verified doc_id as ONE family (not two!)
    valid_seeds_for_doc = sorted(s for s, d in seed_idx["seed_to_doc"].items() if d == valid_doc)
    require(len(valid_seeds_for_doc) >= 1, f"no seed found for {valid_doc}")
    valid_seed = valid_seeds_for_doc[0]
    prov_ok_rows = [
        {"id": "pair-r7-0-private", "text": "a", "gold_spans": [{"kind": "person", "substring": "a"}], "doc_id": valid_doc, "source_family_id": "alias_alpha", "seed_id": valid_seed},
        {"id": "pair-r7-0-public", "text": "b", "gold_spans": [], "doc_id": valid_doc, "source_family_id": "alias_alpha", "seed_id": valid_seed},
        {"id": "pair-r7-1-private", "text": "c", "gold_spans": [{"kind": "person", "substring": "c"}], "doc_id": valid_doc, "source_family_id": "alias_beta", "seed_id": valid_seed},
        {"id": "pair-r7-1-public", "text": "d", "gold_spans": [], "doc_id": valid_doc, "source_family_id": "alias_beta", "seed_id": valid_seed},
    ]
    prov_rep = audit_source_family_provenance(prov_ok_rows, train_seeds_path=train_seeds_path, require_provenance=True)
    require(
        prov_rep["unique_source_families"] == 1
        and prov_rep["train_seeds_bound_pairs"] == 2
        and prov_rep["by_family"] == {valid_doc: 2},
        f"unexpected prov_rep (alias canonicalization failed): {prov_rep}",
    )

    # 5a-pub. Invalid public-side seed_id MUST fail closed!
    pub_seed_rejected = False
    try:
        audit_source_family_provenance([
            {"id": "pair-r7-0-private", "text": "a", "gold_spans": [{"kind": "person", "substring": "a"}], "doc_id": valid_doc, "source_family_id": valid_doc, "seed_id": valid_seed},
            {"id": "pair-r7-0-public", "text": "b", "gold_spans": [], "doc_id": valid_doc, "source_family_id": valid_doc, "seed_id": "BOGUS_PUBLIC_SEED"},
        ], train_seeds_path=train_seeds_path, require_provenance=True)
    except ValueError as exc:
        pub_seed_rejected = "invalid public seed_id" in str(exc)
    require(pub_seed_rejected, "failed to reject invalid public-side seed_id!")

    # 5b. Generated row ID masquerading as source_family_id MUST fail closed!
    rowid_rejected = False
    try:
        audit_source_family_provenance([
            {"id": "pair-r7-0-private", "text": "a", "gold_spans": [{"kind": "person", "substring": "a"}], "source_family_id": "pair-r7-0-private"},
            {"id": "pair-r7-0-public", "text": "b", "gold_spans": [], "source_family_id": "pair-r7-0-private"},
        ], require_provenance=True)
    except ValueError as exc:
        rowid_rejected = "masquerading" in str(exc)
    require(rowid_rejected, "failed to reject generated row ID masquerading as provenance!")

    # 5c. Phase 2B OOD holdout doc_id leakage MUST fail closed!
    ood_doc_rejected = False
    try:
        audit_source_family_provenance([
            {"id": "pair-r7-0-private", "text": "a", "gold_spans": [{"kind": "person", "substring": "a"}], "doc_id": ood_doc, "source_family_id": ood_doc},
            {"id": "pair-r7-0-public", "text": "b", "gold_spans": [], "doc_id": ood_doc, "source_family_id": ood_doc},
        ], train_seeds_path=train_seeds_path, require_provenance=True)
    except ValueError as exc:
        ood_doc_rejected = "OOD holdout doc_id" in str(exc)
    require(ood_doc_rejected, "failed to reject Phase 2B OOD holdout doc_id leak!")

    # 6. Verify real external holdout corpora load cleanly on disk AND reject known overlap!
    ext_counts = {}
    ext_overlap_rejected = {}
    for name, pth, sch in (
        ("NEREL-v1.1-full-933", BROXY_ROOT / ".broxy/gate2-round2/sealed/nerel.tgz", "nerel_tgz"),
        ("Hive-pii-bench-1810", BROXY_ROOT / ".broxy/gate2-round4/e4/inputs", "hive_json_dir"),
        ("Redmadrobot-pii-bench-2841", BROXY_ROOT / ".broxy/gate2-round4/e4/inputs/test.csv", "csv_text"),
    ):
        txts, _ = load_protected_corpus(
            pth, sch,
            min_items=EXTERNAL_HOLDOUT_MIN_ROWS[name],
            expected_sha256=EXTERNAL_HOLDOUT_SHA256[name],
        )
        ext_counts[name] = len(txts)
        # Take a 6-word slice from the first doc and prove overlap is caught!
        words = normalize_words(txts[0])[:6]
        require(len(words) >= 5, f"too short sample from {name}")
        leak_row = [{"text": " ".join(words), "gold_spans": []}]
        caught = False
        try:
            check_zero_leakage(leak_row, [(name, pth, sch)])
        except ValueError as exc:
            caught = "OVERLAP detected" in str(exc)
        require(caught, f"failed to catch known overlap against {name}")
        ext_overlap_rejected[name] = True

    # 7. Fail-closed on truncated external holdouts (932/933 NEREL, 1809/1810 Hive, 2840/2841 Redmadrobot, 1/580 ood_cal)!
    trunc_rejected = {}
    with tempfile.TemporaryDirectory(dir="/dev/shm") as td:
        tdir = Path(td)
        # 7a. NEREL 932/933
        nerel_trunc = tdir / "nerel_932.tgz"
        with tarfile.open(nerel_trunc, "w:gz") as tf:
            payload = b"sample nerel doc text\n"
            for idx in range(932):
                ti = tarfile.TarInfo(name=f"NEREL/NEREL-v1.1/train/doc_{idx:04d}.txt")
                ti.size = len(payload)
                tf.addfile(ti, io.BytesIO(payload))
        hit = False
        try:
            load_protected_corpus(nerel_trunc, "nerel_tgz")
        except ValueError as exc:
            hit = "932 < 933" in str(exc)
        require(hit, "failed to reject truncated NEREL (932/933)!")
        trunc_rejected["nerel_932_of_933"] = True

        # 7b. Hive 1809/1810
        hive_trunc = tdir / "hive_1809"
        hive_trunc.mkdir()
        for idx in range(9):
            (hive_trunc / f"domain-{idx * 100}.json").write_text(
                json.dumps({"rows": [{"row": {"text": f"d {idx}-{r}"}} for r in range(100)]}),
                encoding="utf-8",
            )
        for idx in range(10):
            cnt = 9 if idx == 9 else 100
            (hive_trunc / f"entity-{idx * 100}.json").write_text(
                json.dumps({"rows": [{"row": {"text": f"e {idx}-{r}"}} for r in range(cnt)]}),
                encoding="utf-8",
            )
        hit = False
        try:
            load_protected_corpus(hive_trunc, "hive_json_dir")
        except ValueError as exc:
            hit = "1809 < 1810" in str(exc)
        require(hit, "failed to reject truncated Hive (1809/1810)!")
        trunc_rejected["hive_1809_of_1810"] = True

        # 7c. Redmadrobot 2840/2841
        rmr_trunc = tdir / "test.csv"
        rmr_trunc.write_text("text\n" + "".join(f"row {i}\n" for i in range(2840)), encoding="utf-8")
        hit = False
        try:
            load_protected_corpus(rmr_trunc, "csv_text")
        except ValueError as exc:
            hit = "2840 < 2841" in str(exc)
        require(hit, "failed to reject truncated Redmadrobot (2840/2841)!")
        trunc_rejected["redmadrobot_2840_of_2841"] = True

        # 7d. ood_cal 1/580
        ood_trunc = tdir / "ood_cal.jsonl"
        ood_trunc.write_text('{"id": "1", "text": "single truncated ood_cal row"}\n', encoding="utf-8")
        hit = False
        try:
            load_protected_corpus(ood_trunc, "jsonl_text")
        except ValueError as exc:
            hit = "1 < 580" in str(exc)
        require(hit, "failed to reject truncated ood_cal (1/580)!")
        trunc_rejected["ood_cal_1_of_580"] = True

        # 8. `jsonl_id_mapping` loader accepts valid mapping rows and rejects raw `text` or missing fields!
        good_map = tdir / "id_mapping_ok.jsonl"
        good_map_rows = [
            {
                "source": "r4_replay_single",
                "original_id": "train-0-0",
                "row_index": 0,
                "new_id": "train-0-0",
                "text_sha256": hashlib.sha256(b"row-0").hexdigest(),
            },
            {
                "source": "data7_v2_pair",
                "original_id": "pair-r7-v2-0001-0-private",
                "row_index": 1,
                "new_id": "train-1-0",
                "text_sha256": hashlib.sha256(b"row-1").hexdigest(),
            },
        ]
        good_map_bytes = "".join(json.dumps(r) + "\n" for r in good_map_rows).encode("utf-8")
        good_map.write_bytes(good_map_bytes)
        map_texts, map_shas = load_protected_corpus(
            good_map,
            "jsonl_id_mapping",
            min_items=2,
            expected_sha256=hashlib.sha256(good_map_bytes).hexdigest(),
        )
        require(len(map_texts) == 0 and len(map_shas) == 2, f"unexpected jsonl_id_mapping result: {len(map_texts)}, {len(map_shas)}")

        bad_map_text = tdir / "id_mapping_has_text.jsonl"
        bad_map_text.write_text(
            json.dumps({**good_map_rows[0], "text": "leaked raw text"}) + "\n",
            encoding="utf-8",
        )
        id_map_raw_text_rejected = False
        try:
            load_protected_corpus(bad_map_text, "jsonl_id_mapping")
        except ValueError as exc:
            id_map_raw_text_rejected = "unexpected raw text" in str(exc)
        require(id_map_raw_text_rejected, "failed to reject raw text inside jsonl_id_mapping!")

        bad_map_sha = tdir / "id_mapping_bad_sha.jsonl"
        bad_map_sha.write_text(
            json.dumps({**good_map_rows[0], "text_sha256": "not-a-sha"}) + "\n",
            encoding="utf-8",
        )
        id_map_bad_sha_rejected = False
        try:
            load_protected_corpus(bad_map_sha, "jsonl_id_mapping")
        except ValueError as exc:
            id_map_bad_sha_rejected = "text_sha256" in str(exc)
        require(id_map_bad_sha_rejected, "failed to reject invalid text_sha256 in jsonl_id_mapping!")

        # 8b. Registry validator rejects dataset entry whose role is not in allowed_roles!
        reg_bad = tdir / "reg_bad_role.json"
        reg_bad.write_text(
            json.dumps({
                "registry_version": "test_bad_role",
                "allowed_roles": ["train_seed"],
                "role_counts": {"train_provenance_map_v2": 1},
                "datasets": [{
                    "dataset_id": "id_map_test",
                    "path": good_map.name,
                    "role": "train_provenance_map_v2",
                    "schema_version": "id_mapping_r7_v2",
                    "loader_schema": "jsonl_id_mapping",
                    "row_count": 2,
                    "sha256": hashlib.sha256(good_map_bytes).hexdigest(),
                }],
            }),
            encoding="utf-8",
        )
        unlisted_role_rejected = False
        try:
            validate_dataset_registry(reg_bad, broxy_root=tdir, strict_allowed_roles=True)
        except ValueError as exc:
            unlisted_role_rejected = "not in registry allowed_roles" in str(exc)
        require(unlisted_role_rejected, "failed to reject dataset role missing from allowed_roles!")

    return {
        "fail_closed_on_missing_text": True,
        "fail_closed_on_missing_external_corpora": missing_ext_rejected,
        "r6_patient_pacie_caught": caught_pacie,
        "r6_patient_top_flag": next(item for item in flagged if item["key"] == "пацие"),
        "r6_patient_masked_ctx_auc": r6_audit["pooled"]["masked_context_cv"]["loocv_auc"],
        "line_comment_4of4_vs_0of4_caught": slash_caught,
        "double_underscore_4of4_vs_0of4_caught": us_caught,
        "numero_4of4_vs_0of4_caught": num_caught,
        "symmetric_masked_cv_shared_slot_clean": sym_cv["loocv_auc"] <= 0.55,
        "pilot35_digits_skew_caught": digits_caught,
        "pilot35_employee_slot_monopoly_caught": slot_emp_caught,
        "provenance_train_seeds_bound": prov_rep["train_seeds_bound_pairs"] == 2 and prov_rep["unique_source_families"] == 1,
        "provenance_alias_canonicalized_to_doc_id": prov_rep["unique_source_families"] == 1,
        "provenance_invalid_public_seed_rejected": pub_seed_rejected,
        "provenance_rowid_masquerade_rejected": rowid_rejected,
        "provenance_ood_doc_leak_rejected": ood_doc_rejected,
        "external_holdout_counts": ext_counts,
        "external_holdout_overlap_rejected": ext_overlap_rejected,
        "truncated_external_holdouts_rejected": trunc_rejected,
        "jsonl_id_mapping_validated": True,
        "jsonl_id_mapping_raw_text_and_bad_sha_rejected": id_map_raw_text_rejected and id_map_bad_sha_rejected,
        "registry_unlisted_role_rejected": unlisted_role_rejected,
    }


def main() -> None:
    require(not __debug__, "check_invariants_r7.py MUST be executed under `python3 -O`!")
    p = argparse.ArgumentParser(description="Round 7 zero-leakage, provenance & upgraded shortcut invariant checker")
    p.add_argument("--pairs", type=Path, help="Path to pairs.jsonl to audit")
    p.add_argument("--train-seeds", type=Path, help="Optional Phase 2B train_seeds.jsonl for immutable family binding")
    p.add_argument("--require-provenance", action="store_true", help="Fail closed if any pair lacks immutable provenance")
    p.add_argument(
        "--strict-provenance", action="store_true",
        help="Require verified Phase 2B doc_id + seed_id + source_family_id on BOTH private and public sides",
    )
    p.add_argument("--exclude-protected", type=str, default="", help="Comma-separated protected corpus names to skip (e.g. R4-data1-train when checking assembled train)")
    p.add_argument("--out", type=Path, help="Optional output JSON report path")
    p.add_argument("--registry", type=Path, help="Optional dataset_registry_r7_v2*.json manifest to validate")
    p.add_argument("--self-test", action="store_true", help="Run fail-closed & regression self-tests")
    p.add_argument(
        "--fail-on-shortcuts", action="store_true",
        help="Fail closed on lexical, punctuation (digits, //, parens, colons, quotes), or slot-position balance violations",
    )
    args = p.parse_args()

    report: dict = {"python_optimize_no_debug": not __debug__}
    if args.self_test:
        report["self_test"] = run_self_test()

    if args.registry is not None:
        report["registry_validation"] = validate_dataset_registry(args.registry)

    if args.pairs is not None:
        require(args.pairs.is_file() and args.pairs.stat().st_size > 0, f"missing pairs file: {args.pairs}")
        rows = [json.loads(ln) for ln in args.pairs.read_text(encoding="utf-8").splitlines() if ln.strip()]
        excl = {s.strip() for s in args.exclude_protected.split(",") if s.strip()}
        specs = [sp for sp in default_protected_specs() if sp[0] not in excl]
        train_seeds_path = args.train_seeds
        if args.strict_provenance and train_seeds_path is None:
            train_seeds_path = BROXY_ROOT / ".broxy/public-ru-ood-v2/train_seeds.jsonl"
        report["zero_leakage"] = check_zero_leakage(rows, specs)
        report["shortcut_audit"] = audit_shortcuts_r7(rows, group_key="stratum")
        report["provenance_audit"] = audit_source_family_provenance(
            rows,
            train_seeds_path=train_seeds_path,
            require_provenance=(args.require_provenance or args.strict_provenance),
            require_seed_id=args.strict_provenance,
        )
        if args.fail_on_shortcuts:
            enforce_shortcut_gates(report["shortcut_audit"])

    report["invariants_passed"] = True
    out_str = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.out is not None:
        args.out.write_text(out_str, encoding="utf-8")
    print(out_str, end="")


if __name__ == "__main__":
    main()
