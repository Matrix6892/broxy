#!/usr/bin/env python3
"""Reproducible Round 7 v2 dataset assembler (`assemble_r7_v2.py`).

Closes Astra 6.3 Max §6.3:
- Pair-atomically decontaminates sealed R4 replay (`.broxy/gate2-round4/data1/train.jsonl`, 21,960 rows)
  against ALL 31+ holdout corpora (incl. Redmadrobot 2841, NEREL 933, Hive 1810, Phase 2B ood_cal/ood_audit,
  bench-v2 dev/audit/e8, canary_dev_r7_v2, E2..E7, E8-jigsaw, Diagonal 800, R3 val, Track 3).
- Strictly validates `data7_v2/pairs.jsonl`:
  * 100% verified Phase 2B `doc_id` + `seed_id` + `source_family_id` on BOTH private & public sides
  * 0 exact & 0 normalized 5-gram overlaps across ALL 33+ protected corpora
  * All shortcut, punctuation, and slot-position balance gates PASS
  * All pairs encode cleanly into single <=512 token windows via sealed RuModernBERT tokenizer
- Contiguously re-indexes clean R4 replay singles + clean R4 replay pairs + `data7_v2` pairs to satisfy
  `train_r7.py:225-245` (`train-0-0 .. train-(N-1)-0`, strict alternating `(pos, clean)` from `paired_from`).
- Writes `.broxy/gate2-round7-v2/id_mapping_v2.jsonl` mapping EVERY re-indexed train row back to
  original `pair_id`, `doc_id`, `seed_id`, `source_family_id`, `template_id`, and `template_version`.
- Verifies the FINAL assembled `train.jsonl` + `val.jsonl` has ZERO exact AND ZERO normalized 5-gram
  overlaps against `canary_dev_r7_v2.jsonl`, `bench-v2` dev/audit/e8, `ood_cal`, `ood_audit`, and ALL
  29+ holdouts!

Zero `assert` statements (safe under `python3 -O`).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tomllib
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_invariants_r7 as inv  # noqa: E402
import train_r7 as tr  # noqa: E402
from transformers import AutoTokenizer  # noqa: E402

BROXY_ROOT = Path("/srv/agents/agent-home/.t3-vint/projects/broxy")
R7_DIR = BROXY_ROOT / "tools/gate2_lab/r7"
V2_ROOT = BROXY_ROOT / ".broxy/gate2-round7-v2"
R4_TRAIN = BROXY_ROOT / ".broxy/gate2-round4/data1/train.jsonl"
R4_ASSEMBLY = BROXY_ROOT / ".broxy/gate2-round4/data1/assembly.json"
R3_VAL = BROXY_ROOT / ".broxy/gate2-round3/data1/val.jsonl"
DATA7_V2_PAIRS = V2_ROOT / "data7_v2/pairs.jsonl"
CANARY_R7_V2 = V2_ROOT / "canary_dev_r7_v2.jsonl"
REGISTRY_V2 = V2_ROOT / "dataset_registry_r7_v2.json"
TRAIN_SEEDS = BROXY_ROOT / ".broxy/public-ru-ood-v2/train_seeds.jsonl"
BASE_TOML = R7_DIR / "experiment_r7.toml"
TOK_BASE_DIR = BROXY_ROOT / ".broxy/gate2-round2/models/RuModernBERT-base"
TOK_SMALL_DIR = BROXY_ROOT / ".broxy/gate2-round2/models/RuModernBERT-small"
ASSEMBLED_DIR = V2_ROOT / "assembled"
ID_MAPPING_PATH = V2_ROOT / "id_mapping_v2.jsonl"


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def load_jsonl(path: Path) -> list[dict]:
    require(path.is_file() and not path.is_symlink() and path.stat().st_size > 0, f"missing or empty JSONL: {path}")
    return [json.loads(ln) for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]


def build_holdout_index(exclude_names: set[str]) -> tuple[list[tuple[str, Path, str]], dict[str, set[str]], set[str]]:
    """Load all protected holdout specs (excluding specified names) and map each corpus to its normalized 5-grams."""
    specs = [sp for sp in inv.default_protected_specs() if sp[0] not in exclude_names]
    corpus_grams: dict[str, set[str]] = {}
    all_shas: set[str] = set()
    for name, path, schema in specs:
        texts, shas = inv.load_protected_corpus(
            path,
            schema,
            min_items=inv.EXTERNAL_HOLDOUT_MIN_ROWS.get(name),
            expected_sha256=inv.EXTERNAL_HOLDOUT_SHA256.get(name),
        )
        all_shas.update(shas)
        if schema != "hash_only_journal":
            grams: set[str] = set()
            for t in texts:
                grams.update(inv.ngrams5(t))
            corpus_grams[name] = grams
    return specs, corpus_grams, all_shas


def decontaminate_r4_replay(
    r4_rows: list[dict],
    r4_paired_from: int,
    corpus_grams: dict[str, set[str]],
    all_shas: set[str],
) -> tuple[list[tuple[int, dict]], list[tuple[int, dict, dict]], list[dict]]:
    """Pair-atomically drop any legacy R4 rows overlapping ANY holdout corpus."""
    require(len(r4_rows) == 21960 and r4_paired_from == 11464, f"unexpected R4 shape: {len(r4_rows)}, {r4_paired_from}")
    dropped_log: list[dict] = []

    def find_hit(text: str) -> tuple[str, str] | None:
        h = hashlib.sha256(text.encode("utf-8")).hexdigest()
        if h in all_shas:
            return ("hash_match", h)
        g = inv.ngrams5(text)
        for cname, cgrams in corpus_grams.items():
            ov = g & cgrams
            if ov:
                return (cname, sorted(ov)[0])
        return None

    clean_singles: list[tuple[int, dict]] = []
    for idx in range(r4_paired_from):
        row = r4_rows[idx]
        hit = find_hit(row["text"])
        if hit is not None:
            dropped_log.append({
                "r4_index": idx,
                "original_id": row["id"],
                "segment": "r4_single",
                "overlap_corpus": hit[0],
                "sample_5gram": hit[1],
            })
            continue
        clean_singles.append((idx, row))

    clean_pairs: list[tuple[int, dict, dict]] = []
    for idx in range(r4_paired_from, len(r4_rows), 2):
        priv, pub = r4_rows[idx], r4_rows[idx + 1]
        require(bool(priv["gold_spans"]) and not bool(pub["gold_spans"]), f"broken R4 pair at {idx}")
        hit_p = find_hit(priv["text"])
        hit_q = find_hit(pub["text"])
        if hit_p is not None or hit_q is not None:
            hit = hit_p if hit_p is not None else hit_q
            dropped_log.append({
                "r4_index": idx,
                "r4_pair_indices": [idx, idx + 1],
                "original_ids": [priv["id"], pub["id"]],
                "segment": "r4_pair",
                "overlap_corpus": hit[0],
                "sample_5gram": hit[1],
            })
            continue
        clean_pairs.append((idx, priv, pub))

    return clean_singles, clean_pairs, dropped_log


def render_assembled_toml(
    base_toml_path: Path,
    *,
    tokenizer_sha256: str,
    replay_count: int,
    legacy_paired_from: int,
    paired_from: int,
    data7_oversample: int = 3,
) -> str:
    raw = base_toml_path.read_text(encoding="utf-8")
    # Update exact dynamic dataset fields while preserving all audited hyperparameters!
    lines = []
    seen = set()
    src_label = f"deepseek-flash-data7-v2-r3-{data7_oversample}x" if data7_oversample > 1 else "deepseek-flash-data7-v2"
    replacements = {
        "tokenizer_sha256": f'tokenizer_sha256 = "{tokenizer_sha256}"',
        "sources": f'sources = ["replay-r4-decontaminated", "{src_label}"]',
        "replay_count": f"replay_count = {replay_count}",
        "legacy_paired_from": f"legacy_paired_from = {legacy_paired_from}",
        "paired_from": f"paired_from = {paired_from}",
        "data7_oversample": f"data7_oversample = {data7_oversample}",
    }
    for ln in raw.splitlines():
        matched = False
        for key, rep in replacements.items():
            if ln.startswith(f"{key} ="):
                lines.append(rep)
                seen.add(key)
                matched = True
                break
        if not matched:
            lines.append(ln)
    require(seen == set(replacements.keys()), f"missing expected keys in {base_toml_path}: {set(replacements) - seen}")
    out = "\n".join(lines) + "\n"
    parsed = tomllib.loads(out)
    require(parsed["replay_count"] == replay_count, "toml replay_count verify failed")
    require(parsed["legacy_paired_from"] == legacy_paired_from, "toml legacy_paired_from verify failed")
    require(parsed["paired_from"] == paired_from, "toml paired_from verify failed")
    require(parsed["data7_oversample"] == data7_oversample, "toml data7_oversample verify failed")
    require(parsed["tokenizer_sha256"] == tokenizer_sha256, "toml tokenizer_sha256 verify failed")
    return out


def assemble(
    *,
    data7_pairs_path: Path = DATA7_V2_PAIRS,
    out_dir: Path = ASSEMBLED_DIR,
    id_mapping_path: Path = ID_MAPPING_PATH,
    data7_oversample: int = 3,
) -> dict:
    require(1 <= data7_oversample <= 10, f"invalid data7_oversample={data7_oversample}")
    # 1. Verify sealed tokenizer byte identity between teacher (base) and student (small)
    tok_base_json = TOK_BASE_DIR / "tokenizer.json"
    tok_small_json = TOK_SMALL_DIR / "tokenizer.json"
    require(tok_base_json.is_file() and tok_small_json.is_file(), "missing sealed RuModernBERT tokenizer.json")
    require(tok_base_json.read_bytes() == tok_small_json.read_bytes(), "teacher/student tokenizer.json mismatch")
    tok_sha = sha256_file(tok_base_json)

    # 2. Load upstream corpora
    r4_rows = load_jsonl(R4_TRAIN)
    r4_asm = json.loads(R4_ASSEMBLY.read_text(encoding="utf-8"))
    r4_paired_from = int(r4_asm["paired_from"])
    val_rows = load_jsonl(R3_VAL)
    canary_rows = load_jsonl(CANARY_R7_V2)
    data7_rows = load_jsonl(data7_pairs_path)
    require(len(data7_rows) >= 2 and len(data7_rows) % 2 == 0, "invalid data7_v2 pairs count")
    require(len(val_rows) == 128, f"expected 128 R3 val rows, got {len(val_rows)}")
    require(len(canary_rows) == 256, f"expected 256 canary_dev_r7_v2 rows, got {len(canary_rows)}")

    # 3. Strictly audit data7_v2 BEFORE assembly (zero-leakage vs ALL 33+ corpora, strict provenance, shortcuts!)
    d7_leak = inv.check_zero_leakage(data7_rows, inv.default_protected_specs())
    d7_prov = inv.audit_source_family_provenance(
        data7_rows, train_seeds_path=TRAIN_SEEDS, require_provenance=True, require_seed_id=True,
    )
    d7_sc = inv.audit_shortcuts_r7(data7_rows, group_key="stratum")
    inv.enforce_shortcut_gates(d7_sc)

    # 4. Pair-atomically decontaminate R4 replay against ALL holdouts (except R4-data1-train itself)
    _, holdout_grams_for_r4, holdout_shas_for_r4 = build_holdout_index({"R4-data1-train"})
    clean_singles, clean_r4_pairs, r4_dropped_log = decontaminate_r4_replay(
        r4_rows, r4_paired_from, holdout_grams_for_r4, holdout_shas_for_r4,
    )

    # 5. Contiguously re-index clean R4 singles + clean R4 pairs + oversampled data7_v2 pairs & build id_mapping!
    final_train: list[dict] = []
    unique_final_train: list[dict] = []
    id_mapping: list[dict] = []
    seen_texts: set[str] = set()

    def add_row(row: dict, map_entry: dict, *, allow_oversample_repeat: bool = False, oversample_copy: int | None = None) -> None:
        txt = row["text"]
        if not allow_oversample_repeat:
            require(txt not in seen_texts, f"duplicate text detected during assembly: {map_entry['original_id']}")
            seen_texts.add(txt)
            unique_final_train.append(row)
        else:
            require(txt in seen_texts, f"oversample repeat text missing from first pass: {map_entry['original_id']}")
        new_idx = len(final_train)
        new_id = f"train-{new_idx}-0"
        out_row = dict(row)
        out_row["id"] = new_id
        if oversample_copy is not None:
            out_row["oversample_copy"] = oversample_copy
        final_train.append(out_row)
        m = dict(map_entry)
        m["row_index"] = new_idx
        m["new_id"] = new_id
        m["text_sha256"] = hashlib.sha256(txt.encode("utf-8")).hexdigest()
        if oversample_copy is not None:
            m["oversample_copy"] = oversample_copy
        id_mapping.append(m)

    # 5a. Legacy unpaired R4 singles
    for orig_idx, row in clean_singles:
        add_row(row, {
            "source": "r4_replay_single",
            "is_replay": True,
            "is_legacy_unpaired": True,
            "original_id": row["id"],
            "r4_original_index": orig_idx,
            "pair_id": None,
            "side": "single",
            "stratum": None,
            "doc_id": None,
            "seed_id": None,
            "source_family_id": None,
            "template_id": None,
            "template_version": "r4_legacy",
        })

    new_paired_from = len(final_train)

    # 5b. Legacy paired R4 rows
    for pair_num, (orig_idx, priv, pub) in enumerate(clean_r4_pairs):
        pid = f"r4-pair-{pair_num:05d}"
        for side_lbl, row, r4_i in (("private", priv, orig_idx), ("public", pub, orig_idx + 1)):
            add_row(row, {
                "source": "r4_replay_pair",
                "is_replay": True,
                "is_legacy_unpaired": False,
                "original_id": row["id"],
                "r4_original_index": r4_i,
                "pair_id": pid,
                "side": side_lbl,
                "stratum": None,
                "doc_id": None,
                "seed_id": None,
                "source_family_id": None,
                "template_id": None,
                "template_version": "r4_legacy",
            })

    new_replay_count = len(final_train)

    # 5c. Clean data7_v2 pairs (deterministic `data7_oversample`x repeat, preserving stratum for 3.5x hard-stratum risk weighting!)
    d7_hard_pos = 0
    d7_routine_pos = 0
    d7_strata_counts: Counter = Counter()
    for copy_idx in range(data7_oversample):
        for i in range(0, len(data7_rows), 2):
            priv, pub = data7_rows[i], data7_rows[i + 1]
            require(bool(priv["gold_spans"]) and not bool(pub["gold_spans"]), f"broken data7_v2 pair at {i}")
            orig_priv_id = str(priv["id"])
            orig_pub_id = str(pub["id"])
            require(orig_priv_id.endswith("-private") and orig_pub_id.endswith("-public"), f"bad data7_v2 ids: {orig_priv_id}, {orig_pub_id}")
            pair_id = orig_priv_id[: -len("-private")]
            require(orig_pub_id[: -len("-public")] == pair_id, f"mismatched data7_v2 pair_id: {orig_priv_id} vs {orig_pub_id}")
            st = priv["stratum"]
            if copy_idx == 0:
                d7_strata_counts[st] += 1
                if st in tr.HARD_BUCKETS:
                    d7_hard_pos += 1
                else:
                    d7_routine_pos += 1
            for side_lbl, row in (("private", priv), ("public", pub)):
                add_row(
                    row,
                    {
                        "source": "data7_v2_pair",
                        "is_replay": False,
                        "is_legacy_unpaired": False,
                        "original_id": row["id"],
                        "r4_original_index": None,
                        "pair_id": pair_id,
                        "side": side_lbl,
                        "stratum": row["stratum"],
                        "doc_id": row["doc_id"],
                        "seed_id": row["seed_id"],
                        "source_family_id": row["source_family_id"],
                        "template_id": row.get("template_id"),
                        "template_version": row.get("template_version", "prompt_data7_v2"),
                    },
                    allow_oversample_repeat=(copy_idx > 0),
                    oversample_copy=(copy_idx if data7_oversample > 1 else None),
                )

    # Verify contiguous IDs and exact pair structure matching train_r7.py:225-245
    expected_ids = [f"train-{i}-0" for i in range(len(final_train))]
    require([r["id"] for r in final_train] == expected_ids, "final train IDs not contiguous!")
    require((len(final_train) - new_paired_from) % 2 == 0, "paired tail not even!")
    for i in range(new_paired_from, len(final_train), 2):
        require(bool(final_train[i]["gold_spans"]) and not bool(final_train[i + 1]["gold_spans"]), f"pair parity broken at {i}")

    # 6. Verify FINAL assembled `train.jsonl` + `val.jsonl` has ZERO exact & ZERO normalized 5-gram overlaps
    #    with canary_dev_r7_v2.jsonl, bench-v2 dev/audit/e8, ood_cal, ood_audit, and ALL 29+ holdouts!
    final_holdout_specs = [
        sp for sp in inv.default_protected_specs()
        if sp[0] not in ("R4-data1-train", "R3-val-128")
    ]
    final_leak_report = inv.check_zero_leakage(unique_final_train + val_rows, final_holdout_specs)
    require(
        final_leak_report["total_exact_overlaps"] == 0 and final_leak_report["total_5gram_overlaps"] == 0,
        f"assembled train+val overlapped holdouts: {final_leak_report}",
    )

    # Also verify exact train vs val disjointness & canary_dev_r7_v2 disjointness
    val_texts = {r["text"] for r in val_rows}
    canary_texts = {r["text"] for r in canary_rows}
    require(seen_texts.isdisjoint(val_texts), "assembled train overlaps R3 val")
    require(seen_texts.isdisjoint(canary_texts), "assembled train overlaps canary_dev_r7_v2")

    # 7. Write assembled outputs + assembled experiment.toml + id_mapping
    out_dir.mkdir(parents=True, exist_ok=True)
    train_bytes = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in final_train).encode("utf-8")
    val_bytes = R3_VAL.read_bytes()
    exp_toml_str = render_assembled_toml(
        BASE_TOML,
        tokenizer_sha256=tok_sha,
        replay_count=new_replay_count,
        legacy_paired_from=new_paired_from,
        paired_from=new_paired_from,
        data7_oversample=data7_oversample,
    )
    map_bytes = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in id_mapping).encode("utf-8")

    (out_dir / "train.jsonl").write_bytes(train_bytes)
    (out_dir / "val.jsonl").write_bytes(val_bytes)
    (out_dir / "experiment.toml").write_text(exp_toml_str, encoding="utf-8")
    id_mapping_path.write_bytes(map_bytes)
    (out_dir / "r4_decontamination_log.json").write_text(
        json.dumps({"dropped_entries": r4_dropped_log, "dropped_rows_total": 21960 - new_replay_count}, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    # 8. Verify train_r7.load_train_units() loads the ACTUAL assembled train.jsonl + experiment.toml cleanly
    #    with exact 3.5x hard-stratum weighting on data7_v2!
    tok = AutoTokenizer.from_pretrained(str(TOK_BASE_DIR), local_files_only=True, use_fast=True, trust_remote_code=False)
    edges = tok("", add_special_tokens=True).input_ids
    cfg = tomllib.loads(exp_toml_str)
    import os  # noqa: PLC0415
    prev_cwd = Path.cwd()
    try:
        os.chdir(out_dir)
        inventory: set[str] = set()
        units, raw_count, pair_count = tr.load_train_units(cfg, tok, edges, "recall-anchor", inventory)
        val_wins = tr.load_val_windows(tok, edges, cfg["max_len"], cfg["overlap"], inventory)
    finally:
        os.chdir(prev_cwd)

    require(raw_count == len(final_train), f"load_train_units raw_count mismatch: {raw_count} vs {len(final_train)}")
    require(pair_count == (len(final_train) - new_paired_from) // 2, "load_train_units pair_count mismatch")
    require(len(val_wins) == 128, "load_val_windows count mismatch")

    # Verify exact risk weight multipliers on non-replay (data7_v2) AND replay units!
    non_replay_pairs = [u for u in units if len(u) == 2 and not u[0].is_replay]
    expected_d7_pairs = (len(data7_rows) // 2) * data7_oversample
    require(len(non_replay_pairs) == expected_d7_pairs, f"non-replay pair count mismatch: {len(non_replay_pairs)} != {expected_d7_pairs}")
    w35 = sum(1 for u in non_replay_pairs if u[0].risk_weight_mult == 3.5)
    w25 = sum(1 for u in non_replay_pairs if u[0].risk_weight_mult == 2.5)
    w10_clean = sum(1 for u in non_replay_pairs if u[1].risk_weight_mult == 1.0)
    require(
        w35 == d7_hard_pos * data7_oversample
        and w25 == d7_routine_pos * data7_oversample
        and w10_clean == len(non_replay_pairs),
        f"unexpected data7_v2 risk multipliers: 3.5x={w35}/{d7_hard_pos * data7_oversample}, "
        f"2.5x={w25}/{d7_routine_pos * data7_oversample}, 1.0x={w10_clean}",
    )
    replay_bad_mult = [
        rec.row_id for u in units for rec in u if rec.is_replay and rec.risk_weight_mult != 1.0
    ]
    require(not replay_bad_mult, f"replay rows must have risk_weight_mult=1.0, found bad: {replay_bad_mult[:5]}")

    # Seal assembled report & sha256 manifest
    report = {
        "r4_original_rows": 21960,
        "r4_dropped_decontaminated_rows": 21960 - new_replay_count,
        "r4_clean_replay_rows": new_replay_count,
        "r4_clean_singles": new_paired_from,
        "r4_clean_pairs": len(clean_r4_pairs),
        "data7_oversample": data7_oversample,
        "data7_v2_unique_pairs": len(data7_rows) // 2,
        "data7_v2_pairs": expected_d7_pairs,
        "data7_v2_rows": len(data7_rows) * data7_oversample,
        "data7_v2_by_stratum": dict(sorted(d7_strata_counts.items())),
        "data7_v2_hard_3p5_positives": w35,
        "data7_v2_routine_2p5_positives": w25,
        "replay_pos_weight_mult": 1.0,
        "final_train_rows": len(final_train),
        "final_val_rows": len(val_rows),
        "final_total_pairs": pair_count,
        "final_total_windows": sum(len(u) for u in units),
        "experiment_toml_boundaries": {
            "replay_count": new_replay_count,
            "legacy_paired_from": new_paired_from,
            "paired_from": new_paired_from,
            "data7_oversample": data7_oversample,
            "tokenizer_sha256": tok_sha,
        },
        "data7_v2_provenance": {
            "bound_pairs": d7_prov["train_seeds_bound_pairs"],
            "unique_doc_ids": d7_prov["train_seeds_unique_doc_ids"],
            "unique_seed_ids": d7_prov["train_seeds_unique_seed_ids"],
            "ood_holdout_family_leaks": d7_prov["ood_holdout_family_leaks"],
        },
        "data7_v2_zero_leakage": {
            "text_holdouts_checked": d7_leak["text_holdouts_checked"],
            "hash_journals_checked": d7_leak["hash_journals_checked"],
            "total_exact_overlaps": d7_leak["total_exact_overlaps"],
            "total_5gram_overlaps": d7_leak["total_5gram_overlaps"],
        },
        "final_train_plus_val_zero_leakage": {
            "text_holdouts_checked": final_leak_report["text_holdouts_checked"],
            "hash_journals_checked": final_leak_report["hash_journals_checked"],
            "total_exact_overlaps": final_leak_report["total_exact_overlaps"],
            "total_5gram_overlaps": final_leak_report["total_5gram_overlaps"],
        },
        "sha256": {
            "train.jsonl": sha256_bytes(train_bytes),
            "val.jsonl": sha256_bytes(val_bytes),
            "experiment.toml": sha256_bytes(exp_toml_str.encode("utf-8")),
            "id_mapping_v2.jsonl": sha256_bytes(map_bytes),
            "canary_dev_r7_v2.jsonl": sha256_file(CANARY_R7_V2),
            "dataset_registry_r7_v2.json": sha256_file(REGISTRY_V2),
        },
    }
    (out_dir / "assembly_report_v2.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8",
    )
    sha_lines = []
    for fn in ("train.jsonl", "val.jsonl", "experiment.toml", "assembly_report_v2.json", "r4_decontamination_log.json"):
        sha_lines.append(f"{sha256_file(out_dir / fn)}  {fn}")
    (out_dir / "assembled.sha256").write_text("\n".join(sha_lines) + "\n", encoding="utf-8")
    id_mapping_path.with_suffix(".sha256").write_text(
        f"{sha256_bytes(map_bytes)}  {id_mapping_path.name}\n", encoding="utf-8",
    )
    return report


def main() -> None:
    require(not __debug__, "assemble_r7_v2.py MUST be executed under `python3 -O`!")
    p = argparse.ArgumentParser(description="Assemble clean contiguous Round 7 v2 dataset & provenance mapping")
    p.add_argument("--data7-pairs", type=Path, default=DATA7_V2_PAIRS)
    p.add_argument("--out-dir", type=Path, default=ASSEMBLED_DIR)
    p.add_argument("--id-mapping", type=Path, default=ID_MAPPING_PATH)
    p.add_argument("--data7-oversample", type=int, default=3, help="Deterministic oversampling factor for data7_v2 pairs (default 3 for r4)")
    args = p.parse_args()
    rep = assemble(
        data7_pairs_path=args.data7_pairs,
        out_dir=args.out_dir,
        id_mapping_path=args.id_mapping,
        data7_oversample=args.data7_oversample,
    )
    print(json.dumps(rep, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
