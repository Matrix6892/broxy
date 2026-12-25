#!/usr/bin/env python3
"""Build clean zero-overlap 256-row `canary_dev_r7_v2.jsonl` & unified `dataset_registry_r7_v2.json`.

Closes Astra 6.3 Max §6.4:
- Eliminates ALL overlaps found in legacy `.broxy/gate2-round7/canary_dev_v2.jsonl`:
  * 8 5-gram overlaps with `.broxy/public-ru-ood-v2/train_seeds.jsonl` (rows 238, 239)
  * 1 5-gram overlap with `.broxy/bench-v2/corpora/canary-dev-v2.jsonl` (row 208)
  * 1 5-gram overlap with `NEREL-v1.1-full-933` (row 253)
- Uses explicit schema versioning (`schema_version = "canary_r7_v2"`, IDs `canary-r7-v2-000..255`)
  and distinct filename `canary_dev_r7_v2.jsonl` (zero confusion with `bench-v2/corpora/canary-dev-v2.jsonl`).
- Verifies ZERO exact AND ZERO normalized 5-gram overlaps against ALL 33+ corpora:
  * `.broxy/public-ru-ood-v2/train_seeds.jsonl` (629 rows)
  * `.broxy/public-ru-ood-v2/{ood_cal,ood_audit,ood_cal-pairs,ood_audit-pairs}.jsonl`
  * `.broxy/bench-v2/corpora/{canary-dev-v2,canary-audit-v2,canary-dev-e8-v2}.jsonl`
  * ALL 29 existing holdouts & replay sets (E2..E7, E8-jigsaw, Diagonal 800, R3 val/holdout/cal,
    R2 holdout, public4, 88-medical/offers, cal/rows.tsv, bsl_sql_clean, Track 3 pilot/synthetic/308 hashes,
    NEREL 933, Hive 1810, Redmadrobot 2841, R4 train).
- Writes `.broxy/gate2-round7-v2/dataset_registry_r7_v2.json` recording explicit `role`,
  `schema_version`, `row_count`, and `sha256` of EVERY dataset.

Zero `assert` statements (safe under `python3 -O`).
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_canary_dev_v2 as legacy_canary  # noqa: E402
import check_invariants_r7 as inv  # noqa: E402

BROXY_ROOT = Path("/srv/agents/agent-home/.t3-vint/projects/broxy")
OUT_DIR = BROXY_ROOT / ".broxy/gate2-round7-v2"
OUT_JSONL = OUT_DIR / "canary_dev_r7_v2.jsonl"
OUT_SHA = OUT_DIR / "canary_dev_r7_v2.sha256"
OUT_REGISTRY = OUT_DIR / "dataset_registry_r7_v2.json"

SCHEMA_VERSION = "canary_r7_v2"

ALLOWED_ROLES: tuple[str, ...] = (
    "train_seed",
    "train_replay",
    "train_synthetic_v2",
    "train_assembled_v2",
    "train_provenance_map_v2",
    "canary_r7_dev",
    "canary_bench_dev",
    "audit_holdout",
)

# Exact replacements for the 4 legacy rows that overlapped train_seeds, bench-v2 dev, or NEREL 933:
ROW_REPLACEMENTS: dict[int, tuple[str, str]] = {
    208: (
        "bsl_1c_sql_clean",
        "ВЫБРАТЬ Т.Артикул, Т.Описание ИЗ Справочник.КатегорииТоваров КАК Т ГДЕ НЕ Т.ПометкаУдаления",
    ),
    238: (
        "business_numeric_clean",
        "Категория складской тары 44.10.08: ящики полимерные штабелируемые с крышкой, серия Б.",
    ),
    239: (
        "business_numeric_clean",
        "Номенклатурная группа 33.12.04: узлы гидравлические промышленные для подъёмных платформ.",
    ),
    253: (
        "business_numeric_clean",
        "Индекс складской загрузки обновляется автоматически раз в сутки ровно в 18:45 по графику сервера.",
    ),
}


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def sha256_hive_dir(path: Path) -> str:
    domain_files = sorted(path.glob("domain-*.json"))
    entity_files = sorted(path.glob("entity-*.json"))
    h = hashlib.sha256()
    for fp in domain_files + entity_files:
        fsha = sha256_file(fp)
        h.update(f"{fp.name}:{fsha}\n".encode("utf-8"))
    return h.hexdigest()


def generate_v2_rows() -> list[dict]:
    base_rows = legacy_canary.generate_rows()
    require(len(base_rows) == 256, f"expected 256 base canary rows, got {len(base_rows)}")
    out: list[dict] = []
    for idx, r in enumerate(base_rows):
        row = dict(r)
        if idx in ROW_REPLACEMENTS:
            expected_stratum, new_text = ROW_REPLACEMENTS[idx]
            require(row["stratum"] == expected_stratum, f"stratum mismatch at replacement index {idx}")
            require(not row["gold_spans"], f"replacement index {idx} must remain clean negative")
            row["text"] = new_text
        row["id"] = f"canary-r7-v2-{idx:03d}"
        row["schema_version"] = SCHEMA_VERSION
        out.append(row)
    return out


def all_registry_specs() -> list[dict]:
    """Unified dataset registry specs with explicit role, schema_version, and zero-overlap contract."""
    return [
        # --- Train seeds & replay ---
        {
            "dataset_id": "phase2b_train_seeds_v2",
            "path": ".broxy/public-ru-ood-v2/train_seeds.jsonl",
            "schema": "jsonl_text",
            "role": "train_seed",
            "schema_version": "phase2b_train_seeds_v2",
            "colab_export_allowed": False,
            "outbound_llm_allowed": False,
            "check_canary_disjoint": True,
        },
        {
            "dataset_id": "r4_data1_train_replay",
            "path": ".broxy/gate2-round4/data1/train.jsonl",
            "schema": "jsonl_text",
            "role": "train_replay",
            "schema_version": "gate2_train_bio_v1",
            "colab_export_allowed": False,
            "outbound_llm_allowed": False,
            "check_canary_disjoint": True,
        },
        # --- Active & deprecated R7 dev canaries ---
        {
            "dataset_id": "canary_dev_r7_v2",
            "path": ".broxy/gate2-round7-v2/canary_dev_r7_v2.jsonl",
            "schema": "jsonl_text",
            "role": "canary_r7_dev",
            "schema_version": SCHEMA_VERSION,
            "colab_export_allowed": True,
            "outbound_llm_allowed": False,
            "check_canary_disjoint": False,
            "supersedes": ".broxy/gate2-round7/canary_dev_v2.jsonl",
        },
        {
            "dataset_id": "canary_dev_r7_v1_legacy",
            "path": ".broxy/gate2-round7/canary_dev_v2.jsonl",
            "schema": "jsonl_text",
            "role": "canary_r7_dev",
            "schema_version": "canary_r7_v1_deprecated",
            "deprecated": True,
            "colab_export_allowed": False,
            "outbound_llm_allowed": False,
            "check_canary_disjoint": False,
        },
        # --- Bench v2 dev canaries (distinct schema: tier/polarity/must_preserve_tokens) ---
        {
            "dataset_id": "bench_v2_canary_dev",
            "path": ".broxy/bench-v2/corpora/canary-dev-v2.jsonl",
            "schema": "jsonl_text",
            "role": "canary_bench_dev",
            "schema_version": "bench_v2_canary_dev",
            "colab_export_allowed": False,
            "outbound_llm_allowed": False,
            "check_canary_disjoint": True,
        },
        {
            "dataset_id": "bench_v2_canary_dev_e8",
            "path": ".broxy/bench-v2/corpora/canary-dev-e8-v2.jsonl",
            "schema": "jigsaw_turns",
            "role": "canary_bench_dev",
            "schema_version": "bench_v2_canary_dev_e8",
            "colab_export_allowed": False,
            "outbound_llm_allowed": False,
            "check_canary_disjoint": True,
        },
        # --- Audit holdouts (NEVER exported to Colab, NEVER sent to LLM, NEVER used for tuning) ---
        {
            "dataset_id": "bench_v2_canary_audit",
            "path": ".broxy/bench-v2/corpora/canary-audit-v2.jsonl",
            "schema": "jsonl_text",
            "role": "audit_holdout",
            "schema_version": "bench_v2_canary_audit",
            "colab_export_allowed": False,
            "outbound_llm_allowed": False,
            "check_canary_disjoint": True,
        },
        {
            "dataset_id": "phase2b_ood_cal",
            "path": ".broxy/public-ru-ood-v2/ood_cal.jsonl",
            "schema": "jsonl_text",
            "role": "audit_holdout",
            "schema_version": "phase2b_ood_v2",
            "colab_export_allowed": False,
            "outbound_llm_allowed": False,
            "check_canary_disjoint": True,
        },
        {
            "dataset_id": "phase2b_ood_audit",
            "path": ".broxy/public-ru-ood-v2/ood_audit.jsonl",
            "schema": "jsonl_text",
            "role": "audit_holdout",
            "schema_version": "phase2b_ood_v2",
            "colab_export_allowed": False,
            "outbound_llm_allowed": False,
            "check_canary_disjoint": True,
        },
        {
            "dataset_id": "phase2b_ood_cal_pairs",
            "path": ".broxy/public-ru-ood-v2/ood_cal-pairs.jsonl",
            "schema": "jsonl_text",
            "role": "audit_holdout",
            "schema_version": "phase2b_ood_pairs_v2",
            "colab_export_allowed": False,
            "outbound_llm_allowed": False,
            "check_canary_disjoint": True,
        },
        {
            "dataset_id": "phase2b_ood_audit_pairs",
            "path": ".broxy/public-ru-ood-v2/ood_audit-pairs.jsonl",
            "schema": "jsonl_text",
            "role": "audit_holdout",
            "schema_version": "phase2b_ood_pairs_v2",
            "colab_export_allowed": False,
            "outbound_llm_allowed": False,
            "check_canary_disjoint": True,
        },
        {
            "dataset_id": "e7_multinational",
            "path": ".broxy/gate2-round5/e7/holdout.jsonl",
            "schema": "jsonl_text",
            "role": "audit_holdout",
            "schema_version": "gate2_holdout_v1",
            "colab_export_allowed": False,
            "outbound_llm_allowed": False,
            "check_canary_disjoint": True,
        },
        {
            "dataset_id": "e6_holdout",
            "path": ".broxy/gate2-round5/e6/holdout.jsonl",
            "schema": "jsonl_text",
            "role": "audit_holdout",
            "schema_version": "gate2_holdout_v1",
            "colab_export_allowed": False,
            "outbound_llm_allowed": False,
            "check_canary_disjoint": True,
        },
        {
            "dataset_id": "e5_holdout",
            "path": ".broxy/gate2-round45/e5/holdout.jsonl",
            "schema": "jsonl_text",
            "role": "audit_holdout",
            "schema_version": "gate2_holdout_v1",
            "colab_export_allowed": False,
            "outbound_llm_allowed": False,
            "check_canary_disjoint": True,
        },
        {
            "dataset_id": "e4_152fz",
            "path": ".broxy/gate2-round4/e4/e4.jsonl",
            "schema": "jsonl_text",
            "role": "audit_holdout",
            "schema_version": "gate2_holdout_v1",
            "colab_export_allowed": False,
            "outbound_llm_allowed": False,
            "check_canary_disjoint": True,
        },
        {
            "dataset_id": "e3_nerel",
            "path": ".broxy/gate2-round3/names/e3.jsonl",
            "schema": "jsonl_text",
            "role": "audit_holdout",
            "schema_version": "gate2_holdout_v1",
            "colab_export_allowed": False,
            "outbound_llm_allowed": False,
            "check_canary_disjoint": True,
        },
        {
            "dataset_id": "e2_gray_zone",
            "path": ".broxy/gate2-round2/input/ru_gray_zone_corpus.jsonl",
            "schema": "jsonl_text",
            "role": "audit_holdout",
            "schema_version": "gate2_holdout_v1",
            "colab_export_allowed": False,
            "outbound_llm_allowed": False,
            "check_canary_disjoint": True,
        },
        {
            "dataset_id": "e2_challenge",
            "path": ".broxy/gate2-round2/input/challenge.jsonl",
            "schema": "jsonl_text",
            "role": "audit_holdout",
            "schema_version": "gate2_holdout_v1",
            "colab_export_allowed": False,
            "outbound_llm_allowed": False,
            "check_canary_disjoint": True,
        },
        {
            "dataset_id": "public4_controls",
            "path": ".broxy/gate2-round4/public4/controls.jsonl",
            "schema": "jsonl_text",
            "role": "audit_holdout",
            "schema_version": "gate2_holdout_v1",
            "colab_export_allowed": False,
            "outbound_llm_allowed": False,
            "check_canary_disjoint": True,
        },
        {
            "dataset_id": "public88_medical",
            "path": ".broxy/gate2-round3/public/medical.jsonl",
            "schema": "jsonl_text",
            "role": "audit_holdout",
            "schema_version": "gate2_holdout_v1",
            "colab_export_allowed": False,
            "outbound_llm_allowed": False,
            "check_canary_disjoint": True,
        },
        {
            "dataset_id": "public88_offers",
            "path": ".broxy/gate2-round3/public/offers.jsonl",
            "schema": "jsonl_text",
            "role": "audit_holdout",
            "schema_version": "gate2_holdout_v1",
            "colab_export_allowed": False,
            "outbound_llm_allowed": False,
            "check_canary_disjoint": True,
        },
        {
            "dataset_id": "r3_val_128_reporting_only",
            "path": ".broxy/gate2-round3/data1/val.jsonl",
            "schema": "jsonl_text",
            "role": "audit_holdout",
            "schema_version": "gate2_val_reporting_v1",
            "colab_export_allowed": True,
            "outbound_llm_allowed": False,
            "check_canary_disjoint": True,
            "note": "Reporting-only validation split (NEVER used for checkpoint selection)",
        },
        {
            "dataset_id": "r3_holdout",
            "path": ".broxy/gate2-round3/data1/holdout.jsonl",
            "schema": "jsonl_text",
            "role": "audit_holdout",
            "schema_version": "gate2_holdout_v1",
            "colab_export_allowed": False,
            "outbound_llm_allowed": False,
            "check_canary_disjoint": True,
        },
        {
            "dataset_id": "r2_holdout",
            "path": ".broxy/gate2-round2/data1/holdout.jsonl",
            "schema": "jsonl_text",
            "role": "audit_holdout",
            "schema_version": "gate2_holdout_v1",
            "colab_export_allowed": False,
            "outbound_llm_allowed": False,
            "check_canary_disjoint": True,
        },
        {
            "dataset_id": "r45_cal_rows_tsv",
            "path": ".broxy/gate2-round45/cal/rows.tsv",
            "schema": "tsv",
            "role": "audit_holdout",
            "schema_version": "gate2_cal_tsv_v1",
            "colab_export_allowed": False,
            "outbound_llm_allowed": False,
            "check_canary_disjoint": True,
        },
        {
            "dataset_id": "r3_calibration_tsv",
            "path": ".broxy/gate2-round3/calibration.tsv",
            "schema": "tsv",
            "role": "audit_holdout",
            "schema_version": "gate2_cal_tsv_v1",
            "colab_export_allowed": False,
            "outbound_llm_allowed": False,
            "check_canary_disjoint": True,
        },
        {
            "dataset_id": "e8_jigsaw_turns",
            "path": ".broxy/gate2-round6-cascade/e8_jigsaw.jsonl",
            "schema": "jigsaw_turns",
            "role": "audit_holdout",
            "schema_version": "e8_jigsaw_v1",
            "colab_export_allowed": False,
            "outbound_llm_allowed": False,
            "check_canary_disjoint": True,
        },
        {
            "dataset_id": "bsl_sql_clean",
            "path": ".broxy/gate2-round6-cascade/bsl_sql_clean.jsonl",
            "schema": "jsonl_text",
            "role": "audit_holdout",
            "schema_version": "bsl_sql_clean_v1",
            "colab_export_allowed": False,
            "outbound_llm_allowed": False,
            "check_canary_disjoint": True,
        },
        {
            "dataset_id": "diagonal_rendered_800",
            "path": "tools/gate2_lab/attack.toml",
            "schema": "diagonal_toml",
            "role": "audit_holdout",
            "schema_version": "diagonal_attack_toml_v1",
            "colab_export_allowed": False,
            "outbound_llm_allowed": False,
            "check_canary_disjoint": True,
        },
        {
            "dataset_id": "track3_pilot_148",
            "path": ".broxy/nextgen-wave/track3-public-data/pilot.jsonl",
            "schema": "jsonl_text",
            "role": "audit_holdout",
            "schema_version": "track3_pilot_v1",
            "colab_export_allowed": False,
            "outbound_llm_allowed": False,
            "check_canary_disjoint": True,
        },
        {
            "dataset_id": "track3_synthetic_64",
            "path": ".broxy/nextgen-wave/track3-public-data/synthetic-pairs.jsonl",
            "schema": "synthetic_pairs",
            "role": "audit_holdout",
            "schema_version": "track3_synthetic_pairs_v1",
            "colab_export_allowed": False,
            "outbound_llm_allowed": False,
            "check_canary_disjoint": True,
        },
        {
            "dataset_id": "track3_eval_274_sha",
            "path": ".broxy/nextgen-wave/track3-public-data/evaluation.jsonl",
            "schema": "hash_only_journal",
            "role": "audit_holdout",
            "schema_version": "track3_hash_journal_v1",
            "colab_export_allowed": False,
            "outbound_llm_allowed": False,
            "check_canary_disjoint": True,
        },
        {
            "dataset_id": "track3_okpd_26_sha",
            "path": ".broxy/nextgen-wave/track3-public-data/okpd-evaluation.jsonl",
            "schema": "hash_only_journal",
            "role": "audit_holdout",
            "schema_version": "track3_hash_journal_v1",
            "colab_export_allowed": False,
            "outbound_llm_allowed": False,
            "check_canary_disjoint": True,
        },
        {
            "dataset_id": "track3_sql_8_sha",
            "path": ".broxy/nextgen-wave/track3-public-data/sql-evaluation.jsonl",
            "schema": "hash_only_journal",
            "role": "audit_holdout",
            "schema_version": "track3_hash_journal_v1",
            "colab_export_allowed": False,
            "outbound_llm_allowed": False,
            "check_canary_disjoint": True,
        },
        {
            "dataset_id": "nerel_v1_1_full_933",
            "path": ".broxy/gate2-round2/sealed/nerel.tgz",
            "schema": "nerel_tgz",
            "role": "audit_holdout",
            "schema_version": "nerel_v1.1_tgz",
            "colab_export_allowed": False,
            "outbound_llm_allowed": False,
            "check_canary_disjoint": True,
        },
        {
            "dataset_id": "hive_pii_bench_1810",
            "path": ".broxy/gate2-round4/e4/inputs",
            "schema": "hive_json_dir",
            "role": "audit_holdout",
            "schema_version": "hive_pii_bench_v1",
            "colab_export_allowed": False,
            "outbound_llm_allowed": False,
            "check_canary_disjoint": True,
        },
        {
            "dataset_id": "redmadrobot_pii_bench_2841",
            "path": ".broxy/gate2-round4/e4/inputs/test.csv",
            "schema": "csv_text",
            "role": "audit_holdout",
            "schema_version": "redmadrobot_pii_csv_v1",
            "colab_export_allowed": False,
            "outbound_llm_allowed": False,
            "check_canary_disjoint": True,
        },
    ]


def build_and_verify() -> dict:
    rows = generate_v2_rows()
    seen_texts: set[str] = set()
    for r in rows:
        t = r["text"]
        require(t not in seen_texts, f"duplicate canary text: {r['id']}")
        seen_texts.add(t)

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    payload = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows).encode("utf-8")
    OUT_JSONL.write_bytes(payload)
    canary_digest = hashlib.sha256(payload).hexdigest()
    OUT_SHA.write_text(f"{canary_digest}  canary_dev_r7_v2.jsonl\n", encoding="utf-8")

    # Verify ZERO exact AND ZERO normalized 5-gram overlaps against ALL 35 registered corpora!
    specs = all_registry_specs()
    protected_for_canary: list[tuple[str, Path, str]] = []
    for sp in specs:
        if sp["check_canary_disjoint"]:
            protected_for_canary.append((sp["dataset_id"], BROXY_ROOT / sp["path"], sp["schema"]))

    overlap_report = inv.check_zero_leakage(rows, protected_for_canary)
    require(
        overlap_report["total_exact_overlaps"] == 0 and overlap_report["total_5gram_overlaps"] == 0,
        f"canary_dev_r7_v2 overlaps detected: {overlap_report}",
    )

    # Build unified dataset_registry_r7_v2.json
    registry_entries = []
    role_counts: dict[str, int] = {}
    for sp in specs:
        require(sp["role"] in ALLOWED_ROLES, f"unlisted dataset role: {sp['role']!r} ({sp['dataset_id']})")
        abs_path = BROXY_ROOT / sp["path"]
        schema = sp["schema"]
        texts, shas = inv.load_protected_corpus(abs_path, schema)
        row_count = len(shas) if schema == "hash_only_journal" else len(texts)
        digest = sha256_hive_dir(abs_path) if schema == "hive_json_dir" else sha256_file(abs_path)
        entry = {
            "dataset_id": sp["dataset_id"],
            "path": sp["path"],
            "role": sp["role"],
            "schema_version": sp["schema_version"],
            "loader_schema": schema,
            "row_count": row_count,
            "sha256": digest,
            "colab_export_allowed": sp["colab_export_allowed"],
            "outbound_llm_allowed": sp["outbound_llm_allowed"],
        }
        if sp.get("deprecated"):
            entry["deprecated"] = True
        if "supersedes" in sp:
            entry["supersedes"] = sp["supersedes"]
        if "note" in sp:
            entry["note"] = sp["note"]
        registry_entries.append(entry)
        role_counts[sp["role"]] = role_counts.get(sp["role"], 0) + 1

    by_stratum: dict[str, int] = {}
    for r in rows:
        by_stratum[r["stratum"]] = by_stratum.get(r["stratum"], 0) + 1

    registry = {
        "registry_version": "r7_v2",
        "active_r7_canary": {
            "dataset_id": "canary_dev_r7_v2",
            "path": ".broxy/gate2-round7-v2/canary_dev_r7_v2.jsonl",
            "role": "canary_r7_dev",
            "schema_version": SCHEMA_VERSION,
            "row_count": len(rows),
            "positives": sum(1 for r in rows if r["gold_spans"]),
            "clean": sum(1 for r in rows if not r["gold_spans"]),
            "strata": by_stratum,
            "sha256": canary_digest,
            "replaced_legacy_indices": sorted(ROW_REPLACEMENTS.keys()),
            "zero_overlap_verification": {
                "text_corpora_checked": overlap_report["text_holdouts_checked"],
                "hash_journals_checked": overlap_report["hash_journals_checked"],
                "track3_eval_hashes_checked": overlap_report["track3_eval_hashes_checked"],
                "total_exact_overlaps": overlap_report["total_exact_overlaps"],
                "total_5gram_overlaps": overlap_report["total_5gram_overlaps"],
            },
        },
        "allowed_roles": list(ALLOWED_ROLES),
        "role_counts": role_counts,
        "datasets": registry_entries,
    }
    reg_bytes = (json.dumps(registry, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    OUT_REGISTRY.write_bytes(reg_bytes)
    reg_sha = hashlib.sha256(reg_bytes).hexdigest()

    return {
        "output_canary": str(OUT_JSONL),
        "canary_sha256": canary_digest,
        "rows": len(rows),
        "positives": sum(1 for r in rows if r["gold_spans"]),
        "clean": sum(1 for r in rows if not r["gold_spans"]),
        "output_registry": str(OUT_REGISTRY),
        "registry_sha256": reg_sha,
        "datasets_registered": len(registry_entries),
        "role_counts": role_counts,
        "text_corpora_checked": overlap_report["text_holdouts_checked"],
        "hash_journals_checked": overlap_report["hash_journals_checked"],
        "total_exact_overlaps": overlap_report["total_exact_overlaps"],
        "total_5gram_overlaps": overlap_report["total_5gram_overlaps"],
    }


def main() -> None:
    require(not __debug__, "build_canary_dev_r7_v2.py MUST be executed under `python3 -O`!")
    res = build_and_verify()
    print(json.dumps(res, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
