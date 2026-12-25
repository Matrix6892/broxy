#!/usr/bin/env python3
"""Offline 4-stage Pareto ablation harness for Gate 1+ vs Gate 2 on ugly Russian fixtures.

Stdlib-only. Invokes the compiled Rust `broxy-ru-gate1` release binary for Stage 1/2
measurements, latency percentiles (p50/p95/p99), and RSS/VmHWM memory footprint.
"""
from __future__ import annotations

import collections
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
EXP_DIR = pathlib.Path(__file__).resolve().parent
FIXTURES = EXP_DIR / "fixtures"
DATASET = FIXTURES / "dirty_gray_zone_100.jsonl"
DICT_FILE = FIXTURES / "session_dict.tsv"


def resolve_release_bin() -> pathlib.Path:
    env = os.environ.copy()
    env["PATH"] = f"{pathlib.Path.home() / '.cargo' / 'bin'}:{env.get('PATH', '')}"
    if sys.platform.startswith("linux"):
        subprocess.run(["bash", ROOT / "tools/build-slot.sh"], cwd=ROOT, env=env, check=True)
    for var in ("CARGO_BUILD_BUILD_DIR", "CARGO_BUILD_TARGET_DIR", "CARGO_BUILD_OUT_DIR"):
        env.pop(var, None)
    subprocess.run(
        ["cargo", "build", "--release", "--offline", "--locked", "-p", "broxy-ru-pii", "--example", "pareto_scan"],
        cwd=ROOT,
        env=env,
        check=True,
        stdout=subprocess.DEVNULL,
    )
    meta = subprocess.check_output(
        ["cargo", "metadata", "--no-deps", "--offline", "--locked", "--format-version", "1"],
        cwd=ROOT,
        env=env,
        text=True,
    )
    target_dir = pathlib.Path(json.loads(meta)["target_directory"])
    bin_path = target_dir / "release" / "examples" / "pareto_scan"
    if not bin_path.exists():
        raise FileNotFoundError(f"Expected binary at {bin_path}")
    return bin_path


# --- Stage 0: Naive regex baseline (no cp1251, no homoglyph, no checksums, no 6-case dict, no binary fail-closed) ---
NAIVE_PATTERNS = [
    re.compile(r"\b\d{3}-\d{3}-\d{3}\s\d{2}\b"),  # formatted SNILS only
    re.compile(r"(?:ИНН|INN)\s*[:=]?\s*\d{10,12}\b"),  # labeled INN only
    re.compile(r"(?:ОГРН|ОГРНИП)\s*[:=]?\s*\d{13,15}\b"),  # labeled OGRN only
    re.compile(r"\b[А-ЯЁ][а-яё]+\s+[А-ЯЁ][а-яё]+\s+[А-ЯЁ][а-яё]+\b"),  # exact 3-word Cyrillic FIO (no initials, no homoglyphs)
    re.compile(r"\b(?:\+7|8)[\s\-]?\(?\d{3}\)?[\s\-]?\d{3}[\s\-]?\d{2}[\s\-]?\d{2}\b"),
]


def run_stage0_naive(row: dict) -> tuple[list[str], bool]:
    if row.get("binary_file"):
        return [], False  # naive baseline cannot detect binary PHI
    raw_text = row["text"]
    # Simulate UTF-8-only decoder choking on windows-1251 wire payloads.
    if row.get("encoding") == "cp1251":
        raw_bytes = raw_text.encode("cp1251", errors="ignore")
        raw_text = raw_bytes.decode("utf-8", errors="ignore")
    matches: list[str] = []
    for pat in NAIVE_PATTERNS:
        matches.extend(m.group(0) for m in pat.finditer(raw_text))
    return matches, False


def span_covered(gold_span: str, findings: list[str]) -> bool:
    if not gold_span:
        return False
    g_clean = re.sub(r"[\s\u00a0\u200b\u200c\u200d\u2060\ufeff]+", "", gold_span.lower())
    for f in findings:
        f_clean = re.sub(r"[\s\u00a0\u200b\u200c\u200d\u2060\ufeff]+", "", f.lower())
        if not f_clean:
            continue
        if f_clean == g_clean or g_clean in f_clean or (len(f_clean) >= 4 and f_clean in g_clean):
            return True
    return False


def escape_tsv(s: str) -> str:
    return s.replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n").replace("\r", "\\r")


def write_tsv(rows: list[dict], out_path: pathlib.Path) -> None:
    lines: list[str] = []
    for r in rows:
        if r.get("binary_file"):
            mode = "bin"
            payload = str(FIXTURES / r["binary_file"])
        elif r.get("encoding") == "cp1251":
            mode = "cp1251"
            payload = escape_tsv(r["text"])
        else:
            mode = "utf8"
            payload = escape_tsv(r["text"])
        lines.append(f"{r['id']}\t{mode}\t{payload}")
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    rows = [json.loads(line) for line in DATASET.read_text(encoding="utf-8").splitlines() if line.strip()]
    bin_path = resolve_release_bin()

    # 1. Inspect real dirty wire-format fixtures
    wire_files = [
        "1c_odata_sample.json",
        "1c_metadata_sample.xml",
        "client_bank_cp1251.txt",
        "1c_pg_and_tj.txt",
        "semd_cda_r2_sample.xml",
        "upd_fns_sample.xml",
        "binary_traps/scan_invoice.pdf",
        "binary_traps/xray_chest.dcm",
        "binary_traps/passport_copy.png",
        "binary_traps/payroll_export.xlsx",
    ]
    wire_reports: list[dict] = []
    for rel in wire_files:
        fp = FIXTURES / rel
        raw = subprocess.check_output(
            [str(bin_path), "inspect-file", str(fp), "--dict", str(DICT_FILE)],
            text=True,
        )
        rep = json.loads(raw)
        rep["file"] = rel
        wire_reports.append(rep)

    # 2. Run Gate 1+ release binary across all 100 gray-zone rows (50 iterations = 5,000 scans!)
    with tempfile.NamedTemporaryFile("w", suffix=".tsv", delete=False, encoding="utf-8") as tmp:
        tsv_path = pathlib.Path(tmp.name)
    try:
        write_tsv(rows, tsv_path)
        raw_batch = subprocess.check_output(
            [str(bin_path), "scan-tsv", str(tsv_path), "--dict", str(DICT_FILE), "--iters", "50"],
            text=True,
        )
    finally:
        tsv_path.unlink(missing_ok=True)

    batch = json.loads(raw_batch)
    gate1_by_id = {rec["id"]: rec for rec in batch["records"]}
    bench = batch["bench"]

    # 3. Evaluate Stage 0, Stage 1, Stage 2 across all 100 cases & all gold spans
    categories = sorted({r["category"] for r in rows})
    pos_categories = [c for c in categories if c != "CLEAN_NEGATIVE"]

    stats: dict[str, dict[str, collections.Counter]] = {
        stage: {cat: collections.Counter() for cat in categories}
        for stage in ("stage0", "stage1", "stage2")
    }
    residuals_stage1: list[dict] = []

    for r in rows:
        cat = r["category"]
        gold = r["gold_spans"]
        g1 = gate1_by_id[r["id"]]

        # Stage 0
        s0_hits, _ = run_stage0_naive(r)
        if cat == "CLEAN_NEGATIVE":
            stats["stage0"][cat]["total_cases"] += 1
            if s0_hits:
                stats["stage0"][cat]["fp_cases"] += 1
        else:
            stats["stage0"][cat]["total_cases"] += 1
            stats["stage0"][cat]["total_spans"] += len(gold)
            caught = sum(1 for sp in gold if span_covered(sp, s0_hits))
            stats["stage0"][cat]["caught_spans"] += caught
            if caught == len(gold):
                stats["stage0"][cat]["caught_cases"] += 1

        # Stage 1 (Gate 1+)
        g1_texts = [f["matched"] for f in g1["findings"]]
        is_bin_blocked = g1["decision"] == "BLOCK_BINARY"
        if cat == "CLEAN_NEGATIVE":
            stats["stage1"][cat]["total_cases"] += 1
            if g1_texts or is_bin_blocked:
                stats["stage1"][cat]["fp_cases"] += 1
        else:
            stats["stage1"][cat]["total_cases"] += 1
            stats["stage1"][cat]["total_spans"] += len(gold)
            missed_spans: list[str] = []
            if cat == "BINARY_PHI_RISK":
                caught = len(gold) if is_bin_blocked else 0
                if not is_bin_blocked:
                    missed_spans = list(gold)
            else:
                for sp in gold:
                    if not span_covered(sp, g1_texts):
                        missed_spans.append(sp)
                caught = len(gold) - len(missed_spans)
            stats["stage1"][cat]["caught_spans"] += caught
            if caught == len(gold):
                stats["stage1"][cat]["caught_cases"] += 1
            if missed_spans:
                residuals_stage1.append({
                    "id": r["id"],
                    "domain": r["domain"],
                    "category": cat,
                    "missed": missed_spans,
                    "free_text_danger": g1["free_text_danger"],
                    "text": r["text"],
                })

        # Stage 2 (Gate 1+ + Strict FreeTextDanger Drop/Coarsen Policy)
        dropped_free_text = bool(g1["free_text_danger"])
        if cat == "CLEAN_NEGATIVE":
            stats["stage2"][cat]["total_cases"] += 1
            if g1_texts or is_bin_blocked:
                stats["stage2"][cat]["fp_cases"] += 1
            if dropped_free_text:
                stats["stage2"][cat]["dropped_clean"] += 1
        else:
            stats["stage2"][cat]["total_cases"] += 1
            stats["stage2"][cat]["total_spans"] += len(gold)
            if cat == "BINARY_PHI_RISK":
                caught = len(gold) if is_bin_blocked else 0
            elif dropped_free_text:
                caught = len(gold)
            else:
                caught = sum(1 for sp in gold if span_covered(sp, g1_texts))
            stats["stage2"][cat]["caught_spans"] += caught
            if caught == len(gold):
                stats["stage2"][cat]["caught_cases"] += 1

    # Compute overall summary
    def summarize(stage: str) -> dict:
        tot_spans = sum(stats[stage][c]["total_spans"] for c in pos_categories)
        caught_spans = sum(stats[stage][c]["caught_spans"] for c in pos_categories)
        tot_cases = sum(stats[stage][c]["total_cases"] for c in pos_categories)
        caught_cases = sum(stats[stage][c]["caught_cases"] for c in pos_categories)
        neg_tot = stats[stage]["CLEAN_NEGATIVE"]["total_cases"]
        neg_fp = stats[stage]["CLEAN_NEGATIVE"]["fp_cases"]
        neg_drop = stats[stage]["CLEAN_NEGATIVE"]["dropped_clean"]
        recall = (100.0 * caught_spans / tot_spans) if tot_spans else 0.0
        return {
            "total_spans": tot_spans,
            "caught_spans": caught_spans,
            "missed_spans": tot_spans - caught_spans,
            "span_recall_pct": round(recall, 1),
            "leak_rate_pct": round(100.0 - recall, 1),
            "case_recall_pct": round(100.0 * caught_cases / tot_cases, 1) if tot_cases else 0.0,
            "neg_fp_cases": neg_fp,
            "neg_total_cases": neg_tot,
            "neg_fp_rate_pct": round(100.0 * neg_fp / neg_tot, 1) if neg_tot else 0.0,
            "neg_dropped_by_policy": neg_drop,
            "neg_drop_rate_pct": round(100.0 * neg_drop / neg_tot, 1) if neg_tot else 0.0,
        }

    s0_sum = summarize("stage0")
    s1_sum = summarize("stage1")
    s2_sum = summarize("stage2")

    # Classify Stage 1 residual slices for Gate 2
    res_by_cat = collections.Counter()
    for item in residuals_stage1:
        res_by_cat[item["category"]] += len(item["missed"])

    ner_target = res_by_cat["UNKNOWN_DIRECT_PII"]
    slm_target = res_by_cat["INDIRECT_QUASI_ID"] + res_by_cat["COMMERCIAL_SECRET"]
    other_residual = sum(res_by_cat.values()) - ner_target - slm_target

    output = {
        "bench": bench,
        "summary": {
            "stage0_naive_regex": s0_sum,
            "stage1_gate1_plus": s1_sum,
            "stage2_gate1_plus_strict_drop": s2_sum,
        },
        "by_category": {
            cat: {
                stage: {
                    "caught_spans": stats[stage][cat]["caught_spans"],
                    "total_spans": stats[stage][cat]["total_spans"],
                    "fp_cases": stats[stage][cat]["fp_cases"],
                    "total_cases": stats[stage][cat]["total_cases"],
                    "dropped_clean": stats[stage][cat]["dropped_clean"],
                }
                for stage in ("stage0", "stage1", "stage2")
            }
            for cat in categories
        },
        "residual_stage1_breakdown": dict(res_by_cat),
        "gate2_routing_target": {
            "onnx_ner_150m_500m_spans": ner_target,
            "slm_2b_reasoning_spans": slm_target,
            "other_residual_spans": other_residual,
            "total_missed_spans": sum(res_by_cat.values()),
        },
        "residual_stage1_examples": residuals_stage1,
        "wire_format_reports": [
            {
                "file": w["file"],
                "decision": w["decision"],
                "encoding": w["encoding"],
                "binary": w["binary"],
                "dates_1c_count": len(w["dates_1c"]),
                "schema": w["schema"],
                "free_text_danger": w["free_text_danger"],
                "findings_count": len(w["findings"]),
                "elapsed_us": w["elapsed_us"],
                "finding_details": sorted({f"{f['kind']}:{f['detail']}" for f in w["findings"]}),
            }
            for w in wire_reports
        ],
    }

    out_json = EXP_DIR / "results.json"
    out_json.write_text(json.dumps(output, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    # Pretty console report
    print("=== BROXY WAVE 2C: GATE 1+ vs GATE 2 PARETO ABLATION ===")
    print(f"Binary: {bin_path}")
    print(
        f"CPU Bench ({bench['items']} items x {bench['iters']} iters = {bench['items'] * bench['iters']} scans): "
        f"p50={bench['p50_us']:.2f} us | p95={bench['p95_us']:.2f} us | p99={bench['p99_us']:.2f} us | "
        f"mean={bench['mean_us']:.2f} us | max={bench['max_us']:.2f} us | RSS={bench['rss_kb']} KiB | VmHWM={bench['hwm_kb']} KiB"
    )
    print()
    print(f"{'Stage':<34} {'Caught/Total':>13} {'Recall%':>9} {'Leak%':>8} {'NegFP':>8} {'NegDrop':>9}")
    print("-" * 86)
    for label, s in [
        ("Stage 0: Naive Regex", s0_sum),
        ("Stage 1: Gate 1+ (Rust)", s1_sum),
        ("Stage 2: Gate 1+ + StrictDrop", s2_sum),
    ]:
        print(
            f"{label:<34} {s['caught_spans']:>5}/{s['total_spans']:<7} "
            f"{s['span_recall_pct']:>8.1f}% {s['leak_rate_pct']:>7.1f}% "
            f"{s['neg_fp_cases']:>2}/{s['neg_total_cases']:<5} "
            f"{s['neg_dropped_by_policy']:>2}/{s['neg_total_cases']:<6}"
        )

    print("\n--- Per-Category Span Recall (Stage 0 -> Stage 1 -> Stage 2) ---")
    for cat in pos_categories:
        c0 = stats["stage0"][cat]
        c1 = stats["stage1"][cat]
        c2 = stats["stage2"][cat]
        tot = c1["total_spans"]
        print(
            f"  {cat:<26} S0={c0['caught_spans']:>2}/{tot:<2}  "
            f"S1={c1['caught_spans']:>2}/{tot:<2}  "
            f"S2={c2['caught_spans']:>2}/{tot:<2}"
        )

    print("\n--- Stage 1 Residual Spans (Gate-2 Target) ---")
    for cat, cnt in sorted(res_by_cat.items()):
        print(f"  {cat:<26}: {cnt} missed spans")
    print(f"  => ONNX NER (150M-500M) target : {ner_target} spans")
    print(f"  => Local ~2B SLM target        : {slm_target} spans")
    print(f"  => Other Gate-1+ residual      : {other_residual} spans")

    print("\n--- Dirty Wire-Format Fixture Inspection ---")
    for w in output["wire_format_reports"]:
        print(
            f"  {w['file']:<34} decision={w['decision']:<12} enc={str(w['encoding']):<12} "
            f"bin={str(w['binary']):<10} dates1c={w['dates_1c_count']} hits={w['findings_count']:<2} "
            f"{w['elapsed_us']} us"
        )
    print(f"\nSaved full JSON results to {out_json}")


if __name__ == "__main__":
    main()
