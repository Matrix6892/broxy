#!/usr/bin/env python3
"""Hard pre-GPU invariant & linguistic quality checker for Round 5 balanced dataset."""
import json
import re
import sys
import tomllib
from collections import Counter
from pathlib import Path

REQUIRED_CLASSES = ("person", "address", "employee", "patient", "commercial_secret")
UNIT_COLLISION_RE = re.compile(
    r"(?i)(%\s*(рубл|процент|тыс|млн|миллион|коп)"
    r"|рубл[а-яё]*\s*(процент|рубл|%|тыс|млн)"
    r"|процент[а-яё]*\s*(%|рубл)"
    r"|тысяч[а-яё]*\s*(%|процент)"
    r"|млн\s*(%|процент))"
)
AGE_RE = re.compile(r"(?i)(?:возраст|стаж)\s+(\d+)\s+(год|года|лет)\b")


def ru_years(age: int) -> str:
    if 11 <= (age % 100) <= 14:
        return "лет"
    if age % 10 == 1:
        return "год"
    if 2 <= age % 10 <= 4:
        return "года"
    return "лет"


def ngrams5(text: str) -> set[str]:
    low = text.lower().replace("ё", "е")
    words = [w for w in re.split(r"[^a-zа-я0-9]+", low) if w]
    grams = {" ".join(words[i:i + 5]) for i in range(max(0, len(words) - 4))}
    grams.add("row/" + " ".join(words))
    return grams


def main() -> None:
    if len(sys.argv) < 3:
        raise SystemExit("usage: check_invariants.py DATA_DIR PROTECTED_FILE...")
    data_dir = Path(sys.argv[1])
    protected_paths = [Path(p) for p in sys.argv[2:]]

    asm = json.loads((data_dir / "assembly.json").read_text(encoding="utf-8"))
    rows = [json.loads(l) for l in (data_dir / "train.jsonl").read_text(encoding="utf-8").splitlines()]
    new_pairs = [json.loads(l) for l in (data_dir / "new_pairs.jsonl").read_text(encoding="utf-8").splitlines()]
    new_clean = [json.loads(l) for l in (data_dir / "new_clean.jsonl").read_text(encoding="utf-8").splitlines()]

    total = len(rows)
    safe = sum(1 for r in rows if not r["gold_spans"])
    safe_pct = 100.0 * safe / total if total else 0.0
    pf = asm["paired_from"]

    # 1. Hard SAFE balance invariant: strictly 48%..54%
    if not (15000 <= total <= 30000):
        raise SystemExit(f"train size {total} out of [15000, 30000]")
    if not (48.0 <= safe_pct <= 54.0):
        raise SystemExit(f"SAFE ratio {safe_pct:.2f}% outside [48%, 54%]!")

    # 2. Strict paired region alternation & structure
    if not (type(pf) is int and 0 <= pf < total and (total - pf) % 2 == 0):
        raise SystemExit("invalid paired region")
    paired_cls = Counter()
    for i in range(pf, total, 2):
        priv, pub = rows[i], rows[i + 1]
        if not priv["gold_spans"]:
            raise SystemExit(f"paired pos {i} has empty gold_spans")
        if pub["gold_spans"]:
            raise SystemExit(f"paired neg {i+1} has non-empty gold_spans")
        for k in {h["kind"] for h in priv["gold_spans"]}:
            paired_cls[k] += 1

    # 3. Verify all 5 classes have explicit new 1:1 contrastive pairs & pass B3 quality checks
    if not (len(new_pairs) % 2 == 0 and len(new_pairs) >= 300):
        raise SystemExit(f"too few new pairs: {len(new_pairs)//2}")
    new_pair_cls = Counter()
    unit_errors = 0
    age_errors = 0
    lower_start_errors = 0
    internal_lower_addr = 0
    frac_pct_errors = 0
    dup_severity_errors = 0
    asym_dlja_vseh = 0
    asym_comm_pokup = 0
    asym_comm_tolko = 0
    for i in range(0, len(new_pairs), 2):
        priv, pub = new_pairs[i], new_pairs[i + 1]
        if not (priv["gold_spans"] and not pub["gold_spans"]):
            raise SystemExit(f"new pair broken at {i}")
        kinds = {h["kind"] for h in priv["gold_spans"]}
        for k in kinds:
            new_pair_cls[k] += 1
        lp, lq = priv["text"].lower(), pub["text"].lower()
        if bool(re.search(r"\bдля\s+всех\b", lq)) != bool(re.search(r"\bдля\s+всех\b", lp)):
            asym_dlja_vseh += 1
        if "commercial_secret" in kinds:
            if bool(re.search(r"\bпокупател[а-яё]*\b", lq)) != bool(re.search(r"\bпокупател[а-яё]*\b", lp)):
                asym_comm_pokup += 1
            if bool(re.search(r"\bтолько\b", lp)) != bool(re.search(r"\bтолько\b", lq)):
                asym_comm_tolko += 1
        for side in (priv, pub):
            t = side["text"]
            if t[0].islower():
                lower_start_errors += 1
            if re.search(r"[.!?]\s+(?:г\.|пос\.)", t):
                internal_lower_addr += 1
            if re.search(r"\d+,\d+\s+(?:процентов|тысяч|миллионов)\b", t, re.IGNORECASE):
                frac_pct_errors += 1
            if re.search(r"степени\s+\S+\s+степени", t, re.IGNORECASE):
                dup_severity_errors += 1
            if UNIT_COLLISION_RE.search(t) or (
                "процентн" in t.lower() and "рубл" in t.lower()
            ) or re.search(r"по\s+номеру\s+\S+@", t, re.IGNORECASE) or re.search(
                r"рубл[а-яё]*\s+от\s+(?:партии|сумм|объём|объем|прайс|цен|стоимост|выручк|заказ)", t, re.IGNORECASE
            ):
                unit_errors += 1
            for m in AGE_RE.finditer(t):
                if m.group(2).lower() != ru_years(int(m.group(1))):
                    age_errors += 1

    if unit_errors != 0:
        raise SystemExit(f"unit collision errors: {unit_errors}")
    if age_errors != 0:
        raise SystemExit(f"age agreement errors: {age_errors}")
    if lower_start_errors != 0:
        raise SystemExit(f"lowercase sentence start errors: {lower_start_errors}")
    if internal_lower_addr != 0:
        raise SystemExit(f"internal sentence lowercase addr: {internal_lower_addr}")
    if frac_pct_errors != 0:
        raise SystemExit(f"fractional plural agreement errors: {frac_pct_errors}")
    if dup_severity_errors != 0:
        raise SystemExit(f"duplicate severity errors: {dup_severity_errors}")
    if asym_dlja_vseh != 0:
        raise SystemExit(f"asymmetric 'для всех' shortcuts: {asym_dlja_vseh}")
    if asym_comm_pokup != 0:
        raise SystemExit(f"asymmetric commercial 'покупател*' shortcuts: {asym_comm_pokup}")
    if asym_comm_tolko != 0:
        raise SystemExit(f"asymmetric commercial 'только' shortcuts: {asym_comm_tolko}")

    for cls in REQUIRED_CLASSES:
        if not (new_pair_cls[cls] >= 15):
            raise SystemExit(f"class {cls} has only {new_pair_cls[cls]} new pairs (< 15)")

    # 4. Zero 5-gram overlaps with all protected jsonl/tsv files
    train_grams = set()
    for r in rows:
        train_grams.update(ngrams5(r["text"]))
    overlaps = {}
    for p in protected_paths:
        if not p.is_file():
            raise SystemExit(f"missing protected file: {p}")
        content = p.read_text(encoding="utf-8")
        if not content.strip():
            raise SystemExit(f"empty protected file: {p}")
        if p.suffix == ".toml":
            if "seed" not in tomllib.loads(content):
                raise SystemExit(f"invalid attack file: {p}")
            continue
        hit = 0
        for line in content.splitlines():
            if not line.strip():
                continue
            if p.suffix == ".tsv":
                text = line.split("\t", 1)[1]
            else:
                text = json.loads(line)["text"]
            if not train_grams.isdisjoint(ngrams5(text)):
                hit += 1
        overlaps[str(p)] = hit
        if hit != 0:
            raise SystemExit(f"OVERLAP detected with {p}: {hit} rows!")

    if not overlaps:
        raise SystemExit("no protected JSONL or TSV files checked")

    report = {
        "train_total": total,
        "safe_count": safe,
        "sensitive_count": total - safe,
        "safe_pct": round(safe_pct, 2),
        "paired_from": pf,
        "total_pairs": (total - pf) // 2,
        "new_pairs": len(new_pairs) // 2,
        "new_clean_singletons": len(new_clean),
        "new_pairs_by_class": {k: new_pair_cls[k] for k in REQUIRED_CLASSES},
        "total_pairs_by_class": {k: paired_cls[k] for k in REQUIRED_CLASSES},
        "quality_checks": {
            "unit_errors": unit_errors,
            "age_errors": age_errors,
            "lower_start_errors": lower_start_errors,
            "internal_lower_addr": internal_lower_addr,
            "frac_pct_errors": frac_pct_errors,
            "dup_severity_errors": dup_severity_errors,
            "asym_dlja_vseh": asym_dlja_vseh,
            "asym_comm_pokup": asym_comm_pokup,
            "asym_comm_tolko": asym_comm_tolko,
        },
        "protected_files_checked": len(overlaps),
        "total_5gram_overlaps": sum(overlaps.values()),
        "invariants_passed": True,
    }
    (data_dir / "invariants.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    print(json.dumps(report, ensure_ascii=False))


if __name__ == "__main__":
    main()
