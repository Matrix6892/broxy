#!/usr/bin/env python3
"""Hard pre-GPU invariant, lexical shortcut & 0-overlap checker for Round 6 balanced dataset (P1-2 + P1-3 hardened).

Strictly uses explicit ValueError checks (NEVER `assert`, so `python3 -O` cannot bypass checks).
Enforces:
1. SAFE ratio strictly inside [48%, 54%] and strict paired alternation.
2. Zero missing/empty protected files (NEVER silently skips missing holdouts!), requiring all
   mandatory holdout families (E2..E7-multinational, public4, 88, Diagonal, cal) + >= 14 checked files,
   plus verified NEREL/Hive/Redmadrobot/Diagonal 0-overlap evidence files inside `data_dir`.
3. Automatic per-class lexical shortcut audit (fails hard on ANY token or 5-char stem with
   sensitive >= 70% & SAFE <= 10%, or SAFE >= 70% & sensitive <= 10%), plus explicit address gates
   (>= 60% without `кв.`/`квартира`, >= 60% without `адрес` stem, symmetric `адрес` when present).
4. Zero reasoning/prompt leakage and zero grammar/unit/punctuation defects.
"""
import json
import re
import sys
import tomllib
from collections import Counter
from pathlib import Path

REQUIRED_CLASSES = ("person", "address", "employee", "patient", "commercial_secret")
MANDATORY_PROTECTED_SUFFIXES = (
    "e7/holdout.jsonl",
    "e6/holdout.jsonl",
    "e5/holdout.jsonl",
    "e4/e4.jsonl",
    "public4/controls.jsonl",
    "names/e3.jsonl",
    "public/medical.jsonl",
    "public/offers.jsonl",
    "ru_gray_zone_corpus.jsonl",
    "challenge.jsonl",
    "attack.toml",
    "cal/rows.tsv",
)
UNIT_COLLISION_RE = re.compile(
    r"(?i)(%\s*(рубл|процент|тыс|млн|миллион|коп)"
    r"|рубл[а-яё]*\s*(процент|рубл|%|тыс|млн)"
    r"|процент[а-яё]*\s*(%|рубл)"
    r"|тысяч[а-яё]*\s*(%|процент)"
    r"|млн\s*(%|процент)"
    r"|дней\s*дн)"
)
AGE_RE = re.compile(r"(?i)(?:возраст|стаж)\s+(\d+)\s+(год|года|лет)\b")
CLUNKY_PUB_ADDR_RE = re.compile(r"(?i)по\s+адресу\s+(?:пункт|склад|терминал|вокзал|причал|отделени|центр)")
FORBIDDEN_ACRONYM_RE = re.compile(r"\b(?:нда|дсп)\b", re.IGNORECASE)
FORBIDDEN_LEAK_RE = re.compile(r"reasoning_content|Обязательные правила|Категория:|Верни JSON|\[X\]")
APT_RE = re.compile(r"(?i)(?:\bкв\.|\bквартир[а-яё]*\b)")
ADDR_STEM_RE = re.compile(r"(?i)адрес")


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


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


def word_tokens(text: str) -> set[str]:
    return set(re.findall(r"[а-яёa-z]+", text.lower().replace("ё", "е")))


def word_stems(text: str) -> set[str]:
    return {w[:5] if len(w) >= 5 else w for w in word_tokens(text)}


def audit_class_shortcuts(new_pairs: list[dict]) -> dict:
    """Detect any token or 5-char stem with >=70% frequency in one side and <=10% in its counterfactual twin."""
    by_cls: dict[str, list[tuple[dict, dict]]] = {c: [] for c in REQUIRED_CLASSES}
    for i in range(0, len(new_pairs), 2):
        p, q = new_pairs[i], new_pairs[i + 1]
        for k in {h["kind"] for h in p["gold_spans"]}:
            if k in by_cls:
                by_cls[k].append((p, q))

    violations = []
    class_summary = {}
    for cls in REQUIRED_CLASSES:
        lst = by_cls[cls]
        n = len(lst)
        require(n >= 40, f"class {cls} has only {n} new pairs (< 40)")
        tp, tq = Counter(), Counter()
        sp, sq = Counter(), Counter()
        for p, q in lst:
            for t in word_tokens(p["text"]):
                tp[t] += 1
            for t in word_tokens(q["text"]):
                tq[t] += 1
            for s in word_stems(p["text"]):
                sp[s] += 1
            for s in word_stems(q["text"]):
                sq[s] += 1
        cls_bad = []
        for label, cp, cq in (("token", tp, tq), ("stem", sp, sq)):
            for key in sorted(set(cp) | set(cq)):
                fp, fq = cp[key] / n, cq[key] / n
                if (fp >= 0.70 and fq <= 0.10) or (fq >= 0.70 and fp <= 0.10):
                    cls_bad.append({
                        "type": label, "key": key,
                        "priv_pct": round(100.0 * fp, 1), "pub_pct": round(100.0 * fq, 1),
                    })
        if cls_bad:
            violations.append({"class": cls, "shortcuts": cls_bad[:10]})
        # Report max asymmetry observed for transparency
        max_gap = 0.0
        max_item = ""
        for key in set(sp) | set(sq):
            gap = abs(sp[key] - sq[key]) / n
            if gap > max_gap:
                max_gap = gap
                max_item = f"{key} ({100.0 * sp[key] / n:.1f}% vs {100.0 * sq[key] / n:.1f}%)"
        class_summary[cls] = {"pairs": n, "max_stem_gap_pct": round(100.0 * max_gap, 1), "top_stem": max_item}

    # Explicit P1-3 address diversity invariants
    addr_pairs = by_cls["address"]
    addr_n = len(addr_pairs)
    no_apt = sum(1 for p, _ in addr_pairs if not APT_RE.search(p["text"]))
    no_addr_word_p = sum(1 for p, _ in addr_pairs if not ADDR_STEM_RE.search(p["text"]))
    has_addr_word_p = addr_n - no_addr_word_p
    has_addr_word_q = sum(1 for _, q in addr_pairs if ADDR_STEM_RE.search(q["text"]))
    no_apt_pct = 100.0 * no_apt / addr_n
    no_addr_word_pct = 100.0 * no_addr_word_p / addr_n
    addr_asym_pct = 100.0 * abs(has_addr_word_p - has_addr_word_q) / addr_n

    require(no_apt_pct >= 60.0, f"address no-apartment ratio {no_apt_pct:.1f}% < 60% (P1-3)")
    require(no_addr_word_pct >= 60.0, f"address no-'адрес' ratio {no_addr_word_pct:.1f}% < 60% (P1-3)")
    require(addr_asym_pct <= 10.0, f"address 'адрес' asymmetry {addr_asym_pct:.1f}% > 10% (P1-3)")
    require(not violations, f"lexical shortcut violations detected: {json.dumps(violations, ensure_ascii=False)}")

    return {
        "per_class_max_stem_gap": class_summary,
        "address_no_apt_pct": round(no_apt_pct, 1),
        "address_no_addr_word_pct": round(no_addr_word_pct, 1),
        "address_word_priv_pct": round(100.0 * has_addr_word_p / addr_n, 1),
        "address_word_pub_pct": round(100.0 * has_addr_word_q / addr_n, 1),
        "shortcut_violations": 0,
    }


def main() -> None:
    require(len(sys.argv) >= 3, "Usage: check_invariants_r6.py <data_dir> <protected_paths...>")
    data_dir = Path(sys.argv[1])
    protected_paths = [Path(p) for p in sys.argv[2:]]

    # P1-2: Never silently skip missing/empty protected files; enforce ALL mandatory holdout families!
    for p in protected_paths:
        require(p.is_file() and not p.is_symlink(), f"missing or non-regular protected file: {p}")
        require(p.stat().st_size > 0, f"empty protected file: {p}")

    protected_strs = [str(p).replace("\\", "/") for p in protected_paths]
    for req_suf in MANDATORY_PROTECTED_SUFFIXES:
        require(
            any(s.endswith(req_suf) for s in protected_strs),
            f"mandatory protected holdout missing from protected_paths: {req_suf}",
        )

    # Verify NEREL, Hive/Redmadrobot (`e5`), and Diagonal (`r4_data`) evidence files in data_dir
    nerel_path = data_dir / "nerel.txt"
    require(nerel_path.is_file() and nerel_path.stat().st_size > 0, "missing nerel.txt evidence")
    nerel_txt = nerel_path.read_text(encoding="utf-8")
    require("input=1 " in nerel_txt and "overlaps=0" in nerel_txt and "input=2 " in nerel_txt,
            f"nerel.txt missing 0-overlap proof: {nerel_txt!r}")
    for line in nerel_txt.splitlines():
        if line.startswith("input="):
            require("overlaps=0" in line, f"NEREL overlap detected: {line}")

    for dj_name in ("disjoint_priv.json", "disjoint_pub.json"):
        dj_path = data_dir / dj_name
        require(dj_path.is_file() and dj_path.stat().st_size > 0, f"missing {dj_name} evidence")
        dj = json.loads(dj_path.read_text(encoding="utf-8"))
        require(dj.get("remaining_overlaps") == 0, f"{dj_name} remaining_overlaps != 0")
        rc = dj.get("reference_counts") or {}
        require(isinstance(rc, dict) and len(rc) >= 5, f"{dj_name} missing external reference_counts")

    asm = json.loads((data_dir / "assembly.json").read_text(encoding="utf-8"))
    require(asm.get("excluded") == 0, f"r4_data assembly excluded != 0: {asm}")
    rows = [json.loads(l) for l in (data_dir / "train.jsonl").read_text(encoding="utf-8").splitlines()]
    val_rows = [json.loads(l) for l in (data_dir / "val.jsonl").read_text(encoding="utf-8").splitlines()]
    new_pairs = [json.loads(l) for l in (data_dir / "new_pairs.jsonl").read_text(encoding="utf-8").splitlines()]
    new_clean_path = data_dir / "new_clean.jsonl"
    new_clean = [json.loads(l) for l in new_clean_path.read_text(encoding="utf-8").splitlines() if l.strip()] if new_clean_path.is_file() else []

    total = len(rows)
    safe = sum(1 for r in rows if not r["gold_spans"])
    safe_pct = 100.0 * safe / total
    pf = asm["paired_from"]

    # 1. Hard SAFE balance invariant: strictly 48%..54%
    require(15000 <= total <= 30000, f"train size {total} out of [15000, 30000]")
    require(48.0 <= safe_pct <= 54.0, f"SAFE ratio {safe_pct:.2f}% outside [48%, 54%]!")

    # 2. Strict paired region alternation & no reasoning/prompt leakage
    require((total - pf) % 2 == 0 and total > pf, "invalid paired region")
    paired_cls = Counter()
    all_span_words = Counter()
    all_span_counts = Counter()
    leak_hits = 0
    for r in rows + val_rows:
        if FORBIDDEN_LEAK_RE.search(r["text"]) or set(r.keys()) != {"id", "text", "gold_spans", "must_preserve"}:
            leak_hits += 1
        for h in r["gold_spans"]:
            all_span_words[h["kind"]] += len(h["substring"].split())
            all_span_counts[h["kind"]] += 1
    require(leak_hits == 0, f"prompt/reasoning/schema leak detected in {leak_hits} rows")

    for i in range(pf, total, 2):
        priv, pub = rows[i], rows[i + 1]
        require(bool(priv["gold_spans"]), f"paired pos {i} has empty gold_spans")
        require(not pub["gold_spans"], f"paired neg {i + 1} has non-empty gold_spans")
        for k in {h["kind"] for h in priv["gold_spans"]}:
            paired_cls[k] += 1

    # 3. Verify all 5 classes, linguistic quality, AND per-class lexical shortcuts (P1-3)
    require(len(new_pairs) % 2 == 0 and len(new_pairs) >= 900, f"too few new pairs: {len(new_pairs) // 2} (< 450)")
    new_pair_cls = Counter()
    new_span_words = Counter()
    new_span_counts = Counter()
    unit_errors = 0
    age_errors = 0
    lower_start_errors = 0
    internal_lower_addr = 0
    frac_pct_errors = 0
    dup_severity_errors = 0
    clunky_pub_addr_errors = 0
    acronym_cue_errors = 0
    asym_dlja_vseh = 0
    asym_comm_pokup = 0
    asym_comm_tolko = 0
    jaccards = []

    for i in range(0, len(new_pairs), 2):
        priv, pub = new_pairs[i], new_pairs[i + 1]
        require(bool(priv["gold_spans"]) and not pub["gold_spans"], f"new pair broken at {i}")
        kinds = {h["kind"] for h in priv["gold_spans"]}
        for h in priv["gold_spans"]:
            new_span_words[h["kind"]] += len(h["substring"].split())
            new_span_counts[h["kind"]] += 1
        for k in kinds:
            new_pair_cls[k] += 1
        lp, lq = priv["text"].lower(), pub["text"].lower()
        wa = set(re.findall(r"[а-яёa-z0-9]+", lp.replace("ё", "е")))
        wb = set(re.findall(r"[а-яёa-z0-9]+", lq.replace("ё", "е")))
        jaccards.append(len(wa & wb) / max(1, len(wa | wb)))
        if bool(re.search(r"\bдля\s+всех\b", lq)) != bool(re.search(r"\bдля\s+всех\b", lp)):
            asym_dlja_vseh += 1
        if "commercial_secret" in kinds:
            if bool(re.search(r"\bпокупател[а-яё]*\b", lq)) != bool(re.search(r"\bпокупател[а-яё]*\b", lp)):
                asym_comm_pokup += 1
            if bool(re.search(r"\bтолько\b", lp)) != bool(re.search(r"\bтолько\b", lq)):
                asym_comm_tolko += 1
        if CLUNKY_PUB_ADDR_RE.search(pub["text"]):
            clunky_pub_addr_errors += 1
        for side in (priv, pub):
            t = side["text"]
            if t[0].islower():
                lower_start_errors += 1
            if re.search(r"[.!?]\s+(?:г\.|пос\.|ул\.|пер\.|пр-т|б-р)", t):
                internal_lower_addr += 1
            if re.search(r"\d+,\d+\s+(?:процентов|тысяч|миллионов)\b", t, re.IGNORECASE):
                frac_pct_errors += 1
            if re.search(r"степени\s+\S+\s+степени", t, re.IGNORECASE):
                dup_severity_errors += 1
            if FORBIDDEN_ACRONYM_RE.search(t):
                acronym_cue_errors += 1
            if UNIT_COLLISION_RE.search(t) or (
                "процентн" in t.lower() and "рубл" in t.lower()
            ) or re.search(r"по\s+номеру\s+\S+@", t, re.IGNORECASE) or re.search(
                r"рубл[а-яё]*\s+от\s+(?:партии|сумм|объём|объем|прайс|цен|стоимост|выручк|заказ)", t, re.IGNORECASE
            ):
                unit_errors += 1
            for m in AGE_RE.finditer(t):
                if m.group(2).lower() != ru_years(int(m.group(1))):
                    age_errors += 1

    require(unit_errors == 0, f"unit collision errors: {unit_errors}")
    require(age_errors == 0, f"age agreement errors: {age_errors}")
    require(lower_start_errors == 0, f"lowercase sentence start errors: {lower_start_errors}")
    require(internal_lower_addr == 0, f"internal sentence lowercase addr: {internal_lower_addr}")
    require(frac_pct_errors == 0, f"fractional plural agreement errors: {frac_pct_errors}")
    require(dup_severity_errors == 0, f"duplicate severity errors: {dup_severity_errors}")
    require(clunky_pub_addr_errors == 0, f"clunky pub addr errors: {clunky_pub_addr_errors}")
    require(acronym_cue_errors == 0, f"forbidden acronym cue errors: {acronym_cue_errors}")
    require(asym_dlja_vseh == 0, f"asymmetric 'для всех' shortcuts: {asym_dlja_vseh}")
    require(asym_comm_pokup == 0, f"asymmetric commercial 'покупател*' shortcuts: {asym_comm_pokup}")
    require(asym_comm_tolko == 0, f"asymmetric commercial 'только' shortcuts: {asym_comm_tolko}")

    shortcut_audit = audit_class_shortcuts(new_pairs)

    # 4. Zero 5-gram overlaps with ALL protected files (strict: no silent skips, >= 14 non-toml files + valid attack.toml)
    train_grams = set()
    for r in rows:
        train_grams.update(ngrams5(r["text"]))
    overlaps = {}
    toml_checked = 0
    for p in protected_paths:
        if p.suffix == ".toml":
            parsed_toml = tomllib.loads(p.read_text(encoding="utf-8"))
            require("seed" in parsed_toml, f"invalid Diagonal attack.toml: {p}")
            toml_checked += 1
            continue
        lines = [line for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]
        require(len(lines) > 0, f"protected file has zero data lines: {p}")
        hit = 0
        for line in lines:
            if p.suffix == ".tsv":
                parts = line.split("\t", 1)
                require(len(parts) == 2 and parts[1].strip(), f"malformed TSV line in {p}")
                text = parts[1]
            else:
                text = json.loads(line)["text"]
            if not train_grams.isdisjoint(ngrams5(text)):
                hit += 1
        overlaps[str(p)] = hit
        require(hit == 0, f"OVERLAP detected with {p}: {hit} rows!")

    require(toml_checked >= 1, "Diagonal attack.toml was not checked")
    require(len(overlaps) >= 14, f"too few protected files checked: {len(overlaps)} (< 14)")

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
        "new_avg_span_words_by_class": {k: round(new_span_words[k] / max(1, new_span_counts[k]), 2) for k in REQUIRED_CLASSES},
        "all_avg_span_words_by_class": {k: round(all_span_words[k] / max(1, all_span_counts[k]), 2) for k in REQUIRED_CLASSES},
        "new_pairs_avg_word_jaccard": round(sum(jaccards) / max(1, len(jaccards)), 3),
        "shortcut_audit": shortcut_audit,
        "quality_checks": {
            "unit_errors": unit_errors,
            "age_errors": age_errors,
            "lower_start_errors": lower_start_errors,
            "internal_lower_addr": internal_lower_addr,
            "frac_pct_errors": frac_pct_errors,
            "dup_severity_errors": dup_severity_errors,
            "clunky_pub_addr_errors": clunky_pub_addr_errors,
            "acronym_cue_errors": acronym_cue_errors,
            "asym_dlja_vseh": asym_dlja_vseh,
            "asym_comm_pokup": asym_comm_pokup,
            "asym_comm_tolko": asym_comm_tolko,
            "leak_hits": leak_hits,
        },
        "protected_files_checked": len(overlaps),
        "diagonal_toml_checked": toml_checked,
        "protected_overlap_detail": overlaps,
        "total_5gram_overlaps": sum(overlaps.values()),
        "invariants_passed": True,
    }
    (data_dir / "invariants.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
