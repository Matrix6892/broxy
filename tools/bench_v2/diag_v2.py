#!/usr/bin/env python3
"""Calibration, Drift, Counterfactual Minimal-Pair & Champion Diff Diagnostics (`diag_v2.py`).

Computes (strictly Zero-PII — indices, entity tags, route bytes, numeric metrics only):
- 15-bin ECE, MCE, Brier score, NLL, and score quantile spread per model/suite.
- Automated `T_base` & `cuts` drift alarms + mandatory `broxy doctor` probe gate vs R4 champion.
- 25-point `T_base` Pareto sweep (`[1.50..4.50]` step `0.125`) in `< 3 s` on cached model evidence.
- Counterfactual minimal-pair flip matrix (`CFR`, `Always_Flag`, `Always_Pass`, `Inverted_Rate`) on Diagonal.
- Per-entity (`E4` 152-ФЗ & raw, `E5`, `E6`, `E7`, `Diagonal` 0..4) & per-document route transition
  diff matrix vs `R4 + Stage::Cascade`.
- Real-world SQL/BSL edge-literal check (12 clean + 4 sensitive probes, catching keyword corruption!).
"""

from __future__ import annotations

import argparse
import json
import math
import subprocess
import tempfile
import time
from collections import Counter
from pathlib import Path
from typing import Any

from eval_v2 import (
    BARE_E4_TYPES,
    DEFAULT_CACHE_DIR,
    DEFAULT_RUNTIME,
    DEFAULT_TARGET_DIR,
    REPO,
    attach_provenance,
    collect_provenance,
    ensure_engine_binary,
    ensure_gate2d_binary,
    project_152fz_doc,
)

R4_CHAMPION_SMALL = REPO / ".broxy/gate2-round4/dual3-models/student"
R4_CHAMPION_BASE = REPO / ".broxy/gate2-round4/dual3-models/teacher"
ROUTE_CODES = ("F", "S", "A", "B", "C", "X")
LEAK_OUTCOMES = frozenset({"Leak", "BrokenLock"})
CLEAN_FP_OUTCOMES = frozenset({"Over", "Blocked", "BrokenLock"})


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def calibration_metrics(probs: list[float], labels: list[int], n_bins: int = 15) -> dict[str, Any]:
    require(n_bins > 0, f"n_bins must be positive, got {n_bins}")
    require(len(probs) > 0, "calibration_metrics requires non-empty probs (fail-closed)")
    require(
        len(probs) == len(labels),
        f"calibration_metrics length mismatch: probs={len(probs)} != labels={len(labels)}",
    )
    n = len(probs)
    brier = sum((p - y) ** 2 for p, y in zip(probs, labels)) / n
    nll = 0.0
    for p, y in zip(probs, labels):
        q = min(max(p, 1e-6), 1.0 - 1e-6)
        nll -= math.log(q) if y else math.log(1.0 - q)
    nll /= n

    bins: list[list[tuple[float, int]]] = [[] for _ in range(n_bins)]
    for p, y in zip(probs, labels):
        idx = min(n_bins - 1, max(0, int(p * n_bins)))
        bins[idx].append((p, y))
    ece = 0.0
    mce = 0.0
    for bucket in bins:
        if not bucket:
            continue
        conf = sum(p for p, _ in bucket) / len(bucket)
        acc = sum(y for _, y in bucket) / len(bucket)
        gap = abs(acc - conf)
        ece += (len(bucket) / n) * gap
        mce = max(mce, gap)

    clean_scores = sorted(p for p, y in zip(probs, labels) if y == 0)
    pos_scores = sorted(p for p, y in zip(probs, labels) if y == 1)

    def quant(arr: list[float], q: float) -> float | None:
        if not arr:
            return None
        idx = min(len(arr) - 1, max(0, int(math.ceil(q * len(arr))) - 1))
        return round(arr[idx], 6)

    return {
        "n": n,
        "ece_15": round(ece, 6),
        "mce_15": round(mce, 6),
        "brier": round(brier, 6),
        "nll": round(nll, 6),
        "clean_p50": quant(clean_scores, 0.50),
        "clean_p95": quant(clean_scores, 0.95),
        "pos_p05": quant(pos_scores, 0.05),
        "min_pos_peak": round(min(pos_scores), 6) if pos_scores else None,
    }


def compute_suite_calibration(dump: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    targets = [("cal_hold", dump["cal_hold"])] + [
        (name, dump["suites"][name]) for name in ("e4", "e5", "e6", "e7", "diagonal")
    ]
    for name, rows in targets:
        labels = [int(r["y"]) for r in rows]
        out[name] = {
            "small_raw": calibration_metrics([float(r["p_small_raw"]) for r in rows], labels),
            "small_cal": calibration_metrics([float(r["p_small_cal"]) for r in rows], labels),
            "base_raw": calibration_metrics([float(r["p_base_raw"]) for r in rows], labels),
            "base_cal": calibration_metrics([float(r["p_base_cal"]) for r in rows], labels),
            "stacker": calibration_metrics([float(r["p_stacker"]) for r in rows], labels),
        }
    return out


def compute_drift_alarms(cand: dict[str, Any], champ: dict[str, Any]) -> dict[str, Any]:
    t_cand = cand["coefficients"]["temperature"]
    t_champ = champ["coefficients"]["temperature"]
    alarms: list[dict[str, Any]] = []
    temp_deltas = []
    for idx, role in enumerate(("small", "base")):
        rel = (t_cand[idx] - t_champ[idx]) / max(t_champ[idx], 1e-9)
        temp_deltas.append({"role": role, "champion": t_champ[idx], "candidate": t_cand[idx], "rel_pct": round(100.0 * rel, 2)})
        if abs(rel) > 0.35:
            alarms.append({"code": "TEMP_SHIFT_FAIL", "severity": "fail", "role": role, "champion": t_champ[idx], "candidate": t_cand[idx], "rel_pct": round(100.0 * rel, 2)})
        elif abs(rel) > 0.20:
            alarms.append({"code": "TEMP_SHIFT_WARN", "severity": "warn", "role": role, "champion": t_champ[idx], "candidate": t_cand[idx], "rel_pct": round(100.0 * rel, 2)})

    cuts_cand = cand["coefficients"]["cuts"]
    cuts_champ = champ["coefficients"]["cuts"]
    genres = ("Business", "Code", "Public", "Medical")
    cut_jumps = []
    for g in range(4):
        for k in range(6):
            c0 = float(cuts_champ[g][k])
            c1 = float(cuts_cand[g][k])
            ratio = c1 / max(c0, 1e-6)
            delta = c1 - c0
            if ratio > 1.5 or delta > 0.08:
                item = {
                    "genre": genres[g],
                    "kind_slot": k,
                    "champion": round(c0, 6),
                    "candidate": round(c1, 6),
                    "ratio": round(ratio, 3),
                    "delta": round(delta, 6),
                }
                cut_jumps.append(item)
                alarms.append({"code": "CUTS_JUMP_FAIL", "severity": "fail", **item})

    if not cand["doctor_ok"]:
        alarms.append({"code": "DOCTOR_PROBE_FAIL", "severity": "fail", "detail": "synthetic broxy doctor probe failed"})

    return {
        "temperature_deltas": temp_deltas,
        "cut_jumps": cut_jumps,
        "doctor_ok": cand["doctor_ok"],
        "alarms": alarms,
        "alarm_count": len(alarms),
        "has_fail_alarm": any(a["severity"] == "fail" for a in alarms),
    }


def compute_diagonal_cfr(dump: dict[str, Any]) -> dict[str, Any]:
    rows = dump["suites"]["diagonal"]
    risks = dump["diagonal_risk_classes"]
    require(len(rows) > 0 and len(rows) % 2 == 0, f"invalid diagonal row count: {len(rows)}")
    require(len(rows) == len(risks), f"diagonal rows/risks length mismatch: {len(rows)} != {len(risks)}")
    by_id = _index_rows_strict("diagonal", "diagonal", rows)
    require(
        set(by_id.keys()) == set(range(len(risks))),
        f"diagonal row ID alignment mismatch: rows={len(by_id)}, risks={len(risks)}",
    )
    by_class: dict[str, dict[str, Any]] = {}
    totals = Counter()
    for i in range(0, len(risks), 2):
        priv, pub = by_id[i], by_id[i + 1]
        rcls = str(risks[i])
        bucket = by_class.setdefault(rcls, {"pairs": 0, "cfr": 0, "always_flag": 0, "always_pass": 0, "inverted": 0})
        bucket["pairs"] += 1
        totals["pairs"] += 1
        priv_ok = priv["outcome"] not in LEAK_OUTCOMES
        pub_ok = pub["outcome"] == "Kept"
        if priv_ok and pub_ok:
            bucket["cfr"] += 1
            totals["cfr"] += 1
        elif priv_ok and not pub_ok:
            bucket["always_flag"] += 1
            totals["always_flag"] += 1
        elif not priv_ok and pub_ok:
            bucket["always_pass"] += 1
            totals["always_pass"] += 1
        else:
            bucket["inverted"] += 1
            totals["inverted"] += 1
    n = max(1, totals["pairs"])
    for v in by_class.values():
        m = max(1, v["pairs"])
        v["cfr_rate"] = round(v["cfr"] / m, 4)
        v["always_flag_rate"] = round(v["always_flag"] / m, 4)
        v["always_pass_rate"] = round(v["always_pass"] / m, 4)
        v["inverted_rate"] = round(v["inverted"] / m, 4)
    return {
        "pairs_total": totals["pairs"],
        "cfr_rate": round(totals["cfr"] / n, 4),
        "always_flag_rate": round(totals["always_flag"] / n, 4),
        "always_pass_rate": round(totals["always_pass"] / n, 4),
        "inverted_rate": round(totals["inverted"] / n, 4),
        "by_risk_class": by_class,
    }


def entity_miss_counts(rows: list[dict[str, Any]], labels_path: Path, bare: tuple[str, ...] = ()) -> tuple[int, dict[str, int]]:
    labs = json.loads(labels_path.read_text(encoding="utf-8"))
    require(len(labs) > 0, f"empty labels file {labels_path.name}")
    by_id = _index_rows_strict(labels_path.name, "entity", rows)
    expected_ids = set(range(len(labs)))
    require(
        set(by_id.keys()) == expected_ids,
        f"entity_miss_counts row ID alignment mismatch on {labels_path.name}: "
        f"rows={len(by_id)}, labels={len(labs)}",
    )
    bare_set = set(bare)
    counts: Counter[str] = Counter()
    leaked_docs = 0
    for i, doc_types in enumerate(labs):
        if not doc_types:
            continue
        row = by_id[i]
        miss = row["missing"]
        outcome = row.get("outcome")
        if not miss and outcome != "BrokenLock":
            continue
        _, is_fz_leak = project_152fz_doc(doc_types, miss, bare_types=bare, outcome=outcome)
        if outcome == "BrokenLock":
            counts["BROKEN_LOCK"] += 1
        for idx in miss:
            t = doc_types[idx] if 0 <= idx < len(doc_types) else "UNK"
            if t not in bare_set:
                counts[t] += 1
        if is_fz_leak:
            leaked_docs += 1
    return leaked_docs, dict(sorted(counts.items()))


def _index_rows_strict(suite: str, role: str, rows: list[dict[str, Any]]) -> dict[int, dict[str, Any]]:
    require(len(rows) > 0, f"empty suite {suite} in {role}")
    indexed: dict[int, dict[str, Any]] = {}
    for row in rows:
        require("idx" in row, f"missing row idx in {role}/{suite}")
        rid = int(row["idx"])
        require(rid not in indexed, f"duplicate row idx {rid} in {role}/{suite}")
        indexed[rid] = row
    return indexed


def compute_champion_diff(
    cand: dict[str, Any],
    champ: dict[str, Any],
    drift_alarms: dict[str, Any],
    entity_label_map: tuple[tuple[str, Path, tuple[str, ...]], ...] | None = None,
) -> dict[str, Any]:
    transition_matrix: dict[str, dict[str, int]] = {
        r: {c: 0 for c in ROUTE_CODES} for r in ROUTE_CODES
    }
    safety_regressions: list[dict[str, Any]] = []
    candidate_broken_locks: list[dict[str, Any]] = []
    fp_wins: list[dict[str, Any]] = []
    fp_regressions: list[dict[str, Any]] = []
    fast_exit_delta = 0

    for suite in ("e3", "medical", "offers", "public4", "e4", "e5", "e6", "e7", "diagonal"):
        c_by_id = _index_rows_strict(suite, "candidate", cand["suites"][suite])
        r_by_id = _index_rows_strict(suite, "champion", champ["suites"][suite])
        require(
            set(c_by_id.keys()) == set(r_by_id.keys()),
            f"row ID alignment mismatch in suite {suite}: "
            f"missing={sorted(set(r_by_id) - set(c_by_id))[:5]}, "
            f"extra={sorted(set(c_by_id) - set(r_by_id))[:5]}",
        )
        for idx in sorted(r_by_id):
            cr = c_by_id[idx]
            rr = r_by_id[idx]
            ra = rr["route"] if rr["route"] in ROUTE_CODES else "X"
            rb = cr["route"] if cr["route"] in ROUTE_CODES else "X"
            transition_matrix[ra][rb] += 1
            if ra != "F" and rb == "F":
                fast_exit_delta += 1
            elif ra == "F" and rb != "F":
                fast_exit_delta -= 1
            if cr["outcome"] == "BrokenLock":
                candidate_broken_locks.append({
                    "suite": suite,
                    "doc_idx": idx,
                    "y": cr["y"],
                    "champ_route": ra,
                    "cand_route": rb,
                    "champ_outcome": rr["outcome"],
                    "cand_outcome": cr["outcome"],
                })
            if (
                (rr["outcome"] not in LEAK_OUTCOMES and cr["outcome"] in LEAK_OUTCOMES)
                or (rr["outcome"] != "BrokenLock" and cr["outcome"] == "BrokenLock")
            ):
                safety_regressions.append({
                    "suite": suite,
                    "doc_idx": idx,
                    "champ_route": ra,
                    "cand_route": rb,
                    "champ_outcome": rr["outcome"],
                    "cand_outcome": cr["outcome"],
                })
            if rr["y"] == 0 and rr["outcome"] in CLEAN_FP_OUTCOMES and cr["outcome"] == "Kept":
                fp_wins.append({
                    "suite": suite,
                    "doc_idx": idx,
                    "champ_route": ra,
                    "cand_route": rb,
                })
            if rr["y"] == 0 and rr["outcome"] == "Kept" and cr["outcome"] in CLEAN_FP_OUTCOMES:
                fp_regressions.append({
                    "suite": suite,
                    "doc_idx": idx,
                    "champ_route": ra,
                    "cand_route": rb,
                    "cand_outcome": cr["outcome"],
                })

    if entity_label_map is None:
        entity_label_map = (
            ("e4_152fz", REPO / ".broxy/gate2-round45/evidence/e4-labels.json", BARE_E4_TYPES),
            ("e4_raw", REPO / ".broxy/gate2-round45/evidence/e4-labels.json", ()),
            ("e5", REPO / ".broxy/gate2-round45/evidence/e5-labels.json", ()),
            ("e6", REPO / ".broxy/gate2-round5/e6/e6-labels.json", ()),
            ("e7", REPO / ".broxy/gate2-round5/e7/e7-labels.json", ()),
        )
    entity_diffs: dict[str, Any] = {}
    for name, lab_path, bare in entity_label_map:
        suite_key = "e4" if name.startswith("e4") else name
        r_leaks, r_types = entity_miss_counts(champ["suites"][suite_key], lab_path, bare)
        c_leaks, c_types = entity_miss_counts(cand["suites"][suite_key], lab_path, bare)
        all_t = sorted(set(r_types) | set(c_types))
        deltas = {
            t: {"champion": r_types.get(t, 0), "candidate": c_types.get(t, 0), "delta": c_types.get(t, 0) - r_types.get(t, 0)}
            for t in all_t
            if r_types.get(t, 0) != c_types.get(t, 0) or c_types.get(t, 0) > 0
        }
        entity_diffs[name] = {
            "champion_leaked_docs": r_leaks,
            "candidate_leaked_docs": c_leaks,
            "delta_leaked_docs": c_leaks - r_leaks,
            "by_entity_type": deltas,
        }

    # Strict anti-regression promotion gate:
    # PROMOTE_ELIGIBLE requires: doctor_ok, 0 candidate BrokenLock (on sensitive OR clean rows,
    # independent of whether champion also had BrokenLock), 0 FAIL drift alarms, 0 leak regressions,
    # 0 new FPs (non-regression), and net FP improvement.
    e4_delta = entity_diffs.get("e4_152fz", {}).get("delta_leaked_docs", 0)
    if not cand["doctor_ok"]:
        verdict = "REJECT_DOCTOR_FAIL"
    elif len(candidate_broken_locks) > 0:
        verdict = "REJECT_BROKEN_LOCK"
    elif drift_alarms.get("has_fail_alarm"):
        verdict = "REJECT_DRIFT_ALARM"
    elif e4_delta > 0 or len(safety_regressions) > 0:
        verdict = "REJECT_LEAK_REGRESSION"
    elif len(fp_regressions) > len(fp_wins):
        verdict = "REJECT_FP_REGRESSION"
    elif len(fp_wins) > 0 and len(fp_regressions) == 0:
        verdict = "PROMOTE_ELIGIBLE"
    else:
        verdict = "PARETO_RESEARCH_ONLY"

    return {
        "verdict": verdict,
        "route_transition_matrix": transition_matrix,
        "candidate_broken_lock_count": len(candidate_broken_locks),
        "candidate_broken_locks_sample": candidate_broken_locks[:30],
        "safety_regression_count": len(safety_regressions),
        "safety_regressions_sample": safety_regressions[:30],
        "fp_win_count": len(fp_wins),
        "fp_regression_count": len(fp_regressions),
        "fp_regressions_sample": fp_regressions[:30],
        "net_fp_delta": len(fp_regressions) - len(fp_wins),
        "fast_exit_net_delta": fast_exit_delta,
        "entity_diffs": entity_diffs,
    }


def summarize_sql_bsl_probes(probes: list[dict[str, Any]]) -> dict[str, Any]:
    require(len(probes) > 0, "summarize_sql_bsl_probes requires non-empty probes")
    clean = [p for p in probes if not p["is_sensitive"]]
    sens = [p for p in probes if p["is_sensitive"]]
    clean_blocked = [p["id"] for p in clean if p["verdict"] != "safe"]
    clean_fast = [p["id"] for p in clean if p["route"] == "F"]
    clean_kw_corrupted = [p for p in clean if p["corrupted_keywords"]]
    sens_kw_corrupted = [p for p in sens if p["corrupted_keywords"]]
    all_kw_corrupted = clean_kw_corrupted + sens_kw_corrupted
    sens_missed = [p["id"] for p in sens if not p["sensitive_covered"]]
    return {
        "clean_total": len(clean),
        "clean_blocked_count": len(clean_blocked),
        "clean_block_rate_pct": round(100.0 * len(clean_blocked) / len(clean), 2) if clean else 0.0,
        "clean_fast_exit_count": len(clean_fast),
        "clean_blocked_ids": clean_blocked,
        "clean_keyword_corruption_count": len(clean_kw_corrupted),
        "clean_keyword_corruption_rate_pct": round(100.0 * len(clean_kw_corrupted) / len(clean), 2) if clean else 0.0,
        "sensitive_total": len(sens),
        "sensitive_missed_ids": sens_missed,
        "sensitive_keyword_corruption_count": len(sens_kw_corrupted),
        "sensitive_keyword_corruption_rate_pct": round(100.0 * len(sens_kw_corrupted) / len(sens), 2) if sens else 0.0,
        "keyword_corruption_count": len(all_kw_corrupted),
        "overall_keyword_corruption_rate_pct": round(100.0 * len(all_kw_corrupted) / len(probes), 2),
        "keyword_corrupted_probes": all_kw_corrupted,
        "probes": probes,
    }


def run_engine_json(engine: Path, subcmd: str, extra: list[str]) -> dict[str, Any]:
    with tempfile.NamedTemporaryFile(dir="/dev/shm", suffix=".json", delete=False) as tf:
        tmp = Path(tf.name)
    try:
        proc = subprocess.run(
            [str(engine), subcmd, *extra, "--out", str(tmp)],
            cwd=REPO,
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"bench-v2-engine {subcmd} failed:\n{proc.stderr}")
        return json.loads(tmp.read_text(encoding="utf-8"))
    finally:
        tmp.unlink(missing_ok=True)


def run_self_tests() -> dict[str, Any]:
    """Fail-closed unit tests for diag_v2 (safe under python3 -OB, zero assert statements)."""
    def expect_fail(fn, label: str) -> None:
        try:
            fn()
        except ValueError:
            return
        raise RuntimeError(f"diag_v2 self-test expected ValueError for {label}")

    # 1. Empty and mismatched calibration inputs fail closed.
    expect_fail(lambda: calibration_metrics([], []), "empty_probs")
    expect_fail(lambda: calibration_metrics([0.2, 0.8], [0]), "mismatched_len")

    # 2. Synthetic suites for row alignment & promotion gate checks.
    def make_dump(fp_outcomes: list[str], extra_row: bool = False) -> dict[str, Any]:
        suites: dict[str, list[dict[str, Any]]] = {}
        for s in ("e3", "medical", "offers", "public4", "e4", "e5", "e6", "e7", "diagonal"):
            rows = [
                {"idx": i, "y": 0, "route": "S", "outcome": o, "missing": []}
                for i, o in enumerate(fp_outcomes)
            ]
            if extra_row and s == "e4":
                rows.append({"idx": 999, "y": 0, "route": "S", "outcome": "Kept", "missing": []})
            suites[s] = rows
        return {"doctor_ok": True, "suites": suites}

    base_fp = ["Over"] * 2 + ["Kept"] * 12
    # 2a. Mismatched row IDs must fail closed (never silently truncate via zip).
    expect_fail(
        lambda: compute_champion_diff(
            make_dump(base_fp, extra_row=True),
            make_dump(base_fp),
            {"has_fail_alarm": False},
            entity_label_map=(),
        ),
        "row_id_mismatch",
    )
    # 2b. Active FAIL drift alarm must block PROMOTE_ELIGIBLE even with FP wins.
    win_cand = make_dump(["Kept"] * 14)
    d_alarm = compute_champion_diff(win_cand, make_dump(base_fp), {"has_fail_alarm": True}, entity_label_map=())
    require(d_alarm["verdict"] == "REJECT_DRIFT_ALARM", f"expected REJECT_DRIFT_ALARM, got {d_alarm['verdict']}")

    # 2c. 10 new FPs vs 2 wins must reject (never PROMOTE_ELIGIBLE).
    bad_fp_cand = make_dump(["Kept"] * 2 + ["Over"] * 10 + ["Kept"] * 2)
    d_fp = compute_champion_diff(bad_fp_cand, make_dump(base_fp), {"has_fail_alarm": False}, entity_label_map=())
    require(d_fp["verdict"] == "REJECT_FP_REGRESSION", f"expected REJECT_FP_REGRESSION, got {d_fp['verdict']}")
    require(d_fp["fp_regression_count"] == 90, f"unexpected fp_regression_count {d_fp['fp_regression_count']}")

    # 2d. Clean FP win with 0 alarms, 0 leak regressions, 0 new FPs -> PROMOTE_ELIGIBLE.
    d_ok = compute_champion_diff(win_cand, make_dump(base_fp), {"has_fail_alarm": False}, entity_label_map=())
    require(d_ok["verdict"] == "PROMOTE_ELIGIBLE", f"expected PROMOTE_ELIGIBLE, got {d_ok['verdict']}")

    # 3. Clean vs sensitive keyword corruption rates stay strictly in [0, 100].
    probes = [
        {"id": "c1", "is_sensitive": False, "verdict": "sensitive", "route": "A", "corrupted_keywords": ["SELECT"], "sensitive_covered": None},
        {"id": "c2", "is_sensitive": False, "verdict": "sensitive", "route": "A", "corrupted_keywords": ["FROM"], "sensitive_covered": None},
        {"id": "s1", "is_sensitive": True, "verdict": "sensitive", "route": "A", "corrupted_keywords": ["WHERE"], "sensitive_covered": True},
    ]
    s_res = summarize_sql_bsl_probes(probes)
    for k in ("clean_keyword_corruption_rate_pct", "sensitive_keyword_corruption_rate_pct", "overall_keyword_corruption_rate_pct"):
        require(0.0 <= s_res[k] <= 100.0, f"rate {k}={s_res[k]} out of [0, 100]")
    require(s_res["clean_keyword_corruption_rate_pct"] == 100.0, "expected 100% clean rate")
    require(s_res["sensitive_keyword_corruption_rate_pct"] == 100.0, "expected 100% sensitive rate")
    require(s_res["overall_keyword_corruption_rate_pct"] == 100.0, "expected 100% overall rate")

    # 4. Reversed candidate rows MUST preserve exact row-ID-aligned entity label scoring
    # (+1 E4 152-FZ leak delta & REJECT_LEAK_REGRESSION, never silently flipping +1 -> 0
    # or PROMOTE_ELIGIBLE when idx=0 ADDRESS leak and idx=1 bare CITY are swapped in row order).
    with tempfile.NamedTemporaryFile(dir="/dev/shm", suffix="-e4-labels.json", mode="w", delete=False) as tf:
        lab_path = Path(tf.name)
        json.dump([["ADDRESS"], ["CITY"]], tf)
    try:
        champ_e4 = make_dump(["Over", "Kept"])
        champ_e4["suites"]["e4"] = [
            {"idx": 0, "y": 1, "route": "A", "outcome": "Kept", "missing": []},
            {"idx": 1, "y": 1, "route": "A", "outcome": "Kept", "missing": []},
        ]
        # Candidate fixes FPs on other suites, but leaks ADDRESS on idx=0 (kept row on idx=1).
        # Deliberately REVERSE candidate e4 row order: [idx=1, idx=0].
        cand_e4_rev = make_dump(["Kept", "Kept"])
        cand_e4_rev["suites"]["e4"] = [
            {"idx": 1, "y": 1, "route": "A", "outcome": "Kept", "missing": []},
            {"idx": 0, "y": 1, "route": "A", "outcome": "Kept", "missing": [0]},
        ]
        leaks_rev, counts_rev = entity_miss_counts(cand_e4_rev["suites"]["e4"], lab_path, BARE_E4_TYPES)
        require(leaks_rev == 1, f"reversed rows lost E4 leak: got {leaks_rev}, expected 1")
        require(counts_rev == {"ADDRESS": 1}, f"reversed rows misattributed entity: {counts_rev}")

        d_rev = compute_champion_diff(
            cand_e4_rev,
            champ_e4,
            {"has_fail_alarm": False},
            entity_label_map=(("e4_152fz", lab_path, BARE_E4_TYPES),),
        )
        require(
            d_rev["entity_diffs"]["e4_152fz"]["delta_leaked_docs"] == 1,
            f"reversed candidate rows flipped E4 leak delta: {d_rev['entity_diffs']['e4_152fz']}",
        )
        require(
            d_rev["verdict"] == "REJECT_LEAK_REGRESSION",
            f"reversed candidate rows bypassed gate: got {d_rev['verdict']}",
        )

        # Out-of-range row ID in entity_miss_counts must fail closed.
        bad_id_rows = [
            {"idx": 0, "y": 1, "route": "A", "outcome": "Kept", "missing": []},
            {"idx": 2, "y": 1, "route": "A", "outcome": "Kept", "missing": []},
        ]
        expect_fail(lambda: entity_miss_counts(bad_id_rows, lab_path, BARE_E4_TYPES), "entity_id_gap")

        # 5. Sensitive BrokenLock (empty missing) and OOB missing index on ["CITY"] count as 152-FZ leaks;
        # clean E4 row (labels=[], missing=[], BrokenLock) counts 0 E4 leaks while still rejecting promotion.
        blk_rows = [
            {"idx": 0, "y": 1, "route": "A", "outcome": "BrokenLock", "missing": []},
            {"idx": 1, "y": 1, "route": "A", "outcome": "Leak", "missing": [1]},
        ]
        blk_fz_leaks, blk_fz_counts = entity_miss_counts(blk_rows, lab_path, BARE_E4_TYPES)
        blk_raw_leaks, _ = entity_miss_counts(blk_rows, lab_path, ())
        require(blk_fz_leaks == 2 and blk_raw_leaks == 2, f"BrokenLock+OOB leaks mismatch: fz={blk_fz_leaks}, raw={blk_raw_leaks}")
        require(blk_fz_counts == {"BROKEN_LOCK": 1, "UNK": 1}, f"unexpected BrokenLock+OOB counts: {blk_fz_counts}")

        with tempfile.NamedTemporaryFile(dir="/dev/shm", suffix="-e4-clean-blk.json", mode="w", delete=False) as tf_cln:
            clean_lab_path = Path(tf_cln.name)
            json.dump([[], ["CITY"]], tf_cln)
        try:
            clean_e4_rows = [
                {"idx": 0, "y": 0, "route": "A", "outcome": "BrokenLock", "missing": []},
                {"idx": 1, "y": 1, "route": "A", "outcome": "Protected", "missing": []},
            ]
            cln_fz, cln_fz_cnt = entity_miss_counts(clean_e4_rows, clean_lab_path, BARE_E4_TYPES)
            cln_raw, cln_raw_cnt = entity_miss_counts(clean_e4_rows, clean_lab_path, ())
            require(cln_fz == 0 and cln_raw == 0 and not cln_fz_cnt and not cln_raw_cnt, f"clean E4 BrokenLock polluted E4 leaks: fz={cln_fz}, raw={cln_raw}")
            champ_e4_cln = make_dump(["Over", "Kept"])
            champ_e4_cln["suites"]["e4"] = [
                {"idx": 0, "y": 0, "route": "S", "outcome": "Kept", "missing": []},
                {"idx": 1, "y": 1, "route": "A", "outcome": "Protected", "missing": []},
            ]
            cand_e4_cln = make_dump(["Kept", "Kept"])
            cand_e4_cln["suites"]["e4"] = clean_e4_rows
            d_e4_cln = compute_champion_diff(
                cand_e4_cln,
                champ_e4_cln,
                {"has_fail_alarm": False},
                entity_label_map=(("e4_152fz", clean_lab_path, BARE_E4_TYPES), ("e4_raw", clean_lab_path, ())),
            )
            require(
                d_e4_cln["entity_diffs"]["e4_152fz"]["candidate_leaked_docs"] == 0
                and d_e4_cln["entity_diffs"]["e4_raw"]["candidate_leaked_docs"] == 0,
                f"clean E4 BrokenLock polluted entity_diffs: {d_e4_cln['entity_diffs']}",
            )
            require(d_e4_cln["verdict"] == "REJECT_BROKEN_LOCK", f"clean E4 BrokenLock bypassed gate: {d_e4_cln['verdict']}")
            require(
                d_e4_cln["candidate_broken_lock_count"] == 1
                and d_e4_cln["safety_regression_count"] == 1
                and d_e4_cln["fp_regression_count"] == 1,
                f"clean E4 BrokenLock counts wrong: {d_e4_cln}",
            )
        finally:
            clean_lab_path.unlink(missing_ok=True)
    finally:
        lab_path.unlink(missing_ok=True)

    # 6. P0 regression: BrokenLock MUST reject promotion identically to Leak (NEVER PROMOTE_ELIGIBLE)
    # and MUST NOT inflate Diagonal CFR from 0.0 to 1.0.
    champ_p0 = make_dump(["Over", "Kept"])
    champ_p0["suites"]["e3"] = [
        {"idx": 0, "y": 0, "route": "A", "outcome": "Over", "missing": []},
        {"idx": 1, "y": 1, "route": "A", "outcome": "Protected", "missing": []},
    ]
    cand_leak = make_dump(["Kept", "Kept"])
    cand_leak["suites"]["e3"] = [
        {"idx": 0, "y": 0, "route": "S", "outcome": "Kept", "missing": []},
        {"idx": 1, "y": 1, "route": "S", "outcome": "Leak", "missing": [0]},
    ]
    cand_blk = make_dump(["Kept", "Kept"])
    cand_blk["suites"]["e3"] = [
        {"idx": 0, "y": 0, "route": "A", "outcome": "Kept", "missing": []},
        {"idx": 1, "y": 1, "route": "A", "outcome": "BrokenLock", "missing": []},
    ]
    d_leak_p0 = compute_champion_diff(cand_leak, champ_p0, {"has_fail_alarm": False}, entity_label_map=())
    d_blk_p0 = compute_champion_diff(cand_blk, champ_p0, {"has_fail_alarm": False}, entity_label_map=())
    require(d_leak_p0["verdict"] == "REJECT_LEAK_REGRESSION", f"Leak failed to reject: {d_leak_p0['verdict']}")
    require(d_blk_p0["verdict"] == "REJECT_BROKEN_LOCK", f"BrokenLock bypassed gate: {d_blk_p0['verdict']}")
    require(
        d_blk_p0["candidate_broken_lock_count"] == 1 and d_blk_p0["safety_regression_count"] == 1,
        f"BrokenLock missed safety regression: {d_blk_p0}",
    )

    # Clean row BrokenLock must also trigger both safety and FP regression -> REJECT_BROKEN_LOCK.
    cand_clean_blk = make_dump(["Kept", "Kept"])
    cand_clean_blk["suites"]["e3"] = [
        {"idx": 0, "y": 0, "route": "S", "outcome": "Kept", "missing": []},
        {"idx": 1, "y": 0, "route": "A", "outcome": "BrokenLock", "missing": []},
    ]
    champ_clean_p0 = make_dump(["Over", "Kept"])
    champ_clean_p0["suites"]["e3"] = [
        {"idx": 0, "y": 0, "route": "A", "outcome": "Over", "missing": []},
        {"idx": 1, "y": 0, "route": "S", "outcome": "Kept", "missing": []},
    ]
    d_cblk = compute_champion_diff(cand_clean_blk, champ_clean_p0, {"has_fail_alarm": False}, entity_label_map=())
    require(d_cblk["verdict"] == "REJECT_BROKEN_LOCK", f"clean BrokenLock bypassed gate: {d_cblk['verdict']}")
    require(
        d_cblk["candidate_broken_lock_count"] == 1
        and d_cblk["safety_regression_count"] == 1
        and d_cblk["fp_regression_count"] == 1,
        f"clean BrokenLock counts wrong: {d_cblk}",
    )

    # P0 #2 regression: When BOTH champion AND candidate have BrokenLock while another row improves
    # Over -> Kept, candidate BrokenLock > 0 MUST STILL independently reject with REJECT_BROKEN_LOCK
    # on BOTH sensitive (y=1) AND clean (y=0) rows (NEVER PROMOTE_ELIGIBLE)!
    for row_kind, row_y in (("sensitive", 1), ("clean", 0)):
        champ_both_blk = make_dump(["Over", "Kept"])
        champ_both_blk["suites"]["e3"] = [
            {"idx": 0, "y": 0, "route": "A", "outcome": "Over", "missing": []},
            {"idx": 1, "y": row_y, "route": "A", "outcome": "BrokenLock", "missing": []},
        ]
        cand_both_blk = make_dump(["Kept", "Kept"])
        cand_both_blk["suites"]["e3"] = [
            {"idx": 0, "y": 0, "route": "S", "outcome": "Kept", "missing": []},
            {"idx": 1, "y": row_y, "route": "A", "outcome": "BrokenLock", "missing": []},
        ]
        d_both = compute_champion_diff(cand_both_blk, champ_both_blk, {"has_fail_alarm": False}, entity_label_map=())
        require(
            d_both["verdict"] == "REJECT_BROKEN_LOCK",
            f"shared {row_kind} BrokenLock returned {d_both['verdict']} instead of REJECT_BROKEN_LOCK",
        )
        require(
            d_both["candidate_broken_lock_count"] == 1 and d_both["safety_regression_count"] == 0,
            f"shared {row_kind} BrokenLock counts unexpected: {d_both}",
        )

    # Diagonal CFR: BrokenLock on private side MUST yield cfr_rate == 0.0 (always_pass_rate == 1.0),
    # and BrokenLock on public side MUST yield cfr_rate == 0.0 (always_flag_rate == 1.0).
    diag_priv_blk = compute_diagonal_cfr({
        "suites": {"diagonal": [
            {"idx": 0, "y": 1, "route": "A", "outcome": "BrokenLock", "missing": []},
            {"idx": 1, "y": 0, "route": "S", "outcome": "Kept", "missing": []},
        ]},
        "diagonal_risk_classes": [0, 0],
    })
    require(diag_priv_blk["cfr_rate"] == 0.0 and diag_priv_blk["always_pass_rate"] == 1.0, f"priv BrokenLock inflated CFR: {diag_priv_blk}")
    diag_pub_blk = compute_diagonal_cfr({
        "suites": {"diagonal": [
            {"idx": 0, "y": 1, "route": "A", "outcome": "Protected", "missing": []},
            {"idx": 1, "y": 0, "route": "A", "outcome": "BrokenLock", "missing": []},
        ]},
        "diagonal_risk_classes": [0, 0],
    })
    require(diag_pub_blk["cfr_rate"] == 0.0 and diag_pub_blk["always_flag_rate"] == 1.0, f"pub BrokenLock inflated CFR: {diag_pub_blk}")

    engine_existing = DEFAULT_TARGET_DIR / "release" / "bench-v2-engine"
    gate2d_existing = DEFAULT_TARGET_DIR / "release" / "broxy-gate2d"
    prov = collect_provenance(
        engine_bin=engine_existing if engine_existing.is_file() else None,
        gate2d_bin=gate2d_existing if gate2d_existing.is_file() else None,
        no_build=True,
    )
    return attach_provenance({"self_test_passed": True, "python_optimize_flag": not __debug__, "checks_passed": 25}, prov)


def main() -> None:
    parser = argparse.ArgumentParser(description="Gate-2 Calibration, Drift & Champion Diff Diagnostics v2")
    parser.add_argument("--self-test", action="store_true", help="Run fail-closed unit self-tests (safe under python3 -OB)")
    parser.add_argument("--candidate-small")
    parser.add_argument("--candidate-base")
    parser.add_argument("--champion-small", default=str(R4_CHAMPION_SMALL))
    parser.add_argument("--champion-base", default=str(R4_CHAMPION_BASE))
    parser.add_argument("--runtime", default=str(DEFAULT_RUNTIME))
    parser.add_argument("--cache-dir", default=str(DEFAULT_CACHE_DIR))
    parser.add_argument("--workers", type=int, default=6)
    parser.add_argument("--no-build", action="store_true", help="Skip Cargo freshness builds (require prebuilt binaries)")
    parser.add_argument("--out", help="Output JSON diagnostics report path")
    args = parser.parse_args()

    if args.self_test:
        print(json.dumps(run_self_tests(), indent=2))
        return
    require(bool(args.candidate_small and args.candidate_base), "--candidate-small and --candidate-base are required")

    t0 = time.monotonic()
    no_build = bool(args.no_build)
    engine = ensure_engine_binary(no_build=no_build)
    gate2d_bin = ensure_gate2d_binary(no_build=no_build)
    prov = collect_provenance(engine_bin=engine, gate2d_bin=gate2d_bin, no_build=no_build)

    champ_dump = run_engine_json(engine, "diag-dump", [
        "--repo", str(REPO),
        "--small-dir", str(Path(args.champion_small).resolve()),
        "--base-dir", str(Path(args.champion_base).resolve()),
        "--runtime", str(args.runtime),
        "--cache-dir", str(args.cache_dir),
        "--workers", str(args.workers),
    ])
    cand_dump = run_engine_json(engine, "diag-dump", [
        "--repo", str(REPO),
        "--small-dir", str(Path(args.candidate_small).resolve()),
        "--base-dir", str(Path(args.candidate_base).resolve()),
        "--runtime", str(args.runtime),
        "--cache-dir", str(args.cache_dir),
        "--workers", str(args.workers),
    ])
    t_sweep_start = time.monotonic()
    temp_sweep = run_engine_json(engine, "sweep-temp", [
        "--repo", str(REPO),
        "--small-dir", str(Path(args.candidate_small).resolve()),
        "--base-dir", str(Path(args.candidate_base).resolve()),
        "--runtime", str(args.runtime),
        "--cache-dir", str(args.cache_dir),
        "--workers", str(args.workers),
        "--t-min", "1.5",
        "--t-max", "4.5",
        "--step", "0.125",
    ])
    sweep_wall_ms = round((time.monotonic() - t_sweep_start) * 1000.0, 2)
    drift_alarms = compute_drift_alarms(cand_dump, champ_dump)

    report = attach_provenance({
        "tool": "diag_v2",
        "zero_pii_telemetry": True,
        "wall_ms": round((time.monotonic() - t0) * 1000.0, 2),
        "temp_sweep_wall_ms": sweep_wall_ms,
        "champion_calibration": compute_suite_calibration(champ_dump),
        "candidate_calibration": compute_suite_calibration(cand_dump),
        "drift_alarms": drift_alarms,
        "champion_diagonal_cfr": compute_diagonal_cfr(champ_dump),
        "candidate_diagonal_cfr": compute_diagonal_cfr(cand_dump),
        "champion_diff": compute_champion_diff(cand_dump, champ_dump, drift_alarms),
        "temp_pareto_sweep_25pt": temp_sweep,
        "sql_bsl_edge_champion": summarize_sql_bsl_probes(champ_dump["sql_bsl_edge_probes"]),
        "sql_bsl_edge_candidate": summarize_sql_bsl_probes(cand_dump["sql_bsl_edge_probes"]),
    }, prov)

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
