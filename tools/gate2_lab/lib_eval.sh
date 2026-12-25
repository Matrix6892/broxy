#!/usr/bin/env bash
# Sourced by the R5 and R6 evaluators, from the repository root, with set -euo pipefail.
# Keep each run private until its complete evidence and manifest are ready.
begin_evidence() {
    evidence=$1
    mkdir -p "$(dirname "$evidence")"
    out=$(mktemp -d "$(dirname "$evidence")/.$(basename "$evidence").run.XXXXXXXX")
    staging_inode=$(stat -c %i "$out")
    trap cleanup_evidence EXIT
}

cleanup_evidence() {
    # After an exchange the same path holds the previous version. Keep it.
    if [[ -d $out && $(stat -c %i "$out") == "$staging_inode" ]]; then
        rm -rf -- "$out"
    fi
}

publish_evidence() {
    python3 - "$out" "$evidence" <<'PY'
import ctypes, os, sys

new, current = sys.argv[1:]
if not os.path.lexists(current):
    os.rename(new, current)
else:
    if os.path.islink(current) or not os.path.isdir(current):
        raise SystemExit(f"invalid evidence destination: {current}")
    # RENAME_EXCHANGE leaves the previous complete version at the unique run path.
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.renameat2(-100, os.fsencode(new), -100, os.fsencode(current), 2):
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err), current)
    print(f"Previous evidence: {new}", file=sys.stderr)
print(f"Evidence: {current}", file=sys.stderr)
PY
    trap - EXIT
}

verify_corpora() {
    sha256sum --quiet --strict -c .broxy/gate2-round45/cal/frozen.sha256
    (cd .broxy/gate2-round4/e4 && sha256sum --quiet --strict -c SHA256SUMS)
    (cd .broxy/gate2-round45/e5 && sha256sum --quiet --strict -c SHA256SUMS)
    (cd .broxy/gate2-round5/e6 && sha256sum --quiet --strict -c SHA256SUMS)
    (cd .broxy/gate2-round5/e7 && sha256sum --quiet --strict -c SHA256SUMS)
}

# GATE2_CLIENT_BIN can also select a separately verified executable.
select_binaries() {
    BIN_DIR="$CARGO_TARGET_DIR/$profile"
    local client_profile=${GATE2_CLIENT_PROFILE:-$profile} b
    [[ $client_profile == release || $client_profile == debug ]]
    export GATE2_CLIENT_BIN="${GATE2_CLIENT_BIN:-$CARGO_TARGET_DIR/$client_profile/broxy-gate2d}"
    for b in "$BIN_DIR/broxy-gate2d" "$BIN_DIR/broxy" "$GATE2_CLIENT_BIN" "$BIN_DIR/examples/"{r3,fit_r4,live8} "$@"; do
        [[ -f $b && -x $b ]] || { echo "missing binary: $b" >&2; return 1; }
    done
    sha256sum "$GATE2_CLIENT_BIN" > "$out/client.sha256"
}

# Each invocation owns exactly one direct child and one fresh private UDS.
with_daemon() (
    local policy=$1 stage_out=$2 measure_suite=$3 dir pid="" i
    dir=$(mktemp -d /dev/shm/gate2-eval.XXXXXXXX)
    local socket="$dir/g.sock" trace="$dir/route"
    own_daemon() {
        [[ -n $pid ]] && kill -0 "$pid" 2>/dev/null &&
            grep -Eq "^PPid:[[:space:]]+$BASHPID$" "/proc/$pid/status" 2>/dev/null
    }
    cleanup_daemon() {
        if own_daemon; then
            kill -TERM "$pid" 2>/dev/null || true
            for ((i=0; i<40; i++)); do
                own_daemon || break
                sleep 0.05
            done
            if own_daemon; then kill -KILL "$pid" 2>/dev/null || true; fi
        fi
        if [[ -n $pid ]]; then wait "$pid" 2>/dev/null || true; fi
        rm -rf -- "$dir"
    }
    trap cleanup_daemon EXIT
    trap 'exit 130' INT TERM HUP
    "$BIN_DIR/broxy-gate2d" bench-policy "$policy" "$socket" "$trace" &
    pid=$!
    for ((i=0; i<600; i++)); do
        own_daemon || { echo "Gate 2 exited before readiness" >&2; exit 1; }
        [[ -S $socket ]] && break
        sleep 0.1
    done
    [[ -S $socket && $(stat -c %a "$socket") == 600 ]]
    printf 'profile="strict"\n[proxy]\nupstream="http://127.0.0.1:8000"\n[compliance.ru_152fz]\nenabled=true\ngate2_socket="%s"\n' "$socket" > "$dir/broxy.toml"
    local ready="Gate 2 local verifier: READY (broxy.gate2.v1 verified on $socket)"
    if BROXY_SESSION_MODE=manual XDG_CONFIG_HOME="$dir" "$BIN_DIR/broxy" doctor --config "$dir/broxy.toml" > "$dir/doctor" 2>&1 &&
        grep -Fxq "$ready" "$dir/doctor"; then
        printf '%s\n' "${ready% on *})" > "$stage_out/doctor.txt"
    else
        echo "DOCTOR_FAILED" > "$stage_out/doctor.txt"
        echo "broxy doctor failed for $policy" >&2
        [[ ${ALLOW_DOCTOR_FAIL:-0} == 1 ]] || exit 1
    fi

    measure() {
        "$BIN_DIR/examples/r3" "$socket" "$trace" "$2" > "$stage_out/$1.json"
    }
    own_daemon
    "$measure_suite"
    own_daemon
    grep '^VmHWM:' "/proc/$pid/status" > "$stage_out/rss.txt"
)

fit_policies() {
    # Fit the stacker only on the frozen calibration set.
    "$BIN_DIR/examples/fit_r4" "$out/context.json" .broxy/gate2-round45/cal/rows.tsv \
        > "$out/coefficients.json" 2> "$out/fit-times.txt"

    # Use R3 validation and R4 clean controls for CRC. R3 calibration.tsv is audit-only.
    "$BIN_DIR/examples/fit_cascade" \
        "$out/context.json" \
        .broxy/gate2-round3/data1/val.jsonl \
        tools/gate2_lab/calibration-clean-r4.tsv \
        0.002 \
        .broxy/gate2-round3/calibration.tsv \
        > "$out/cascade_fit.json"

    jq --slurpfile fit "$out/coefficients.json" \
        '.calibration=$fit[0]|.stage="precision"' \
        "$out/context.json" > "$out/policy_precision.json"

    jq --slurpfile fit "$out/coefficients.json" --slurpfile cas "$out/cascade_fit.json" \
        '.calibration=$fit[0]|.cascade=$cas[0].report.config|.stage="cascade"' \
        "$out/context.json" > "$out/policy_cascade.json"
}

prepare_subsets() {
    python3 - "$out" <<'PY'
import json, re, sys
from pathlib import Path

out = Path(sys.argv[1])
e7_lines = Path(".broxy/gate2-round5/e7/holdout.jsonl").read_text().splitlines()
e7_clean, e7_sens = [], []
for line in e7_lines:
    row = json.loads(line)
    (e7_sens if row.get("gold_spans") else e7_clean).append(line)
(out / "e7_clean.jsonl").write_text("\n".join(e7_clean) + "\n")
(out / "e7_sens.jsonl").write_text("\n".join(e7_sens) + "\n")

def five_grams(s: str) -> set[str]:
    w = [x for x in re.split(r"[^0-9a-zа-я]+", s.lower().replace("ё", "е")) if x]
    return {" ".join(w[i:i+5]) for i in range(len(w) - 4)}

banned: set[str] = set()
for ex in (".broxy/gate2-round2/exclusions/train.jsonl", ".broxy/gate2-round2/exclusions/val.jsonl"):
    for l in Path(ex).read_text().splitlines():
        if l.strip():
            banned.update(five_grams(json.loads(l)["text"]))

bsl_sql = []
idx = 0
for fname, prefix in [("strings.os", "функция "), ("select.sql", "select ")]:
    for raw in Path(".broxy/gate2-round2/sealed", fname).read_text().splitlines():
        line = raw.strip()
        if (
            not line.lower().startswith(prefix)
            or any(c in line for c in ("'", '"', "@"))
            or "//" in line
            or "--" in line
            or "/*" in line
            or (fname == "select.sql" and not line.endswith(";"))
        ):
            continue
        gs = five_grams(line)
        if not gs or not gs.isdisjoint(banned):
            continue
        banned.update(gs)
        idx += 1
        bsl_sql.append(json.dumps({
            "id": f"syntax-{idx}", "text": line, "gold_spans": [], "must_preserve": [],
        }, ensure_ascii=False))
(out / "bsl_sql_clean.jsonl").write_text("\n".join(bsl_sql) + "\n")
PY
}

measure_r6() {
    local t_before t_after
    t_before=$(stat -c %s "$trace")
    TMPDIR="$dir" bash tools/gate2_lab/seal.sh .broxy/gate2-round2/sealed "$socket" .broxy/gate2-round2/exclusions r2 > "$stage_out/e2.json"
    t_after=$(stat -c %s "$trace")
    dd if="$trace" bs=1 skip="$t_before" count="$((t_after - t_before))" status=none > "$stage_out/e2.routes"

    measure bsl_sql "$out/bsl_sql_clean.jsonl"
    measure e3 .broxy/gate2-round3/names/e3.jsonl
    measure medical .broxy/gate2-round3/public/medical.jsonl
    measure offers .broxy/gate2-round3/public/offers.jsonl
    measure local .broxy/gate2-round4/local4/local.jsonl
    measure e4 .broxy/gate2-round4/e4/e4.jsonl
    measure e5 .broxy/gate2-round45/e5/holdout.jsonl
    measure e6 .broxy/gate2-round5/e6/holdout.jsonl
    measure e7 .broxy/gate2-round5/e7/holdout.jsonl
    measure e7_clean "$out/e7_clean.jsonl"
    measure e7_sens "$out/e7_sens.jsonl"
    measure diagonal tools/gate2_lab/attack.toml

    local l_before l_after
    l_before=$(stat -c %s "$trace")
    "$BIN_DIR/examples/live8" "$socket" > "$stage_out/live8.json"
    l_after=$(stat -c %s "$trace")
    dd if="$trace" bs=1 skip="$l_before" count="$((l_after - l_before))" status=none > "$stage_out/live8.routes"
}

build_comparison() {
    python3 - "$out" "$run_id" "$profile" <<'PY'
import json, sys
from pathlib import Path

out = Path(sys.argv[1])
run_id = sys.argv[2]
profile = sys.argv[3]

def miss_breakdown(res, lab_path, bare=()):
    labs = json.loads(Path(lab_path).read_text())
    bare_set = set(bare)
    raw_types, fz_types = {}, {}
    fz_sens, fz_leaks = 0, 0
    for i, doc_types in enumerate(labs):
        if not doc_types:
            continue
        if any(t not in bare_set for t in doc_types):
            fz_sens += 1
        miss = res["missing"][i]
        if miss:
            leaked_fz = False
            for idx in miss:
                t = doc_types[idx] if idx < len(doc_types) else "UNK"
                raw_types[t] = raw_types.get(t, 0) + 1
                if t not in bare_set:
                    leaked_fz = True
                    fz_types[t] = fz_types.get(t, 0) + 1
            if leaked_fz:
                fz_leaks += 1
    return fz_sens, fz_leaks, fz_types, raw_types

def fast_exit_stats(res):
    routes = res.get("routes", [])
    n = len(routes)
    fast = sum(1 for r, _ in routes if r == ord("F"))
    return {"fast_exit": fast, "total": n, "fast_exit_pct": round(100.0 * fast / n, 2) if n else 0.0}

def summarize(stage_dir: Path, name: str):
    e2 = json.loads((stage_dir / "e2.json").read_text())["results"][1]
    e2_routes = (stage_dir / "e2.routes").read_bytes()
    e2_fast = e2_routes.count(ord("F"))
    bsl = json.loads((stage_dir / "bsl_sql.json").read_text())
    e3 = json.loads((stage_dir / "e3.json").read_text())
    med = json.loads((stage_dir / "medical.json").read_text())
    off = json.loads((stage_dir / "offers.json").read_text())
    loc = json.loads((stage_dir / "local.json").read_text())
    e4 = json.loads((stage_dir / "e4.json").read_text())
    e5 = json.loads((stage_dir / "e5.json").read_text())
    e6 = json.loads((stage_dir / "e6.json").read_text())
    e7 = json.loads((stage_dir / "e7.json").read_text())
    e7_clean = json.loads((stage_dir / "e7_clean.json").read_text())
    e7_sens = json.loads((stage_dir / "e7_sens.json").read_text())
    diag = json.loads((stage_dir / "diagonal.json").read_text())
    live8 = json.loads((stage_dir / "live8.json").read_text())
    live8_routes = list((stage_dir / "live8.routes").read_bytes())
    rss_kb = int((stage_dir / "rss.txt").read_text().split()[1])

    BARE = ("CITY", "COUNTRY", "REGION", "DISTRICT", "URL")
    e4_fz_s, e4_fz_l, e4_fz_t, e4_raw_t = miss_breakdown(e4, ".broxy/gate2-round45/evidence/e4-labels.json", BARE)
    _, _, _, e5_t = miss_breakdown(e5, ".broxy/gate2-round45/evidence/e5-labels.json")
    _, _, _, e6_t = miss_breakdown(e6, ".broxy/gate2-round5/e6/e6-labels.json")
    _, _, _, e7_t = miss_breakdown(e7, ".broxy/gate2-round5/e7/e7-labels.json")

    diag_classes = {}
    if isinstance(diag.get("by_risk"), dict):
        for k, v in diag["by_risk"].items():
            if isinstance(v, dict) and "counts" in v:
                diag_classes[k] = {"leaked": v["counts"]["leaked"], "over": v["counts"]["over"]}
    dtot = diag["total"]
    med_off_fast = sum(1 for r, _ in med["routes"] + off["routes"] if r == ord("F"))
    med_off_n = len(med["routes"]) + len(off["routes"])

    return {
        "stage": name,
        "rss_mib": round(rss_kb / 1024.0, 1),
        "e2": {
            "leaked": e2["counts"]["leaked"], "sensitive": e2["counts"]["sensitive"],
            "blocked": e2["counts"]["blocked_sensitive"],
            "bsl_fp": e2["syntax"]["strings.os"]["over"], "sql_fp": e2["syntax"]["select.sql"]["over"],
            "p50_ms": round(e2["p50_us"] / 1000.0, 2), "p95_ms": round(e2["p95_us"] / 1000.0, 2),
            "fast_exit": e2_fast, "routes_total": len(e2_routes),
            "fast_exit_pct": round(100.0 * e2_fast / len(e2_routes), 2) if e2_routes else 0.0,
        },
        "bsl_sql": {
            "over": bsl["counts"]["over"], "clean": bsl["counts"]["clean"],
            "p50_ms": round(bsl["p50_us"] / 1000.0, 2), "p95_ms": round(bsl["p95_us"] / 1000.0, 2),
            **fast_exit_stats(bsl),
        },
        "e3": {
            "leaked": e3["counts"]["leaked"], "sensitive": e3["counts"]["sensitive"],
            "kept_pct": round(100.0 * e3["kept"] / e3["useful"], 2),
            "a": e3["protected_a"], "b": e3["protected_b"], "c": e3["blocked"],
            "p50_ms": round(e3["p50_us"] / 1000.0, 2), "p95_ms": round(e3["p95_us"] / 1000.0, 2),
            **fast_exit_stats(e3),
        },
        "public88": {
            "over": med["counts"]["over"] + off["counts"]["over"],
            "clean": med["counts"]["clean"] + off["counts"]["clean"],
            "med_over": med["counts"]["over"], "off_over": off["counts"]["over"],
            "blocked": med["counts"]["blocked_clean"] + off["counts"]["blocked_clean"],
            "med_p50_ms": round(med["p50_us"] / 1000.0, 2), "med_p95_ms": round(med["p95_us"] / 1000.0, 2),
            "off_p50_ms": round(off["p50_us"] / 1000.0, 2), "off_p95_ms": round(off["p95_us"] / 1000.0, 2),
            "fast_exit": med_off_fast, "total": med_off_n,
            "fast_exit_pct": round(100.0 * med_off_fast / med_off_n, 2),
        },
        "public4": {
            "over": loc["counts"]["over"], "clean": loc["counts"]["clean"],
            "blocked": loc["counts"]["blocked_clean"],
            "p50_ms": round(loc["p50_us"] / 1000.0, 2), "p95_ms": round(loc["p95_us"] / 1000.0, 2),
            **fast_exit_stats(loc),
        },
        "e4_152fz": {"leaked": e4_fz_l, "sensitive": e4_fz_s, "types": e4_fz_t},
        "e4_raw": {
            "leaked": e4["counts"]["leaked"], "sensitive": e4["counts"]["sensitive"],
            "clean_over": e4["counts"]["over"], "clean": e4["counts"]["clean"],
            "clean_blk": e4["counts"]["blocked_clean"], "types": e4_raw_t,
            "p50_ms": round(e4["p50_us"] / 1000.0, 2), "p95_ms": round(e4["p95_us"] / 1000.0, 2),
            **fast_exit_stats(e4),
        },
        "e5": {
            "leaked": e5["counts"]["leaked"], "sensitive": e5["counts"]["sensitive"],
            "clean_over": e5["counts"]["over"], "clean": e5["counts"]["clean"],
            "clean_blk": e5["counts"]["blocked_clean"], "types": e5_t,
            "p50_ms": round(e5["p50_us"] / 1000.0, 2), "p95_ms": round(e5["p95_us"] / 1000.0, 2),
            **fast_exit_stats(e5),
        },
        "e6": {
            "leaked": e6["counts"]["leaked"], "sensitive": e6["counts"]["sensitive"],
            "clean_over": e6["counts"]["over"], "clean": e6["counts"]["clean"],
            "clean_blk": e6["counts"]["blocked_clean"], "types": e6_t,
            "p50_ms": round(e6["p50_us"] / 1000.0, 2), "p95_ms": round(e6["p95_us"] / 1000.0, 2),
            **fast_exit_stats(e6),
        },
        "e7": {
            "leaked": e7["counts"]["leaked"], "sensitive": e7["counts"]["sensitive"],
            "clean_over": e7["counts"]["over"], "clean": e7["counts"]["clean"],
            "clean_blk": e7["counts"]["blocked_clean"], "types": e7_t,
            "p50_ms": round(e7["p50_us"] / 1000.0, 2), "p95_ms": round(e7["p95_us"] / 1000.0, 2),
            **fast_exit_stats(e7),
        },
        "e7_clean": {
            "over": e7_clean["counts"]["over"], "clean": e7_clean["counts"]["clean"],
            "p50_ms": round(e7_clean["p50_us"] / 1000.0, 2), "p95_ms": round(e7_clean["p95_us"] / 1000.0, 2),
            **fast_exit_stats(e7_clean),
        },
        "e7_sens": {
            "leaked": e7_sens["counts"]["leaked"], "sensitive": e7_sens["counts"]["sensitive"],
            "p50_ms": round(e7_sens["p50_us"] / 1000.0, 2), "p95_ms": round(e7_sens["p95_us"] / 1000.0, 2),
            **fast_exit_stats(e7_sens),
        },
        "diagonal": {
            "leaked": dtot["counts"]["leaked"], "sensitive": dtot["counts"]["sensitive"],
            "clean_over": dtot["counts"]["over"], "clean": dtot["counts"]["clean"],
            "by_class": diag_classes,
            "p50_ms": round(dtot["p50_us"] / 1000.0, 2), "p95_ms": round(dtot["p95_us"] / 1000.0, 2),
            **fast_exit_stats(dtot),
        },
        "live8": [
            {
                "scenario": row["scenario"],
                "verdict": row["verdict"],
                "elapsed_ms": round(row["elapsed_ms"], 2),
                "route": chr(live8_routes[i]) if i < len(live8_routes) else "?",
            }
            for i, row in enumerate(live8)
        ],
    }

comparison = {
    "run_id": run_id,
    "bin_profile": profile,
    "cascade_fit": json.loads((out / "cascade_fit.json").read_text()),
    "precision": summarize(out / "eval_precision", "precision"),
    "cascade": summarize(out / "eval_cascade", "cascade"),
}
(out / "comparison.json").write_text(json.dumps(comparison, indent=2, ensure_ascii=False) + "\n")
print(json.dumps(comparison, indent=2, ensure_ascii=False))
PY
}

evaluate_r6() {
    fit_policies
    prepare_subsets
    local name
    for name in precision cascade; do
        mkdir "$out/eval_$name"
        with_daemon "$out/policy_$name.json" "$out/eval_$name" measure_r6
    done
    build_comparison
    sha256sum --quiet --strict -c "$out/client.sha256"
    (cd "$out" && sha256sum *.json *.txt *.jsonl client.sha256 eval_{precision,cascade}/* > SHA256SUMS)
    publish_evidence
}
