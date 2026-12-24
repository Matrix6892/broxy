#!/usr/bin/env bash
# Apples-to-apples end-to-end UDS 0600 + Armored Lock + broxy doctor READY evaluator for Round 5 finalists.
# Fits calibration strictly on sealed .broxy/gate2-round45/cal/rows.tsv (NEVER on E2..E6/public4/88).
set -euo pipefail
umask 077
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
export RUSTC_WRAPPER= CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=2 OMP_NUM_THREADS=4
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/mnt/vint-build-arena/agent/broxy-r5-work-y4Bu8n/cargo}"

id=${1:?run id (e.g. r4-dyn-newrust)}
input_policy=${2:?input policy json}
stage=${3:-precision}
[[ $id =~ ^[a-z0-9_-]+$ && ($stage == precision || $stage == guarded) ]]

d=.broxy/gate2-round5
out="$d/evidence/$id"
rm -rf "$out" && mkdir -p "$out"

sha256sum --quiet --strict -c .broxy/gate2-round45/cal/frozen.sha256
(cd "$d/e6"; sha256sum --quiet --strict -c SHA256SUMS)
if [[ -f "$d/e7/SHA256SUMS" ]]; then
    (cd "$d/e7"; sha256sum --quiet --strict -c SHA256SUMS)
fi
(cd .broxy/gate2-round45/e5; sha256sum --quiet --strict -c SHA256SUMS)
(cd .broxy/gate2-round4/e4; sha256sum --quiet --strict -c SHA256SUMS)

cargo build --locked --offline -qp broxy-gate2d --bin broxy-gate2d --example r3 --example fit_r4 --example live8
cargo build --locked --offline -qp broxy-cli --bin broxy

# 1. Fit calibration strictly on sealed cal/rows.tsv
jq 'del(.calibration)|.stage="context"' "$input_policy" > "$out/context.json"
"$CARGO_TARGET_DIR/debug/examples/fit_r4" "$out/context.json" .broxy/gate2-round45/cal/rows.tsv > "$out/coefficients.json" 2> "$out/fit-times.txt"
jq --arg stage "$stage" --slurpfile fit "$out/coefficients.json" '.calibration=$fit[0]|.stage=$stage' "$out/context.json" > "$out/policy.json"

# 2. Launch Gate 2 daemon on private 0600 UDS socket & verify broxy doctor READY
dir=$(mktemp -d "/dev/shm/r5eval.XXXXXX")
socket="$dir/g.sock"
trace="$dir/route"
"$CARGO_TARGET_DIR/debug/broxy-gate2d" bench-policy "$out/policy.json" "$socket" "$trace" &
pid=$!
cleanup() {
    kill -TERM "$pid" 2>/dev/null || true
    wait "$pid" || true
    rm -rf "$dir"
}
trap cleanup EXIT

for ((i=0;i<600;i++)); do
    [[ -S $socket ]] && break
    kill -0 "$pid"
    sleep 0.1
done
[[ $(stat -c %a "$socket") == 600 ]]
printf 'profile="strict"\n[compliance.ru_152fz]\nenabled=true\ngate2_socket="%s"\n' "$socket" > "$dir/broxy.toml"
BROXY_SESSION_MODE=manual XDG_CONFIG_HOME="$dir" "$CARGO_TARGET_DIR/debug/broxy" doctor --config "$dir/broxy.toml" |
    grep -F 'Gate 2 local verifier: READY (broxy.gate2.v1 verified on ' | sed -E 's/ on .*/)/' | tee "$out/doctor.txt"

measure() {
    "$CARGO_TARGET_DIR/debug/examples/r3" "$socket" "$trace" "$2" > "$out/$1.json"
}

bash tools/gate2_lab/seal.sh .broxy/gate2-round2/sealed "$socket" .broxy/gate2-round2/exclusions r2 > "$out/e2.json"
measure e3 .broxy/gate2-round3/names/e3.jsonl
measure medical .broxy/gate2-round3/public/medical.jsonl
measure offers .broxy/gate2-round3/public/offers.jsonl
measure local .broxy/gate2-round4/local4/local.jsonl
measure e4 .broxy/gate2-round4/e4/e4.jsonl
measure e5 .broxy/gate2-round45/e5/holdout.jsonl
measure e6 "$d/e6/holdout.jsonl"
if [[ -f "$d/e7/holdout.jsonl" ]]; then
    measure e7 "$d/e7/holdout.jsonl"
fi
measure diagonal tools/gate2_lab/attack.toml
"$CARGO_TARGET_DIR/debug/examples/live8" "$socket" > "$out/live8.json"
grep '^VmHWM:' "/proc/$pid/status" > "$out/rss.txt"

# 3. Aggregate summary JSON (no document text!)
python3 - "$out" "$id" <<'PY'
import json, sys
from pathlib import Path

out = Path(sys.argv[1])
cid = sys.argv[2]
e2 = json.loads((out / "e2.json").read_text())["results"][1]
e3 = json.loads((out / "e3.json").read_text())
med = json.loads((out / "medical.json").read_text())
off = json.loads((out / "offers.json").read_text())
loc = json.loads((out / "local.json").read_text())
e4 = json.loads((out / "e4.json").read_text())
e5 = json.loads((out / "e5.json").read_text())
e6 = json.loads((out / "e6.json").read_text())
diag = json.loads((out / "diagonal.json").read_text())
rss_kb = int((out / "rss.txt").read_text().split()[1])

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

BARE = ("CITY", "COUNTRY", "REGION", "DISTRICT", "URL")
e4_fz_s, e4_fz_l, e4_fz_t, e4_raw_t = miss_breakdown(e4, ".broxy/gate2-round45/evidence/e4-labels.json", BARE)
_, _, _, e5_t = miss_breakdown(e5, ".broxy/gate2-round45/evidence/e5-labels.json")
_, _, _, e6_t = miss_breakdown(e6, ".broxy/gate2-round5/e6/e6-labels.json")

diag_classes = {}
if isinstance(diag.get("by_risk"), dict):
    for k, v in diag["by_risk"].items():
        if isinstance(v, dict) and "counts" in v:
            diag_classes[k] = {"leaked": v["counts"]["leaked"], "over": v["counts"]["over"]}
dtot = diag["total"]

summary = {
    "id": cid,
    "rss_mib": round(rss_kb / 1024.0, 1),
    "e2": {
        "leaked": e2["counts"]["leaked"], "sensitive": e2["counts"]["sensitive"],
        "blocked": e2["counts"]["blocked_sensitive"],
        "bsl_fp": e2["syntax"]["strings.os"]["over"], "sql_fp": e2["syntax"]["select.sql"]["over"],
        "p95_ms": round(e2["p95_us"] / 1000.0, 1),
    },
    "e3": {
        "leaked": e3["counts"]["leaked"], "sensitive": e3["counts"]["sensitive"],
        "kept_pct": round(100.0 * e3["kept"] / e3["useful"], 2),
        "a": e3["protected_a"], "b": e3["protected_b"], "c": e3["blocked"],
        "p95_ms": round(e3["p95_us"] / 1000.0, 1),
    },
    "public88": {
        "over": med["counts"]["over"] + off["counts"]["over"],
        "clean": med["counts"]["clean"] + off["counts"]["clean"],
        "med_over": med["counts"]["over"], "off_over": off["counts"]["over"],
        "blocked": med["counts"]["blocked_clean"] + off["counts"]["blocked_clean"],
    },
    "public4": {
        "over": loc["counts"]["over"], "clean": loc["counts"]["clean"],
        "blocked": loc["counts"]["blocked_clean"],
        "p95_ms": round(loc["p95_us"] / 1000.0, 1),
    },
    "e4_152fz": {"leaked": e4_fz_l, "sensitive": e4_fz_s, "types": e4_fz_t},
    "e4_raw": {
        "leaked": e4["counts"]["leaked"], "sensitive": e4["counts"]["sensitive"],
        "clean_over": e4["counts"]["over"], "clean": e4["counts"]["clean"],
        "clean_blk": e4["counts"]["blocked_clean"], "types": e4_raw_t,
        "p95_ms": round(e4["p95_us"] / 1000.0, 1),
    },
    "e5": {
        "leaked": e5["counts"]["leaked"], "sensitive": e5["counts"]["sensitive"],
        "clean_over": e5["counts"]["over"], "clean": e5["counts"]["clean"],
        "clean_blk": e5["counts"]["blocked_clean"], "types": e5_t,
        "p95_ms": round(e5["p95_us"] / 1000.0, 1),
    },
    "e6": {
        "leaked": e6["counts"]["leaked"], "sensitive": e6["counts"]["sensitive"],
        "clean_over": e6["counts"]["over"], "clean": e6["counts"]["clean"],
        "clean_blk": e6["counts"]["blocked_clean"], "types": e6_t,
        "p95_ms": round(e6["p95_us"] / 1000.0, 1),
    },
    "diagonal": {
        "leaked": dtot["counts"]["leaked"], "sensitive": dtot["counts"]["sensitive"],
        "clean_over": dtot["counts"]["over"], "clean": dtot["counts"]["clean"],
        "by_class": diag_classes, "p95_ms": round(dtot["p95_us"] / 1000.0, 1),
    },
}
e7_path = out / "e7.json"
if e7_path.is_file():
    e7 = json.loads(e7_path.read_text())
    _, _, _, e7_t = miss_breakdown(e7, ".broxy/gate2-round5/e7/e7-labels.json")
    summary["e7"] = {
        "leaked": e7["counts"]["leaked"], "sensitive": e7["counts"]["sensitive"],
        "clean_over": e7["counts"]["over"], "clean": e7["counts"]["clean"],
        "clean_blk": e7["counts"]["blocked_clean"], "types": e7_t,
        "p95_ms": round(e7["p95_us"] / 1000.0, 1),
    }
(out / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n")
print(json.dumps(summary, indent=2, ensure_ascii=False))
PY
(cd "$out" && sha256sum *.json *.txt > SHA256SUMS)
