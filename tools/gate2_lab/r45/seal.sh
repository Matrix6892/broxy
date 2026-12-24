#!/usr/bin/env bash
# Pin all read-only inputs and the exact engineering runs. No changes to the previous four rounds.
set -euo pipefail
umask 077
lab=tools/gate2_lab
d=.broxy/gate2-round45
e=$d/evidence
b=.broxy/gate2-round4
old=.broxy/gate2-round2
prefix=${1:?engineering run prefix}
[[ $prefix =~ ^[a-z][a-z0-9_-]+$ && ! -e $d/phase1.sha256 ]]
sha256sum --strict --quiet -c "$d/base.sha256" "$d/diagnosis.sha256" "$d/e5/compared.sha256" "$d/cal/frozen.sha256" "$b/SHA256SUMS"
(cd "$d/e5";sha256sum --strict --quiet -c SHA256SUMS)
(cd "$b/e4";sha256sum --strict --quiet -c SHA256SUMS)
sha256sum --quiet --strict -c "$old/evidence/seal.sha256" "$old/evidence/runtime.sha256"
sha256sum "$old/evidence/"{seal,runtime}.sha256 "$d/e5/SHA256SUMS" "$d/e5/holdout.jsonl" "$b/e4/e4.jsonl" "$d/cal/rows.tsv" "$e/e4-labels.json" > "$e/seal.sha256"
bash "$lab/r45/summary.sh" "$prefix-dual3-dynamic" "$prefix-r3fixed" |cmp - "$e/$prefix.json"
sha256sum "$e/seal.sha256" "$e/$prefix.json" "$e/$prefix-"{dual3-dynamic,r3fixed}/measures.sha256 \
    "$e/$prefix-"{dual3-dynamic,r3fixed}-misses.json "$d/base.sha256" "$d/diagnosis.sha256" "$d/cal/frozen.sha256" \
    "$d/e5/compared.sha256" "$d"/rust-{dual3-dynamic,r3fixed}-fit/SHA256SUMS \
    "$lab/r45"/{bench.sh,summary.sh,evaluate.sh,missed.jq} "$lab/bench-r4.sh" \
    crates/broxy-gate2d/{src/{domain/{prose,surface},shell/{audit,defense/arbiter}},examples/r3}.rs \
    crates/broxy-ru-pii/src/{domain/detectors/anchored,shell/session/{secrets,secrets/nearby,detection}}.rs \
    crates/broxy-proxy/src/shell/ru_guard/json_pipeline.rs > "$d/phase1.sha256"
sha256sum --strict --quiet -c "$e/seal.sha256" "$d/phase1.sha256"
