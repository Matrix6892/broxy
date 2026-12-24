#!/usr/bin/env bash
# Geometry and secret handling changed. Model inputs to the calibration pass did not.
set -euo pipefail
umask 077
lab=tools/gate2_lab
d=.broxy/gate2-round45
b=.broxy/gate2-round4
e=$d/evidence
export R45_PHASE=engineering
for path in "${TMPDIR:?}" "${CARGO_TARGET_DIR:?}"; do [[ $(stat -f -c %T "$path") == tmpfs ]];done
exec 6<"$0";flock -n 6
prefix=${1:?fresh prefix}
[[ $prefix =~ ^[a-z][a-z0-9_-]+$ ]]
cargo build --offline --locked -qp broxy-gate2d --bin broxy-gate2d --example r3
cargo build --offline --locked -qp broxy-cli --bins
for tag in dual3-dynamic r3fixed;do
    id=$prefix-$tag
    fit=$d/rust-$tag-fit
    sha256sum --strict --quiet -c "$fit/SHA256SUMS" "$d/cal/frozen.sha256"
    bash "$lab/bench-r4.sh" "$id" "$fit/policy.json" all |tee "$e/$id.log"
    jq -n --slurpfile cases "$b/e4/e4.jsonl" --slurpfile run "$e/$id/e4.json" -f "$lab/slice-e4.jq" > "$e/$id-by-class.json"
    jq --slurpfile labels "$d/evidence/e4-labels.json" -f "$lab/r45/missed.jq" "$e/$id/e4.json" > "$e/$id-misses.json"
done
bash "$lab/r45/summary.sh" "$prefix-dual3-dynamic" "$prefix-r3fixed" > "$e/$prefix.json"
jq -c '.[]|[.run,.slices.e2.leaked,.slices.e3.leaked,.e3_retention,.slices.e4.leaked,.slices.e4.over,.slices.local.over,.public88_errors,.rss_kib]' "$e/$prefix.json"
