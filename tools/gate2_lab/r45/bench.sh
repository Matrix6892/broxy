#!/usr/bin/env bash
set -euo pipefail
umask 077
lab=tools/gate2_lab
d=.broxy/gate2-round45
export R45_PHASE=${1:?engineering or final}
id=${2:?fresh output id}
input=${3:?policy}
stage=${4:-precision}
[[ $R45_PHASE == engineering || $R45_PHASE == final ]]
[[ $stage == precision || $stage == guarded ]]
[[ $id =~ ^[a-z0-9_-]+$ && ! -e $d/evidence/$id && ! -e $d/$id-fit ]]
for dir in "${TMPDIR:?}" "${CARGO_TARGET_DIR:?}"; do [[ $(stat -f -c %T "$dir") == tmpfs ]];done
exec 6<"$0"; flock -n 6
sha256sum --quiet --strict -c "$d/cal/frozen.sha256"
cargo build --locked --offline -qp broxy-gate2d --bin broxy-gate2d --example r3
cargo build --locked --offline -qp broxy-cli --bins
cargo --config 'profile.dev.package.broxy-gate2d.opt-level=3' --config 'profile.dev.package.broxy-proxy.opt-level=3' \
    --config 'profile.dev.package.daachorse.opt-level=3' build -q --offline --locked -p broxy-gate2d --example fit_r4
dir=$d/$id-fit
mkdir "$dir"
jq 'del(.calibration)|.stage="context"' "$input" > "$dir/context.json"
"$CARGO_TARGET_DIR/debug/examples/fit_r4" "$dir/context.json" "$d/cal/rows.tsv" > "$dir/coefficients.json" 2> "$dir/times.txt"
jq --arg stage "$stage" --slurpfile fit "$dir/coefficients.json" '.calibration=$fit[0]|.stage=$stage' "$dir/context.json" > "$dir/policy.json"
sha256sum "$dir"/*.{json,txt} "$d/cal/frozen.sha256" > "$dir/SHA256SUMS"
cat "$dir/times.txt"
bash "$lab/bench-r4.sh" "$id" "$dir/policy.json" all
out=$d/evidence
jq -n --slurpfile cases .broxy/gate2-round4/e4/e4.jsonl --slurpfile run "$out/$id/e4.json" -f "$lab/slice-e4.jq" > "$out/$id-by-class.json"
    jq --slurpfile labels "$d/evidence/e4-labels.json" -f "$lab/r45/missed.jq" "$out/$id/e4.json" > "$out/$id-misses.json"
