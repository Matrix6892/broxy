#!/usr/bin/env bash
# Calibrate frozen weights inside the admitted RAM workspace. Never read a holdout as training data.
set -euo pipefail
umask 077
root=.broxy/gate2-round4
prior=.broxy/gate2-round3
lab=tools/gate2_lab
base=${1:-$prior/evidence/mmr3t4-adaptive/policy.json}
dir=${2:-$root/calibration}
source "$(git rev-parse --show-toplevel 2>/dev/null || pwd)/tools/build-slot.sh"
[[ -n ${TMPDIR:-} && $(stat -f -c %T "$TMPDIR") == tmpfs ]]
[[ $(stat -f -c %T "${CARGO_TARGET_DIR:?}") == tmpfs ]]
sha256sum --strict --quiet -c "$prior/data1/split.sha256"
sha256sum --strict --quiet -c "$prior/calibration.sha256"
mkdir "$dir"
jq '.stage="union"' "$base" > "$dir/union.json"
jq '.stage="context"' "$base" > "$dir/context.json"
cargo build --offline --locked -qp broxy-gate2d --example r3_split
{
    cat "$prior/calibration.tsv"
    awk -F '\t' 'NF!=2||$2==""{exit 1}{print "0\t"$2}' "$lab/calibration-clean-r4.tsv"
} > "$TMPDIR/calibration-in.tsv"
"$CARGO_TARGET_DIR/debug/examples/r3_split" "$prior" "$prior/data1" "$TMPDIR/calibration-in.tsv" "$TMPDIR/provisional.tsv" | tee "$dir/split.txt"
to_json() {
    jq -Rc '{text:split("\t")[1]}' "$1" > "$TMPDIR/controls.jsonl"
}
to_json "$TMPDIR/provisional.tsv"
if ! bash "$lab/names-r3.sh" check "$TMPDIR/controls.jsonl" > "$dir/precheck.txt"; then
    grep -Eq '^input=1 rows=[1-9][0-9]* overlaps=[1-9][0-9]*$' "$dir/precheck.txt"
fi
awk -F= 'NR==FNR{if ($1=="collision_row") exclude[$2]=1; next} !(FNR in exclude)' \
    "$dir/precheck.txt" "$TMPDIR/provisional.tsv" > "$dir/rows.tsv"
to_json "$dir/rows.tsv"
bash "$lab/names-r3.sh" check "$TMPDIR/controls.jsonl" > "$dir/nerel.txt"
cargo --config 'profile.dev.package.broxy-gate2d.opt-level=3' --config 'profile.dev.package.broxy-proxy.opt-level=3' --config 'profile.dev.package.daachorse.opt-level=3' build --offline --locked -qp broxy-gate2d --example fit_r4
"$CARGO_TARGET_DIR/debug/examples/fit_r4" "$dir/context.json" "$dir/rows.tsv" > "$dir/coefficients.json" 2> "$dir/times.txt"
jq --slurpfile cal "$dir/coefficients.json" '.stage="calibrated"|.calibration=$cal[0]' "$base" > "$dir/calibrated.json"
cat "$dir/times.txt"
sha256sum "$base" "$lab/calibration-clean-r4.tsv" "$dir"/*.{json,txt,tsv} > "$dir/calibration.sha256"
