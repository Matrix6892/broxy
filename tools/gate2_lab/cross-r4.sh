#!/usr/bin/env bash
# Factorial check on two already evaluated pairs. Never writes into a bundle.
set -euo pipefail
umask 077
root=.broxy/gate2-round4
out=$root/evidence
lab=tools/gate2_lab
old=${1:?reference measurement}
job=${2:?reviewed R4 bundle}
new=${3:?dynamic measurement}
prefix=${4:?new diagnostic prefix}
for name in "$old" "$job" "$new" "$prefix"; do [[ $name =~ ^[a-z][a-z0-9_-]+$ ]];done
if [[ -z ${VINT_ARENA_SHIM_ACTIVE:-} && -z ${VINT_RAMSHIFT_ACTIVE:-} ]]; then
    exec "$HOME/.local/bin/vintctl-rs" arena run --name broxy-cross4 --reserve-bytes 3221225472 -- \
        env VINT_ARENA_SHIM_ACTIVE=1 PATH="$HOME/.cargo/bin:$PATH" bash "$0" "$@"
fi
for path in "${TMPDIR:?}" "${CARGO_TARGET_DIR:?}"; do [[ $(stat -f -c %T "$path") == tmpfs ]]; done
export CARGO_BUILD_JOBS=2 CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 RUSTC_WRAPPER= RAYON_NUM_THREADS=2
exec 6<"$0"
flock -n 6
bash "$lab/promote-r4.sh" "$root/$job" verify
for pair in "$old" "$new"; do
    (cd "$out/$pair";sha256sum --strict --quiet -c measures.sha256)
    jq -e '.stage=="guarded" and (.models|length)==2' "$out/$pair/policy.json" >/dev/null
done
jq -e --arg path "$root/$job-models" '[.models[].folder]==[$path+"/student",$path+"/teacher"]' "$out/$new/policy.json" >/dev/null
cmp <(jq -S 'del(.models,.calibration)' "$out/$old/policy.json") <(jq -S 'del(.models,.calibration)' "$out/$new/policy.json")
cargo build --offline --locked -qp broxy-gate2d --bin broxy-gate2d --example r3
cargo build --offline --locked -qp broxy-cli --bins
for index in 0 1; do
    name=$prefix-$index
    [[ ! -e $out/$name && ! -e $out/$name-input.json && ! -e $root/$name-fit ]]
    jq --argjson i "$index" --slurpfile b "$out/$new/policy.json" \
        '.models[$i]=$b[0].models[$i]|del(.calibration)|.stage="context"' "$out/$old/policy.json" > "$out/$name-input.json"
    bash "$lab/refit-r4.sh" "$out/$name-input.json" "$name-fit" local4
    bash "$lab/bench-r4.sh" "$name" "$root/$name-fit/policy.json" all
    jq -n --slurpfile cases "$root/e4/e4.jsonl" --slurpfile run "$out/$name/e4.json" -f "$lab/slice-e4.jq" > "$out/$name-by-class.json"
done
bash "$lab/summary-r4.sh" "$old" "$prefix-0" "$prefix-1" "$new" > "$out/$prefix-cross.json"
