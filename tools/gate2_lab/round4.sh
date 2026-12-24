#!/usr/bin/env bash
# Rebuild from sealed synthetic replies. Training is a separate, explicitly reviewed action.
set -euo pipefail
umask 077
lab=tools/gate2_lab
root=.broxy/gate2-round4
action=${1:?prepare, bundle, smoke, train, recover, export, compare or evaluate}
data=${2:?data label}
label=${3:?job label}
[[ $data =~ ^[a-z][a-z0-9_-]+$ && $label =~ ^[a-z][a-z0-9_-]+$ ]]
job=$root/$label
case "$action" in
    train|recover)
        [[ $# == 4 && $4 =~ ^[a-f0-9]{64}$ ]]
        if [[ $action == train ]];then
            sha256sum --strict --quiet -c "$root/phase1.sha256" "$root/$data/split.sha256"
            cmp "$root/$data/train.jsonl" "$job/train.jsonl"
            cmp "$root/$data/val.jsonl" "$job/val.jsonl"
        fi
        exec bash "$lab/matrix.sh" "$action" "$root" "$data" "$label" "$4" ;;
    bundle) exec bash "$lab/bundle-r4.sh" "$data" "$label" "${4:-L4}" ;;
    prepare|compare|evaluate) reserve=3221225472 ;;
    smoke|export) reserve=6750000000 ;;
    *) exit 2 ;;
esac
if [[ -z ${VINT_ARENA_SHIM_ACTIVE:-} && -z ${VINT_RAMSHIFT_ACTIVE:-} ]]; then
    exec "$HOME/.local/bin/vintctl-rs" arena run --name broxy-round4 --reserve-bytes "$reserve" -- \
        env VINT_ARENA_SHIM_ACTIVE=1 PATH="$HOME/.cargo/bin:$PATH" bash "$0" "$@"
fi
export CARGO_BUILD_JOBS=2 CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 RUSTC_WRAPPER= RAYON_NUM_THREADS=2
for dir in "${CARGO_TARGET_DIR:?}" "${TMPDIR:?}"; do [[ $(stat -f -c %T "$dir") == tmpfs ]]; done
if [[ $action == evaluate ]]; then
    prefix=${4:?new run label}
    [[ $prefix =~ ^[a-z][a-z0-9_-]+$ ]]
    report=$root/evidence/$prefix-results.json
    [[ ! -e $report ]]
    for variant in dynamic static; do
        bash "$0" compare "$data" "$label" "$variant" "$prefix"
    done
    bash "$lab/summary-r4.sh" "$prefix-dynamic" "$prefix-static" > "$report.part"
    mv "$report.part" "$report"
    jq -c '.[]|{run,public88_errors,e3_retention,over_rate,targets}' "$report"
    # Complete measurements survive even when neither pair qualifies.
    jq -e 'any(.[]; .targets | all(.[]; .==true))' "$report" >/dev/null
    exit
fi
exec 6<"$0"
flock -n 6
if [[ $action == prepare ]];then
    bash "$lab/assemble-r4.sh" "$data"
    exec bash "$lab/bundle-r4.sh" "$data" "$label" "${4:-L4}"
fi
sha256sum --strict --quiet -c "$root/$data/split.sha256" "$root/$data/data.sha256"
cmp "$root/$data/train.jsonl" "$job/train.jsonl"
cmp "$root/$data/val.jsonl" "$job/val.jsonl"
if [[ $action == export ]];then
    exec bash "$lab/promote-r4.sh" "$job" export
fi
if [[ $action == smoke ]];then
    exec bash "$lab/export-r4.sh" "$job" "$action"
fi
kind=${4:?dynamic or static}
[[ $kind == static || $kind == dynamic ]]
prefix=${5:-$label}
[[ $prefix =~ ^[a-z][a-z0-9_-]+$ ]]
tag=$prefix-$kind
out=$root/evidence
[[ ! -e $out/$tag && ! -e $root/$tag-fit ]]
bash "$lab/promote-r4.sh" "$job" verify
sha256sum --strict --quiet -c .broxy/gate2-round2/evidence/runtime.sha256
record=$(mktemp "$TMPDIR/assets.XXXXXX")
digest() { sha256sum "$1"|cut -d' ' -f1; }
for role in student teacher;do
    folder=$job-models/$role
    (cd "$folder";sha256sum --strict --quiet -c outputs.sha256)
    if [[ $kind == static ]];then folder=$folder/static;fi
    jq -nc --arg folder "$folder" --arg weights "$(digest "$folder/model.onnx"):$(digest "$folder/policy.json")" \
        --arg tokenizer "$(digest "$folder/tokenizer.json")" --slurpfile p "$folder/policy.json" \
        '{folder:$folder,weights:$weights,tokenizer:$tokenizer,safe_below:$p[0].conformal.safe_below}' >> "$record"
done
jq --slurpfile m "$record" '.models=$m|del(.calibration)|.stage="context"' "$out/guard4.json" > "$out/$tag-input.json"
cargo build --offline --locked -qp broxy-gate2d --bin broxy-gate2d --example r3
cargo build --offline --locked -qp broxy-cli --bins
bash "$lab/refit-r4.sh" "$out/$tag-input.json" "$tag-fit" local4
bash "$lab/bench-r4.sh" "$tag" "$root/$tag-fit/policy.json" all
jq -n --slurpfile cases "$root/e4/e4.jsonl" --slurpfile run "$out/$tag/e4.json" -f "$lab/slice-e4.jq" > "$out/$tag-by-class.json"
