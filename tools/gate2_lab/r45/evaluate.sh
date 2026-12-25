#!/usr/bin/env bash
set -euo pipefail
umask 077
lab=tools/gate2_lab
b=.broxy/gate2-round4
d=.broxy/gate2-round45
e=$d/evidence
label=${1:?job label}
tag=${2:?fresh prefix}
[[ $label =~ ^[a-z][a-z0-9_-]+$ && $tag =~ ^[a-z][a-z0-9_-]+$ ]]
job=$d/$label
bash "$lab/r45/promote.sh" "$job" verify
sha256sum --strict --quiet -c .broxy/gate2-round2/evidence/runtime.sha256
record=$(mktemp "$TMPDIR/assets.XXXXXX")
trap 'rm -f -- "$record"' EXIT
digest() { sha256sum "$1"|cut -d' ' -f1; }
for role in student teacher; do
    folder=$job-models/$role
    jq -nc --arg folder "$folder" --arg weights "$(digest "$folder/model.onnx"):$(digest "$folder/policy.json")" \
        --arg tokenizer "$(digest "$folder/tokenizer.json")" --slurpfile p "$folder/policy.json" \
        '{folder:$folder,weights:$weights,tokenizer:$tokenizer,safe_below:$p[0].conformal.safe_below}' >> "$record"
done
for mode in dynamic cross;do
    name=$tag-$mode
    [[ ! -e $e/$name && ! -e $e/$name-input.json ]]
    jq --slurpfile m "$record" --arg mode "$mode" '
       .models=(if $mode=="dynamic" then $m else [.models[0],$m[1]] end)|del(.calibration)|.stage="context"' \
       "$b/evidence/r3fixed/policy.json" > "$e/$name-input.json"
    bash "$lab/r45/bench.sh" final "$name" "$e/$name-input.json" |tee "$e/$name.log"
done
bash "$lab/r45/summary.sh" "$tag-dynamic" "$tag-cross" > "$e/$tag.json"
jq -c '.[]|{run,rss_kib,public88_errors,e3_retention,targets}' "$e/$tag.json"
