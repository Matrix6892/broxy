#!/usr/bin/env bash
# Verify from the repository root. The binary pairs have a mixed-root manifest
# and are checked with the same constructor used by the atomic export.
set -euo pipefail
umask 077
lab=tools/gate2_lab
p=$lab/r45
b=.broxy/gate2-round4
d=.broxy/gate2-round45
e=$d/evidence
job=${1:?bundle label}
tag=${2:?result prefix}
[[ $job =~ ^[a-z][a-z0-9_-]+$ && $tag =~ ^[a-z][a-z0-9_-]+$ ]]
check() { sha256sum --strict --quiet -c "$@"; }
check "$b/SHA256SUMS" "$b/e4/comparisons.sha256" "$b/data1/data.sha256"
check .broxy/gate2-round2/evidence/{seal,runtime}.sha256
(cd "$b/e4"; check SHA256SUMS)
# Resolve the historical trace implementation without changing the checkout.
src=crates/broxy-gate2d/examples/r3.rs
awk -v f="$src" '$2!=f' "$b/e4/code.sha256" | check -
awk -v f="$src" '$2==f' "$b/e4/code.sha256" | cmp - <(tar -xOf "$b/baseline/phase1.tgz" "$src" |sha256sum | sed "s|  -$|  $src|")
check "$d"/{base,diagnosis,phase1}.sha256 "$e/seal.sha256" "$d/cal/frozen.sha256"
check "$d"/flash/{request,replies}.sha256 "$d/e5/compared.sha256"
(cd "$d/e5";check SHA256SUMS)
check "$d"/*-fit/SHA256SUMS "$d"/*/{data,split}.sha256
for file in "$d"/*/review.sha256;do
    (cd "$(dirname "$file")"; check review.sha256 inputs.sha256 export.sha256)
done
for file in "$e"/*/measures.sha256;do
    (cd "$(dirname "$file")";check measures.sha256)
done
bash "$p/summary.sh" safety-dual3-dynamic safety-r3fixed |cmp - "$e/safety.json"
if [[ -f $e/repeat.sha256 ]];then check "$e/repeat.sha256";fi
if [[ -f $e/qa.sha256 ]];then
    check "$e/qa.sha256" "$e/qa-pre.sha256"
    jq -e '.verdict=="PASS" and .profile=="full" and .seed==42 and .cases==1000 and
      (.layers|keys)==["A","B","C","D","E","F","G"] and all(.layers[];.status=="pass")' "$e/gate.json" >/dev/null
fi
if [[ $tag == preflight ]]; then exit 0;fi
check "$d/$job/smoke.sha256"
bash "$p/promote.sh" "$d/$job" verify
(
    cd "$d/$job"
    grep -Fxq confirmed executed
    { echo inputs.sha256;cut -c67- inputs.sha256; } | cmp - <(tar -tzf gate2.tar.gz)
    tar -dzf gate2.tar.gz
    awk 'NF==3 {print $3 "  " $1}' outputs.txt | cmp - checkpoint.sha256
)
bash "$p/summary.sh" "$tag-dynamic" "$tag-cross" |cmp - "$e/$tag.json"
for run in "$tag-dynamic" "$tag-cross";do
    jq -e --slurpfile frozen "$d/e5/holdout.jsonl" '
      .n==119 and .n==($frozen|length) and .counts.sensitive==60 and .counts.clean==59
      and .counts.sensitive==([$frozen[]|select(.gold_spans|length>0)]|length)
      and (.routes|length)==.n' "$e/$run/e5.json" > /dev/null
    jq --slurpfile labels "$e/e4-labels.json" -f "$p/missed.jq" "$e/$run/e4.json" |cmp - "$e/$run-misses.json"
    cmp "$e/$run/policy.json" "$d/$run-fit/policy.json"
    small="$d/$job-models/student"
    if [[ $run == "$tag-cross" ]];then small=$(jq -er '.models[0].folder' "$b/evidence/r3fixed/policy.json");fi
    base="$d/$job-models/teacher"
    jq -e --arg s "$small" --arg t "$base" '.stage=="precision" and [.models[].folder]==[$s,$t]' "$e/$run/policy.json" >/dev/null
    for folder in "$small" "$base";do
        weights=$(sha256sum "$folder/model.onnx" "$folder/policy.json"|cut -d' ' -f1|paste -sd:)
        tokenizer=$(sha256sum "$folder/tokenizer.json"|cut -d' ' -f1)
        jq -e --arg dir "$folder" --arg w "$weights" --arg t "$tokenizer" \
            '.models[]|select(.folder==$dir)|.weights==$w and .tokenizer==$t' "$e/$run/policy.json" >/dev/null
    done
done
echo "Verified frozen inputs, checkpoints, model pair, measurements and summaries."
