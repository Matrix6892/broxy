#!/usr/bin/env bash
# Local only. A visible pair must be complete, checkpoint-bound and role-specific.
set -euo pipefail
umask 077
job=${1:?bundle path}
action=${2:?export or verify}
[[ $job =~ ^\.broxy/gate2-round4/[a-z][a-z0-9_-]+$ ]]
pair=$job-models
exec 9<"$job"
flock -n 9
(
    cd "$job"
    grep -Fxq confirmed released
    sha256sum --strict --quiet -c inputs.sha256 review.sha256 export.sha256
    sha256sum teacher.safetensors teacher.json student.safetensors student.json | cmp - checkpoint.sha256
)
manifest() {
    local dir=$1 role source revision kind quant
    sha256sum "$job"/{review,inputs,export,checkpoint}.sha256
    for role in teacher student; do
        if [[ $role == teacher ]]; then source=deepvk/RuModernBERT-base; else source=deepvk/RuModernBERT-small; fi
        revision=$(awk -F'"' -v key="$source" '$2==key && NF==5 {print $4}' "$job/experiment.toml")
        [[ $revision =~ ^[a-f0-9]{40}$ ]]
        (cd "$dir/$role"; sha256sum --strict --quiet -c outputs.sha256)
        for kind in "" static/; do
            quant=dynamic
            if [[ -n $kind ]]; then quant=static-qdq-reduced; fi
            jq -e --arg role "$role" --arg source "$source" --arg rev "$revision" --arg q "$quant" \
                --slurpfile meta "$job/$role.json" '
                $meta[0].role==$role and $meta[0].name==$source and .model==$source and
                .revision==$rev and .quantizer==$q and .steps==$meta[0].steps and
                .peak_bytes==$meta[0].peak_bytes and .last_loss==$meta[0].last_loss' \
                "$dir/$role/${kind}policy.json" >/dev/null
            cmp "$dir/teacher/tokenizer.json" "$dir/$role/${kind}tokenizer.json"
        done
        (cd "$dir"; sha256sum "$role"/{outputs.sha256,model.onnx,policy.json,tokenizer.json,parity4.json} \
            "$role"/static/{model.onnx,policy.json,tokenizer.json})
    done
    ! cmp -s "$dir/teacher/model.onnx" "$dir/student/model.onnx" || return 1
}
if [[ $action == verify ]]; then
    manifest "$pair" | cmp - "$pair/pair.sha256"
    exit
fi
[[ $action == export && ! -e $pair && ! -L $pair ]]
stage=$(mktemp -d "$job-staging.XXXXXXXX")
# Same filesystem, no second copy of the raw weights. The exporter only reads inputs.
files=(review.sha256 inputs.sha256 export.sha256 checkpoint.sha256 train.jsonl val.jsonl train.py train4.py
       experiment.toml uv.lock uv.sha256 pyproject.toml lease.py job.py colab.sh released
       teacher.json student.json teacher.safetensors student.safetensors)
cleanup() {
    for f in "${files[@]}"; do
        if [[ $job/$f -ef $stage/$f ]]; then rm -- "$stage/$f"; fi
    done
}
trap cleanup EXIT
for f in "${files[@]}"; do
    [[ -f $job/$f && ! -L $job/$f ]]
    ln "$job/$f" "$stage/$f"
done
bash tools/gate2_lab/export-r4.sh "$stage" export
manifest "$stage" > "$stage/pair.sha256"
cleanup
trap - EXIT
mv -T "$stage" "$pair"
