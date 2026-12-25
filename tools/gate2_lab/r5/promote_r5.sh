#!/usr/bin/env bash
# Atomic promotion of exported Dynamic INT8 teacher+student pair for Round 5.
set -euo pipefail
umask 077
job=${1:?bundle path}
action=${2:?export or verify}
[[ $job =~ ^\.broxy/gate2-round5/[a-z][a-z0-9_-]+$ ]]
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
    local dir=$1 role source revision epochs
    epochs=$(awk '/^epochs =/{print $3}' "$job/experiment.toml")
    [[ $epochs =~ ^[1-6]$ ]]
    sha256sum "$job"/{review,inputs,export,checkpoint}.sha256
    for role in teacher student; do
        if [[ $role == teacher ]]; then source=deepvk/RuModernBERT-base; else source=deepvk/RuModernBERT-small; fi
        revision=$(awk -F'"' -v key="$source" '$2==key && NF==5 {print $4}' "$job/experiment.toml")
        [[ $revision =~ ^[a-f0-9]{40}$ ]]
        (cd "$dir/$role"; sha256sum --strict --quiet -c outputs.sha256)
        python3 tools/gate2_lab/r5/validate_meta.py promote \
            "$job/$role.json" "$dir/$role/policy.json" "$dir/$role/parity4.json" \
            "$role" "$source" "$revision" "$epochs"
        cmp "$dir/teacher/tokenizer.json" "$dir/$role/tokenizer.json"
        (cd "$dir"; sha256sum "$role"/{outputs.sha256,model.onnx,policy.json,tokenizer.json,parity4.json})
    done
    ! cmp -s "$dir/teacher/model.onnx" "$dir/student/model.onnx" || return 1
}
if [[ $action == verify ]]; then
    manifest "$pair" | cmp - "$pair/pair.sha256"
    exit
fi
[[ $action == export && ! -e $pair && ! -L $pair ]]
stage=$(mktemp -d "$job-staging.XXXXXXXX")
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
bash tools/gate2_lab/r5/export_r5.sh "$stage" export
manifest "$stage" > "$stage/pair.sha256"
cleanup
trap - EXIT
mv -T "$stage" "$pair"
