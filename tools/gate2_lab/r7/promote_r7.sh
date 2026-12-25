#!/usr/bin/env bash
# Atomic promotion of exported Dynamic INT8 teacher+student pair for Round 7 (Audit C3 + python3 -O).
set -euo pipefail
umask 077

job=${1:?bundle path}
action=${2:?export or verify}
[[ $job =~ ^\.broxy/gate2-round7(-v2)?/[a-z][a-z0-9_-]+$ ]]
pair=$job-models
canary_file=canary_dev_v2.jsonl
if [[ -f "$job/canary_dev_r7_v2.jsonl" && ! -L "$job/canary_dev_r7_v2.jsonl" ]]; then
    canary_file=canary_dev_r7_v2.jsonl
fi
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
        python3 -O tools/gate2_lab/r7/validate_meta_r7.py promote \
            "$job/$role.json" "$dir/$role/policy.json" "$dir/$role/parity4.json" \
            "$role" "$source" "$revision" "$epochs" \
            --canary "$job/$canary_file" \
            --weights "$job/$role.safetensors" \
            --teacher-weights "$job/teacher.safetensors" \
            --teacher-meta "$job/teacher.json"
        cmp "$dir/teacher/tokenizer.json" "$dir/$role/tokenizer.json"
        (cd "$dir"; sha256sum "$role"/{outputs.sha256,model.onnx,policy.json,tokenizer.json,parity4.json})
    done
    ! cmp -s "$dir/teacher/model.onnx" "$dir/student/model.onnx" || return 1
}

if [[ $action == verify ]]; then
    manifest "$pair" | cmp - "$pair/pair.sha256"
    exit 0
fi

[[ $action == export && ! -e $pair && ! -L $pair ]]
stage=$(mktemp -d "$job-staging.XXXXXXXX")
files=(
    review.sha256 inputs.sha256 export.sha256 checkpoint.sha256 init_weights.sha256
    train.jsonl val.jsonl "$canary_file"
    train_r7.py train4_r7.py canary_cb_r7.py viterbi_r7.py
    experiment.toml uv.lock uv.sha256 pyproject.toml lease.py job_r7.py colab_r7.sh released
    teacher.json student.json teacher.safetensors student.safetensors
)
if [[ $canary_file == canary_dev_r7_v2.jsonl ]]; then
    files+=(dataset_registry_r7_v2.json experiment_r7.toml)
fi
cleanup() {
    for f in "${files[@]}"; do
        if [[ -e $stage/$f && $job/$f -ef $stage/$f ]]; then rm -- "$stage/$f"; fi
    done
}
trap cleanup EXIT
for f in "${files[@]}"; do
    [[ -f $job/$f && ! -L $job/$f ]]
    ln "$job/$f" "$stage/$f"
done
bash tools/gate2_lab/r7/export_r7.sh "$stage" export
manifest "$stage" > "$stage/pair.sha256"
cleanup
trap - EXIT
mv -T "$stage" "$pair"
