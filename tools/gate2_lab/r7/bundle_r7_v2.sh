#!/usr/bin/env bash
# Seal immutable Round 7 v2 Pre-Colab bundle in `.broxy/gate2-round7-v2/ft7_v2/`!
# HARD STOP BEFORE GOOGLE COLAB: stages all manifests & runs `colab_r7.sh ... dry-run` ONLY (`0` Colab VM allocations!).
set -euo pipefail
umask 077

lab=tools/gate2_lab
r7="$lab/r7"
v2=.broxy/gate2-round7-v2
bundle_name=${1:-ft7_v2}
asm=${2:-$v2/assembled}
id_map_sha=${3:-id_mapping_v2.sha256}
registry_src=${4:-$v2/dataset_registry_r7_v2.json}
r4_dual3=.broxy/gate2-round4/dual3
[[ $bundle_name =~ ^[a-z][a-z0-9_-]+$ ]]
dest="$v2/$bundle_name"
[[ ! -e $dest && ! -L $dest ]]

# 1. Verify upstream sealed manifests BEFORE staging
(cd "$asm"; sha256sum --strict --quiet -c assembled.sha256)
(cd "$v2"; sha256sum --strict --quiet -c canary_dev_r7_v2.sha256 "$id_map_sha")
(cd "$r4_dual3"; sha256sum --strict --quiet -c checkpoint.sha256)
[[ -f "$registry_src" && ! -L "$registry_src" ]]

# Verify teacher & student tokenizers match byte-for-byte
base_tok=.broxy/gate2-round2/models/RuModernBERT-base/tokenizer.json
small_tok=.broxy/gate2-round2/models/RuModernBERT-small/tokenizer.json
cmp "$base_tok" "$small_tok"

# 2. Stage cleanly in temp dir inside `.broxy/gate2-round7-v2/`, then atomic mv -T
stage=$(mktemp -d "$v2/.staging_${bundle_name}.XXXXXXXX")
cleanup() { rm -rf -- "$stage"; }
trap cleanup EXIT

cp "$asm/train.jsonl" "$stage/train.jsonl"
cp "$asm/val.jsonl" "$stage/val.jsonl"
cp "$v2/canary_dev_r7_v2.jsonl" "$stage/canary_dev_r7_v2.jsonl"
cp "$registry_src" "$stage/dataset_registry_r7_v2.json"
cp "$asm/experiment.toml" "$stage/experiment.toml"
cp "$asm/experiment.toml" "$stage/experiment_r7.toml"

for f in train_r7.py train4_r7.py canary_cb_r7.py viterbi_r7.py job_r7.py colab_r7.sh lease.py; do
    cp "$r7/$f" "$stage/$f"
done
for f in uv.lock uv.sha256 pyproject.toml; do
    cp "$lab/$f" "$stage/$f"
done

# Copy FP32 R4 dual3 master weights losslessly (leaves .broxy/gate2-round4/ 100% untouched!)
cp "$r4_dual3/teacher.safetensors" "$stage/init_teacher.safetensors"
cp "$r4_dual3/student.safetensors" "$stage/init_student.safetensors"

(
    cd "$stage"
    sha256sum init_teacher.safetensors init_student.safetensors > init_weights.sha256
    # Verify pinned FP32 init weights match sealed R4 dual3 checkpoint.sha256!
    t_expected=$(awk '$2=="teacher.safetensors"{print $1}' "../../../$r4_dual3/checkpoint.sha256")
    s_expected=$(awk '$2=="student.safetensors"{print $1}' "../../../$r4_dual3/checkpoint.sha256")
    t_actual=$(awk '$2=="init_teacher.safetensors"{print $1}' init_weights.sha256)
    s_actual=$(awk '$2=="init_student.safetensors"{print $1}' init_weights.sha256)
    [[ $t_expected == "$t_actual" && $s_expected == "$s_actual" ]]
)

# Seal export.sha256 (relative to .broxy/gate2-round7-v2/<bundle_name>/)
sha256sum \
    "$r7/export_r7.sh" \
    "$r7/export_r7.py" \
    "$r7/promote_r7.sh" \
    "$r7/validate_meta_r7.py" \
    "$r7/train_r7.py" \
    "$r7/train4_r7.py" \
    "$r7/canary_cb_r7.py" \
    "$r7/viterbi_r7.py" \
    "$lab/cpu_export/pyproject.toml" \
    "$lab/cpu_export/uv.lock" \
    "$lab/quant4/pyproject.toml" \
    "$lab/quant4/uv.lock" | sed 's|  tools/|  ../../../tools/|' > "$stage/export.sha256"

(
    cd "$stage"
    sha256sum \
        train.jsonl val.jsonl canary_dev_r7_v2.jsonl dataset_registry_r7_v2.json \
        train_r7.py train4_r7.py canary_cb_r7.py viterbi_r7.py \
        uv.lock uv.sha256 experiment.toml experiment_r7.toml pyproject.toml init_weights.sha256 \
        > inputs.sha256
    sha256sum inputs.sha256 job_r7.py lease.py colab_r7.sh export.sha256 > review.sha256
    sha256sum --strict --quiet -c inputs.sha256 review.sha256 export.sha256 init_weights.sha256
)

mv -T "$stage" "$dest"
trap - EXIT

review_sha=$(sha256sum "$dest/review.sha256" | awk '{print $1}')

# Run colab_r7.sh dry-run verification ONLY (ZERO Colab VM allocations!)
bash "$r7/colab_r7.sh" "$dest" "$review_sha" dry-run
echo "sealed_bundle=$dest"
echo "review_sha256=$review_sha"
