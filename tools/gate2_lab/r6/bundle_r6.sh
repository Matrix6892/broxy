#!/usr/bin/env bash
# Build immutable Round 6 ft6 Pre-Colab bundle with fixed R6 colab.sh, hardened R6 lease.py, and strict export manifest.
# HARD STOP BEFORE COLAB: does NOT launch Google Colab!
set -euo pipefail
umask 077
lab=tools/gate2_lab
root=.broxy/gate2-round6
r5=.broxy/gate2-round5
data=${1:?new sealed data}
id=${2:?new job}
gpu=${3:?T4}
[[ $data =~ ^[a-z][a-z0-9_-]+$ && $id =~ ^[a-z][a-z0-9_-]+$ && $gpu == T4 ]]
sha256sum --strict --quiet -c "$root/$data/split.sha256" "$root/$data/data.sha256" "$root/evidence/seal.sha256"
(cd "$r5/e6"; sha256sum --strict --quiet -c SHA256SUMS)
(cd "$r5/e7"; sha256sum --strict --quiet -c SHA256SUMS)

dest=$root/$id
bash "$lab/matrix.sh" bundle "$root" "$data" "$id" deepvk/RuModernBERT-base focal_margin false "$gpu" >/dev/null

# Install fixed Round 6 colab.sh (setsid process groups + exponential backoff + per-artifact SHA-256 commit)
# and hardened Round 6 lease.py (27s late-allocation observation window + transient GET/unassign retry).
cp "$lab/r6/colab.sh" "$dest/colab.sh"
cp "$lab/r6/lease.py" "$dest/lease.py"
cp "$lab/train4.py" "$dest/"

sha256sum "$lab"/{r6/export_r6.sh,r6/export_r6.py,r6/promote_r6.sh,r6/validate_meta.py,poll45.sh,matrix.sh,cpu_export/pyproject.toml,cpu_export/uv.lock,quant4/pyproject.toml,quant4/uv.lock} |
    sed 's|  tools/|  ../../../tools/|' > "$dest/export.sha256"

base=.broxy/gate2-round2/models/RuModernBERT-base/tokenizer.json
cmp "$base" .broxy/gate2-round2/models/RuModernBERT-small/tokenizer.json
{
    echo 'onnx_reference = "basic"'
    cat "$lab/fit4.toml"
    echo "tokenizer_sha256 = \"$(sha256sum "$base" | cut -d' ' -f1)\""
    cat "$dest/experiment.toml"
} > "$dest/assembled"
mv "$dest/assembled" "$dest/experiment.toml"

cd "$dest"
sha256sum train.jsonl val.jsonl train.py uv.lock uv.sha256 experiment.toml pyproject.toml train4.py > inputs.sha256
sha256sum inputs.sha256 job.py lease.py colab.sh export.sha256 > review.sha256
sha256sum --strict --quiet -c inputs.sha256 review.sha256 export.sha256
sha256sum review.sha256 | cut -c1-64 | fold -w8 | paste -sd' '
