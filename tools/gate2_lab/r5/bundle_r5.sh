#!/usr/bin/env bash
set -euo pipefail
umask 077
lab=tools/gate2_lab
root=.broxy/gate2-round5
data=${1:?new sealed data}
id=${2:?new job}
gpu=${3:?T4}
[[ $data =~ ^[a-z][a-z0-9_-]+$ && $id =~ ^[a-z][a-z0-9_-]+$ && $gpu == T4 ]]
sha256sum --strict --quiet -c "$root/$data/split.sha256" "$root/$data/data.sha256"
(cd "$root/e6"; sha256sum --strict --quiet -c SHA256SUMS)
dest=$root/$id
bash "$lab/matrix.sh" bundle "$root" "$data" "$id" deepvk/RuModernBERT-base focal_margin false "$gpu" >/dev/null
cp "$lab/train4.py" "$dest/"
sha256sum "$lab"/{r5/export_r5.sh,r5/export_r5.py,r5/promote_r5.sh,r5/validate_meta.py,poll45.sh,matrix.sh,cpu_export/pyproject.toml,cpu_export/uv.lock,quant4/pyproject.toml,quant4/uv.lock} |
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
