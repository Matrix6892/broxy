#!/usr/bin/env bash
# From repo root, via vintctl-rs arena run. All derived models are disposable RAM files.
set -euo pipefail
umask 077
lab=$(realpath tools/gate2_lab)
result=$(realpath .broxy/gate2-round4/qdq4)
exec 9<"$result"
flock -n 9
[[ ! -e $result/report.json ]]
[[ $(stat -f -c %T "${TMPDIR:?}") == tmpfs ]]
grep -q '/vintbuild.slice/' /proc/self/cgroup
cpus=$(awk '/^Cpus_allowed_list:/ {print $2}' /proc/self/status)
echo "CPU affinity $cpus"
awk -F, '{for(i=1;i<=NF;i++){n=split($i,a,"-"); count+=a[n]-a[1]+1}} END{exit !(count>=1 && count<=4)}' <<< "$cpus"
ram=$(mktemp -d "$TMPDIR/qdq4.XXXXXXXX")
trap 'rm -rf -- "$ram"' EXIT
export TMPDIR="$ram" XDG_CACHE_HOME="$ram/xdg" UV_CACHE_DIR="$ram/uv" UV_PROJECT_ENVIRONMENT="$ram/venv"
export UV_PYTHON_DOWNLOADS=never UV_CONCURRENT_DOWNLOADS=2 UV_CONCURRENT_INSTALLS=2 UV_LINK_MODE=hardlink
export HF_HOME="$ram/hf" HF_HUB_OFFLINE=1 HF_HUB_DISABLE_TELEMETRY=1 TORCH_HOME="$ram/torch"
export CUDA_VISIBLE_DEVICES="" TOKENIZERS_PARALLELISM=false OMP_NUM_THREADS=3 OPENBLAS_NUM_THREADS=1
export MKL_NUM_THREADS=3 RAYON_NUM_THREADS=2 NUMEXPR_NUM_THREADS=1 MALLOC_ARENA_MAX=2
export PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1
src="$result/input"
(cd "$src"; sha256sum --strict -c SHA256SUMS)
cmp "$src/hf.json" .broxy/gate2-round2/models/mmBERT-base/hf.json
for file in config.json tokenizer_config.json tokenizer.json special_tokens_map.json pytorch_model.bin; do
    meta=$(jq -ce --arg n "$file" '.siblings[]|select(.rfilename==$n)' "$src/hf.json")
    if digest=$(jq -er '.lfs.sha256' <<< "$meta"); then
        grep -Fxq "$digest  $file" "$src/SHA256SUMS"
    else
        [[ $(git hash-object --no-filters "$src/$file") == "$(jq -er '.blobId' <<< "$meta")" ]]
    fi
done
(
    cd "$lab"
    sha256sum qdq4/*.py qdq4/*.sh round3.toml train.py cpu_export/pyproject.toml cpu_export/uv.lock
) > "$ram/code.sha256"
cp "$lab"/qdq4/*.py "$lab"/cpu_export/{uv.lock,pyproject.toml} "$lab/round3.toml" "$ram/"
cd "$ram"
uv=$HOME/.local/bin/uv
"$uv" sync --locked --python 3.12 --quiet
du -sh "$ram"
stage() {
    echo "stage $*" | cut -d' ' -f1-2
    "$uv" run --locked --offline --python 3.12 python -B "$@"
}
stage test_bio.py
stage export.py "$src" round3.toml
for part in float infer-float infer-noopt dynamic infer-dynamic baseline static infer-static compare; do
    echo "$part"
    stage probe.py "$part"
    if [[ $part == infer-dynamic ]]; then rm -- dynamic.onnx; fi
    if [[ $part == baseline && ! -e $result/baseline.json ]]; then
        cp baseline.json "$result/"
        cp code.sha256 "$result/baseline-code.sha256"
    fi
    du -sh "$ram"
done
(cd "$lab"; sha256sum --strict --quiet -c "$ram/code.sha256")
cp code.sha256 report.json "$result/"
(cd "$result"; sha256sum report.json code.sha256 baseline.json baseline-code.sha256 input/SHA256SUMS > SHA256SUMS; sha256sum --strict -c SHA256SUMS)
jq '{fp32_vs_full_eager,dynamic:.dynamic_vs_fp32.token,static:.static_vs_fp32.token}' report.json
