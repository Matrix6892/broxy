#!/usr/bin/env bash
# Run from the project root in an admitted RAM arena. CPU only.
set -euo pipefail
umask 077
root=$(realpath .broxy/gate2-round4/oeg4)
lab=$(realpath tools/gate2_lab)
repo=$PWD
[[ ${1:-check} == check || ${1:-check} == export-only ]]
exec 9<"$root"
flock -n 9
[[ ! -e $root/outputs.sha256 ]]
work=$(mktemp -d "${TMPDIR:?}/oeg4-export.XXXXXX")
[[ $(stat -f -c %T "$work") == tmpfs ]]
export UV_CACHE_DIR="$work/cache" UV_PROJECT_ENVIRONMENT="$work/venv"
export XDG_CACHE_HOME="$work/xdg" HF_HOME="$work/hf" TORCH_HOME="$work/torch"
export HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 HF_HUB_DISABLE_TELEMETRY=1
export UV_CONCURRENT_DOWNLOADS=2 UV_CONCURRENT_INSTALLS=2 UV_LINK_MODE=hardlink
export OMP_NUM_THREADS=4 MKL_NUM_THREADS=4 OPENBLAS_NUM_THREADS=1 RAYON_NUM_THREADS=1
export TOKENIZERS_PARALLELISM=false CUDA_VISIBLE_DEVICES=""
cp "$lab"/cpu_export/{pyproject.toml,uv.lock} "$lab/oeg4/export.py" "$work/"
cd "$work"
# Validate relative ONNX external-data paths against an actual file in RAM.
if [[ -d $TMPDIR/oeg4-input && ! -L $TMPDIR/oeg4-input ]]; then
    mv "$TMPDIR/oeg4-input" input
else
    mkdir input
    cp "$root"/input/{LICENSE,NOTICE,README.md,hf.json,tokenizer.json,tokenizer_config.json,config.json,model.safetensors} input/
fi
(cd input && sha256sum --strict -c "$root/input/inputs.sha256")
uv sync --locked --python 3.12 --no-build --quiet
uv run --locked --offline --python 3.12 python -I export.py
sha256sum model.onnx input/{model.safetensors,tokenizer.json,config.json} parity.json synthetic.json > outputs.sha256
sha256sum pyproject.toml uv.lock export.py > exporter.sha256
cp model.onnx parity.json synthetic.json exporter.sha256 "$root/"
# Check newly persisted files before committing the manifest. The full bundle,
# including the original weights, is rechecked by check.sh and by the sidecar.
(cd "$root" && grep -v '  input/' "$work/outputs.sha256" | sha256sum --strict -c -)
cp outputs.sha256 "$root/"
if [[ ${1:-check} == check ]]; then
    # Reuse the same admission. Release the bulk copy before compiling the example.
    rm -- "$work/input/model.safetensors"
    cd "$repo"
    bash "$lab/oeg4/check.sh"
fi
