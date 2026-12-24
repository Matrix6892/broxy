#!/usr/bin/env bash
# Offline CPU FP32 -> Dynamic INT8 export + B4 parity gate for verified R5 teacher checkpoint.
set -euo pipefail
umask 077
lab=$(realpath tools/gate2_lab)
root=$(realpath .broxy/gate2-round5)
models=$(realpath .broxy/gate2-round2/models)
job=$(realpath "${1:?bundle}")
[[ $(stat -f -c %T "${TMPDIR:?}") == tmpfs && $job == "$root/"* ]]

exec 7<"$job"
flock -n 7
(
    cd "$job"
    grep -Fxq confirmed released
    sha256sum --strict --quiet -c review.sha256 inputs.sha256 export.sha256
    awk 'NR<=2 {print $3 "  " $1 ".part"}' outputs.txt | sha256sum --strict --quiet -c -
)
(cd "$models"; sha256sum --strict --quiet -c checked.sha256)

# Promote verified .part files to teacher.safetensors & teacher.json if not yet renamed
if [[ ! -f "$job/teacher.safetensors" ]]; then
    mv -n "$job/teacher.safetensors.part" "$job/teacher.safetensors"
    mv -n "$job/teacher.json.part" "$job/teacher.json"
    rm -f "$job/student.safetensors.part"
    (cd "$job" && sha256sum teacher.safetensors teacher.json > teacher.checkpoint.sha256)
fi
(cd "$job" && sha256sum --strict --quiet -c teacher.checkpoint.sha256)

work=$(mktemp -d "$TMPDIR/export-teacher.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
export UV_CACHE_DIR=$work/cache UV_PROJECT_ENVIRONMENT=$work/venv HF_HOME=$work/hf
export UV_PYTHON_DOWNLOADS=never UV_CONCURRENT_DOWNLOADS=2 HF_HUB_OFFLINE=1 TOKENIZERS_PARALLELISM=false
export CUDA_VISIBLE_DEVICES="" OMP_NUM_THREADS=3 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=3 RAYON_NUM_THREADS=2
export TMPDIR="$work" PYTHONDONTWRITEBYTECODE=1 MALLOC_ARENA_MAX=2 MALLOC_TRIM_THRESHOLD_=131072
cd "$work"

cp "$job"/{train.py,train4.py,train.jsonl,val.jsonl,experiment.toml} .
cp "$lab/r5/export_r5.py" export.py
ln -s "$job/teacher.safetensors" teacher.safetensors
cp "$job/teacher.json" .

source=$models/RuModernBERT-base
name=$(jq -er .id "$source/hf.json")
epochs=$(awk '/^epochs =/{print $3}' experiment.toml)
revision=$(awk -F'"' -v key="$name" '$2==key && NF==5 {print $4}' experiment.toml)
[[ $revision =~ ^[a-f0-9]{40}$ && $(jq -er .sha "$source/hf.json") == "$revision" ]]
python3 "$lab/r5/validate_meta.py" checkpoint teacher.json "$name" "$epochs"

# 1. FP32 ONNX export + PyTorch vs ONNX parity (atol=5e-4, ORT_ENABLE_BASIC)
project=$lab/cpu_export
uv sync -q --locked --project "$project"
mkdir teacher
(
    cd teacher
    ln -s ../train.jsonl ../val.jsonl ../train.py ../export.py .
    ln -s ../teacher.safetensors epoch.safetensors
    cp ../teacher.json epoch.json
    sed -e '/^student = /d' -e 's/^quantize_int8 = .*/quantize_int8 = false/' -e "s|^model = .*|model = \"$name\"|" -e "s/^epochs = .*/epochs = $epochs/" ../experiment.toml > experiment.toml
    uv run --locked --project "$project" python train.py --resume-export "$source" > stats 2>&1 || {
        tail -20 stats >&2
        exit 1
    }
    tail -1 stats
    mv model.onnx float.onnx
    mv policy.json float.json
)

# 2. Dynamic INT8 quantization + B4 acceptance gate
rm -rf -- "$work/cache" "$work/venv"
project=$lab/quant4
uv sync -q --locked --project "$project"
(
    cd teacher
    uv run --locked --project "$project" python export.py teacher --mode export | tee parity.out
    python3 "$lab/r5/validate_meta.py" promote ../teacher.json policy.json parity4.json teacher "$name" "$revision" "$epochs"
    sha256sum model.onnx tokenizer.json policy.json parity4.json > outputs.sha256
    out="$job-teacher-model"
    rm -rf "$out"
    mkdir -p "$out"
    cp model.onnx tokenizer.json policy.json parity4.json outputs.sha256 "$out/"
    (cd "$out" && sha256sum --strict --quiet -c outputs.sha256)
    rm -f float.onnx model.onnx
)
echo "R5 teacher Dynamic INT8 exported, parity-gated, and sealed at $job-teacher-model"
date -u
