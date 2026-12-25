#!/usr/bin/env bash
# Offline CPU smoke or FP32->Dynamic INT8 export from Colab GPU checkpoints for Round 6.
set -euo pipefail
umask 077
lab=$(realpath tools/gate2_lab)
root=$(realpath .broxy/gate2-round6)
small=$(realpath .broxy/gate2-round4/small-input)
models=$(realpath .broxy/gate2-round2/models)
job=$(realpath "${1:?bundle}")
mode=${2:?smoke or export}
[[ $mode == smoke || $mode == export ]]
[[ $(stat -f -c %T "${TMPDIR:?}") == tmpfs && $job == "$root/"* ]]
exec 7<"$job"
flock -n 7
(cd "$job"; sha256sum --strict --quiet -c review.sha256 inputs.sha256 export.sha256)
(cd "$models"; sha256sum --strict --quiet -c checked.sha256)
(cd "$small"; sha256sum --strict --quiet -c SHA256SUMS)
if [[ $mode == export ]]; then
    (cd "$job"; grep -Fxq confirmed released; sha256sum --strict --quiet -c checkpoint.sha256)
fi
work=$(mktemp -d "$TMPDIR/export.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
export UV_CACHE_DIR=$work/cache UV_PROJECT_ENVIRONMENT=$work/venv HF_HOME=$work/hf
export UV_PYTHON_DOWNLOADS=never UV_CONCURRENT_DOWNLOADS=2 HF_HUB_OFFLINE=1 TOKENIZERS_PARALLELISM=false
export CUDA_VISIBLE_DEVICES="" OMP_NUM_THREADS=3 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=3 RAYON_NUM_THREADS=2
export TMPDIR="$work" PYTHONDONTWRITEBYTECODE=1
cd "$work"
export MALLOC_ARENA_MAX=2 MALLOC_TRIM_THRESHOLD_=131072
project=$lab/cpu_export
uv sync -q --locked --project "$project"
cp "$job"/{train.py,train4.py,train.jsonl,val.jsonl,experiment.toml} .
cp "$lab/r6/export_r6.py" export.py
run_training() {
    uv run --locked --project "$project" python "$@" > stats 2>&1 || {
        if [[ -s stage.txt ]]; then tail -1 stage.txt >&2; fi
        tail -14 stats >&2
        exit 1
    }
    tail -1 stats
}
for role in teacher student; do
    if [[ $role == teacher ]]; then
        source=$models/RuModernBERT-base
        mkdir teacher-config
        cp "$source/config.json" teacher-config/
    else
        source=$small
    fi
    name=$(jq -er .id "$source/hf.json")
    expected=$(awk -F'"' -v key="$name" '$2==key && NF==5 {print $4}' experiment.toml)
    [[ $expected =~ ^[a-f0-9]{40}$ && $(jq -er .sha "$source/hf.json") == "$expected" ]]
    for f in config.json tokenizer_config.json special_tokens_map.json tokenizer.json model.safetensors; do
        lfs=$(jq -r --arg n "$f" '.siblings[]|select(.rfilename==$n)|.lfs.sha256 // empty' "$source/hf.json")
        if [[ -n $lfs ]]; then
            echo "$lfs  $source/$f" | sha256sum --quiet -c -
        else
            [[ $(git hash-object --no-filters "$source/$f") == "$(jq -er --arg n "$f" '.siblings[]|select(.rfilename==$n)|.blobId' "$source/hf.json")" ]]
        fi
    done
    if [[ $mode == smoke ]]; then
        run_training train.py --smoke4 "$role" "$source"
        jq -c '[.role,.steps,.updates,.last_loss]' "$role.json"
    else
        [[ -f $job/$role.safetensors && ! -L $job/$role.safetensors ]]
        ln -s "$job/$role.safetensors" "$role.safetensors"
        cp "$job/$role.json" .
    fi
done
for role in teacher student; do
    if [[ $role == teacher ]]; then source=$models/RuModernBERT-base; else source=$small; fi
    name=$(jq -er .id "$source/hf.json")
    epochs=$(awk '/^epochs =/{print $3}' experiment.toml)
    if [[ $mode == smoke ]]; then epochs=1; fi
    python3 "$lab/r6/validate_meta.py" checkpoint "$role.json" "$name" "$epochs"
    mkdir "$role"
    (
        cd "$role"
        ln -s ../train.jsonl ../val.jsonl ../train.py ../export.py .
        ln -s "../$role.safetensors" epoch.safetensors
        cp "../$role.json" epoch.json
        sed -e '/^student = /d' -e 's/^quantize_int8 = .*/quantize_int8 = false/' -e "s|^model = .*|model = \"$name\"|" -e "s/^epochs = .*/epochs = $epochs/" ../experiment.toml > experiment.toml
        run_training train.py --resume-export "$source"
        mv model.onnx float.onnx
        mv policy.json float.json
        jq -c --arg role "$role" '{role: $role, max_float_delta: .max_float_delta, repeated_bos_delta: .repeated_bos_delta, val_token_acc_float: .val_token_acc_float}' float.json
    )
    if [[ $mode == smoke ]]; then rm "$role.safetensors"; fi
done
rm -rf -- "$work/cache" "$work/venv"
project=$lab/quant4
uv sync -q --locked --project "$project"
for role in teacher student; do
    (
        cd "$role"
        run_training export.py "$role" --mode "$mode"
        sha256sum {model.onnx,tokenizer.json,policy.json,parity4.json} > outputs.sha256
        if [[ $mode == export ]]; then
            out="$job/$role"
            mkdir "$out"
            cp model.onnx tokenizer.json policy.json parity4.json "$out/"
            (cd "$out"; sha256sum --strict --quiet -c "$work/$role/outputs.sha256")
            cp outputs.sha256 "$out/"
        fi
        rm -f float.onnx model.onnx
    )
done
date -u
