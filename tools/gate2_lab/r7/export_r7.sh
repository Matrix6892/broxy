#!/usr/bin/env bash
# Unified offline CPU smoke or FP32->Dynamic INT8 export for Round 7 (Audit C3 + python3 -O).
# Enforces FP32 R4 warm-start (max_weight_delta == 0.0), independent canary-dev-v2 callback,
# strict PyTorch<->ONNX FP32 parity (<= 5e-4), and Dynamic INT8 parity acceptance gate.
set -euo pipefail
umask 077

lab=$(realpath tools/gate2_lab)
r7="$lab/r7"
root=$(realpath .broxy/gate2-round7)
root_v2=$(realpath -m .broxy/gate2-round7-v2)
r4_dual3=$(realpath .broxy/gate2-round4/dual3)
small=$(realpath .broxy/gate2-round4/small-input)
models=$(realpath .broxy/gate2-round2/models)
job=$(realpath "${1:?bundle}")
mode=${2:?smoke or export}
ablation=${3:-recall-anchor}

[[ $mode == smoke || $mode == export ]]
[[ $ablation == recall-anchor || $ablation == warm-start-only ]]
[[ $(stat -f -c %T "${TMPDIR:?}") == tmpfs && ($job == "$root/"* || $job == "$root_v2/"*) ]]

exec 7<"$job"
flock -n 7
if [[ $mode == export ]]; then
    (cd "$job"; sha256sum --strict --quiet -c review.sha256 inputs.sha256 export.sha256)
    (cd "$job"; grep -Fxq confirmed released; sha256sum --strict --quiet -c checkpoint.sha256)
fi
(cd "$models"; sha256sum --strict --quiet -c checked.sha256)
(cd "$small"; sha256sum --strict --quiet -c SHA256SUMS)
(cd "$r4_dual3"; sha256sum --strict --quiet -c checkpoint.sha256)

work=$(mktemp -d "$TMPDIR/r7export.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
export UV_CACHE_DIR="${UV_CACHE_DIR:-$work/cache}"
export UV_PROJECT_ENVIRONMENT="${UV_PROJECT_ENVIRONMENT:-$work/venv}"
export HF_HOME="$work/hf"
export UV_PYTHON_DOWNLOADS=never UV_CONCURRENT_DOWNLOADS=2 HF_HUB_OFFLINE=1 TOKENIZERS_PARALLELISM=false
export CUDA_VISIBLE_DEVICES="" OMP_NUM_THREADS=3 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=3 RAYON_NUM_THREADS=2
export TMPDIR="$work" PYTHONDONTWRITEBYTECODE=1
export MALLOC_ARENA_MAX=2 MALLOC_TRIM_THRESHOLD_=131072
cd "$work"

project=$lab/cpu_export
if [[ ! -x "$UV_PROJECT_ENVIRONMENT/bin/python" ]]; then
    uv sync -q --locked --project "$project"
fi

canary_file=canary_dev_v2.jsonl
if [[ -f "$job/canary_dev_r7_v2.jsonl" && ! -L "$job/canary_dev_r7_v2.jsonl" ]]; then
    canary_file=canary_dev_r7_v2.jsonl
fi
cp "$r7"/{train_r7.py,train4_r7.py,canary_cb_r7.py,viterbi_r7.py,export_r7.py,validate_meta_r7.py} .
cp "$job"/{train.jsonl,val.jsonl,"$canary_file",experiment.toml} .

run_py() {
    uv run --offline --locked --project "$project" python -O "$@" > stats 2>&1 || {
        if [[ -s stage.txt ]]; then tail -1 stage.txt >&2; fi
        tail -25 stats >&2
        exit 1
    }
    cat stats
}

for role in teacher student; do
    if [[ $role == teacher ]]; then
        source=$models/RuModernBERT-base
        init_ckpt=$r4_dual3/teacher.safetensors
        mkdir -p teacher-config
        cp "$source/config.json" teacher-config/
    else
        source=$small
        init_ckpt=$r4_dual3/student.safetensors
    fi
    name=$(jq -er .id "$source/hf.json")
    expected=$(awk -F'"' -v key="$name" '$2==key && NF==5 {print $4}' experiment.toml)
    [[ $expected =~ ^[a-f0-9]{40}$ && $(jq -er .sha "$source/hf.json") == "$expected" ]]
    if [[ $mode == smoke ]]; then
        echo "=== R7 CPU SMOKE: $role ($ablation) ==="
        run_py train_r7.py --smoke7 "$role" "$source" "--$ablation" \
            --init-weights "$init_ckpt" --canary "$canary_file" --wall-budget-secs 2400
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
    extra_ckpt_args=(--canary "$canary_file")
    if [[ $role == student ]]; then
        extra_ckpt_args+=(--teacher-weights teacher.safetensors --teacher-meta teacher.json)
    fi
    python3 -O validate_meta_r7.py checkpoint "$role.json" "$name" "$epochs" "$role.safetensors" "${extra_ckpt_args[@]}"
    mkdir -p "$role"
    (
        cd "$role"
        ln -s ../train.jsonl ../val.jsonl "../$canary_file" ../train_r7.py ../train4_r7.py ../canary_cb_r7.py ../viterbi_r7.py ../export_r7.py .
        ln -s "../$role.safetensors" epoch.safetensors
        cp "../$role.json" epoch.json
        sed -e '/^student = /d' -e 's/^quantize_int8 = .*/quantize_int8 = false/' \
            -e "s|^model = .*|model = \"$name\"|" -e "s/^epochs = .*/epochs = $epochs/" ../experiment.toml > experiment.toml
        run_py train_r7.py --resume-export "$source"
        mv model.onnx float.onnx
        mv policy.json float.json
        jq -c --arg role "$role" '{role: $role, max_float_delta: .max_float_delta, repeated_bos_delta: .repeated_bos_delta, val_token_acc_float: .val_token_acc_float, selected_half_epoch: .selected_half_epoch, ablation_mode: .ablation_mode, max_init_weight_delta: .max_init_weight_delta}' float.json
    )
done

for role in teacher student; do
    (
        cd "$role"
        run_py export_r7.py "$role" --mode "$mode"
        sha256sum model.onnx tokenizer.json policy.json parity4.json > outputs.sha256
        if [[ $mode == smoke ]]; then
            python3 -O ../validate_meta_r7.py promote \
                "../$role.json" policy.json parity4.json "$role" \
                "$(jq -er .model policy.json)" "$(jq -er .revision policy.json)" 1 \
                --canary "../$canary_file" \
                --weights "../$role.safetensors" \
                --teacher-weights ../teacher.safetensors \
                --teacher-meta ../teacher.json \
                --allow-smoke
        else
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
