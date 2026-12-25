#!/usr/bin/env bash
# Offline ONNX diagnostics and recovery in an admitted Vint RAM slot.
set -euo pipefail
umask 077
mode=${1:?probe or resume}
job=$(realpath "${2:?bundle}")
source=$(realpath "${3:?pinned local model}")
lab=$(realpath tools/gate2_lab)
[[ $mode == probe || $mode == resume ]]
exec 9<"$job"
flock -n 9
cd "$job"
[[ ${4:-} =~ ^[a-f0-9]{64}$ ]]
echo "$4  review.sha256" | sha256sum -c -
sha256sum --quiet -c review.sha256
sha256sum --quiet -c inputs.sha256
model=$(awk -F'"' '/^model /{print $2}' experiment.toml)
revision=$(awk -F'"' -v key="$model" '$2==key && NF==5 {print $4}' experiment.toml)
[[ $revision =~ ^[0-9a-f]{40}$ && $(jq -er .sha "$source/hf.json") == "$revision" ]]
[[ $(jq -er .id "$source/hf.json") == "$model" ]]
for f in config.json tokenizer_config.json special_tokens_map.json tokenizer.json spm.model model.safetensors pytorch_model.bin; do
    if [[ ! -f $source/$f ]]; then continue; fi
    if [[ $mode == resume && ( $f == model.safetensors || $f == pytorch_model.bin ) ]]; then continue; fi
    lfs=$(jq -r --arg n "$f" '.siblings[]|select(.rfilename==$n)|.lfs.sha256 // empty' "$source/hf.json")
    if [[ $lfs ]]; then
        echo "$lfs  $source/$f" | sha256sum -c -
    else
        expected=$(jq -er --arg n "$f" '.siblings[]|select(.rfilename==$n)|.blobId' "$source/hf.json")
        [[ $(git hash-object "$source/$f") == "$expected" ]]
    fi
done
dir=$(mktemp -d "${TMPDIR:?}/export.XXXXXX")
export UV_CACHE_DIR="$dir/cache" UV_PROJECT_ENVIRONMENT="$dir/venv" HF_HOME="$dir/hf"
export UV_CONCURRENT_DOWNLOADS=2 HF_HUB_OFFLINE=1 OMP_NUM_THREADS=4 OPENBLAS_NUM_THREADS=2 MKL_NUM_THREADS=4
export RAYON_NUM_THREADS=2
cp train.py train.jsonl val.jsonl experiment.toml "$dir/"
flag=--export-probe
if [[ $mode == resume ]]; then
    [[ ! -e outputs.sha256 && -f released ]] && grep -Fxq confirmed released || exit 1
    sha256sum --quiet -c checkpoint.sha256
    [[ -f epoch.safetensors && ! -L epoch.safetensors ]]
    ln -s "$job/epoch.safetensors" "$dir/epoch.safetensors"
    cp epoch.json "$dir/"
    flag=--resume-export
fi
if [[ $model == microsoft/mdeberta-v3-base ]]; then
        # Reuse the reviewed loader, validation set and calibration, require semantic equivalence.
        # Stream the embedding table and use the sidecar session settings on CPU.
        grep -Fq 'def order_branches(' train.py
        grep -Fxq 'session = open_model("float.onnx")' train.py
        grep -Fxq 'stage("calibrate")' train.py
        {
            sed -e '/^stage("export")$/,$d' \
                -e 's/from safetensors.torch import load_model/from safetensors.torch import load_file/' \
                -e 's/load_model(net, "epoch.safetensors", strict=True, device="cpu")/net.load_state_dict(load_file("epoch.safetensors", device="cpu"), strict=True, assign=True)/' train.py
            cat "$lab/cpu_export/mdeberta.export" "$lab/cpu_export/semantic.py"
            echo 'parity = Parity()'
            sed -n '/^# Probe real token sequences/,/^del session$/p' train.py |
                sed 's/np.testing.assert_allclose(actual, expected, atol=5e-4, rtol=0.0)/parity.check(actual, expected)/'
            cat "$lab/cpu_export/mdeberta.quantize"
            sed -n '/^stage("calibrate")$/,$p' train.py |
                sed '/^Path("policy.json")/i policy["semantic_parity"] = parity.finish(threshold, 0.04, conformal, len(val)+3)'
        } > "$dir/train.py"
        sha256sum "$dir/train.py" | cut -d' ' -f1 > "$job/$mode-code.sha256"
fi
cd "$dir"
uv="$HOME/.local/bin/uv"
"$uv" sync --locked --project "$lab/cpu_export" --python 3.12 --quiet
"$uv" run --locked --project "$lab/cpu_export" --python 3.12 python -I train.py "$flag" "$source" > stats || {
    grep -Ex 'tokenizer|alignment|weights|export|parity(-[0-9a-z-]+)?|quantize|calibrate' stage.txt || true
    grep -E '^(trace_rss|parity [0-9]+ [0-9]+ |verified_embedding)' stats | tail -5
    exit 1
}
if [[ $mode == resume ]]; then
    sha256sum model.onnx tokenizer.json policy.json > outputs.sha256
    cp model.onnx tokenizer.json policy.json "$job/"
    (cd "$job" && sha256sum -c "$dir/outputs.sha256")
    cp outputs.sha256 "$job/outputs.sha256"
fi
cp stats "$job/$mode-export.log"
tail -1 stats
