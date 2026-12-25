#!/usr/bin/env bash
# Run from the repository root. Each command uses a fresh Vint scratch area.
set -euo pipefail
umask 077
export PATH="$HOME/.cargo/bin:$PATH" CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0
export RUSTC_WRAPPER= CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
lab=tools/gate2_lab
run_in_slot() {
    local reserve=$1; shift
    if [[ ${VINT_RAMSHIFT_ACTIVE:-} == 1 && ${VINT_ARENA_SHIM_ACTIVE:-} == 1 ]]; then
        "$@"
    else
        "$HOME/.local/bin/vint-ramshift" --pool 2 --reserve-bytes "$reserve" -- "$@"
    fi
}
stage=$1
base=$2
[[ $base =~ ^\.broxy/gate2-[A-Za-z0-9_-]+$ ]]
case "$stage" in
    prepare)
        mkdir "$base"
        mkdir "$base"/{input,evidence,job}
        cp tools/gate2_eval/ru_gray_zone_corpus.jsonl "$base/input/"
        cmp tools/gate2_eval/ru_gray_zone_corpus.jsonl "$base/input/ru_gray_zone_corpus.jsonl"
        cp tools/gate2_lab/challenge.jsonl "$base/input/"
        cmp tools/gate2_lab/challenge.jsonl "$base/input/challenge.jsonl"
        model=$(awk -F'"' '/^model /{print $2}' "$lab/experiment.toml")
        [[ $model == deepvk/RuModernBERT-base || $model == cointegrated/rubert-tiny2 ]]
        rev=$(awk -F'"' -v m="$model" '$2==m && NF==5 {print $4}' "$lab/experiment.toml")
        [[ $rev =~ ^[a-f0-9]{40}$ ]]
        curl -fsSL --max-time 60 "https://huggingface.co/$model/resolve/$rev/tokenizer.json" -o "$base/input/base-tokenizer.json"
        run_in_slot 1500000000 bash "$lab/factory.sh" build-data "$base"
        cp "$lab"/{colab.sh,job.py,lease.py,train.py,uv.sha256,uv.lock,experiment.toml,pyproject.toml} "$base/data/train.jsonl" "$base/data/val.jsonl" "$base/job/"
        cd "$base/job"
        sha256sum train.jsonl val.jsonl train.py uv.lock uv.sha256 experiment.toml pyproject.toml > inputs.sha256
        sha256sum inputs.sha256 job.py lease.py colab.sh > review.sha256
        sha256sum review.sha256 ;;
    build-data)
        source "$(git rev-parse --show-toplevel 2>/dev/null || pwd)/tools/build-slot.sh"
        test -n "${CARGO_TARGET_DIR:?}"
        cargo build --offline --locked -p broxy-gate2d
        bin="$CARGO_TARGET_DIR/debug/broxy-gate2d"
        length=$(awk '/^max_len /{print $3}' "$lab/experiment.toml")
        "$bin" generate "$lab" "$base/data"
        "$bin" preflight "$base/input/base-tokenizer.json" "$base/data/train.jsonl" "$length"
        "$bin" preflight "$base/input/base-tokenizer.json" "$base/data/val.jsonl" "$length"
        sha256sum "$base"/{input/*,data/*} > "$base/evidence/sources.sha256" ;;
    cycle)
        # A reviewed training run only. Keep independent diagnostics on rejection.
        [[ -z ${GATE2_EVIDENCE_TAG:-} ]]
        decision=0
        bash "$lab/factory.sh" train "$base" "${3:?reviewed SHA required}" || decision=$?
        if ((decision!=0 && decision!=3)); then exit "$decision"; fi
        test -s "$base/evidence/job-admission.json"
        bash "$lab/factory.sh" mine "$base"
        bash "$lab/factory.sh" ablate "$base"
        bash "$lab/factory.sh" stress "$base" "${4:--}" "${5:--}"
        bash "$lab/factory.sh" freeze "$base"
        bash "$lab/factory.sh" sealed "$base"
        bash "$lab/decision.sh" "$base" job ;;
    train)
        # Supply the reviewed digest from a different channel than the incoming files.
        "$HOME/.local/bin/vint-ramshift" --reserve-bytes 536870912 -- bash "$base/job/colab.sh" "$base/job" "${3:?reviewed SHA required}"
        bash "$lab/factory.sh" evaluate "$base" ;;
    freeze)
        mkdir -p "$base/sealed"
        bash "$lab/seal.sh" "$base/sealed" fetch
        run_in_slot 3221225472 bash "$lab/factory.sh" build-freeze "$base" ;;
    build-freeze)
        source "$(git rev-parse --show-toplevel 2>/dev/null || pwd)/tools/build-slot.sh"
        cargo build --locked --offline -q -p broxy-gate2d
        bash "$lab/seal.sh" "$base/sealed" freeze "$base/job"
        sha256sum "$base/sealed/selection.json" ;;
    sealed|stress|ablate)
        sha256sum -c "$base/evidence/sources.sha256"
        if [[ $stage == sealed ]]; then
            mkdir -p "$base/sealed"
            bash "$lab/seal.sh" "$base/sealed" fetch
        fi
        run_in_slot 3221225472 bash "$lab/bench-onnx.sh" "$base" "$base/job" "$base/data" "$stage" "$base/job" "${3:--}" "${4:--}" ;;
    gguf|organize|cascade)
        kind=${3:-0.8B}
        spec=${4:-ngram-simple}
        [[ $kind == 0.8B || $kind == 2B ]]
        [[ $spec == none || $spec == ngram-simple ]]
        if [[ $stage == cascade ]]; then
            sha256sum -c "$base/evidence/sources.sha256"
            bash "$lab/fetch.sh" "$base/input" ort
        fi
        bash "$lab/fetch.sh" "$base/input" llama
        bash "$lab/fetch.sh" "$base/input" openmp "$(realpath "$lab/libgomp.sha")"
        bash "$lab/fetch.sh" "$base/input" "$kind"
        run_in_slot 3221225472 bash "$lab/bench-gguf.sh" "$base" "$kind" "$base/data" "$spec" "$stage" "$base/job" ;;
    mine)
        # Only aggregate IDs go into the local failure list. Never reuse benchmark text.
        key=${3:-job}
        [[ $key =~ ^[A-Za-z0-9_-]+$ ]]
        for split in ru_gray_zone_corpus holdout challenge; do
            file="$base/input/$split.jsonl"
            if [[ $split == holdout ]]; then file="${4:-$base/data}/holdout.jsonl"; fi
            jq -s -e --slurpfile report "$base/evidence/$key-$split.json" -f "$lab/slices.jq" "$file" > "$base/evidence/$key-$split-slices.json"
        done
        jq -s -e '{
            leaks: (map(.score.leak_ids) | add | unique),
            clean: (map(.score.clean_fp_ids) | add | unique),
            blocks: (map(.score.block_ids) | add | unique),
            all: (map(.score.failed_ids) | add | unique)
        }' "$base/evidence/$key-ru_gray_zone_corpus.json" "$base/evidence/$key-holdout.json" "$base/evidence/$key-challenge.json" > "$base/evidence/$key-mining.json"
        jq 'map_values(length)' "$base/evidence/$key-mining.json" ;;
    recover)
        "$HOME/.local/bin/vint-ramshift" --reserve-bytes 536870912 -- bash "$base/job/colab.sh" "$base/job" "${3:?reviewed SHA required}" recover ;;
    evaluate)
        sha256sum -c "$base/evidence/sources.sha256"
        bash "$lab/fetch.sh" "$base/input" ort
        run_in_slot 3221225472 bash "$lab/bench-onnx.sh" "$base" "$base/job" "$base/data"
        bash "$lab/accept.sh" "$base" job ;;
    *) exit 2 ;;
esac
