#!/usr/bin/env bash
# Run data / freeze / evaluate inside one Vint RAM arena, bundle outside.
set -euo pipefail
umask 077
lab=tools/gate2_lab
base=${2:?experiment directory}
[[ $base =~ ^\.broxy/gate2-[A-Za-z0-9_-]+$ ]]
data=${3:?data label}
[[ $data =~ ^[a-z][a-z0-9_-]+$ ]]
cfg=$lab/round2.toml
root="$base/$data"
bin="${CARGO_TARGET_DIR:-/dev/null}/debug/broxy-gate2d"
case "$1" in
    prepare)
        mkdir "$base"
        mkdir "$base"/{evidence,sealed,input,models}
        for arch in RuModernBERT-base RuModernBERT-small mmBERT-base mmBERT-small mdeberta-v3-base; do
            case "$arch" in
                Ru*) repo=deepvk/$arch ;;
                mm*) repo=jhu-clsp/$arch ;;
                mdeberta*) repo=microsoft/$arch ;;
            esac
            dir="$base/models/$arch"
            mkdir "$dir"
            rev=$(awk -F'"' -v k="$repo" '$2==k && NF==5{print $4}' "$cfg")
            [[ $rev =~ ^[0-9a-f]{40}$ ]]
            curl -fsSL --max-time 60 "https://huggingface.co/api/models/$repo/revision/$rev?blobs=true" -o "$dir/hf.json"
            [[ $(jq -er .sha "$dir/hf.json") == "$rev" ]]
            files=(config.json tokenizer_config.json)
            if [[ $arch == mdeberta-v3-base ]]; then
                files+=(spm.model)
            else
                files+=(tokenizer.json special_tokens_map.json)
            fi
            for asset in "${files[@]}"; do
                curl -fsSL --max-time 120 "https://huggingface.co/$repo/resolve/$rev/$asset" -o "$dir/$asset"
                gitid=$(jq -er --arg n "$asset" '.siblings[]|select(.rfilename==$n)|.blobId' "$dir/hf.json")
                lfs=$(jq -r --arg n "$asset" '.siblings[]|select(.rfilename==$n)|.lfs.sha256 // empty' "$dir/hf.json")
                if [[ -n $lfs ]]; then
                    echo "$lfs  $dir/$asset" | sha256sum -c -
                else
                    [[ $(git hash-object "$dir/$asset") == "$gitid" ]]
                fi
            done
        done
        (cd "$base/models" && sha256sum */*.json mdeberta-v3-base/spm.model > checked.sha256)
        cp tools/gate2_eval/ru_gray_zone_corpus.jsonl "$lab/challenge.jsonl" "$base/input/"
        bash "$lab/fetch.sh" "$base/input" ort
        sha256sum "$base"/input/{*.jsonl,onnxruntime-*/lib/libonnxruntime.so} > "$base/evidence/runtime.sha256" ;;
    data)
        (cd "$base/models" && sha256sum --quiet -c checked.sha256)
        test -n "${TMPDIR:?}" && test -n "${CARGO_TARGET_DIR:?}"
        cargo build --offline --locked -q -p broxy-gate2d
        temp=$(mktemp -d "$TMPDIR/inputs.XXXXXX")
        cp "$lab"/*.txt "$temp/"
        cp "$cfg" "$temp/experiment.toml"
        for arch in RuModernBERT-base RuModernBERT-small; do
            tok="$base/models/$arch/tokenizer.json"
            rev=$(awk -F'"' -v k="deepvk/$arch" '$2==k && NF==5{print $4}' "$cfg")
            [[ $rev =~ ^[0-9a-f]{40}$ && $(jq -er .sha "$base/models/$arch/hf.json") == "$rev" ]]
            if [[ $arch == RuModernBERT-base ]]; then "$bin" generate "$temp" "$root" "$tok"; fi
            "$bin" preflight "$tok" "$root/train.jsonl" 1024
            "$bin" preflight "$tok" "$root/val.jsonl" 512
        done
        sha256sum "$lab"/*.txt "$cfg" "$base"/models/RuModernBERT-*/tokenizer.json "$root"/*.jsonl > "$root/data.sha256"
        jq -sc '[.[]|select(.text|contains("\n\n"))]|[length,(map(select(.gold_spans|length>0))|length)]' "$root/train.jsonl" ;;
    bundle)
        sha256sum --quiet -c "$root/data.sha256"
        label=${4:?label}
        model=${5:?model}
        loss=${6:-focal_margin}
        hybrid=${7:-false}
        gpu=${8:-A100}
        [[ $label =~ ^[a-z][a-z0-9_-]+$ && $model =~ ^(deepvk/RuModernBERT-(base|small)|jhu-clsp/mmBERT-(base|small)|microsoft/mdeberta-v3-base)$ ]]
        [[ $loss =~ ^(focal_margin|weighted)$ && $hybrid =~ ^(true|false)$ && $gpu =~ ^(A100|L4|T4)$ ]]
        dest="$base/$label"
        mkdir "$dest"
        if [[ -f $root/assembled.toml ]]; then
            grep -Fq "  $root/assembled.toml" "$root/data.sha256"
            cfg="$root/assembled.toml"
        fi
        cp "$lab"/{colab.sh,job.py,lease.py,train.py,uv.sha256,uv.lock,pyproject.toml} "$root"/{train,val}.jsonl "$dest/"
        if [[ $model == microsoft/mdeberta-v3-base ]]; then
            sed -i '/^stage("weights")$/r tools/gate2_lab/mdeberta.pilot' "$dest/train.py"
            sed -i 's/tokenizer|alignment|weights/tokenizer|alignment|pilot|pilot-export|weights/' "$dest/colab.sh"
        fi
        sed -e "s|^model .*|model = \"$model\"|" -e "s|^gpu .*|gpu = \"$gpu\"|" \
            -e "s|^loss .*|loss = \"$loss\"|" -e "s|^jepa .*|jepa = $hybrid|" "$cfg" > "$dest/experiment.toml"
        cd "$dest"
        sha256sum train.jsonl val.jsonl train.py uv.lock uv.sha256 experiment.toml pyproject.toml > inputs.sha256
        sha256sum inputs.sha256 job.py lease.py colab.sh > review.sha256
        sha256sum review.sha256 ;;
    freeze)
        old=${4:?prior experiment}
        (cd "$old/exclusions" && sha256sum --quiet -c checked.sha256)
        sha256sum --quiet -c "$root/data.sha256"
        mkdir "$base/exclusions"
        for split in train val; do
            cat "$old/exclusions/$split.jsonl" "$root/$split.jsonl" > "$base/exclusions/$split.jsonl"
        done
        (cd "$base/exclusions" && sha256sum train.jsonl val.jsonl > checked.sha256)
        mkdir -p "$base/sealed"
        cp "$old"/sealed/{nerel.tgz,select.sql,strings.os} "$base/sealed/"
        for split in r2 test; do
            bash "$lab/seal.sh" "$base/sealed" freeze "$base/exclusions" "$split"
        done
        sha256sum "$base"/sealed/selection*.json > "$base/evidence/seal.sha256" ;;
    cycle)
        label=${4:?bundle name}
        [[ $label =~ ^[a-z][a-z0-9_-]+$ ]]
        [[ -z ${BROXY_LAB_VARIANT:-} && -z ${GATE2_EVIDENCE_TAG:-} ]]
        latch=${6:?prior latch}
        digest=${7:?prior digest}
        [[ $digest =~ ^[0-9a-f]{64}$ && $(sha256sum "$latch" | cut -d' ' -f1) == "$digest" ]]
        bash "$lab/matrix.sh" train "$base" "$data" "$label" "${5:?reviewed SHA-256}"
        "$HOME/.local/bin/vintctl-rs" arena run --reserve-bytes 3221225472 --name broxy-r2-audit -- \
            env RUSTC_WRAPPER= CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 \
            bash "$lab/matrix.sh" assess "$base" "$data" "$label" "$latch" "$digest" ;;
    assess)
        label=${4:?bundle name}
        [[ $label =~ ^[a-z][a-z0-9_-]+$ ]]
        [[ -z ${BROXY_LAB_VARIANT:-} && -z ${GATE2_EVIDENCE_TAG:-} ]]
        bash "$lab/matrix.sh" evaluate "$base" "$data" "$base/$label" "${5:?prior latch}" "${6:?prior digest}"
        bash "$lab/matrix.sh" admission "$base" "$data" "$label" ;;
    admission)
        label=${4:?bundle name}
        [[ $label =~ ^[a-z][a-z0-9_-]+$ ]]
        [[ -z ${BROXY_LAB_VARIANT:-} && -z ${GATE2_EVIDENCE_TAG:-} ]]
        sha256sum --quiet -c "$root/data.sha256"
        sha256sum --quiet -c "$base/evidence/runtime.sha256"
        bash "$lab/bench-onnx.sh" "$base" "$base/$label" "$root" all
        bash "$lab/accept.sh" "$base" "$label" || { code=$?; [[ $code == 3 ]] || exit "$code"; }
        bash "$lab/decision.sh" "$base" "$label" matrix ;;
    train|recover)
        label=${4:?label}
        [[ $label =~ ^[a-z][a-z0-9_-]+$ ]]
        job="$base/$label"
        extra=()
        # Recovery still verifies the approved bundle and UUID. A newer corpus
        # or a missing evaluation directory must never prevent VM cleanup.
        if [[ $1 == recover ]]; then
            extra=(recover)
        else
            sha256sum --quiet -c "$root/data.sha256"
            sha256sum --quiet -c "$base/evidence/seal.sha256"
        fi
        code=0
        "$HOME/.local/bin/vintctl-rs" inhibit --name broxy-r45-colab --ttl 7500 -- \
            bash "$lab/poll45.sh" "$job" "${5:?independently approved SHA-256}" "${extra[@]}" </dev/null || code=$?
        # Older reviewed immutable bundles checked two empty inventories.
        # Treat a timed-out assignment as unknown until the endpoint is accounted for.
        if [[ -e $job/session.id && ! -e $job/endpoint.sha256 && ! -e $job/refused ]]; then
            if [[ -e $job/released ]]; then mv "$job/released" "$job/unconfirmed"; fi
            exit 70
        fi
        exit "$code" ;;
    evaluate)
        job=${4:?bundle folder}
        sha256sum --quiet -c "$root/data.sha256"
        sha256sum --quiet -c "$base/evidence/runtime.sha256"
        sha256sum --quiet -c "$base/evidence/seal.sha256"
        bash "$lab/bench-onnx.sh" "$base" "$job" "$root" matrix "${5:?frozen latch}" "${6:?prior digest}" ;;
    *) exit 2 ;;
esac
