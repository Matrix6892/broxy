#!/usr/bin/env bash
# Run inside a RAM arena. No change to the active Broxy configuration.
set -euo pipefail
umask 077
base=$(realpath "$1")
job=$(realpath "$2")
data=$(realpath "$3")
source "$(git rev-parse --show-toplevel 2>/dev/null || pwd)/tools/build-slot.sh"
lib="$base/input/onnxruntime-linux-x64-1.32.0/lib/libonnxruntime.so"
bin="$CARGO_TARGET_DIR/debug/broxy-gate2d"
cargo build --offline --locked -q -p broxy-gate2d -p broxy-cli --bins
(cd "$job" && sha256sum -c outputs.sha256)
weights=$(awk '$2=="model.onnx"{print $1}' "$job/outputs.sha256")
tokenizer=$(awk '$2=="tokenizer.json"{print $1}' "$job/outputs.sha256")
policy=$(awk '$2=="policy.json"{print $1}' "$job/outputs.sha256")
if [[ -n $policy ]]; then weights="$weights:$policy"; fi
assets=("$lib" "$job" "$weights" "$tokenizer")
key=$(basename "$job")
if [[ -n ${GATE2_EVIDENCE_TAG:-} ]]; then
    [[ $GATE2_EVIDENCE_TAG =~ ^[a-z0-9_-]{1,30}$ ]]
    key="$key-$GATE2_EVIDENCE_TAG"
fi
extra=()
if [[ ${4:-all} == ablate ]]; then
    for split in val holdout challenge; do
        file="$data/$split.jsonl"
        if [[ $split == challenge ]]; then file="$base/input/challenge.jsonl"; fi
        "$bin" ablate "${assets[@]}" "$file" > "$base/evidence/$key-ablate-$split.json"
    done
    exit 0
fi
if [[ ${4:-all} == cascade ]]; then
    key="$key-cascade"
    extra=("${5:?second socket}")
fi
if [[ ${4:-all} == all || ${4:-all} == cascade ]]; then
for corpus in "$base/input/ru_gray_zone_corpus.jsonl" "$data/holdout.jsonl" "$base/input/challenge.jsonl"; do
    out="$base/evidence/$key-$(basename "$corpus" .jsonl).json"
    "$bin" eval "${assets[@]}" "$corpus" "${extra[@]}" > "$out"
    jq -c 'del(.score.failed_ids)' "$out"
done
fi
if [[ ${4:-all} == cascade ]]; then exit 0; fi
dir=$(mktemp -d "${TMPDIR:?}/g.XXXXXX")
export GATE2_TEST_SOCKET="$dir/g.sock"
server=serve
if [[ -n ${BROXY_LAB_VARIANT:-} ]]; then
    server=serve-lab
    [[ $BROXY_LAB_VARIANT =~ ^(bio|raw|conformal)$ ]]
    key="$key-$BROXY_LAB_VARIANT"
fi
"$bin" "$server" "${assets[@]}" "$GATE2_TEST_SOCKET" &
pid=$!
cleanup() {
    kill -TERM "$pid" 2>/dev/null || true
    wait "$pid" || true
    rm -f "$GATE2_TEST_SOCKET" "$dir/broxy.toml" "$dir/stress" "$dir/sealed"
    rmdir "$dir"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
for ((i=0;i<300;i++)); do
    if [[ -S $GATE2_TEST_SOCKET ]]; then break; fi
    kill -0 "$pid"
    sleep 0.1
done
[[ $(stat -c %a "$GATE2_TEST_SOCKET") == 600 ]]
printf 'profile="strict"\n[proxy]\nupstream="http://127.0.0.1:8000"\n[compliance.ru_152fz]\nenabled=true\ngate2_socket="%s"\n' "$GATE2_TEST_SOCKET" > "$dir/broxy.toml"
BROXY_SESSION_MODE=manual XDG_CONFIG_HOME="$dir" "$CARGO_TARGET_DIR/debug/broxy" doctor --config "$dir/broxy.toml" |
    grep 'Gate 2 local verifier:' | sed -E 's/ on .*/)/' | tee "$base/evidence/$key-doctor.txt"
grep '^VmHWM:' "/proc/$pid/status" | tee "$base/evidence/$key-rss.txt"
case "${4:-all}" in
    matrix)
        sha256sum --quiet -c "$base/evidence/runtime.sha256"
        sha256sum --quiet -c "$base/evidence/seal.sha256"
        (cd "$base/exclusions" && sha256sum --quiet -c checked.sha256)
        for split in r2 test; do
            suffix=sealed
            if [[ $split == r2 ]]; then suffix=sealed-r2; fi
            dst="$base/evidence/$key-$suffix.json"
            [[ ! -e $dst ]]
            bash tools/gate2_lab/seal.sh "$base/sealed" "$GATE2_TEST_SOCKET" "$base/exclusions" "$split" > "$dir/sealed"
            mv "$dir/sealed" "$dst"
        done
        result="$base/evidence/$key-stress"
        [[ ! -e $result.json && ! -e $result.latch ]]
        "$bin" stress "$GATE2_TEST_SOCKET" tools/gate2_lab/attack.toml "$job" "$base/exclusions" "$result.latch" "${5:?prior latch}" "${6:?prior digest}" > "$dir/stress"
        mv "$dir/stress" "$result.json" ;;
    sealed|sealed-r2)
        split=test
        if [[ $4 == sealed-r2 ]]; then split=r2; fi
        [[ ! -e $base/evidence/$key-$4.json ]]
        bash tools/gate2_lab/seal.sh "$base/sealed" "$GATE2_TEST_SOCKET" "${5:?frozen training inputs}" "$split" > "$dir/sealed"
        mv "$dir/sealed" "$base/evidence/$key-$4.json" ;;
    stress)
        result="$base/evidence/$key-stress"
        [[ ! -e $result.json && ! -e $result.latch ]]
        "$bin" stress "$GATE2_TEST_SOCKET" tools/gate2_lab/attack.toml "$job" "${5:?excluded inputs}" "$result.latch" "${6:--}" "${7:--}" > "$dir/stress"
        mv "$dir/stress" "$result.json" ;;
    prose)
        result="$base/evidence/$key-prose.json"
        repeated="$base/evidence/$key-repeated.json"
        [[ ! -e $result && ! -e $repeated && -z ${BROXY_LAB_REPEAT:-} ]]
        (cd "$base/exclusions" && sha256sum --quiet -c checked.sha256)
        "$CARGO_TARGET_DIR/debug/examples/prose" "$GATE2_TEST_SOCKET" "$job/tokenizer.json" "$base/exclusions" tools/gate2_lab/attack.toml > "$dir/stress"
        mv "$dir/stress" "$result"
        BROXY_LAB_REPEAT=1 "$CARGO_TARGET_DIR/debug/examples/prose" "$GATE2_TEST_SOCKET" "$job/tokenizer.json" "$base/exclusions" tools/gate2_lab/attack.toml > "$dir/stress"
        mv "$dir/stress" "$repeated" ;;
    visual)
        vis="$base/models/vision"
        (cd "$vis" && sha256sum --quiet -c checked.sha256)
        export VISUAL_LAB_TEST_SOCKET="$GATE2_TEST_SOCKET"
        cargo test --locked --offline -q --manifest-path tools/visual-lab/Cargo.toml --test cli two_live_gates_and_local_recovery -- --ignored --exact
        "$CARGO_TARGET_DIR/debug/visual-lab" --socket "$GATE2_TEST_SOCKET" --rounds 8 --export-pgm > "$base/evidence/$key-visual.json"
        hash=$(awk '$2=="model_int8.onnx"{print $1}' "$vis/checked.sha256")
        "$CARGO_TARGET_DIR/debug/examples/vision" "$lib" "$vis/model_int8.onnx" "$hash" "$TMPDIR/visual-lab" > "$base/evidence/$key-vision.json" ;;
    disconnect)
        cargo test -q --offline --locked -p broxy-gate2d --test stack cancelled_peer_frees_the_worker -- --ignored --exact --nocapture ;;
    all|smoke)
        cargo test -q --offline --locked -p broxy-gate2d --test stack live_model -- --ignored ;;
    *) exit 2 ;;
esac
grep '^VmHWM:' "/proc/$pid/status" > "$base/evidence/$key-${4:-all}-rss.txt"
grep -q 'READY' "$base/evidence/$key-doctor.txt"
