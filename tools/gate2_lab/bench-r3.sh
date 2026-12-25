#!/usr/bin/env bash
# Inside an admitted RAM slot, from project root. No production config.
set -euo pipefail
umask 077
root=${1:?working directory}
id=${2:?run label}
mode=${3:?exact hybrid adaptive strict}
reserve=${4:?true or false}
signals=${5:?true or false}
shift 5
[[ $id =~ ^[a-z0-9_-]+$ && $mode =~ ^(exact|hybrid|adaptive|strict)$ && $reserve =~ ^(true|false)$ && $signals =~ ^(true|false)$ ]]
(( $#>=1 && $#<=2 ))
e="$root/evidence"
old=.broxy/gate2-round2
sha256sum --quiet -c "$old/evidence/runtime.sha256"
sha256sum --quiet -c "$old/evidence/seal.sha256"
bin="$CARGO_TARGET_DIR/debug/broxy-gate2d"
lib="$old/input/onnxruntime-linux-x64-1.32.0/lib/libonnxruntime.so"
dir=$(mktemp -d "${TMPDIR:?}/bench.XXXXXX")
out="$e/$id"
mkdir "$out"
for d in "$@"; do
    [[ $d =~ ^\.broxy/gate2-[a-z0-9_-]+/[a-z0-9_-]+$ ]]
    file=$d/outputs.sha256
    (cd "$d" && sha256sum --quiet -c outputs.sha256)
    w=$(awk '$2=="model.onnx"{print $1}' "$file")
    p=$(awk '$2=="policy.json"{print $1}' "$file")
    t=$(awk '$2=="tokenizer.json"{print $1}' "$file")
    [[ $w =~ ^[a-f0-9]{64}$ && $p =~ ^[a-f0-9]{64}$ && $t =~ ^[a-f0-9]{64}$ ]]
    floor=null
    if [[ $reserve == true || $mode == adaptive ]]; then
        fit=${R3_CALIBRATION_DIR:-$root}
        if [[ $fit == "$root" ]]; then
            sha256sum --strict --quiet -c "$root/calibration.sha256"
        else
            sha256sum --strict --quiet -c "$fit/split.sha256"
        fi
        key=$(sha256sum "$fit/calibration.tsv" "$d/outputs.sha256" | sha256sum | cut -d' ' -f1)
        record="$e/$key-calibration.json"
        if [[ ! -e $record ]]; then
            "$bin" calibrate "$lib" "$d" "$w:$p" "$t" "$fit/calibration.tsv" > "$dir/fit"
            jq -e '.positive >= 300 and .safe_below >= 0 and .safe_below <= 0.05' "$dir/fit" >/dev/null
            mv "$dir/fit" "$record"
        fi
        floor=$(jq -er .safe_below "$record")
    fi
    jq -nc --arg folder "$d" --arg weights "$w:$p" --arg tokenizer "$t" --argjson safe_below "$floor" \
        '{folder:$folder,weights:$weights,tokenizer:$tokenizer,safe_below:$safe_below}' >> "$dir/assets"
done
markers=${R3_MARKERS:-words}
[[ $markers == words || $markers == codes ]]
jq -s --arg markers "$markers" --arg runtime "$lib" --arg mode "$mode" --argjson signals "$signals" --argjson reserve "$reserve" \
    '{runtime:$runtime,markers:$markers,mode:$mode,signals:$signals,reserve:$reserve,models:.}' "$dir/assets" > "$out/policy.json"
socket=$dir/g.sock
trace=$dir/route
"$bin" bench-policy "$out/policy.json" "$socket" "$trace" &
pid=$!
cleanup() {
    kill -TERM "$pid" 2>/dev/null || true
    wait "$pid" || true
    rm -f "$socket" "$trace" "$dir/broxy.toml" "$dir/assets" "$dir/result"
    rmdir "$dir"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
for ((i=0;i<1800;i++)); do
    if [[ -S $socket ]]; then break; fi
    kill -0 "$pid"
    sleep 0.1
done
[[ $(stat -c %a "$socket") == 600 ]]
printf 'profile="strict"\n[proxy]\nupstream="http://127.0.0.1:8000"\n[compliance.ru_152fz]\nenabled=true\ngate2_socket="%s"\n' "$socket" > "$dir/broxy.toml"
BROXY_SESSION_MODE=manual XDG_CONFIG_HOME="$dir" "$CARGO_TARGET_DIR/debug/broxy" doctor --config "$dir/broxy.toml" |
    grep 'Gate 2 local verifier:' | sed -E 's/ on .*/)/' | tee "$out/doctor.txt"
measure() {
    "$CARGO_TARGET_DIR/debug/examples/r3" "$socket" "$trace" "$2" > "$dir/result"
    mv "$dir/result" "$out/$1.json"
    jq -c --arg name "$1" '(.total // .) | [$name,.counts.sensitive,.counts.leaked,.counts.blocked_sensitive,.counts.over,.p95_us]' "$out/$1.json"
}
slice=${R3_SLICE:-all}
[[ $slice =~ ^(all|regression|external|paired|diagonal|doctor)$ ]]
if [[ $slice == all || $slice == regression ]]; then
    bash tools/gate2_lab/seal.sh "$old/sealed" "$socket" "$old/exclusions" r2 > "$dir/result"
    mv "$dir/result" "$out/e2.json"
    measure baseline "$old/input/ru_gray_zone_corpus.jsonl"
    measure holdout "$old/data1/holdout.jsonl"
    measure challenge "$old/input/challenge.jsonl"
fi
if [[ $slice != external && $slice != doctor ]]; then
    measure diagonal tools/gate2_lab/attack.toml
fi
if [[ $slice == all || $slice == external || $slice == paired ]]; then
    if [[ -n ${R3_CALIBRATION_DIR:-} ]]; then
        sha256sum --strict --quiet -c "$R3_CALIBRATION_DIR/split.sha256"
    else
        sha256sum --strict --quiet -c "$root/external.sha256"
    fi
    measure e3 "$root/names/e3.jsonl"
    measure offers "$root/public/offers.jsonl"
    measure medical "$root/public/medical.jsonl"
fi
grep '^VmHWM:' "/proc/$pid/status" > "$out/rss.txt"
(cd "$out" && sha256sum *.json *.txt > measures.sha256)
