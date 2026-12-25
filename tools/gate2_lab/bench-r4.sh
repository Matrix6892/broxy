#!/usr/bin/env bash
# Inside the admitted RAM workspace. R4 does not modify older evidence.
set -euo pipefail
umask 077
root=.broxy/gate2-round4
prior=.broxy/gate2-round3
old=.broxy/gate2-round2
id=${1:?run label}
source=${2:?policy file or candidate name}
slice=${3:-all}
[[ $id =~ ^[a-z0-9_-]+$ && $slice =~ ^(all|external|diagonal|e4|regression|dev|local)$ ]]
out="$root/evidence/$id"
if [[ ${R45_PHASE:-} == engineering || ${R45_PHASE:-} == final ]];then
    out=.broxy/gate2-round45/evidence/$id
fi
bin="$CARGO_TARGET_DIR/debug/broxy-gate2d"
sha256sum --strict --quiet -c "$prior/data1/split.sha256"
sha256sum --strict --quiet -c "$old/evidence/runtime.sha256"
sha256sum --strict --quiet -c "$old/evidence/seal.sha256"
dir=$(mktemp -d "${TMPDIR:?}/bench.XXXXXX")
mkdir "$out"
socket=$dir/g.sock
trace=$dir/route
case "$source" in
    oeg4|gliner4)
        opts=()
        if [[ $source == oeg4 && ${4:-} == --join ]]; then opts=(--join); fi
        if [[ $source == gliner4 && $# -gt 3 ]]; then
            opts=(--labels "${4:?missing labels}" --threshold "${5:-0.5}")
        fi
        printf '%s\n' "$source" "${opts[@]}" > "$out/backend.txt"
        "$CARGO_TARGET_DIR/debug/examples/$source" "$socket" "$trace" "${opts[@]}" & ;;
    *)
        cp "$source" "$out/policy.json"
        "$bin" bench-policy "$out/policy.json" "$socket" "$trace" & ;;
esac
pid=$!
cleanup() {
    kill -TERM "$pid" 2>/dev/null || true
    wait "$pid" || true
    rm -f "$socket" "$trace" "$dir/broxy.toml" "$dir/assets" "$dir/result"
    rmdir "$dir"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
for ((i=0;i<3000;i++)); do
    if [[ -S $socket ]]; then break; fi
    kill -0 "$pid"
    sleep 0.1
done
[[ $(stat -c %a "$socket") == 600 ]]
printf 'profile="strict"\n[proxy]\nupstream="http://127.0.0.1:8000"\n[compliance.ru_152fz]\nenabled=true\ngate2_socket="%s"\n' "$socket" > "$dir/broxy.toml"
BROXY_SESSION_MODE=manual XDG_CONFIG_HOME="$dir" "$CARGO_TARGET_DIR/debug/broxy" doctor --config "$dir/broxy.toml" |
    grep -F 'Gate 2 local verifier: READY (broxy.gate2.v1 verified on ' | sed -E 's/ on .*/)/' | tee "$out/doctor.txt"
measure() {
    "$CARGO_TARGET_DIR/debug/examples/r3" "$socket" "$trace" "$2" > "$dir/result"
    mv "$dir/result" "$out/$1.json"
    jq -c --arg name "$1" '(.total // .) | [$name,.counts.sensitive,.counts.leaked,.counts.blocked_sensitive,.counts.over,.p95_us]' "$out/$1.json"
}
if [[ $slice == dev ]]; then
    [[ $source == gliner4 ]]
    measure dev "$prior/data1/val.jsonl"
fi
if [[ $slice == all || $slice == regression ]];then
    bash tools/gate2_lab/seal.sh "$old/sealed" "$socket" "$old/exclusions" r2 > "$dir/result"
    mv "$dir/result" "$out/e2.json"
    measure baseline "$old/input/ru_gray_zone_corpus.jsonl"
    measure holdout "$old/data1/holdout.jsonl"
    measure challenge "$old/input/challenge.jsonl"
fi
if [[ $slice == diagonal || $slice == all || $slice == regression ]]; then measure diagonal tools/gate2_lab/attack.toml;fi
if [[ $slice == external || $slice == all ]];then
    measure medical "$prior/public/medical.jsonl"
    measure offers "$prior/public/offers.jsonl"
    measure e3 "$prior/names/e3.jsonl"
fi
if [[ $slice == e4 || ($slice == all && -e $root/e4/e4.jsonl) ]]; then
    (cd "$root/e4"; sha256sum --quiet --strict -c SHA256SUMS)
    measure e4 "$root/e4/e4.jsonl"
fi
if [[ $slice == local || ($slice == all && -e $root/local4/split.sha256) ]]; then
    sha256sum --strict --quiet -c "$root/local4/split.sha256"
    measure local "$root/local4/local.jsonl"
fi
if [[ ${R45_PHASE:-} == final && $slice == all ]];then
    (cd .broxy/gate2-round45/e5;sha256sum --strict --quiet -c SHA256SUMS)
    measure e5 .broxy/gate2-round45/e5/holdout.jsonl
fi
grep '^VmHWM:' "/proc/$pid/status" > "$out/rss.txt"
(cd "$out" && sha256sum *.json *.txt > measures.sha256)
date -u
