#!/usr/bin/env bash
# Within a Vint arena. The server sees only synthetic evaluation text.
set -euo pipefail
umask 077
base=$(realpath "$1")
kind=$2
data=$(realpath "$3")
mode=${4:-none}
source "$(git rev-parse --show-toplevel 2>/dev/null || pwd)/tools/build-slot.sh"
input="$base/input"
cargo build --offline --locked -q -p broxy-gate2d
name="Qwen3.5-$kind-Q4_K_M.gguf"
sha=$(jq -er --arg n "$name" '.siblings[]|select(.rfilename==$n)|.lfs.sha256' "$input/$name.json")
echo "$sha  $input/$name" | sha256sum -c -
dir=$(mktemp -d "${TMPDIR:?}/q.XXXXXX")
sock="$dir/llm.sock"
export LD_LIBRARY_PATH="$input/llama-b13581:$input/usr/lib/x86_64-linux-gnu"
export OMP_NUM_THREADS=4
"$input/llama-b13581/llama-server" -m "$input/$name" -t 4 -tb 4 -np 1 -c 2048 --host "$sock" --offline --reasoning off --cache-ram 0 --spec-type "$mode" --log-disable >"$dir/start" 2>&1 &
pid=$!
cleanup() {
    kill -TERM "$pid" 2>/dev/null || true
    wait "$pid" || true
    rm -f "$sock" "$dir/start" "$dir/health"
    rmdir "$dir"
}
trap cleanup EXIT
trap 'exit 130' TERM INT HUP
ready() { curl -q -fs --max-time 2 --noproxy '*' --unix-socket "$sock" http://localhost/health > "$dir/health"; }
for ((i=0;i<180;i++)); do
    if ready; then break; fi
    if ! kill -0 "$pid" 2>/dev/null; then head -c 500 "$dir/start"; exit 1; fi
    sleep 0.5
done
ready
chmod 0600 "$sock"
if [[ ${5:-} == cascade ]]; then
    bash tools/gate2_lab/bench-onnx.sh "$base" "${6:?model bundle}" "$data" cascade "$sock"
    exit 0
fi
if [[ ${5:-} == organize ]]; then
    report=${GATE2_REPORT_DIR:-$base/evidence}
    fixture=${GATE2_ORGANIZER_FIXTURE:-tools/gate2_lab/metadata.json}
    [[ $fixture == tools/gate2_lab/metadata.json || $fixture == tools/gate2_lab/metadata-r2.json ]]
    dest="$report/$kind-$mode-organize"
    [[ ! -e $dest.json ]]
    count=$(jq -e length "$fixture")
    start=$(date +%s%N)
    sed -E 's/"SEC_HANDLE_PLACEHOLDER:([0-9a-f]+)"/"{{'"ref:sec_"'\1}}"/g' "$fixture" \
        | "$CARGO_TARGET_DIR/debug/broxy-gate2d" organize "$sock" > "$dest.json"
    elapsed=$((($(date +%s%N)-start)/1000000))
    rss=$(awk '/^VmHWM:/ {print $2}' "/proc/$pid/status")
    jq -e --argjson rss "$rss" --argjson ms "$elapsed" --argjson n "$count" '
        if length!=$n then error("incomplete") else . end |
        {rows:length,total_ms:$ms,rss_kib:$rss,valid:map(select(.advice!=null))|length,
         folder_first:map(select(.policy.folder as $folder | .advice!=null and (.advice.folder|startswith($folder))))|length,
         extended:map(select(.advice!=null and .advice.comment!=.policy.note))|length,
         shared_ref:map(select(.policy.duplicates>0))|length,
         same_service:map(select(.policy.duplicates==0 and .policy.related>0))|length,
         warnings:map(select(.advice!=null and (.policy.duplicates+.policy.related)>0 and
                       (.advice.comparison|test("Сверьте|Сравните"))))|length}' "$dest.json" | tee "$dest-summary.json"
    exit 0
fi
for set in "$input/ru_gray_zone_corpus.jsonl" "$data/holdout.jsonl"; do
    key="$kind-$mode-$(basename "$set" .jsonl)"
    "$CARGO_TARGET_DIR/debug/broxy-gate2d" gguf "$sock" "$set" > "$base/evidence/$key.json"
    jq -c 'del(.score.failed_ids)' "$base/evidence/$key.json"
done
grep '^VmHWM:' "/proc/$pid/status" | tee "$base/evidence/$kind-$mode-rss.txt"
