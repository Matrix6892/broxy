#!/usr/bin/env bash
# Run only from the independently approved immutable bundle.
set -euo pipefail
umask 077
cd "$1"
exec 9<.
flock -n 9
inputs=(train.jsonl val.jsonl train.py uv.lock uv.sha256 experiment.toml pyproject.toml)
if [[ -f train4.py ]]; then inputs+=(train4.py); fi
for f in "${inputs[@]}" job.py lease.py colab.sh inputs.sha256 review.sha256; do
    [[ -f $f && ! -L $f ]]
done
[[ $2 =~ ^[a-f0-9]{64}$ ]]
echo "$2  review.sha256" | sha256sum -c -
sha256sum "${inputs[@]}" | cmp - inputs.sha256
reviewed=(inputs.sha256 job.py lease.py colab.sh)
if [[ -f train4.py ]]; then
    [[ -f export.sha256 && ! -L export.sha256 ]]
    reviewed+=(export.sha256)
fi
sha256sum "${reviewed[@]}" | cmp - review.sha256
if [[ -f train4.py && ${3:-} != recover ]]; then sha256sum --strict --quiet -c export.sha256; fi
export UV_PROJECT_ENVIRONMENT="${TMPDIR:?}/gate2-venv" UV_CACHE_DIR="$TMPDIR/gate2-uv"
export JOB_CONFIG="$TMPDIR/colab-job.json" COLAB_CLI_ASSIGN_RETRIES=0 COLAB_CLI_REQUEST_TIMEOUT=45
lease() {
    timeout -k 5 "$1" "$HOME/.local/bin/uv" run --offline --no-project --python "$HOME/.local/share/uv/tools/google-colab-cli/bin/python" \
        python -I lease.py --auth=adc "$2" </dev/null >/dev/null 2>&1
}
client() { timeout -k 5 "$1" "$HOME/.local/bin/colab" --auth=adc --config "$JOB_CONFIG" "${@:2}" </dev/null 2>/dev/null; }
if [[ ${3:-} == recover ]]; then
    lease 150 release || exit 70
    echo confirmed > released
    exit 0
fi
[[ ! -e session.id && ! -e refused && ! -e endpoint.sha256 ]]
tar -czf gate2.tar.gz inputs.sha256 "${inputs[@]}"
cat /proc/sys/kernel/random/uuid > session.id
sync session.id
session="broxy-$(tr -d '\n-' < session.id)"
cleanup() {
    local code=$?
    trap - EXIT
    trap '' INT TERM HUP
    if [[ -n ${cell:-} ]]; then
        kill -TERM "$cell" 2>/dev/null || true
        wait "$cell" || true
    fi
    if ((code != 0)); then
        client 30 download -s "$session" phase.txt phase.txt >/dev/null &&
            grep -Ex 'tokenizer|alignment|weights|trained-(teacher|student)|epoch-[0-5]|export|parity(-[0-9a-z-]+)?|quantize|calibrate|(train|val)-[0-9]{1,5}-[0-9]{1,4}' phase.txt || true
    fi
    if [[ ! -e refused ]]; then client 60 stop -s "$session" >/dev/null || true; fi
    if ! lease 150 release; then
        echo 'Release unconfirmed. Recover using session.id.' >&2
        exit 70
    fi
    echo confirmed > released
    exit "$code"
}
call() {
    local limit=$1 stage=$2 left=$((6600-SECONDS))
    shift 2
    ((left>0)) || exit 124
    if ((limit>left)); then limit=$left; fi
    client "$limit" "$stage" -s "$session" "$@" >/dev/null || {
        local code=$?
        echo "Colab $stage failed ($code)" >&2
        exit "$code"
    }
}
# Replay only idempotent transfers. A failed request can leave a partial
# local file, so append nothing until a fresh download has the exact size.
receive() {
    local remote=$1 out=$2 expected=$3 pass left limit bytes
    for pass in 1 2 3 4; do
        left=$((6600-SECONDS))
        ((left>0)) || return 124
        limit=65
        if ((limit>left)); then limit=$left; fi
        rm -f -- "$out"
        if client "$limit" download -s "$session" "$remote" "$out" >/dev/null && [[ -f $out && ! -L $out ]]; then
            bytes=$(stat -c %s "$out")
            if ((bytes == expected || (expected == 0 && bytes > 0 && bytes < 1024))); then
                return 0
            fi
        fi
        echo "download retry $pass for $remote" >> transfers.log
    done
    return 1
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
# Allow a slow initial assignment reply. No retry of the allocation POST.
COLAB_CLI_REQUEST_TIMEOUT=300 lease 380 new || { echo "Colab allocation failed" >&2; if [[ -f allocation-status ]]; then grep -Ex "quota|http-[0-9]{3}|read-timeout|request-error" allocation-status >&2 || true; fi; exit 1; }
# The CLI opens a kernel and runs an internal chdir before applying its
# --timeout to the cell. Bound that handshake, retrying only a no-op.
printf '%s\n' 'print("kernel-ready")' > "$TMPDIR/ready.py"
ready=0
for pass in 1 2; do
    if client 65 exec -s "$session" --timeout 25 -f "$TMPDIR/ready.py" > "$TMPDIR/ready.out" &&
        grep -q 'kernel-ready' "$TMPDIR/ready.out"; then
        ready=1
        break
    fi
done
if ((ready==0)); then echo 'Kernel handshake failed' >&2; exit 69; fi
echo confirmed > kernel-ready
call 90 upload gate2.tar.gz gate2.tar.gz
# Invoke training exactly once. Confirm unpacking via the Contents API.
timeout -k 5 5150 "$HOME/.local/bin/colab" --auth=adc --config "$JOB_CONFIG" exec -s "$session" --timeout 5100 -f job.py </dev/null >/dev/null 2>&1 &
cell=$!
started=0
for attempt in 1 2 3 4 5; do
    sleep 8
    if ! kill -0 "$cell" 2>/dev/null; then break; fi
    for marker in inputs.sha256 content/inputs.sha256; do
        if client 12 download -s "$session" "$marker" "$TMPDIR/unpacked-$attempt" >/dev/null &&
            cmp -s inputs.sha256 "$TMPDIR/unpacked-$attempt"; then
            started=1
            break 2
        fi
    done
done
if ((started==0)) && kill -0 "$cell" 2>/dev/null; then
    kill -TERM "$cell" 2>/dev/null || true
    wait "$cell" || true
    unset cell
    echo 'No unpacking receipt' >&2
    exit 69
fi
code=0
wait "$cell" || code=$?
unset cell
if ((code!=0)); then exit "$code"; fi
echo confirmed > executed
receive outputs.txt outputs.txt 0
mapfile -t outputs < outputs.txt
files=(model.onnx tokenizer.json policy.json)
if [[ -f train4.py ]]; then
    files=(teacher.safetensors teacher.json)
    if [[ ${#outputs[@]} == 4 ]]; then files+=(student.safetensors student.json); fi
elif [[ ${#outputs[@]} == 2 ]]; then
    files=(epoch.safetensors epoch.json)
fi
[[ ${#outputs[@]} == ${#files[@]} ]]
for row in "${!files[@]}"; do
    read -r name size hash extra <<< "${outputs[$row]}"
    [[ $name == "${files[$row]}" ]]
    [[ -z $extra && $hash =~ ^[a-f0-9]{64}$ && $size =~ ^[1-9][0-9]{1,9}$ && $size -le 1500000000 ]]
    n=$(((size+4194303)/4194304))
    : > "$name.part"
    for ((i=0; i<n; ++i)); do
        remaining=$((size-4194304*i))
        receive "$name.$i" "$TMPDIR/output.chunk" "$((remaining<4194304 ? remaining : 4194304))"
        cat "$TMPDIR/output.chunk" >> "$name.part"
    done
    [[ $(stat -c %s "$name.part") == "$size" ]]
    echo "$hash  $name.part" | sha256sum -c -
    rm "$TMPDIR/output.chunk"
done
if [[ -f train4.py ]]; then
    for f in "${files[@]}"; do mv "$f.part" "$f"; done
    sha256sum "${files[@]}" > checkpoint.sha256
    if (( ${#files[@]} != 4 )); then
        echo "Student failed. Teacher checkpoint retained." >&2
        exit 74
    fi
    exit 0
fi
if [[ ${#outputs[@]} == 2 ]]; then
    mv epoch.safetensors.part epoch.safetensors
    mv epoch.json.part epoch.json
    sha256sum epoch.safetensors epoch.json > checkpoint.sha256
    echo "GPU export failed, retained checkpoint for local export" >&2
    exit 74
fi
mv model.onnx.part model.onnx
mv tokenizer.json.part tokenizer.json
mv policy.json.part policy.json
sha256sum model.onnx tokenizer.json policy.json > outputs.part
mv outputs.part outputs.sha256
