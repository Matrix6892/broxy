#!/usr/bin/env bash
# Round 7 Colab T4 runner — HARD STOP: NEVER execute without approved immutable bundle + review digest!
# Upgrades R6 colab.sh with:
# - Symmetric 4MB chunked upload of FP32 R4 dual3 master weights (init_teacher.safetensors, init_student.safetensors)
# - Separate 40-min (2400s) training wall-clock budget enforced inside train_r7.py alongside 6600s hard outer timeout
# - Exact process-group cleanup, exponential-backoff chunk retries, and unconditional VM release via lease.py
set -euo pipefail
umask 077
cd "$1"
exec 9<.
flock -n 9

inputs=(
    train.jsonl val.jsonl canary_dev_v2.jsonl
    train_r7.py train4_r7.py canary_cb_r7.py viterbi_r7.py
    uv.lock uv.sha256 experiment.toml pyproject.toml init_weights.sha256
)
for f in "${inputs[@]}" job_r7.py lease.py colab_r7.sh inputs.sha256 review.sha256 export.sha256; do
    [[ -f $f && ! -L $f ]]
done
[[ $2 =~ ^[a-f0-9]{64}$ ]]
echo "$2  review.sha256" | sha256sum -c -
sha256sum "${inputs[@]}" | cmp - inputs.sha256
sha256sum inputs.sha256 job_r7.py lease.py colab_r7.sh export.sha256 | cmp - review.sha256
if [[ ${3:-} != recover ]]; then
    sha256sum --strict --quiet -c export.sha256
    sha256sum --strict --quiet -c init_weights.sha256
fi

export UV_PROJECT_ENVIRONMENT="${TMPDIR:?}/gate2-r7-venv" UV_CACHE_DIR="$TMPDIR/gate2-r7-uv"
export JOB_CONFIG="$TMPDIR/colab-r7-job.json" COLAB_CLI_ASSIGN_RETRIES=0 COLAB_CLI_REQUEST_TIMEOUT=45

lease() {
    timeout -k 5 "$1" "$HOME/.local/bin/uv" run --offline --no-project --python "$HOME/.local/share/uv/tools/google-colab-cli/bin/python" \
        python -I lease.py --auth=adc "$2" </dev/null >/dev/null 2>&1
}
client() {
    timeout -k 5 "$1" "$HOME/.local/bin/colab" --auth=adc --config "$JOB_CONFIG" "${@:2}" </dev/null 2>/dev/null
}

kill_pgid() {
    local pgid=$1 i
    [[ $pgid =~ ^[0-9]+$ && $pgid -gt 1 ]] || return 0
    kill -TERM -- "-$pgid" 2>/dev/null || true
    kill -TERM "$pgid" 2>/dev/null || true
    for i in 1 2 3 4 5; do
        if ! kill -0 -- "-$pgid" 2>/dev/null && ! kill -0 "$pgid" 2>/dev/null; then break; fi
        sleep 0.2
    done
    kill -KILL -- "-$pgid" 2>/dev/null || true
    kill -KILL "$pgid" 2>/dev/null || true
    wait "$pgid" 2>/dev/null || true
}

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

cell_pgid=
dl_pgid=
active_part=
cleanup() {
    local code=$?
    trap - EXIT
    trap '' INT TERM HUP
    [[ -n ${cell_pgid:-} ]] && kill_pgid "$cell_pgid"
    [[ -n ${dl_pgid:-} ]] && kill_pgid "$dl_pgid"
    rm -f -- "$TMPDIR/output.chunk" "$TMPDIR/upload.chunk"
    [[ -n ${active_part:-} ]] && rm -f -- "$active_part"
    if ((code != 0)); then
        client 30 download -s "$session" phase.txt phase.txt >/dev/null || true
    fi
    if [[ ! -e refused ]]; then client 60 stop -s "$session" >/dev/null || true; fi
    if ! lease 150 release; then
        echo 'Release unconfirmed. Recover using session.id.' >&2
        exit 70
    fi
    echo confirmed > released
    exit "$code"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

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

upload_chunked() {
    local src=$1 remote_base=$2
    local size idx=0 offset=0
    size=$(stat -c %s "$src")
    while ((offset < size)); do
        dd if="$src" of="$TMPDIR/upload.chunk" bs=4194304 skip="$idx" count=1 status=none
        call 90 upload "$TMPDIR/upload.chunk" "${remote_base}.${idx}"
        rm -f -- "$TMPDIR/upload.chunk"
        offset=$((offset + 4194304))
        idx=$((idx + 1))
    done
    echo "uploaded_chunked chunks=$idx size=$size name=$remote_base" >> transfers.log
}

receive() {
    local remote=$1 out=$2 expected=$3
    local delays=(0 2 6 14) attempt=0 delay left limit bytes rc
    for delay in "${delays[@]}"; do
        attempt=$((attempt + 1))
        if ((delay > 0)); then
            left=$((6600-SECONDS))
            ((left > delay + 5)) || return 124
            setsid sleep "$delay" </dev/null >/dev/null 2>&1 &
            dl_pgid=$!; wait "$dl_pgid" || return 1; dl_pgid=
        fi
        left=$((6600-SECONDS))
        ((left > 0)) || return 124
        limit=$((80 < left ? 80 : left))
        rm -f -- "$out" || return 1
        rc=0
        setsid env COLAB_CLI_REQUEST_TIMEOUT=60 timeout -k 5 "$limit" \
            "$HOME/.local/bin/colab" --auth=adc --config "$JOB_CONFIG" \
            download -s "$session" "$remote" "$out" </dev/null >/dev/null 2>/dev/null &
        dl_pgid=$!; wait "$dl_pgid" || rc=$?; dl_pgid=
        bytes=0
        if ((rc == 0)) && [[ -f $out && ! -L $out ]]; then
            bytes=$(stat -c %s "$out") || return 1
            if ((bytes == expected || (expected == 0 && bytes > 0 && bytes < 1024))); then
                return 0
            fi
        fi
        rm -f -- "$out" || return 1
        echo "download retry attempt=$attempt rc=$rc bytes=$bytes expected=$expected remote=$remote" >> transfers.log
    done
    return 1
}

verify_artifact() {
    local path=$1 size=$2 hash=$3
    [[ -f $path && ! -L $path && $(stat -c %s "$path") == "$size" ]] &&
        printf '%s  %s\n' "$hash" "$path" | sha256sum --strict --quiet -c -
}

download_artifact() {
    local name=$1 size=$2 hash=$3
    local n=$(((size+4194303)/4194304)) pass i remaining chunk_expected ok part="$name.part"
    for pass in 1 2; do
        active_part=$part
        rm -f -- "$part" "$TMPDIR/output.chunk" || return 1
        : > "$part" || return 1
        ok=1
        for ((i=0; i<n; ++i)); do
            remaining=$((size-4194304*i))
            chunk_expected=$((remaining<4194304 ? remaining : 4194304))
            if ! receive "$name.$i" "$TMPDIR/output.chunk" "$chunk_expected"; then ok=0; break; fi
            cat "$TMPDIR/output.chunk" >> "$part" || return 1
            rm -f -- "$TMPDIR/output.chunk" || return 1
        done
        if ((ok == 1)) && verify_artifact "$part" "$size" "$hash"; then
            mv -fT -- "$part" "$name" || return 1
            active_part=
            echo "artifact verified pass=$pass size=$size sha256=$hash name=$name" >> transfers.log
            return 0
        fi
        rm -f -- "$part" "$TMPDIR/output.chunk" || return 1
        active_part=
    done
    return 1
}

COLAB_CLI_REQUEST_TIMEOUT=300 lease 380 new || exit 1
printf '%s\n' 'print("kernel-ready")' > "$TMPDIR/ready.py"
ready=0
for pass in 1 2; do
    if client 65 exec -s "$session" --timeout 25 -f "$TMPDIR/ready.py" > "$TMPDIR/ready.out" && grep -q 'kernel-ready' "$TMPDIR/ready.out"; then
        ready=1; break
    fi
done
((ready == 1)) || exit 69
echo confirmed > kernel-ready

call 90 upload gate2.tar.gz gate2.tar.gz
# Chunked FP32 upload of sealed R4 dual3 master weights (zero FP16 precision loss!)
upload_chunked init_teacher.safetensors init_teacher.safetensors
upload_chunked init_student.safetensors init_student.safetensors

# Separate 40-min (2400s) training wall budget is enforced inside train_r7.py;
# outer 5100s exec / 6600s total timeout remains as hard safety net.
setsid timeout -k 5 5150 "$HOME/.local/bin/colab" --auth=adc --config "$JOB_CONFIG" \
    exec -s "$session" --timeout 5100 -f job_r7.py </dev/null >/dev/null 2>&1 &
cell_pgid=$!
code=0
wait "$cell_pgid" || code=$?
cell_pgid=
((code == 0)) || exit "$code"
echo confirmed > executed

receive outputs.txt outputs.txt 0
mapfile -t outputs < outputs.txt
files=(teacher.safetensors teacher.json student.safetensors student.json)
[[ ${#outputs[@]} == ${#files[@]} ]]
sums=()
for idx in "${!files[@]}"; do
    read -r name size hash extra <<< "${outputs[$idx]}"
    [[ $name == "${files[$idx]}" && -z $extra && $hash =~ ^[a-f0-9]{64}$ ]]
    download_artifact "$name" "$size" "$hash" || exit 75
    sums+=("$hash  $name")
done
printf '%s\n' "${sums[@]}" > checkpoint.sha256.part
mv -fT -- checkpoint.sha256.part checkpoint.sha256
sha256sum --strict --quiet -c checkpoint.sha256
