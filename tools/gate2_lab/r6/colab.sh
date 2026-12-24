#!/usr/bin/env bash
# Round 6 v2 Colab T4 runner — run only from an independently approved immutable bundle.
# Fixes R5 chunk download reliability + P1-1 process-group termination:
# - Bounded per-chunk retry (1 initial + 3 retries = 4 attempts) with exponential backoff (2s, 6s, 14s)
# - Direct `setsid` process groups for training cell, chunk downloads, and backoff sleeps (no orphaned timeout/colab!)
# - Explicit `kill -TERM -- -$pgid` + `kill -KILL -- -$pgid` in cleanup() on SIGINT/SIGTERM/HUP/EXIT
# - Per-artifact exact size + SHA-256 verification (up to 2 passes) with immediate atomic commit
# - Unconditional Colab VM release via hardened Round 6 lease.py (27s observation window + GET/unassign retries)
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
client() {
    timeout -k 5 "$1" "$HOME/.local/bin/colab" --auth=adc --config "$JOB_CONFIG" "${@:2}" </dev/null 2>/dev/null
}

kill_pgid() {
    local pgid=$1 i
    [[ $pgid =~ ^[0-9]+$ && $pgid -gt 1 ]] || return 0
    # Signal BOTH the process group (-$pgid) AND the direct child PID ($pgid) so a signal
    # arriving in the pre-setsid fork window terminates the child and never blocks cleanup.
    kill -TERM -- "-$pgid" 2>/dev/null || true
    kill -TERM "$pgid" 2>/dev/null || true
    for i in 1 2 3 4 5; do
        if ! kill -0 -- "-$pgid" 2>/dev/null && ! kill -0 "$pgid" 2>/dev/null; then
            break
        fi
        kill -TERM -- "-$pgid" 2>/dev/null || true
        kill -TERM "$pgid" 2>/dev/null || true
        sleep 0.2
    done
    kill -KILL -- "-$pgid" 2>/dev/null || true
    kill -KILL "$pgid" 2>/dev/null || true
    for i in 1 2 3 4 5; do
        if ! kill -0 -- "-$pgid" 2>/dev/null && ! kill -0 "$pgid" 2>/dev/null; then
            wait "$pgid" 2>/dev/null || true
            return 0
        fi
        kill -KILL -- "-$pgid" 2>/dev/null || true
        kill -KILL "$pgid" 2>/dev/null || true
        sleep 0.2
    done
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
    if [[ -n ${cell_pgid:-} ]]; then
        kill_pgid "$cell_pgid"
        cell_pgid=
    fi
    if [[ -n ${dl_pgid:-} ]]; then
        kill_pgid "$dl_pgid"
        dl_pgid=
    fi
    rm -f -- "$TMPDIR/output.chunk"
    if [[ -n ${active_part:-} ]]; then
        rm -f -- "$active_part"
        active_part=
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

# Bounded idempotent chunk download: 1 initial attempt + up to 3 retries with exponential backoff (2s, 6s, 14s).
# Runs directly under `setsid` (own process group, no bash function subshell) so cleanup() kills the full tree.
receive() {
    local remote=$1 out=$2 expected=$3
    local delays=(0 2 6 14)
    local attempt=0 max_attempts=${#delays[@]} delay left limit bytes rc
    for delay in "${delays[@]}"; do
        attempt=$((attempt + 1))
        if ((delay > 0)); then
            left=$((6600-SECONDS))
            if ((left <= delay + 5)); then
                echo "download budget exhausted before retry $attempt/$max_attempts for $remote (left=${left}s)" >> transfers.log
                return 124
            fi
            setsid sleep "$delay" </dev/null >/dev/null 2>&1 &
            dl_pgid=$!
            wait "$dl_pgid" || return 1
            dl_pgid=
        fi
        left=$((6600-SECONDS))
        ((left > 0)) || return 124
        limit=80
        if ((limit > left)); then limit=$left; fi
        rm -f -- "$out" || return 1
        rc=0
        setsid env COLAB_CLI_REQUEST_TIMEOUT=60 timeout -k 5 "$limit" \
            "$HOME/.local/bin/colab" --auth=adc --config "$JOB_CONFIG" \
            download -s "$session" "$remote" "$out" </dev/null >/dev/null 2>/dev/null &
        dl_pgid=$!
        wait "$dl_pgid" || rc=$?
        dl_pgid=
        bytes=0
        if ((rc == 0)) && [[ -f $out && ! -L $out ]]; then
            bytes=$(stat -c %s "$out") || return 1
            if ((bytes == expected || (expected == 0 && bytes > 0 && bytes < 1024))); then
                if ((attempt > 1)); then
                    echo "download recovered attempt=$attempt/$max_attempts bytes=$bytes remote=$remote" >> transfers.log
                fi
                return 0
            fi
        fi
        rm -f -- "$out" || return 1
        echo "download retry attempt=$attempt/$max_attempts rc=$rc bytes=$bytes expected=$expected remote=$remote" >> transfers.log
    done
    return 1
}

verify_artifact() {
    local path=$1 size=$2 hash=$3
    [[ -f $path && ! -L $path && $(stat -c %s "$path") == "$size" ]] &&
        printf '%s  %s\n' "$hash" "$path" | sha256sum --strict --quiet -c -
}

# Publish only checksums from the validated remote rows. Recheck the installed
# files as a set, including the teacher pair after the student transfer.
write_checkpoint() {
    local target=$1 row name size hash
    shift
    local sums=()
    for row in "$@"; do
        read -r name size hash <<< "$row" || return 1
        verify_artifact "$name" "$size" "$hash" || return 1
        sums+=("$hash  $name")
    done
    printf '%s\n' "${sums[@]}" > "$target.part" || return 1
    mv -fT -- "$target.part" "$target" || return 1
}

# Download one chunked artifact and verify exact total size + SHA-256 before atomic commit.
# Allows up to 2 whole-artifact passes in case of a rare mid-stream corruption.
download_artifact() {
    local name=$1 size=$2 hash=$3
    local n=$(((size+4194303)/4194304))
    local pass i remaining chunk_expected ok part="$name.part"
    for pass in 1 2; do
        if ((pass > 1)); then
            local left=$((6600-SECONDS))
            ((left > 20)) || return 124
            echo "artifact retry pass=$pass remote=$name" >> transfers.log
            setsid sleep 4 </dev/null >/dev/null 2>&1 &
            dl_pgid=$!
            wait "$dl_pgid" || return 1
            dl_pgid=
        fi
        active_part=$part
        rm -f -- "$part" "$TMPDIR/output.chunk" || return 1
        : > "$part" || return 1
        ok=1
        for ((i=0; i<n; ++i)); do
            remaining=$((size-4194304*i))
            chunk_expected=$((remaining<4194304 ? remaining : 4194304))
            if ! receive "$name.$i" "$TMPDIR/output.chunk" "$chunk_expected"; then
                ok=0
                break
            fi
            cat "$TMPDIR/output.chunk" >> "$part" || return 1
            rm -f -- "$TMPDIR/output.chunk" || return 1
        done
        if ((ok == 1)) && verify_artifact "$part" "$size" "$hash"; then
            mv -fT -- "$part" "$name" || return 1
            verify_artifact "$name" "$size" "$hash" || return 1
            active_part=
            echo "artifact verified pass=$pass size=$size sha256=$hash name=$name" >> transfers.log || return 1
            return 0
        fi
        rm -f -- "$part" "$TMPDIR/output.chunk" || return 1
        active_part=
        echo "artifact verify failed pass=$pass name=$name" >> transfers.log
    done
    return 1
}

trap cleanup EXIT
trap 'exit 130' INT TERM HUP

# Allow a slow initial assignment reply. No retry of the allocation POST.
COLAB_CLI_REQUEST_TIMEOUT=300 lease 380 new || {
    echo "Colab allocation failed" >&2
    if [[ -f allocation-status ]]; then
        grep -Ex "quota|http-[0-9]{3}|read-timeout|request-error" allocation-status >&2 || true
    fi
    exit 1
}

# Bound kernel handshake, retrying only a no-op.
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

# Invoke training exactly once in its own process group. Confirm unpacking via the Contents API.
setsid timeout -k 5 5150 "$HOME/.local/bin/colab" --auth=adc --config "$JOB_CONFIG" \
    exec -s "$session" --timeout 5100 -f job.py </dev/null >/dev/null 2>&1 &
cell_pgid=$!
started=0
for attempt in 1 2 3 4 5; do
    sleep 8
    if ! kill -0 "$cell_pgid" 2>/dev/null; then break; fi
    for marker in inputs.sha256 content/inputs.sha256; do
        if client 12 download -s "$session" "$marker" "$TMPDIR/unpacked-$attempt" >/dev/null &&
            cmp -s inputs.sha256 "$TMPDIR/unpacked-$attempt"; then
            started=1
            break 2
        fi
    done
done
if ((started==0)) && kill -0 "$cell_pgid" 2>/dev/null; then
    kill_pgid "$cell_pgid"
    cell_pgid=
    echo 'No unpacking receipt' >&2
    exit 69
fi
code=0
wait "$cell_pgid" || code=$?
cell_pgid=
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

downloaded=()
for row in "${!files[@]}"; do
    read -r name size hash extra <<< "${outputs[$row]}"
    [[ $name == "${files[$row]}" ]]
    [[ -z $extra && $hash =~ ^[a-f0-9]{64}$ && $size =~ ^[1-9][0-9]{1,9}$ && $size -le 1500000000 ]]
    if ! download_artifact "$name" "$size" "$hash"; then
        if [[ -f train4.py && ${#downloaded[@]} -ge 2 ]]; then
            write_checkpoint teacher.checkpoint.sha256 "${downloaded[@]:0:2}"
            echo "Artifact download failed at $name. Verified teacher checkpoint retained." >&2
            exit 74
        fi
        echo "Artifact download failed at $name" >&2
        exit 75
    fi
    downloaded+=("$name $size $hash")
    if [[ -f train4.py && $name == teacher.json ]]; then
        write_checkpoint teacher.checkpoint.sha256 "${downloaded[@]}"
    fi
done

if [[ -f train4.py ]]; then
    write_checkpoint checkpoint.sha256 "${downloaded[@]}"
    if (( ${#downloaded[@]} != 4 )); then
        echo "Student failed on GPU. Teacher checkpoint retained." >&2
        exit 74
    fi
    exit 0
fi
if [[ ${#outputs[@]} == 2 ]]; then
    write_checkpoint checkpoint.sha256 "${downloaded[@]}"
    echo "GPU export failed, retained checkpoint for local export" >&2
    exit 74
fi
write_checkpoint outputs.sha256 "${downloaded[@]}"
