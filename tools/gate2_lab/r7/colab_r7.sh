#!/usr/bin/env bash
# Round 7 Colab T4 runner — HARD STOP: NEVER execute without approved immutable bundle + review digest!
# Upgrades R6 colab.sh with:
# - Symmetric 4MB chunked upload of FP32 R4 dual3 master weights (init_teacher.safetensors, init_student.safetensors)
# - Separate 40-min (2400s) training wall-clock budget enforced inside train_r7.py alongside 6600s hard outer timeout
# - Exact process-group cleanup, exponential-backoff chunk retries, and unconditional VM release via lease.py
set -euo pipefail
umask 077
wall_start_ts=$SECONDS
MAX_TOTAL_S=6600
MAX_EXEC_S=5100
SAFETY_RESERVE_S=300
cd "$1"
exec 9<.
flock -n 9

if [[ -f canary_dev_r7_v2.jsonl && ! -L canary_dev_r7_v2.jsonl ]]; then
    inputs=(
        train.jsonl val.jsonl canary_dev_r7_v2.jsonl dataset_registry_r7_v2.json
        train_r7.py train4_r7.py canary_cb_r7.py viterbi_r7.py
        uv.lock uv.sha256 experiment.toml experiment_r7.toml pyproject.toml init_weights.sha256
    )
else
    inputs=(
        train.jsonl val.jsonl canary_dev_v2.jsonl
        train_r7.py train4_r7.py canary_cb_r7.py viterbi_r7.py
        uv.lock uv.sha256 experiment.toml pyproject.toml init_weights.sha256
    )
fi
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
if [[ ${3:-} == dry-run || ${3:-} == --dry-run ]]; then
    [[ ! -e session.id && ! -e refused && ! -e endpoint.sha256 ]]
    echo "colab_r7_dry_run_ok review_sha256=$2 colab_vms_allocated=0"
    exit 0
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
    rm -f -- "$TMPDIR/output.chunk" "$TMPDIR/upload.chunk" .partial_status.json.dl .outputs.txt.dl .diag.dl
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
    local remote=$1 out=$2 expected=$3 max_bytes=${4:-262144}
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
            if ((bytes == expected || (expected == 0 && bytes > 0 && bytes <= max_bytes))); then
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

download_diag_artifact() {
    local name=$1 expected_sha=$2 expected_bytes=$3
    [[ $name =~ ^(teacher|student)\.(failed\.json|log)$ ]] || return 1
    if [[ ! $expected_sha =~ ^[a-f0-9]{64}$ ]]; then
        echo "diagnostic sha256 missing/invalid for $name; skipping unverified artifact" >&2
        return 1
    fi
    if [[ ! $expected_bytes =~ ^[0-9]+$ ]] || ((expected_bytes > 262144)); then
        echo "diagnostic expected_bytes out of bounds for $name ($expected_bytes); skipping" >&2
        return 1
    fi
    rm -f -- .diag.dl
    if ! receive "$name" .diag.dl "$expected_bytes" 262144; then
        rm -f -- .diag.dl
        echo "diagnostic download failed for $name (expected_bytes=$expected_bytes)" >&2
        return 1
    fi
    if ! printf '%s  %s\n' "$expected_sha" ".diag.dl" | sha256sum --strict --quiet -c -; then
        rm -f -- .diag.dl
        echo "diagnostic sha256 mismatch for $name (expected=$expected_sha)" >&2
        echo "diag sha256 mismatch name=$name expected=$expected_sha" >> transfers.log
        return 1
    fi
    mkdir -p partial_outputs
    mv -fT -- .diag.dl "partial_outputs/$name"
    echo "diag verified name=$name bytes=$(stat -c %s "partial_outputs/$name") sha256=$expected_sha" >> transfers.log
    return 0
}

print_failure_diagnostics() {
    python3 -OB - partial_outputs "$status_teacher_ok" "$status_student_ok" >&2 <<'PY' || true
import json, sys
from pathlib import Path

pdir = Path(sys.argv[1])
t_ok = sys.argv[2] == "1"
s_ok = sys.argv[3] == "1"
roles_to_show = []
if not t_ok:
    roles_to_show.append("teacher")
if not s_ok:
    roles_to_show.append("student")
if not roles_to_show:
    roles_to_show = ["teacher", "student"]

for role in roles_to_show:
    f_path = pdir / f"{role}.failed.json"
    if f_path.is_file() and not f_path.is_symlink():
        print(f"--- {role}.failed.json summary ---", file=sys.stderr)
        raw_txt = f_path.read_text(encoding="utf-8", errors="replace")
        try:
            obj = json.loads(raw_txt)
            if isinstance(obj, dict):
                print(
                    f"status={obj.get('selection_status')} aborted={obj.get('aborted_reason')} "
                    f"elapsed_s={obj.get('elapsed_secs')} remaining_s={obj.get('remaining_secs')}",
                    file=sys.stderr,
                )
                trace = obj.get("trace")
                if isinstance(trace, list):
                    for entry in trace[-18:]:
                        if not isinstance(entry, dict):
                            continue
                        c = entry.get("canary") if isinstance(entry.get("canary"), dict) else {}
                        print(
                            f"  he={entry.get('half_epoch')} step={entry.get('step')} "
                            f"feasible={entry.get('feasible')} expired={entry.get('expired')} "
                            f"collapsed={entry.get('collapsed')} leaks={c.get('recall_leaks')} "
                            f"fullspan={c.get('fullspan_misses')} cascade={c.get('cascade_leaks')} "
                            f"fp={c.get('clean_fp')} T*={c.get('T_star')} dec_err={c.get('decoder_errors')} "
                            f"reasons={entry.get('reject_reasons')}",
                            file=sys.stderr,
                        )
                else:
                    for ln in raw_txt.splitlines()[-20:]:
                        print(ln, file=sys.stderr)
            else:
                for ln in raw_txt.splitlines()[-20:]:
                    print(ln, file=sys.stderr)
        except Exception:
            for ln in raw_txt.splitlines()[-20:]:
                print(ln, file=sys.stderr)

    l_path = pdir / f"{role}.log"
    if l_path.is_file() and not l_path.is_symlink():
        lines = l_path.read_text(encoding="utf-8", errors="replace").splitlines()
        tail = lines[-20:]
        print(f"--- {role}.log (last {len(tail)} lines) ---", file=sys.stderr)
        for ln in tail:
            print(ln, file=sys.stderr)
PY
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

# Separate hard-sealed 40-min (2400s) training wall budget is enforced inside job_r7.py & train_r7.py;
# outer remote execution timeout is dynamically bounded by remaining budget after upload (`MAX_TOTAL_S - elapsed - reserve`)!
elapsed_before_exec=$((SECONDS - wall_start_ts))
remaining_outer=$((MAX_TOTAL_S - elapsed_before_exec - SAFETY_RESERVE_S))
if ((remaining_outer <= 0)); then
    echo "Outer wall-clock budget exhausted before exec (elapsed=${elapsed_before_exec}s)" >&2
    exit 124
fi
exec_timeout=$((remaining_outer < MAX_EXEC_S ? remaining_outer : MAX_EXEC_S))
kill_timeout=$((exec_timeout + 50))
setsid timeout -k 5 "$kill_timeout" "$HOME/.local/bin/colab" --auth=adc --config "$JOB_CONFIG" \
    exec -s "$session" --timeout "$exec_timeout" -f job_r7.py </dev/null >/dev/null 2>&1 &
cell_pgid=$!
code=0
wait "$cell_pgid" || code=$?
cell_pgid=
# Real `google-colab-cli 0.8.0` returns exit code 0 even when `job_r7.py` exits non-zero
# (recording SystemExit/traceback inside notebook output JSON instead).
# Therefore ALWAYS download and strictly validate `partial_status.json` regardless of `$code`,
# and NEVER write `executed` or `checkpoint.sha256` unless ALL verified fields confirm full success
# (`code == 0 && teacher_ok == true && student_ok == true && exit_code == 0`) AND all 4 artifacts verify!
rm -f -- .partial_status.json.dl .outputs.txt.dl .diag.dl
status_fetched=0
if receive partial_status.json .partial_status.json.dl 0 65536; then
    status_fetched=1
fi

status_valid=0
status_teacher_ok=0
status_student_ok=0
status_budget_exhausted=0
status_rc=1
status_teacher_source="none"
diag_specs=()
if ((status_fetched == 1)); then
    parsed_status=""
    if parsed_status=$(python3 -OB - .partial_status.json.dl <<'PY'
import json, re, sys
from pathlib import Path
HEX64 = re.compile(r"^[a-f0-9]{64}$")
MAX_DIAG = 262144
try:
    obj = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    if not isinstance(obj, dict):
        raise ValueError("status not a dict")
    t_ok = obj.get("teacher_ok")
    s_ok = obj.get("student_ok")
    b_ex = obj.get("budget_exhausted")
    rc = obj.get("exit_code")
    if not isinstance(t_ok, bool) or not isinstance(s_ok, bool) or not isinstance(b_ex, bool):
        raise ValueError("missing boolean status fields")
    if type(rc) is not int or rc < 0 or rc > 255:
        raise ValueError("invalid integer exit_code")
    t_src = obj.get("teacher_source")
    if t_src not in ("trained", "r4_fallback", "none"):
        t_src = "trained" if t_ok else "none"
    print(f"1 {int(t_ok)} {int(s_ok)} {int(b_ex)} {rc} {t_src}")
    roles = obj.get("roles") if isinstance(obj.get("roles"), dict) else {}
    diags = obj.get("diagnostics") if isinstance(obj.get("diagnostics"), dict) else {}
    for role in ("teacher", "student"):
        info = roles.get(role) if isinstance(roles.get(role), dict) else {}
        dinfo = diags.get(role) if isinstance(diags.get(role), dict) else {}
        f_pres = info.get("failed_json_present", dinfo.get("failed_json_present", False))
        f_sha = info.get("failed_json_sha256", dinfo.get("failed_json_sha256"))
        if f_pres is True:
            sha_s = f_sha if isinstance(f_sha, str) and HEX64.match(f_sha) else "INVALID"
            print(f"DIAG {role}.failed.json {sha_s} 0")
        l_pres = info.get("log_present", dinfo.get("log_present", False))
        l_sha = info.get("log_sha256", dinfo.get("log_sha256"))
        l_bytes = info.get("log_bytes", dinfo.get("log_bytes", 0))
        if l_pres is True:
            sha_s = l_sha if isinstance(l_sha, str) and HEX64.match(l_sha) else "INVALID"
            exp_b = l_bytes if (type(l_bytes) is int and 0 < l_bytes <= MAX_DIAG) else 0
            print(f"DIAG {role}.log {sha_s} {exp_b}")
except Exception:
    print("0 0 0 0 1 none")
PY
    ); then
        mapfile -t parsed_lines <<< "$parsed_status"
        if ((${#parsed_lines[@]} >= 1)); then
            read -r status_valid status_teacher_ok status_student_ok status_budget_exhausted status_rc status_teacher_source <<< "${parsed_lines[0]}"
        fi
        for ((di=1; di<${#parsed_lines[@]}; ++di)); do
            [[ -n ${parsed_lines[$di]} ]] && diag_specs+=("${parsed_lines[$di]}")
        done
    fi
fi

# ALWAYS download & SHA-256-verify reported diagnostic artifacts ({role}.failed.json, {role}.log)
# into partial_outputs/ BEFORE terminating the Colab session — whether colab-cli returned 0 or non-zero,
# and whether the run succeeded, partially completed, or failed!
diag_failed=0
if ((status_valid == 1 && ${#diag_specs[@]} > 0)); then
    for diag_spec in "${diag_specs[@]}"; do
        read -r dtag dname dsha dbytes dextra <<< "$diag_spec"
        if [[ $dtag == DIAG && -z ${dextra:-} ]]; then
            if ! download_diag_artifact "$dname" "$dsha" "$dbytes"; then
                diag_failed=$((diag_failed + 1))
            fi
        else
            diag_failed=$((diag_failed + 1))
        fi
    done
fi

if ((code == 0 && status_valid == 1 && status_teacher_ok == 1 && status_student_ok == 1 && status_rc == 0)); then
    receive outputs.txt .outputs.txt.dl 0 65536 || exit 75
    mapfile -t outputs < .outputs.txt.dl
    files=(teacher.safetensors teacher.json student.safetensors student.json)
    [[ ${#outputs[@]} == ${#files[@]} ]] || exit 75
    sums=()
    for idx in "${!files[@]}"; do
        read -r name size hash extra <<< "${outputs[$idx]}"
        [[ $name == "${files[$idx]}" && -z $extra && $hash =~ ^[a-f0-9]{64}$ ]] || exit 75
        download_artifact "$name" "$size" "$hash" || exit 75
        sums+=("$hash  $name")
    done
    printf '%s\n' "${sums[@]}" > checkpoint.sha256.part
    mv -fT -- checkpoint.sha256.part checkpoint.sha256
    sha256sum --strict --quiet -c checkpoint.sha256
    mv -fT -- .outputs.txt.dl outputs.txt
    mv -fT -- .partial_status.json.dl partial_status.json
    if ((diag_failed != 0)); then
        echo "diagnostic verification failed ($diag_failed artifact(s)); preserved verified model artifacts without writing executed" >&2
        exit 75
    fi
    echo confirmed > executed
    exit 0
fi

# Partial / failure / r4_fallback contract: NEVER write `executed` or full `checkpoint.sha256`!
# Preserve verified completed teacher artifacts (when `teacher_ok == true`, writing
# `partial_outputs/partial_checkpoint.sha256`) OR verified distilled student artifacts under
# `r4_fallback` (when `student_ok == true`, writing `partial_outputs/student_checkpoint.sha256`),
# requiring exact distinct expected filenames (no duplicates, no unexpected files),
# release the Colab lease cleanly via trap, and exit non-zero (`10` for verified `r4_fallback`,
# `75` on any diagnostic or artifact manifest integrity failure)!
mkdir -p partial_outputs
if ((status_fetched == 1)); then
    mv -fT -- .partial_status.json.dl partial_outputs/partial_status.json
fi
student_fallback_verified=0
partial_integrity_failed=0
if ((status_teacher_ok == 1)); then
    if receive outputs.txt partial_outputs/outputs.txt 0 65536; then
        mapfile -t partial_lines < partial_outputs/outputs.txt
        partial_sums=()
        seen_weights=0
        seen_meta=0
        partial_bad=0
        for line in "${partial_lines[@]}"; do
            [[ -n $line ]] || continue
            read -r pname psize phash pextra <<< "$line"
            if [[ -n $pextra || ! $psize =~ ^[0-9]+$ || ! $phash =~ ^[a-f0-9]{64}$ ]]; then
                partial_bad=1
                break
            fi
            if [[ $pname == teacher.safetensors ]]; then
                if ((seen_weights != 0)); then partial_bad=1; break; fi
                seen_weights=1
            elif [[ $pname == teacher.json || $pname == teacher.meta.json ]]; then
                if ((seen_meta != 0)); then partial_bad=1; break; fi
                seen_meta=1
            else
                partial_bad=1
                break
            fi
            if download_artifact "$pname" "$psize" "$phash"; then
                mv -fT -- "$pname" "partial_outputs/$pname"
                partial_sums+=("$phash  $pname")
            else
                partial_bad=1
                break
            fi
        done
        if ((partial_bad == 0 && seen_weights == 1 && seen_meta == 1 && ${#partial_sums[@]} == 2)); then
            printf '%s\n' "${partial_sums[@]}" > partial_outputs/partial_checkpoint.sha256.part
            mv -fT -- partial_outputs/partial_checkpoint.sha256.part partial_outputs/partial_checkpoint.sha256
            if ! (cd partial_outputs && sha256sum --strict --quiet -c partial_checkpoint.sha256); then
                rm -f -- partial_outputs/partial_checkpoint.sha256
                partial_integrity_failed=1
            fi
        else
            rm -f -- partial_outputs/partial_checkpoint.sha256
            partial_integrity_failed=1
        fi
    else
        partial_integrity_failed=1
    fi
elif ((status_student_ok == 1)); then
    if receive outputs.txt partial_outputs/outputs.txt 0 65536; then
        mapfile -t partial_lines < partial_outputs/outputs.txt
        student_sums=()
        seen_weights=0
        seen_meta=0
        student_bad=0
        for line in "${partial_lines[@]}"; do
            [[ -n $line ]] || continue
            read -r pname psize phash pextra <<< "$line"
            if [[ -n $pextra || ! $psize =~ ^[0-9]+$ || ! $phash =~ ^[a-f0-9]{64}$ ]]; then
                student_bad=1
                break
            fi
            if [[ $pname == student.safetensors ]]; then
                if ((seen_weights != 0)); then student_bad=1; break; fi
                seen_weights=1
            elif [[ $pname == student.meta.json ]]; then
                if ((seen_meta != 0)); then student_bad=1; break; fi
                seen_meta=1
            else
                student_bad=1
                break
            fi
            if download_artifact "$pname" "$psize" "$phash"; then
                mv -fT -- "$pname" "partial_outputs/$pname"
                student_sums+=("$phash  $pname")
            else
                student_bad=1
                break
            fi
        done
        if ((student_bad == 0 && seen_weights == 1 && seen_meta == 1 && ${#student_sums[@]} == 2)); then
            printf '%s\n' "${student_sums[@]}" > partial_outputs/student_checkpoint.sha256.part
            mv -fT -- partial_outputs/student_checkpoint.sha256.part partial_outputs/student_checkpoint.sha256
            if (cd partial_outputs && sha256sum --strict --quiet -c student_checkpoint.sha256); then
                student_fallback_verified=1
            else
                rm -f -- partial_outputs/student_checkpoint.sha256
                partial_integrity_failed=1
            fi
        else
            rm -f -- partial_outputs/student_checkpoint.sha256
            partial_integrity_failed=1
        fi
    else
        partial_integrity_failed=1
    fi
fi
if ((code != 0)); then
    final_rc=$code
elif ((partial_integrity_failed == 1)); then
    final_rc=75
elif ((status_valid == 1 && status_rc == 10 && status_student_ok == 1 && student_fallback_verified == 1 && diag_failed == 0)); then
    final_rc=10
elif ((status_valid == 1 && status_rc == 10)); then
    final_rc=75
elif ((status_valid == 1 && status_rc != 0)); then
    final_rc=$status_rc
elif ((status_budget_exhausted == 1)); then
    final_rc=124
else
    final_rc=1
fi
print_failure_diagnostics
echo "job_r7 failed or partial (cli_rc=$code status_valid=$status_valid teacher_ok=$status_teacher_ok student_ok=$status_student_ok teacher_source=$status_teacher_source status_rc=$status_rc diag_failed=$diag_failed partial_integrity_failed=$partial_integrity_failed); preserved verified partial artifacts under partial_outputs/" >&2
exit "$final_rc"
