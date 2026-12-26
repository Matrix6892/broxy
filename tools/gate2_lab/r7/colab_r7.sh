#!/usr/bin/env bash
# Round 7 Colab T4 runner — HARD STOP: NEVER execute without approved immutable bundle + review digest!
# Upgrades R6 colab.sh with:
# - Symmetric 4MB chunked upload of FP32 R4 dual3 master weights (init_teacher.safetensors, init_student.safetensors)
# - Separate 40-min (2400s) training wall-clock budget enforced inside train_r7.py alongside 6600s hard outer timeout
# - Exact process-group cleanup, exponential-backoff chunk retries, and unconditional VM release via lease.py
# - Restart-resilient user systemd detach (`detach`), read-only inspection (`status`), and live session recovery (`resume`)
set -euo pipefail
umask 077
wall_start_ts=$SECONDS
MAX_TOTAL_S=6600
MAX_EXEC_S=5100
SAFETY_RESERVE_S=300
# Worst-case stop budget for detached systemd transient service (`KillMode=mixed`):
#   max synchronous op (`lease 380 new` = 380s)
#   + sequential EXIT cleanup (`30s phase.txt` + `60s stop` + `150s lease release` = 240s)
#   + 100s safety margin = 720s (`380s + 60s + 150s + 30s + 100s margin <= 720s`).
MAX_SYNC_OP_S=380
CLEANUP_PHASE_S=30
CLEANUP_STOP_S=60
CLEANUP_RELEASE_S=150
CLEANUP_BUDGET_S=$((CLEANUP_PHASE_S + CLEANUP_STOP_S + CLEANUP_RELEASE_S))
DETACH_STOP_MARGIN_S=100
DETACH_TIMEOUT_STOP_S=$((MAX_SYNC_OP_S + CLEANUP_BUDGET_S + DETACH_STOP_MARGIN_S))

usage() {
    cat >&2 <<'EOF'
Usage:
  colab_r7.sh run <dir> <review_sha256>
  colab_r7.sh dry-run <dir> <review_sha256>
  colab_r7.sh recover <dir> <review_sha256>
  colab_r7.sh detach <dir> <review_sha256> [--unit <name>]
  colab_r7.sh status <dir>
  colab_r7.sh resume <dir> <review_sha256>
  colab_r7.sh <dir> <review_sha256> [dry-run|--dry-run|recover]
EOF
    exit 2
}

mode=""
bundle_dir=""
review_sha=""
unit_name=""
inhibit_bin=""
launch_id=""

case "${1:-}" in
    detach)
        shift
        (($# >= 2)) || usage
        mode=detach
        bundle_dir=$1
        review_sha=$2
        shift 2
        while (($# > 0)); do
            case "$1" in
                --unit)
                    (($# >= 2)) || usage
                    unit_name=$2
                    shift 2
                    ;;
                --unit=*)
                    unit_name=${1#--unit=}
                    shift
                    ;;
                *)
                    usage
                    ;;
            esac
        done
        ;;
    _detached-exec)
        shift
        (($# == 5)) || usage
        mode=_detached-exec
        bundle_dir=$1
        review_sha=$2
        unit_name=$3
        inhibit_bin=$4
        launch_id=$5
        ;;
    status)
        shift
        (($# == 1)) || usage
        mode=status
        bundle_dir=$1
        ;;
    resume)
        shift
        (($# == 2)) || usage
        mode=resume
        bundle_dir=$1
        review_sha=$2
        ;;
    run)
        shift
        (($# == 2)) || usage
        mode=run
        bundle_dir=$1
        review_sha=$2
        ;;
    dry-run|--dry-run)
        shift
        (($# == 2)) || usage
        mode=dry-run
        bundle_dir=$1
        review_sha=$2
        ;;
    recover)
        shift
        (($# == 2)) || usage
        mode=recover
        bundle_dir=$1
        review_sha=$2
        ;;
    "")
        usage
        ;;
    *)
        (($# >= 2 && $# <= 3)) || usage
        bundle_dir=$1
        review_sha=$2
        case "${3:-run}" in
            run) mode=run ;;
            dry-run|--dry-run) mode=dry-run ;;
            recover) mode=recover ;;
            *) usage ;;
        esac
        ;;
esac

if [[ -z $bundle_dir || ! -d $bundle_dir || -L $bundle_dir ]]; then
    echo "colab_r7 refused: bundle directory missing or symlink: ${bundle_dir:-<empty>}" >&2
    exit 2
fi

# ---------------------------------------------------------------------------
# Internal detached service wrapper (`_detached-exec <dir> <review_sha> <unit> <inhibit_bin> <launch_id>`)
# Kept inside `colab_r7.sh` so `systemd-run` receives ZERO `$` / `%` tokens in argv!
# Coordinates SIGTERM/SIGINT/SIGHUP forwarding to the child, waits for full child cleanup
# before publishing `colab_detached.rc`, and verifies launch ownership before writing `.rc`.
# ---------------------------------------------------------------------------
if [[ $mode == _detached-exec ]]; then
    set +e
    abs_dir=$(realpath -- "$bundle_dir")
    if [[ ! $launch_id =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]]; then
        echo "detached-exec refused: invalid launch_id" >&2
        exit 74
    fi
    log="$abs_dir/colab_detached.log"
    rc_file="$abs_dir/colab_detached.rc"
    rc_tmp="$abs_dir/.colab_detached.rc.part.$$"
    runner="$abs_dir/colab_r7.sh"

    verify_detach_owner() {
        python3 -OB - "$abs_dir/colab_detached.json" "$unit_name" "$launch_id" <<'PY'
import json, sys
from pathlib import Path
p = Path(sys.argv[1])
if not p.is_file() or p.is_symlink():
    sys.exit(1)
try:
    obj = json.loads(p.read_text(encoding="utf-8"))
except Exception:
    sys.exit(1)
if not isinstance(obj, dict):
    sys.exit(1)
if obj.get("unit") != sys.argv[2] or obj.get("launch_id") != sys.argv[3]:
    sys.exit(1)
sys.exit(0)
PY
    }

    if ! verify_detach_owner; then
        echo "detached-exec refused: ownership mismatch for unit=$unit_name launch_id=$launch_id" >&2
        exit 74
    fi
    if [[ -L $log || -d $log || -L $rc_file || -d $rc_file ]]; then
        echo "detached-exec refused: colab_detached.log or colab_detached.rc is a symlink or directory" >&2
        exit 73
    fi

    child_pid=""
    child_is_pgrp=0
    child_done=0
    sig_rc=0
    sig_interrupted=0
    term_forwarded=0
    rc_written=0

    signal_child() {
        [[ -n ${child_pid:-} ]] || return 0
        if ((child_is_pgrp == 1)); then
            kill -TERM -- "-$child_pid" 2>/dev/null || true
        fi
        kill -TERM "$child_pid" 2>/dev/null || true
    }

    write_detached_rc() {
        local code=$1
        ((rc_written == 0)) || return 0
        if ((sig_rc != 0 && code == 0)); then
            code=$sig_rc
        fi
        if ! verify_detach_owner; then
            return 0
        fi
        rc_written=1
        if printf '%s\n' "$code" > "$rc_tmp"; then
            mv -fT -- "$rc_tmp" "$rc_file" || rm -f -- "$rc_tmp"
        else
            rm -f -- "$rc_tmp"
        fi
    }

    forward_signal() {
        local code=$1
        sig_interrupted=1
        if ((sig_rc == 0)); then
            sig_rc=$code
        fi
        if [[ -n ${child_pid:-} ]] && ((term_forwarded == 0)); then
            term_forwarded=1
            signal_child
        fi
    }

    on_detached_exit() {
        local code=$?
        trap - EXIT
        trap '' TERM INT HUP
        if [[ -n ${child_pid:-} ]] && ((child_done == 0)); then
            if ((term_forwarded == 0)); then
                term_forwarded=1
                signal_child
            fi
            local wrc=0
            wait "$child_pid" || wrc=$?
            child_done=1
            if ((wrc != 0)); then
                code=$wrc
            elif ((sig_rc != 0)); then
                code=$sig_rc
            fi
        fi
        write_detached_rc "$code"
        rm -f -- "$rc_tmp" 2>/dev/null || true
    }

    trap 'forward_signal 143' TERM
    trap 'forward_signal 130' INT
    trap 'forward_signal 129' HUP
    trap on_detached_exit EXIT

    exec >>"$log" 2>&1
    printf '[detach] start_utc=%s unit=%s launch_id=%s dir=%s review_sha256=%s pid=%s inhibit=%s\n' \
        "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$unit_name" "$launch_id" "$abs_dir" "$review_sha" "$$" "$inhibit_bin"

    if [[ $inhibit_bin != none && -x $inhibit_bin ]]; then
        # vintctl-rs spawns the child in its own process group and forwards SIGTERM to that PGID.
        child_is_pgrp=0
        "$inhibit_bin" inhibit --name "$unit_name" --class batch --note "colab_r7 detached run" -- \
            bash "$runner" run "$abs_dir" "$review_sha" &
    else
        # Without vintctl-rs, isolate the runner in its own session/PGID so SIGTERM interrupts
        # blocking foreground commands immediately and lets EXIT cleanup complete cleanly.
        child_is_pgrp=1
        setsid bash "$runner" run "$abs_dir" "$review_sha" &
    fi
    child_pid=$!

    if ((sig_rc != 0 && term_forwarded == 0)); then
        term_forwarded=1
        signal_child
    fi

    child_rc=0
    while true; do
        sig_interrupted=0
        wait_rc=0
        wait "$child_pid" || wait_rc=$?
        if ((sig_interrupted == 1)); then
            continue
        fi
        child_rc=$wait_rc
        child_done=1
        break
    done

    final_rc=$child_rc
    if ((sig_rc != 0 && final_rc == 0)); then
        final_rc=$sig_rc
    fi
    write_detached_rc "$final_rc"
    printf '[detach] finish_utc=%s unit=%s launch_id=%s rc=%s sig_rc=%s\n' \
        "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$unit_name" "$launch_id" "$final_rc" "$sig_rc"
    exit "$final_rc"
fi

# ---------------------------------------------------------------------------
# Strictly read-only `status <dir>` (zero side effects, no flock, no colab calls)
# ---------------------------------------------------------------------------
if [[ $mode == status ]]; then
    abs_dir=$(realpath -- "$bundle_dir")
    python3 -OB - "$abs_dir" <<'PY'
import json, re, shutil, subprocess, sys, uuid
from pathlib import Path

bdir = Path(sys.argv[1])
UNIT_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._:@-]{0,128}\Z")


def safe_regular(path: Path) -> bool:
    return path.is_file() and not path.is_symlink()


def read_text_safe(path: Path, max_bytes: int = 262144) -> str | None:
    if not safe_regular(path):
        return None
    with path.open("rb") as f:
        data = f.read(max_bytes)
    return data.decode("utf-8", errors="replace")


unit_service = None
detached_meta = None
meta_path = bdir / "colab_detached.json"
if safe_regular(meta_path):
    try:
        obj = json.loads(meta_path.read_text(encoding="utf-8", errors="replace"))
        if isinstance(obj, dict):
            detached_meta = obj
            cand = obj.get("unit_service") or obj.get("unit")
            if isinstance(cand, str) and UNIT_RE.match(cand):
                unit_service = cand if cand.endswith(".service") else f"{cand}.service"
    except Exception:
        detached_meta = None

unit_active = "unavailable"
unit_sub = "unavailable"
unit_result = "unavailable"
unit_pid = "unavailable"
if unit_service and shutil.which("systemctl"):
    try:
        proc = subprocess.run(
            [
                "systemctl", "--user", "show", unit_service,
                "-p", "ActiveState", "-p", "SubState", "-p", "Result",
                "-p", "MainPID", "-p", "ExecMainStatus", "--no-pager",
            ],
            capture_output=True, text=True, timeout=10, check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            props = {}
            for ln in proc.stdout.splitlines():
                if "=" in ln:
                    k, v = ln.split("=", 1)
                    props[k.strip()] = v.strip()
            unit_active = props.get("ActiveState", "unknown")
            unit_sub = props.get("SubState", "unknown")
            unit_result = props.get("Result", "unknown")
            unit_pid = props.get("MainPID", "0")
    except Exception:
        pass

detached_rc = None
rc_path = bdir / "colab_detached.rc"
if safe_regular(rc_path):
    raw_rc = (read_text_safe(rc_path, 64) or "").strip()
    if re.fullmatch(r"[0-9]{1,3}", raw_rc):
        detached_rc = int(raw_rc)

sid_raw = None
session_name = None
sid_path = bdir / "session.id"
if safe_regular(sid_path):
    cand_sid = (read_text_safe(sid_path, 128) or "").strip()
    if cand_sid:
        sid_raw = cand_sid.splitlines()[0]
        try:
            u = uuid.UUID(cand_sid)
            if str(u).lower() == cand_sid.lower():
                session_name = "broxy-" + u.hex
        except Exception:
            session_name = "INVALID"

has_executed = safe_regular(bdir / "executed")
has_released = safe_regular(bdir / "released")
has_refused = safe_regular(bdir / "refused")
has_endpoint = safe_regular(bdir / "endpoint.sha256")
has_checkpoint = safe_regular(bdir / "checkpoint.sha256")
has_partial = safe_regular(bdir / "partial_outputs/partial_status.json")

if detached_rc is not None:
    overall = "completed" if detached_rc == 0 else "failed"
elif unit_active in ("active", "activating", "reloading"):
    overall = "running"
elif unit_active == "failed":
    overall = "failed"
elif has_executed:
    overall = "completed"
elif detached_meta is not None:
    overall = "stopped_no_rc"
elif sid_raw is not None:
    overall = "interrupted_or_active"
else:
    overall = "not_started"

print(f"dir={bdir}")
print(f"state={overall}")
print(f"unit={unit_service or 'missing'}")
print(f"unit_active_state={unit_active}")
print(f"unit_sub_state={unit_sub}")
print(f"unit_result={unit_result}")
print(f"unit_main_pid={unit_pid}")
print(f"detached_rc={detached_rc if detached_rc is not None else 'missing'}")
print(f"session_id={sid_raw or 'missing'}")
print(f"session_name={session_name or 'missing'}")
print(f"endpoint_sha256={'present' if has_endpoint else 'missing'}")
print(f"checkpoint_sha256={'present' if has_checkpoint else 'missing'}")
print(f"partial_status={'present' if has_partial else 'missing'}")
print(f"executed={'present' if has_executed else 'missing'}")
print(f"released={'present' if has_released else 'missing'}")
print(f"refused={'present' if has_refused else 'missing'}")

def read_tail_lines(path: Path, max_lines: int = 25, max_tail_bytes: int = 262144) -> tuple[list[str], int, bool] | None:
    if not safe_regular(path):
        return None
    size = path.stat().st_size
    truncated = size > max_tail_bytes
    with path.open("rb") as f:
        if truncated:
            f.seek(size - max_tail_bytes)
        data = f.read(max_tail_bytes)
    text = data.decode("utf-8", errors="replace")
    lines = text.splitlines()
    if truncated and lines:
        lines = lines[1:]
    return lines[-max_lines:], size, truncated


tlog_res = read_tail_lines(bdir / "transfers.log", max_lines=20)
if tlog_res is not None:
    tail_t, tbytes, ttrunc = tlog_res
    trunc_note = ", truncated_head=true" if ttrunc else ""
    print(f"--- transfers.log (bytes={tbytes}, showing last {len(tail_t)} lines{trunc_note}) ---")
    for ln in tail_t:
        print(ln)
else:
    print("--- transfers.log (missing) ---")

dlog_res = read_tail_lines(bdir / "colab_detached.log", max_lines=25)
if dlog_res is not None:
    tail_d, dbytes, dtrunc = dlog_res
    trunc_note = ", truncated_head=true" if dtrunc else ""
    print(f"--- colab_detached.log (bytes={dbytes}, showing last {len(tail_d)} lines{trunc_note}) ---")
    for ln in tail_d:
        print(ln)
else:
    print("--- colab_detached.log (missing) ---")
PY
    exit 0
fi

# ---------------------------------------------------------------------------
# Strict manifest validation helper (shared by dry-run, detach, run, resume, recover)
# ---------------------------------------------------------------------------
inputs=()
validate_bundle_manifests() {
    local expected_rev=$1 check_heavy=$2 f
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
        if [[ ! -f $f || -L $f ]]; then
            echo "manifest check failed: missing or symlinked required file: $f" >&2
            return 2
        fi
    done
    if [[ ! $expected_rev =~ ^[a-f0-9]{64}$ ]]; then
        echo "manifest check failed: invalid review_sha256 format" >&2
        return 2
    fi
    printf '%s  review.sha256\n' "$expected_rev" | sha256sum --strict -c -
    sha256sum "${inputs[@]}" | cmp - inputs.sha256
    sha256sum inputs.sha256 job_r7.py lease.py colab_r7.sh export.sha256 | cmp - review.sha256
    if ((check_heavy == 1)); then
        sha256sum --strict --quiet -c export.sha256
        sha256sum --strict --quiet -c init_weights.sha256
    fi
}

# ---------------------------------------------------------------------------
# Restart-resilient detached launch via `systemd-run --user` (`detach`)
# ---------------------------------------------------------------------------
if [[ $mode == detach ]]; then
    abs_dir=$(realpath -- "$bundle_dir")
    probe=""
    if [[ ! -w $abs_dir ]] || ! probe=$(mktemp "$abs_dir/.detach_write_check.XXXXXXXX" 2>/dev/null); then
        echo "detach refused: directory is not writable: $abs_dir" >&2
        exit 73
    fi
    rm -f -- "$probe"

    cd "$abs_dir"
    exec 9<.
    if ! flock -n 9; then
        echo "detach refused: bundle directory is locked by an active run: $abs_dir" >&2
        exit 74
    fi

    validate_bundle_manifests "$review_sha" 1

    if [[ -e session.id || -e refused || -e endpoint.sha256 || -e executed || -e colab_detached.json || -e colab_detached.rc ]]; then
        echo "detach refused: launch or runtime markers already exist in $abs_dir (use status/resume/recover)" >&2
        exit 72
    fi
    for meta_f in colab_detached.log colab_detached.rc colab_detached.json; do
        if [[ -L $meta_f ]]; then
            echo "detach refused: $meta_f is a symlink" >&2
            exit 73
        fi
    done

    if [[ -z $unit_name ]]; then
        base_slug=$(basename -- "$abs_dir" | tr -c 'A-Za-z0-9._-' '_' | sed 's/^[^A-Za-z0-9]\+//')
        base_slug=${base_slug:-bundle}
        unit_name="broxy-colab-r7-${base_slug}-$(date -u +%Y%m%dT%H%M%SZ)-$$"
    fi
    if [[ ! $unit_name =~ ^[A-Za-z0-9][A-Za-z0-9._:@-]{0,120}$ ]]; then
        echo "detach refused: invalid systemd unit name: $unit_name" >&2
        exit 73
    fi
    if [[ $unit_name == *.service ]]; then
        unit_service=$unit_name
    else
        unit_service="${unit_name}.service"
    fi

    if ! command -v systemd-run >/dev/null 2>&1; then
        echo "detach refused: systemd-run not found in PATH" >&2
        exit 73
    fi
    if command -v systemctl >/dev/null 2>&1; then
        if systemctl --user is-active --quiet "$unit_service" 2>/dev/null; then
            echo "detach refused: systemd unit already active: $unit_service" >&2
            exit 74
        fi
    fi

    inhibit_bin=""
    if command -v vintctl-rs >/dev/null 2>&1; then
        inhibit_bin=$(command -v vintctl-rs)
    elif [[ -x "$HOME/.local/bin/vintctl-rs" ]]; then
        inhibit_bin="$HOME/.local/bin/vintctl-rs"
    fi

    effective_tmpdir="${TMPDIR:-/tmp}"
    launched_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    launch_id=$(cat /proc/sys/kernel/random/uuid)

    # Atomically claim single-owner detached launch via write+fsync+hardlink (fails closed with
    # EEXIST -> rc=72 if another detach raced to create colab_detached.json, and is never half-written).
    claim_rc=0
    python3 -OB - "$abs_dir" "$unit_name" "$unit_service" "$review_sha" "$launched_utc" "$inhibit_bin" "$effective_tmpdir" "$$" "$launch_id" <<'PY' || claim_rc=$?
import json, os, sys
from pathlib import Path

bdir = Path(sys.argv[1])
target = bdir / "colab_detached.json"
meta = {
    "unit": sys.argv[2],
    "unit_service": sys.argv[3],
    "launch_id": sys.argv[9],
    "bundle_dir": str(bdir),
    "review_sha256": sys.argv[4],
    "launched_utc": sys.argv[5],
    "log_path": str(bdir / "colab_detached.log"),
    "rc_path": str(bdir / "colab_detached.rc"),
    "inhibit_bin": sys.argv[6] or None,
    "tmpdir": sys.argv[7],
    "launcher_pid": int(sys.argv[8]),
}
tmp = bdir / f".colab_detached.json.part.{os.getpid()}"
try:
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(json.dumps(meta, indent=2, ensure_ascii=False) + "\n")
        f.flush()
        os.fsync(f.fileno())
    os.link(str(tmp), str(target))
except FileExistsError:
    sys.exit(72)
finally:
    try:
        tmp.unlink()
    except FileNotFoundError:
        pass
PY
    if ((claim_rc != 0)); then
        echo "detach refused: single-owner launch claim failed (rc=$claim_rc) in $abs_dir" >&2
        exit "$claim_rc"
    fi

    # Release flock BEFORE spawning detached service so `colab_r7.sh run` can acquire it cleanly;
    # the atomic colab_detached.json launch claim prevents any concurrent second detach!
    exec 9<&-

    systemd_cmd=(
        systemd-run
        --user
        --no-block
        "--unit=$unit_name"
        --collect
        --service-type=oneshot
        --property=KillMode=mixed
        "--property=TimeoutStopSec=${DETACH_TIMEOUT_STOP_S}s"
        "--working-directory=$abs_dir"
        "--setenv=TMPDIR=$effective_tmpdir"
        "--setenv=HOME=$HOME"
        "--setenv=PATH=$PATH"
    )
    if [[ -n ${GOOGLE_APPLICATION_CREDENTIALS:-} ]]; then
        systemd_cmd+=("--setenv=GOOGLE_APPLICATION_CREDENTIALS=$GOOGLE_APPLICATION_CREDENTIALS")
    fi
    systemd_cmd+=(-- bash "$abs_dir/colab_r7.sh" _detached-exec "$abs_dir" "$review_sha" "$unit_name" "${inhibit_bin:-none}" "$launch_id")

    if ! "${systemd_cmd[@]}"; then
        # Remove colab_detached.json ONLY if our launch_id still owns it!
        python3 -OB - "$abs_dir/colab_detached.json" "$launch_id" <<'PY' || true
import json, sys
from pathlib import Path
p = Path(sys.argv[1])
if p.is_file() and not p.is_symlink():
    try:
        obj = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(obj, dict) and obj.get("launch_id") == sys.argv[2]:
            p.unlink()
    except Exception:
        pass
PY
        echo "detach failed: systemd-run exited non-zero for unit $unit_service" >&2
        exit 73
    fi

    [[ -e "$abs_dir/colab_detached.log" ]] || : > "$abs_dir/colab_detached.log"
    echo "colab_r7_detached unit=$unit_service launch_id=$launch_id dir=$abs_dir review_sha256=$review_sha log=$abs_dir/colab_detached.log"
    exit 0
fi

# ---------------------------------------------------------------------------
# Common entry for `dry-run`, `recover`, `run`, and `resume`
# ---------------------------------------------------------------------------
cd "$bundle_dir"
exec 9<.
flock -n 9

check_heavy=1
if [[ $mode == recover ]]; then
    check_heavy=0
fi
validate_bundle_manifests "$review_sha" "$check_heavy"

if [[ $mode == dry-run ]]; then
    [[ ! -e session.id && ! -e refused && ! -e endpoint.sha256 ]]
    echo "colab_r7_dry_run_ok review_sha256=$review_sha colab_vms_allocated=0"
    exit 0
fi

SCRATCH_DIR=$(mktemp -d "${TMPDIR:?}/colab-r7-run.XXXXXXXX")
chmod 0700 "$SCRATCH_DIR"
trap 'rm -rf -- "$SCRATCH_DIR" 2>/dev/null || true' EXIT

export UV_PROJECT_ENVIRONMENT="$SCRATCH_DIR/gate2-r7-venv" UV_CACHE_DIR="$SCRATCH_DIR/gate2-r7-uv"
export JOB_CONFIG="$SCRATCH_DIR/colab-r7-job.json" COLAB_CLI_ASSIGN_RETRIES=0 COLAB_CLI_REQUEST_TIMEOUT=45

STATUS_DL=".colab_r7.$$.partial_status.dl"
OUTPUTS_DL=".colab_r7.$$.outputs.dl"
DIAG_DL=".colab_r7.$$.diag.dl"

op_pgid=
in_cleanup=0

lease() {
    if ((in_cleanup == 1)); then
        timeout -k 5 "$1" "$HOME/.local/bin/uv" run --offline --no-project --python "$HOME/.local/share/uv/tools/google-colab-cli/bin/python" \
            python -I lease.py --auth=adc "$2" </dev/null >/dev/null 2>&1
        return $?
    fi
    local rc=0
    setsid timeout -k 5 "$1" "$HOME/.local/bin/uv" run --offline --no-project --python "$HOME/.local/share/uv/tools/google-colab-cli/bin/python" \
        python -I lease.py --auth=adc "$2" </dev/null >/dev/null 2>&1 &
    op_pgid=$!
    wait "$op_pgid" || rc=$?
    op_pgid=
    return "$rc"
}
client() {
    if ((in_cleanup == 1)); then
        timeout -k 5 "$1" "$HOME/.local/bin/colab" --auth=adc --config "$JOB_CONFIG" "${@:2}" </dev/null 2>/dev/null
        return $?
    fi
    local rc=0
    setsid timeout -k 5 "$1" "$HOME/.local/bin/colab" --auth=adc --config "$JOB_CONFIG" "${@:2}" </dev/null 2>/dev/null &
    op_pgid=$!
    wait "$op_pgid" || rc=$?
    op_pgid=
    return "$rc"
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

if [[ $mode == recover ]]; then
    in_cleanup=1
    lease "$CLEANUP_RELEASE_S" release || exit 70
    echo confirmed > released
    exit 0
fi

# ---------------------------------------------------------------------------
# Shared artifact/diagnostic download & strict verification helpers (`run` & `resume`)
# ---------------------------------------------------------------------------
cell_pgid=
dl_pgid=
active_part=

cleanup() {
    local code=$?
    set +e
    in_cleanup=1
    trap - EXIT
    trap '' INT TERM HUP
    [[ -n ${op_pgid:-} ]] && kill_pgid "$op_pgid" || true
    [[ -n ${cell_pgid:-} ]] && kill_pgid "$cell_pgid" || true
    [[ -n ${dl_pgid:-} ]] && kill_pgid "$dl_pgid" || true
    rm -f -- "$STATUS_DL" "$OUTPUTS_DL" "$DIAG_DL" 2>/dev/null || true
    [[ -n ${active_part:-} ]] && rm -f -- "$active_part" 2>/dev/null || true
    if ((code != 0)); then
        client "$CLEANUP_PHASE_S" download -s "$session" phase.txt phase.txt >/dev/null || true
    fi
    if [[ ! -e refused ]]; then
        client "$CLEANUP_STOP_S" stop -s "$session" >/dev/null || true
    fi
    local release_ok=0
    if lease "$CLEANUP_RELEASE_S" release; then
        release_ok=1
    fi
    [[ -n ${SCRATCH_DIR:-} && -d $SCRATCH_DIR ]] && rm -rf -- "$SCRATCH_DIR" 2>/dev/null || true
    if ((release_ok == 0)); then
        echo 'Release unconfirmed. Recover using session.id.' >&2
        exit 70
    fi
    echo confirmed > released || exit 70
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

upload_chunked() {
    local src=$1 remote_base=$2
    local size idx=0 offset=0
    local chunk_tmp="$SCRATCH_DIR/upload.chunk"
    size=$(stat -c %s "$src")
    while ((offset < size)); do
        dd if="$src" of="$chunk_tmp" bs=4194304 skip="$idx" count=1 status=none
        call 90 upload "$chunk_tmp" "${remote_base}.${idx}"
        rm -f -- "$chunk_tmp"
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
            if (((expected > 0 && bytes == expected) || (expected == 0 && bytes > 0 && bytes <= max_bytes))); then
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
    [[ $size =~ ^[0-9]+$ ]] && ((size > 0)) &&
        [[ -f $path && ! -L $path && $(stat -c %s "$path") == "$size" ]] &&
        printf '%s  %s\n' "$hash" "$path" | sha256sum --strict --quiet -c -
}

download_artifact() {
    local name=$1 size=$2 hash=$3
    local chunk_tmp="$SCRATCH_DIR/output.chunk"
    if [[ ! $size =~ ^[0-9]+$ ]] || ((size <= 0)); then
        echo "artifact rejected: non-positive or invalid size ($size) for $name" >&2
        return 1
    fi
    if [[ -L $name || -d $name ]]; then
        echo "artifact destination $name is a directory or symlink; refusing overwrite" >&2
        return 1
    fi
    local n=$(((size+4194303)/4194304)) pass i remaining chunk_expected ok part="$name.part"
    for pass in 1 2; do
        active_part=$part
        rm -f -- "$part" "$chunk_tmp" || return 1
        : > "$part" || return 1
        ok=1
        for ((i=0; i<n; ++i)); do
            remaining=$((size-4194304*i))
            chunk_expected=$((remaining<4194304 ? remaining : 4194304))
            if ! receive "$name.$i" "$chunk_tmp" "$chunk_expected"; then ok=0; break; fi
            cat "$chunk_tmp" >> "$part" || return 1
            rm -f -- "$chunk_tmp" || return 1
        done
        if ((ok == 1)) && verify_artifact "$part" "$size" "$hash"; then
            if ! mv -fT -- "$part" "$name"; then
                rm -f -- "$part" || true
                active_part=
                return 1
            fi
            active_part=
            if ! verify_artifact "$name" "$size" "$hash"; then
                return 1
            fi
            echo "artifact verified pass=$pass size=$size sha256=$hash name=$name" >> transfers.log || return 1
            return 0
        fi
        rm -f -- "$part" "$chunk_tmp" || return 1
        active_part=
    done
    return 1
}

download_diag_artifact() {
    local name=$1 expected_sha=$2 expected_bytes=$3
    local dest="partial_outputs/$name" actual_bytes=""
    [[ $name =~ ^(teacher|student)\.(failed\.json|log)$ ]] || return 1
    if [[ ! $expected_sha =~ ^[a-f0-9]{64}$ ]]; then
        echo "diagnostic sha256 missing/invalid for $name; skipping unverified artifact" >&2
        return 1
    fi
    if [[ ! $expected_bytes =~ ^[0-9]+$ ]] || ((expected_bytes > 262144)); then
        echo "diagnostic expected_bytes out of bounds for $name ($expected_bytes); skipping" >&2
        return 1
    fi
    rm -f -- "$DIAG_DL" || return 1
    if ! receive "$name" "$DIAG_DL" "$expected_bytes" 262144; then
        rm -f -- "$DIAG_DL" || true
        echo "diagnostic download failed for $name (expected_bytes=$expected_bytes)" >&2
        return 1
    fi
    if ! printf '%s  %s\n' "$expected_sha" "$DIAG_DL" | sha256sum --strict --quiet -c -; then
        rm -f -- "$DIAG_DL" || true
        echo "diagnostic sha256 mismatch for $name (expected=$expected_sha)" >&2
        echo "diag sha256 mismatch name=$name expected=$expected_sha" >> transfers.log || true
        return 1
    fi
    if ! mkdir -p partial_outputs || [[ ! -d partial_outputs || -L partial_outputs ]]; then
        rm -f -- "$DIAG_DL" || true
        echo "diagnostic destination directory invalid for $name" >&2
        return 1
    fi
    if [[ -L $dest || -d $dest ]]; then
        rm -f -- "$DIAG_DL" || true
        echo "diagnostic destination $dest is a directory or symlink; refusing overwrite" >&2
        return 1
    fi
    if ! mv -fT -- "$DIAG_DL" "$dest"; then
        rm -f -- "$DIAG_DL" || true
        echo "diagnostic mv failed for $dest" >&2
        return 1
    fi
    if [[ ! -f $dest || -L $dest ]]; then
        echo "diagnostic destination missing after mv: $dest" >&2
        return 1
    fi
    actual_bytes=$(stat -c %s "$dest") || return 1
    if [[ ! $actual_bytes =~ ^[0-9]+$ ]] || ((actual_bytes <= 0 || actual_bytes > 262144)); then
        echo "diagnostic post-move size invalid for $dest ($actual_bytes)" >&2
        return 1
    fi
    if ((expected_bytes > 0 && actual_bytes != expected_bytes)); then
        echo "diagnostic post-move size mismatch for $dest (actual=$actual_bytes expected=$expected_bytes)" >&2
        return 1
    fi
    if ! printf '%s  %s\n' "$expected_sha" "$dest" | sha256sum --strict --quiet -c -; then
        echo "diagnostic post-move sha256 mismatch for $dest" >&2
        return 1
    fi
    echo "diag verified name=$name bytes=$actual_bytes sha256=$expected_sha" >> transfers.log || return 1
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

verify_artifact_entries() {
    local status_path=$1 outputs_path=$2 artifact_dir=$3 verify_disk=$4 expected_mode=$5
    python3 -OB - "$status_path" "$outputs_path" "$artifact_dir" "$verify_disk" "$expected_mode" <<'PY'
import hashlib, json, re, sys
from pathlib import Path

CHUNK_BYTES = 4194304
HEX64 = re.compile(r"\A[a-f0-9]{64}\Z")
POS_INT = re.compile(r"\A[1-9][0-9]*\Z")


def fail(msg: str) -> None:
    print(f"artifact_entries verification failed: {msg}", file=sys.stderr)
    sys.exit(1)


status_path = Path(sys.argv[1])
outputs_path = Path(sys.argv[2])
artifact_dir = Path(sys.argv[3])
verify_disk = sys.argv[4] == "1"
expected_mode = sys.argv[5]

if not status_path.is_file() or status_path.is_symlink():
    fail(f"missing or symlinked status file: {status_path}")
if not outputs_path.is_file() or outputs_path.is_symlink():
    fail(f"missing or symlinked outputs manifest: {outputs_path}")

def no_dup_pairs(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise ValueError(f"duplicate JSON key: {k!r}")
        d[k] = v
    return d


try:
    obj = json.loads(status_path.read_text(encoding="utf-8"), object_pairs_hook=no_dup_pairs)
except Exception as exc:
    fail(f"unparseable status json: {exc}")
if not isinstance(obj, dict):
    fail("status json is not an object")

raw_entries = obj.get("artifact_entries")
if not isinstance(raw_entries, list) or len(raw_entries) == 0:
    fail("missing or empty artifact_entries in partial_status.json")

ae_entries: list[tuple[str, int, str]] = []
seen_ae: set[str] = set()
for idx, ent in enumerate(raw_entries):
    if not isinstance(ent, dict):
        fail(f"artifact_entries[{idx}] is not an object")
    name = ent.get("name")
    size = ent.get("size")
    sha = ent.get("sha256")
    if not isinstance(name, str) or not name or "/" in name or "\\" in name or ".." in name:
        fail(f"artifact_entries[{idx}] has invalid name: {name!r}")
    if name in seen_ae:
        fail(f"duplicate filename in artifact_entries: {name}")
    seen_ae.add(name)
    if type(size) is not int or size <= 0:
        fail(f"artifact_entries[{idx}] ({name}) has invalid size: {size!r}")
    if not isinstance(sha, str) or not HEX64.fullmatch(sha):
        fail(f"artifact_entries[{idx}] ({name}) has invalid sha256: {sha!r}")
    if "chunks" in ent:
        ch = ent.get("chunks")
        exp_ch = (size + CHUNK_BYTES - 1) // CHUNK_BYTES
        if type(ch) is not int or ch != exp_ch:
            fail(f"artifact_entries[{idx}] ({name}) has invalid chunks: {ch!r} != {exp_ch}")
    ae_entries.append((name, size, sha))

if "artifacts_written" in obj:
    aw = obj.get("artifacts_written")
    if not isinstance(aw, list) or aw != [n for n, _, _ in ae_entries]:
        fail(f"artifacts_written {aw!r} mismatches artifact_entries {[n for n, _, _ in ae_entries]!r}")

raw_out = outputs_path.read_bytes()
if not raw_out or b"\x00" in raw_out or b"\r" in raw_out:
    fail("outputs.txt is empty or contains NUL/CR bytes")
try:
    out_text = raw_out.decode("utf-8")
except UnicodeDecodeError as exc:
    fail(f"outputs.txt invalid UTF-8: {exc}")

out_entries: list[tuple[str, int, str]] = []
seen_out: set[str] = set()
for idx, line in enumerate(out_text.splitlines()):
    if not line or line != line.strip():
        fail(f"outputs.txt line {idx + 1} empty or has leading/trailing whitespace")
    parts = line.split(" ")
    if len(parts) != 3:
        fail(f"outputs.txt line {idx + 1} malformed field count: {len(parts)}")
    name, size_s, sha = parts
    if not name or "/" in name or "\\" in name or ".." in name:
        fail(f"outputs.txt line {idx + 1} invalid name: {name!r}")
    if name in seen_out:
        fail(f"duplicate filename in outputs.txt: {name}")
    seen_out.add(name)
    if not POS_INT.fullmatch(size_s):
        fail(f"outputs.txt line {idx + 1} ({name}) invalid size: {size_s!r}")
    if not HEX64.fullmatch(sha):
        fail(f"outputs.txt line {idx + 1} ({name}) invalid sha256: {sha!r}")
    out_entries.append((name, int(size_s), sha))

out_names = [n for n, _, _ in out_entries]
if expected_mode == "full":
    if out_names != ["teacher.safetensors", "teacher.json", "student.safetensors", "student.json"]:
        fail(f"unexpected full-run outputs.txt filenames: {out_names}")
elif expected_mode == "partial_teacher":
    if len(out_names) != 2 or set(out_names) not in (
        {"teacher.safetensors", "teacher.json"},
        {"teacher.safetensors", "teacher.meta.json"},
    ):
        fail(f"unexpected partial_teacher outputs.txt filenames: {out_names}")
elif expected_mode == "r4_fallback":
    if len(out_names) != 2 or set(out_names) != {"student.safetensors", "student.meta.json"}:
        fail(f"unexpected r4_fallback outputs.txt filenames: {out_names}")
else:
    fail(f"unknown expected_mode: {expected_mode}")

if ae_entries != out_entries:
    fail(f"partial_status.json artifact_entries mismatches outputs.txt: status={ae_entries!r} outputs={out_entries!r}")

if verify_disk:
    for name, size, sha in ae_entries:
        p = artifact_dir / name
        if not p.is_file() or p.is_symlink():
            fail(f"landed artifact missing or symlinked: {p}")
        actual_size = p.stat().st_size
        if actual_size != size:
            fail(f"landed artifact size mismatch for {name}: disk={actual_size} != manifest={size}")
        h = hashlib.sha256()
        with p.open("rb") as f:
            while block := f.read(CHUNK_BYTES):
                h.update(block)
        actual_sha = h.hexdigest()
        if actual_sha != sha:
            fail(f"landed artifact sha256 mismatch for {name}: disk={actual_sha} != manifest={sha}")
PY
}

collect_and_verify_outputs() {
    local code=$1 status_fetched=${2:-0}
    local parsed_status parsed_lines di diag_spec dtag dname dsha dbytes dextra
    local outputs files idx name size hash extra sums
    local partial_lines partial_sums student_sums seen_weights seen_meta partial_bad student_bad
    local line pname psize phash pextra
    local student_fallback_verified partial_integrity_failed final_rc

    rm -f -- "$OUTPUTS_DL" "$DIAG_DL"
    if ((status_fetched == 0)); then
        rm -f -- "$STATUS_DL"
        if receive partial_status.json "$STATUS_DL" 0 65536; then
            status_fetched=1
        fi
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
        if parsed_status=$(python3 -OB - "$STATUS_DL" <<'PY'
import json, re, sys
from pathlib import Path
HEX64 = re.compile(r"\A[a-f0-9]{64}\Z")
MAX_DIAG = 262144
def no_dup_pairs(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise ValueError(f"duplicate JSON key: {k!r}")
        d[k] = v
    return d


try:
    obj = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"), object_pairs_hook=no_dup_pairs)
    if not isinstance(obj, dict):
        raise ValueError("status not a dict")
    t_ok = obj.get("teacher_ok")
    s_ok = obj.get("student_ok")
    b_ex = obj.get("budget_exhausted")
    rc = obj.get("exit_code")
    if not isinstance(t_ok, bool) or not isinstance(s_ok, bool) or not isinstance(b_ex, bool):
        raise ValueError("missing boolean status fields")
    if type(rc) is not int:
        raise ValueError("invalid integer exit_code")
    if -127 <= rc < 0:
        rc = 128 + abs(rc)
    elif rc < 0 or rc > 255:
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
            sha_s = f_sha if isinstance(f_sha, str) and HEX64.fullmatch(f_sha) else "INVALID"
            print(f"DIAG {role}.failed.json {sha_s} 0")
        l_pres = info.get("log_present", dinfo.get("log_present", False))
        l_sha = info.get("log_sha256", dinfo.get("log_sha256"))
        l_bytes = info.get("log_bytes", dinfo.get("log_bytes", 0))
        if l_pres is True:
            sha_s = l_sha if isinstance(l_sha, str) and HEX64.fullmatch(l_sha) else "INVALID"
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
        receive outputs.txt "$OUTPUTS_DL" 0 65536 || exit 75
        verify_artifact_entries "$STATUS_DL" "$OUTPUTS_DL" "." 0 full || exit 75
        mapfile -t outputs < "$OUTPUTS_DL"
        files=(teacher.safetensors teacher.json student.safetensors student.json)
        [[ ${#outputs[@]} == ${#files[@]} ]] || exit 75
        sums=()
        for idx in "${!files[@]}"; do
            read -r name size hash extra <<< "${outputs[$idx]}"
            [[ $name == "${files[$idx]}" && -z $extra && $size =~ ^[0-9]+$ && $hash =~ ^[a-f0-9]{64}$ ]] || exit 75
            ((size > 0)) || exit 75
            download_artifact "$name" "$size" "$hash" || exit 75
            sums+=("$hash  $name")
        done
        verify_artifact_entries "$STATUS_DL" "$OUTPUTS_DL" "." 1 full || exit 75
        printf '%s\n' "${sums[@]}" > checkpoint.sha256.part || exit 75
        mv -fT -- checkpoint.sha256.part checkpoint.sha256 || exit 75
        sha256sum --strict --quiet -c checkpoint.sha256 || exit 75
        mv -fT -- "$OUTPUTS_DL" outputs.txt || exit 75
        [[ -f outputs.txt && ! -L outputs.txt ]] || exit 75
        mv -fT -- "$STATUS_DL" partial_status.json || exit 75
        [[ -f partial_status.json && ! -L partial_status.json ]] || exit 75
        if ((diag_failed != 0)); then
            echo "diagnostic verification failed ($diag_failed artifact(s)); preserved verified model artifacts without writing executed" >&2
            exit 75
        fi
        echo confirmed > executed || exit 75
        exit 0
    fi

    # Partial / failure / r4_fallback contract: NEVER write `executed` or full `checkpoint.sha256`!
    # Preserve verified completed teacher artifacts (when `teacher_ok == true`, writing
    # `partial_outputs/partial_checkpoint.sha256`) OR verified distilled student artifacts strictly
    # under `r4_fallback` (when `student_ok == true && teacher_source == r4_fallback`, writing
    # `partial_outputs/student_checkpoint.sha256`), requiring exact distinct non-empty expected
    # filenames AND strict cross-verification of `partial_status.json` `artifact_entries` against
    # `outputs.txt` and landed files on disk, release the Colab lease cleanly via trap, and exit
    # non-zero (`10` ONLY for verified `r4_fallback`, `75` on any diagnostic, status, or artifact
    # manifest integrity failure)!
    partial_integrity_failed=0
    if ! mkdir -p partial_outputs || [[ ! -d partial_outputs || -L partial_outputs ]]; then
        partial_integrity_failed=1
    elif ((status_fetched == 1)); then
        if ! mv -fT -- "$STATUS_DL" partial_outputs/partial_status.json || [[ ! -f partial_outputs/partial_status.json || -L partial_outputs/partial_status.json ]]; then
            partial_integrity_failed=1
        fi
    fi
    if ((status_fetched == 1 && status_valid == 0)); then
        partial_integrity_failed=1
    fi
    student_fallback_verified=0
    if ((partial_integrity_failed == 0 && status_teacher_ok == 1)); then
        if receive outputs.txt partial_outputs/outputs.txt 0 65536 &&
            verify_artifact_entries partial_outputs/partial_status.json partial_outputs/outputs.txt partial_outputs 0 partial_teacher; then
            mapfile -t partial_lines < partial_outputs/outputs.txt
            partial_sums=()
            seen_weights=0
            seen_meta=0
            partial_bad=0
            for line in "${partial_lines[@]}"; do
                [[ -n $line ]] || continue
                read -r pname psize phash pextra <<< "$line"
                if [[ -n $pextra || ! $psize =~ ^[0-9]+$ || ! $phash =~ ^[a-f0-9]{64}$ ]] || ((psize <= 0)); then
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
                    if ! mv -fT -- "$pname" "partial_outputs/$pname" || ! verify_artifact "partial_outputs/$pname" "$psize" "$phash"; then
                        partial_bad=1
                        break
                    fi
                    partial_sums+=("$phash  $pname")
                else
                    partial_bad=1
                    break
                fi
            done
            if ((partial_bad == 0 && seen_weights == 1 && seen_meta == 1 && ${#partial_sums[@]} == 2)) &&
                verify_artifact_entries partial_outputs/partial_status.json partial_outputs/outputs.txt partial_outputs 1 partial_teacher; then
                if printf '%s\n' "${partial_sums[@]}" > partial_outputs/partial_checkpoint.sha256.part &&
                    mv -fT -- partial_outputs/partial_checkpoint.sha256.part partial_outputs/partial_checkpoint.sha256 &&
                    (cd partial_outputs && sha256sum --strict --quiet -c partial_checkpoint.sha256); then
                    :
                else
                    rm -f -- partial_outputs/partial_checkpoint.sha256 partial_outputs/partial_checkpoint.sha256.part
                    partial_integrity_failed=1
                fi
            else
                rm -f -- partial_outputs/partial_checkpoint.sha256
                partial_integrity_failed=1
            fi
        else
            partial_integrity_failed=1
        fi
    elif ((partial_integrity_failed == 0 && status_student_ok == 1)) && [[ $status_teacher_source == r4_fallback ]]; then
        if receive outputs.txt partial_outputs/outputs.txt 0 65536 &&
            verify_artifact_entries partial_outputs/partial_status.json partial_outputs/outputs.txt partial_outputs 0 r4_fallback; then
            mapfile -t partial_lines < partial_outputs/outputs.txt
            student_sums=()
            seen_weights=0
            seen_meta=0
            student_bad=0
            for line in "${partial_lines[@]}"; do
                [[ -n $line ]] || continue
                read -r pname psize phash pextra <<< "$line"
                if [[ -n $pextra || ! $psize =~ ^[0-9]+$ || ! $phash =~ ^[a-f0-9]{64}$ ]] || ((psize <= 0)); then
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
                    if ! mv -fT -- "$pname" "partial_outputs/$pname" || ! verify_artifact "partial_outputs/$pname" "$psize" "$phash"; then
                        student_bad=1
                        break
                    fi
                    student_sums+=("$phash  $pname")
                else
                    student_bad=1
                    break
                fi
            done
            if ((student_bad == 0 && seen_weights == 1 && seen_meta == 1 && ${#student_sums[@]} == 2)) &&
                verify_artifact_entries partial_outputs/partial_status.json partial_outputs/outputs.txt partial_outputs 1 r4_fallback; then
                if printf '%s\n' "${student_sums[@]}" > partial_outputs/student_checkpoint.sha256.part &&
                    mv -fT -- partial_outputs/student_checkpoint.sha256.part partial_outputs/student_checkpoint.sha256 &&
                    (cd partial_outputs && sha256sum --strict --quiet -c student_checkpoint.sha256); then
                    student_fallback_verified=1
                else
                    rm -f -- partial_outputs/student_checkpoint.sha256 partial_outputs/student_checkpoint.sha256.part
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
    if ((diag_failed != 0 || partial_integrity_failed != 0)); then
        final_rc=75
    elif (((code == 0 || code == 10) && status_valid == 1 && status_teacher_ok == 0 && status_student_ok == 1 && status_rc == 10 && student_fallback_verified == 1)) && [[ $status_teacher_source == r4_fallback ]]; then
        final_rc=10
    elif ((code == 10 || (status_valid == 1 && status_rc == 10))); then
        final_rc=75
    elif ((code != 0)); then
        final_rc=$code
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
}

# ---------------------------------------------------------------------------
# Live-session recovery (`resume <dir> <review_sha256>`) — ZERO new VM allocations!
# ---------------------------------------------------------------------------
match_live_session_endpoint() {
    local expected_session=$1 expected_ep_sha=$2
    local sessions_out sessions_rc=0
    sessions_out=$(timeout -k 5 60 "$HOME/.local/bin/colab" --auth=adc --config "$JOB_CONFIG" sessions </dev/null 2>/dev/null) || sessions_rc=$?
    if ((sessions_rc != 0)); then
        echo "resume failed: colab sessions query failed (rc=$sessions_rc)" >&2
        return 77
    fi
    SESSIONS_OUT="$sessions_out" python3 -OB - "$expected_session" "$expected_ep_sha" <<'PY'
import hashlib, os, re, sys

expected_session = sys.argv[1]
expected_ep_sha = sys.argv[2]
raw = os.environ.get("SESSIONS_OUT", "")
pat = re.compile(r"^\[([^\]]+)\]\s+(\S+)\s+\|")
for line in raw.splitlines():
    m = pat.match(line.strip())
    if not m:
        continue
    sname, endpoint = m.group(1), m.group(2)
    ep_sha = hashlib.sha256(endpoint.encode("utf-8")).hexdigest()
    if ep_sha == expected_ep_sha:
        if sname != "?" and sname != expected_session:
            sys.exit(77)
        print(endpoint)
        sys.exit(0)
sys.exit(76)
PY
}

if [[ $mode == resume ]]; then
    if [[ -e executed ]]; then
        echo "resume refused: bundle already has executed marker" >&2
        exit 72
    fi
    if [[ -e refused ]]; then
        echo "resume refused: allocation was previously refused (refused marker present)" >&2
        exit 72
    fi
    if ! parsed_ids=$(python3 -OB - session.id endpoint.sha256 <<'PY'
import re, sys
from pathlib import Path

UUID_RE = re.compile(r"\A[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z")
HEX64_RE = re.compile(r"\A[a-f0-9]{64}\Z")


def read_strict_single_line(p: Path, limit: int, label: str) -> str:
    if not p.is_file() or p.is_symlink():
        print(f"resume refused: missing or symlinked {label}", file=sys.stderr)
        sys.exit(71)
    raw = p.read_bytes()
    if len(raw) == 0 or len(raw) > limit or b"\x00" in raw or b"\r" in raw:
        print(f"resume refused: unsafe/empty/oversized/CR {label}", file=sys.stderr)
        sys.exit(71)
    if raw.endswith(b"\n"):
        raw = raw[:-1]
    if b"\n" in raw:
        print(f"resume refused: multi-line or extra trailing newline in {label}", file=sys.stderr)
        sys.exit(71)
    try:
        val = raw.decode("ascii")
    except UnicodeDecodeError:
        print(f"resume refused: non-ASCII {label}", file=sys.stderr)
        sys.exit(71)
    return val


sid_str = read_strict_single_line(Path(sys.argv[1]), 64, "session.id")
if not UUID_RE.fullmatch(sid_str):
    print("resume refused: malformed or unsafe session.id (expected strict RFC4122 UUID)", file=sys.stderr)
    sys.exit(71)

ep_str = read_strict_single_line(Path(sys.argv[2]), 128, "endpoint.sha256")
if not HEX64_RE.fullmatch(ep_str):
    print("resume refused: malformed endpoint.sha256 (expected 64 lowercase hex chars)", file=sys.stderr)
    sys.exit(71)

sess_name = "broxy-" + sid_str.lower().replace("-", "")
print(f"{sess_name} {ep_str}")
PY
    ); then
        exit 71
    fi
    read -r session raw_ep_sha <<< "$parsed_ids"
    if [[ ! $session =~ ^broxy-[0-9a-f]{32}$ || ! $raw_ep_sha =~ ^[a-f0-9]{64}$ ]]; then
        echo "resume refused: parsed session/endpoint validation failed" >&2
        exit 71
    fi

    poll_secs="${COLAB_RESUME_POLL_SECS:-15}"
    if [[ ! $poll_secs =~ ^[0-9]+$ ]] || ((poll_secs > 300)); then
        echo "resume refused: invalid COLAB_RESUME_POLL_SECS=$poll_secs (must be 0..300)" >&2
        exit 2
    fi
    resume_max_wait="${COLAB_RESUME_MAX_WAIT_SECS:-$MAX_TOTAL_S}"
    if [[ ! $resume_max_wait =~ ^[0-9]+$ ]] || ((resume_max_wait < 1 || resume_max_wait > MAX_TOTAL_S)); then
        echo "resume refused: invalid COLAB_RESUME_MAX_WAIT_SECS=$resume_max_wait (must be 1..$MAX_TOTAL_S)" >&2
        exit 2
    fi

    matched_endpoint=""
    match_rc=0
    matched_endpoint=$(match_live_session_endpoint "$session" "$raw_ep_sha") || match_rc=$?
    if ((match_rc != 0)); then
        if ((match_rc == 76)); then
            echo "resume: session $session (endpoint_sha256=$raw_ep_sha) expired or absent on Colab server; zero VMs allocated" >&2
            exit 76
        fi
        echo "resume: failed verifying live session $session (rc=$match_rc); zero VMs allocated" >&2
        exit 77
    fi

    # Seed isolated JOB_CONFIG inside SCRATCH_DIR (never inside bundle dir) so colab download/stop
    # re-attach cleanly and refresh proxy token from server assignment without ever allocating a new VM.
    python3 -OB - "$JOB_CONFIG" "$session" "$matched_endpoint" <<'PY'
import json, os, sys
from pathlib import Path

cfg_path, sess_name, endpoint = sys.argv[1], sys.argv[2], sys.argv[3]
payload = {
    sess_name: {
        "name": sess_name,
        "token": "",
        "url": "",
        "endpoint": endpoint,
        "token_expires_at": None,
        "variant": "GPU",
        "accelerator": "T4",
        "machine_shape": "STANDARD",
    }
}
tmp = Path(cfg_path + f".part.{os.getpid()}")
tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
os.chmod(tmp, 0o600)
os.replace(tmp, cfg_path)
PY

    trap cleanup EXIT
    trap 'exit 130' INT TERM HUP

    # Read-only poll for remote atomic completion marker (`partial_status.json`)
    resume_status_fetched=0
    while true; do
        rm -f -- "$STATUS_DL"
        dl_rc=0
        left=$((resume_max_wait - (SECONDS - wall_start_ts)))
        if ((left <= 0)); then
            echo "resume timed out waiting for remote partial_status.json after ${resume_max_wait}s" >&2
            exit 124
        fi
        dl_limit=$((60 < left ? 60 : left))
        setsid env COLAB_CLI_REQUEST_TIMEOUT=45 timeout -k 5 "$dl_limit" \
            "$HOME/.local/bin/colab" --auth=adc --config "$JOB_CONFIG" \
            download -s "$session" partial_status.json "$STATUS_DL" </dev/null >/dev/null 2>/dev/null &
        dl_pgid=$!; wait "$dl_pgid" || dl_rc=$?; dl_pgid=

        if ((dl_rc == 0)) && [[ -f $STATUS_DL && ! -L $STATUS_DL ]]; then
            dl_bytes=$(stat -c %s "$STATUS_DL")
            if ((dl_bytes > 0 && dl_bytes <= 65536)); then
                resume_status_fetched=1
                echo "resume fetched partial_status.json bytes=$dl_bytes session=$session" >> transfers.log
                break
            fi
        fi
        rm -f -- "$STATUS_DL"

        # Confirm session is still alive on server while waiting
        recheck_rc=0
        match_live_session_endpoint "$session" "$raw_ep_sha" >/dev/null || recheck_rc=$?
        if ((recheck_rc == 76)); then
            echo "resume: session $session expired on Colab server before partial_status.json appeared" >&2
            exit 76
        elif ((recheck_rc != 0)); then
            echo "resume: colab sessions recheck failed (rc=$recheck_rc)" >&2
            exit 77
        fi

        left=$((resume_max_wait - (SECONDS - wall_start_ts)))
        if ((left <= 0)); then
            echo "resume timed out waiting for remote partial_status.json after ${resume_max_wait}s" >&2
            exit 124
        fi
        if ((poll_secs > 0)); then
            sleep_for=$((poll_secs < left ? poll_secs : left))
            setsid sleep "$sleep_for" </dev/null >/dev/null 2>&1 &
            dl_pgid=$!; wait "$dl_pgid" || exit 130; dl_pgid=
        else
            setsid sleep 0.1 </dev/null >/dev/null 2>&1 &
            dl_pgid=$!; wait "$dl_pgid" || exit 130; dl_pgid=
        fi
    done

    collect_and_verify_outputs 0 "$resume_status_fetched"
fi

# ---------------------------------------------------------------------------
# Standard foreground Colab run (`run <dir> <review_sha256>`)
# ---------------------------------------------------------------------------
[[ ! -e session.id && ! -e refused && ! -e endpoint.sha256 ]]
tar -czf gate2.tar.gz inputs.sha256 "${inputs[@]}"
cat /proc/sys/kernel/random/uuid > session.id
sync session.id
session="broxy-$(tr -d '\n-' < session.id)"

trap cleanup EXIT
trap 'exit 130' INT TERM HUP

COLAB_CLI_REQUEST_TIMEOUT=300 lease "$MAX_SYNC_OP_S" new || exit 1
printf '%s\n' 'print("kernel-ready")' > "$SCRATCH_DIR/ready.py"
ready=0
for pass in 1 2; do
    if client 65 exec -s "$session" --timeout 25 -f "$SCRATCH_DIR/ready.py" > "$SCRATCH_DIR/ready.out" && grep -q 'kernel-ready' "$SCRATCH_DIR/ready.out"; then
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
collect_and_verify_outputs "$code" 0
