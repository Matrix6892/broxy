#!/usr/bin/env bash
# Assemble isolated opt-in candidate profile atomically via sibling staging dir before swapping
# into OUT_DIR (default .broxy/gate2-candidate) with SHA-256 manifest, 1-command enable script,
# and 1-command instant rollback. NEVER wipes an active candidate before validation succeeds,
# and NEVER modifies live ~/.config/broxy/broxy.toml!
set -euo pipefail
umask 077

winner_dir=${1:?winning evidence directory containing policy.json}
label=${2:?winning label (e.g. r5-dyn-newrust)}
alt_dir=${3:-}
alt_label=${4:-}

[[ -f "$winner_dir/policy.json" ]] || {
    echo "ERROR: winning policy.json not found at $winner_dir/policy.json" >&2
    exit 1
}

OUT_DIR="${OUT_DIR:-.broxy/gate2-candidate}"
parent_dir="$(dirname "$OUT_DIR")"
mkdir -p "$parent_dir"

cand_abs="$(python3 -c 'import sys; from pathlib import Path; print(Path(sys.argv[1]).resolve())' "$OUT_DIR")"
stage="${cand_abs}.staging.$$"
rm -rf "$stage"
cleanup_stage() {
    local rc=$?
    if [[ -e "$stage" || -L "$stage" ]]; then
        rm -rf "$stage"
    fi
    return "$rc"
}
trap cleanup_stage EXIT

mkdir -p "$stage/models/teacher" "$stage/models/student" "$stage/profiles"

# Validate winning policy.json against the exact broxy-gate2d Config/Asset schema
# (crates/broxy-gate2d/src/shell/defense.rs), runtime binary, model folders, and SHA-256 digests,
# then copy cleanly into staging. Paths inside policy.json target the final $cand_abs location.
python3 - "$winner_dir/policy.json" "$stage" "$cand_abs" <<'PY'
import hashlib, json, math, shutil, sys
from pathlib import Path

pol_path = Path(sys.argv[1])
stage = Path(sys.argv[2]).resolve()
cand_abs = Path(sys.argv[3]).resolve()

pol = json.loads(pol_path.read_text(encoding="utf-8"))
if not isinstance(pol, dict):
    raise SystemExit("ERROR: policy.json root must be a JSON object")

ALLOWED_ROOT_KEYS = {
    "stage", "calibration", "cascade", "markers",
    "runtime", "models", "mode", "signals", "reserve",
}
unknown_root = sorted(set(pol.keys()) - ALLOWED_ROOT_KEYS)
if unknown_root:
    raise SystemExit(f"ERROR: policy.json has unknown keys rejected by broxy-gate2d: {unknown_root}")

for req_key in ("runtime", "models", "mode", "signals", "reserve"):
    if req_key not in pol:
        raise SystemExit(f"ERROR: policy.json missing required daemon field: {req_key}")

stage_val = pol.get("stage", "legacy")
ALLOWED_STAGES = {"legacy", "union", "context", "calibrated", "guarded", "precision", "cascade"}
if not isinstance(stage_val, str) or stage_val not in ALLOWED_STAGES:
    raise SystemExit(f"ERROR: policy.json has invalid stage: {stage_val!r}")

if "markers" in pol and pol["markers"] not in ("words", "codes"):
    raise SystemExit(f"ERROR: policy.json has invalid markers: {pol['markers']!r}")

mode_val = pol.get("mode")
if mode_val not in ("exact", "hybrid", "adaptive", "strict"):
    raise SystemExit(f"ERROR: policy.json has invalid mode: {mode_val!r}")
if not isinstance(pol.get("signals"), bool) or not isinstance(pol.get("reserve"), bool):
    raise SystemExit("ERROR: policy.json signals and reserve must be booleans")

models = pol.get("models")
if not isinstance(models, list) or len(models) != 2:
    count = len(models) if isinstance(models, list) else type(models).__name__
    raise SystemExit(f"ERROR: expected 2 models in policy, got {count}")

if stage_val != "legacy" and (mode_val != "adaptive" or pol["signals"] or pol["reserve"]):
    raise SystemExit("ERROR: non-legacy arbiter requires mode='adaptive', signals=false, reserve=false")

def is_fin_num(v: object) -> bool:
    return not isinstance(v, bool) and isinstance(v, (int, float)) and math.isfinite(v)

def validate_calibration(cal: object) -> None:
    if not isinstance(cal, dict):
        raise SystemExit("ERROR: calibration must be a JSON object")
    if set(cal.keys()) != {"temperature", "weights", "cuts"}:
        raise SystemExit(f"ERROR: calibration keys mismatch: {sorted(cal.keys())}")
    temps = cal["temperature"]
    if not isinstance(temps, list) or len(temps) != 2 or not all(is_fin_num(t) and 0.05 <= t <= 20.0 for t in temps):
        raise SystemExit("ERROR: calibration.temperature must be 2 finite floats in [0.05, 20.0]")
    weights = cal["weights"]
    if not isinstance(weights, list) or len(weights) != 18 or not all(is_fin_num(w) for w in weights):
        raise SystemExit("ERROR: calibration.weights must be 18 finite floats")
    cuts = cal["cuts"]
    if (
        not isinstance(cuts, list)
        or len(cuts) != 4
        or not all(isinstance(row, list) and len(row) == 6 and all(is_fin_num(c) and 0.0 < c < 1.0 for c in row) for row in cuts)
    ):
        raise SystemExit("ERROR: calibration.cuts must be 4x6 finite floats in (0, 1)")

def validate_cascade(cas: object) -> None:
    if not isinstance(cas, dict):
        raise SystemExit("ERROR: cascade must be a JSON object")
    req = {"t_safe_low", "confidence", "crc_alpha_upper", "crc_expected_risk", "cal_positives", "cal_clean"}
    if set(cas.keys()) != req:
        raise SystemExit(f"ERROR: cascade keys mismatch: {sorted(cas.keys())}")
    if not (is_fin_num(cas["t_safe_low"]) and 0.0 < cas["t_safe_low"] <= 0.05):
        raise SystemExit("ERROR: cascade.t_safe_low out of (0, 0.05]")
    if not (is_fin_num(cas["confidence"]) and 0.90 <= cas["confidence"] < 1.0):
        raise SystemExit("ERROR: cascade.confidence out of [0.90, 1.0)")
    if not (is_fin_num(cas["crc_alpha_upper"]) and 0.0 < cas["crc_alpha_upper"] <= 0.05):
        raise SystemExit("ERROR: cascade.crc_alpha_upper out of (0, 0.05]")
    if not (is_fin_num(cas["crc_expected_risk"]) and 0.0 < cas["crc_expected_risk"] <= 0.05):
        raise SystemExit("ERROR: cascade.crc_expected_risk out of (0, 0.05]")
    for k in ("cal_positives", "cal_clean"):
        if isinstance(cas[k], bool) or not isinstance(cas[k], int) or cas[k] < 30:
            raise SystemExit(f"ERROR: cascade.{k} must be int >= 30")

has_cal = pol.get("calibration") is not None
has_cas = pol.get("cascade") is not None
if stage_val in ("calibrated", "guarded", "precision"):
    if not (has_cal and not has_cas):
        raise SystemExit(f"ERROR: stage={stage_val} requires calibration and no cascade")
elif stage_val == "cascade":
    if not (has_cal and has_cas):
        raise SystemExit("ERROR: stage=cascade requires both calibration and cascade")
else:
    if has_cal or has_cas:
        raise SystemExit(f"ERROR: stage={stage_val} forbids calibration and cascade")

if has_cal:
    validate_calibration(pol["calibration"])
if has_cas:
    validate_cascade(pol["cascade"])

runtime_raw = pol.get("runtime")
if not isinstance(runtime_raw, str) or not runtime_raw:
    raise SystemExit("ERROR: policy.json missing runtime path")
runtime_path = Path(runtime_raw).resolve()
if not runtime_path.is_file():
    raise SystemExit(f"ERROR: policy runtime file not found: {runtime_path}")
pol["runtime"] = str(runtime_path)

def verify_sha256_file(src_dir: Path, fname: str, digest: str, label: str) -> None:
    if len(digest) != 64 or any(c not in "0123456789abcdefABCDEF" for c in digest):
        raise SystemExit(f"ERROR: {label} has invalid sha256 digest")
    asset_path = src_dir / fname
    if not asset_path.is_file() or asset_path.stat().st_size == 0:
        raise SystemExit(f"ERROR: required model asset missing or empty: {asset_path}")
    actual = hashlib.sha256(asset_path.read_bytes()).hexdigest()
    if actual.lower() != digest.lower():
        raise SystemExit(f"ERROR: sha256 mismatch for {asset_path}: expected {digest}, got {actual}")

ALLOWED_ASSET_KEYS = {"folder", "weights", "tokenizer", "safe_below"}
roles = ["student", "teacher"]
for role, m in zip(roles, models):
    if not isinstance(m, dict):
        raise SystemExit(f"ERROR: model entry for {role} must be a JSON object")
    unknown_asset = sorted(set(m.keys()) - ALLOWED_ASSET_KEYS)
    if unknown_asset:
        raise SystemExit(f"ERROR: model[{role}] has unknown keys: {unknown_asset}")
    if not isinstance(m.get("folder"), str) or not m["folder"]:
        raise SystemExit(f"ERROR: model entry for {role} missing folder path")
    src_dir = Path(m["folder"]).resolve()
    if not src_dir.is_dir():
        raise SystemExit(f"ERROR: model folder for {role} not found: {src_dir}")
    weights_spec = m.get("weights")
    if not isinstance(weights_spec, str) or ":" not in weights_spec:
        raise SystemExit(f"ERROR: model[{role}].weights must be '<model_sha256>:<policy_sha256>'")
    model_sha, bio_pol_sha = weights_spec.split(":", 1)
    verify_sha256_file(src_dir, "model.onnx", model_sha, f"model[{role}].weights(model.onnx)")
    verify_sha256_file(src_dir, "policy.json", bio_pol_sha, f"model[{role}].weights(policy.json)")
    tok_sha = m.get("tokenizer")
    if not isinstance(tok_sha, str):
        raise SystemExit(f"ERROR: model[{role}].tokenizer must be '<tokenizer_sha256>'")
    verify_sha256_file(src_dir, "tokenizer.json", tok_sha, f"model[{role}].tokenizer")
    sb = m.get("safe_below")
    if sb is None:
        if pol["reserve"] or mode_val == "adaptive":
            raise SystemExit(f"ERROR: model[{role}].safe_below required under mode={mode_val}/reserve={pol['reserve']}")
    elif not is_fin_num(sb) or not (0.0 <= sb <= 1.0):
        raise SystemExit(f"ERROR: model[{role}].safe_below must be finite number in [0, 1]")
    dst_dir = stage / "models" / role
    dst_dir.mkdir(parents=True, exist_ok=True)
    for fname in ("model.onnx", "policy.json", "tokenizer.json", "parity4.json", "outputs.sha256"):
        src = src_dir / fname
        if src.is_file():
            shutil.copy2(src, dst_dir / fname)
    for req_dst in (dst_dir / "model.onnx", dst_dir / "policy.json", dst_dir / "tokenizer.json"):
        if not req_dst.is_file() or req_dst.stat().st_size == 0:
            raise SystemExit(f"ERROR: staged asset missing: {req_dst}")
    m["folder"] = str(cand_abs / "models" / role)

out_pol = stage / "policy.json"
out_pol.write_text(json.dumps(pol, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
PY

if [[ -n "$alt_dir" ]]; then
    [[ -f "$alt_dir/policy.json" ]] || {
        echo "ERROR: alt_dir policy.json not found at $alt_dir/policy.json" >&2
        exit 1
    }
    python3 -c 'import json, sys; from pathlib import Path; json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))' "$alt_dir/policy.json"
    cp "$alt_dir/policy.json" "$stage/profiles/${alt_label:-alt}.json"
fi
cp "$stage/policy.json" "$stage/profiles/${label}.json"

# Isolated candidate broxy.toml (points to final candidate UDS socket; live ~/.config/broxy/broxy.toml UNTOUCHED!)
cat > "$stage/broxy.candidate.toml" <<EOF
# Broxy Gate 1 + Gate 2 isolated opt-in candidate profile ($label)
# Generated by Round 5 pipeline. Does NOT modify live ~/.config/broxy/broxy.toml.
profile = "strict"

[compliance.ru_152fz]
enabled = true
gate2_socket = "$cand_abs/gate2.sock"
EOF

# 1-command opt-in enable helper (starts isolated daemon on 0600 UDS, verifies live broxy doctor READY,
# records initial present|absent state outside the candidate dir, and atomically installs candidate config).
cat > "$stage/enable-opt-in.sh" <<'EOF'
#!/usr/bin/env bash
# Opt-in activation: verifies SHA256SUMS, launches isolated Gate 2 daemon on 0600 UDS
# (cleaning stale/unreachable sockets without affecting unrelated broxy-gate2d processes),
# requires live `broxy doctor READY` on the exact candidate socket, records initial config
# state (`present|absent`) outside the candidate dir, and atomically installs candidate broxy.toml.
set -euo pipefail
umask 077

CAND_DIR="$(cd "$(dirname "$0")" && pwd)"
SOCK="$CAND_DIR/gate2.sock"
PID_FILE="$CAND_DIR/gate2d.pid"
CFG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/broxy"
LIVE_CFG="$CFG_DIR/broxy.toml"
BACKUP_DIR="$CFG_DIR/gate2-candidate-backup"
BACKUP_FILE="$BACKUP_DIR/broxy.toml.pre-gate2-candidate"
STATE_FILE="$BACKUP_DIR/backup-state"
BROXY_BIN="${BROXY_BIN:-broxy}"
GATE2D_BIN="${GATE2D_BIN:-broxy-gate2d}"
EXPECTED_READY="Gate 2 local verifier: READY (broxy.gate2.v1 verified on $SOCK)"

atomic_write_file() {
    local src="$1" dst="$2" dir tmp
    dir="$(dirname "$dst")"
    mkdir -p "$dir"
    tmp="$(mktemp "$dir/.broxy-atomic.XXXXXX")"
    if ! cat "$src" > "$tmp" || ! chmod 600 "$tmp" || ! mv -f "$tmp" "$dst"; then
        rm -f "$tmp"
        return 1
    fi
}

atomic_write_text() {
    local content="$1" dst="$2" dir tmp
    dir="$(dirname "$dst")"
    mkdir -p "$dir"
    tmp="$(mktemp "$dir/.broxy-atomic.XXXXXX")"
    if ! printf '%s\n' "$content" > "$tmp" || ! chmod 600 "$tmp" || ! mv -f "$tmp" "$dst"; then
        rm -f "$tmp"
        return 1
    fi
}

probe_ready() {
    [[ -S "$SOCK" ]] || return 1
    [[ "$(stat -c %a "$SOCK" 2>/dev/null || true)" == "600" ]] || return 1
    local out
    out="$(BROXY_SESSION_MODE=manual XDG_CONFIG_HOME="$CAND_DIR" "$BROXY_BIN" doctor --config "$CAND_DIR/broxy.candidate.toml" 2>&1)" || return 1
    printf '%s\n' "$out" | grep -Fqx "$EXPECTED_READY"
}

stop_candidate_daemon() {
    if [[ -f "$PID_FILE" ]]; then
        local pid cmdline
        pid="$(cat "$PID_FILE" 2>/dev/null || true)"
        if [[ -n "$pid" && "$pid" =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null; then
            if [[ -r "/proc/$pid/cmdline" ]]; then
                cmdline="$(tr '\0' '\n' < "/proc/$pid/cmdline")"
                if printf '%s\n' "$cmdline" | grep -Fq "broxy-gate2d" \
                    && printf '%s\n' "$cmdline" | grep -Fxq "$SOCK"; then
                    kill -TERM "$pid" 2>/dev/null || true
                    for ((w=0; w<50; w++)); do
                        kill -0 "$pid" 2>/dev/null || break
                        sleep 0.1
                    done
                    kill -KILL "$pid" 2>/dev/null || true
                fi
            fi
        fi
        rm -f "$PID_FILE"
    fi
}

(cd "$CAND_DIR" && sha256sum --strict --quiet -c SHA256SUMS)
grep -Fq "gate2_socket = \"$SOCK\"" "$CAND_DIR/broxy.candidate.toml"

if ! probe_ready; then
    stop_candidate_daemon
    rm -f "$SOCK"

    nohup "$GATE2D_BIN" serve-policy "$CAND_DIR/policy.json" "$SOCK" >"$CAND_DIR/gate2d.log" 2>&1 &
    daemon_pid=$!
    atomic_write_text "$daemon_pid" "$PID_FILE"

    ready=0
    for ((i=0; i<300; i++)); do
        if ! kill -0 "$daemon_pid" 2>/dev/null; then
            echo "ERROR: broxy-gate2d exited before becoming ready (see $CAND_DIR/gate2d.log)" >&2
            rm -f "$PID_FILE" "$SOCK"
            exit 1
        fi
        if probe_ready; then
            ready=1
            break
        fi
        sleep 0.1
    done
    if [[ "$ready" -ne 1 ]]; then
        echo "ERROR: Gate 2 socket $SOCK did not reach READY state within timeout:" >&2
        BROXY_SESSION_MODE=manual XDG_CONFIG_HOME="$CAND_DIR" "$BROXY_BIN" doctor --config "$CAND_DIR/broxy.candidate.toml" >&2 || true
        stop_candidate_daemon
        rm -f "$SOCK"
        exit 1
    fi
fi

if ! probe_ready; then
    echo "ERROR: Gate 2 local verifier is not READY on $SOCK; refusing to modify $LIVE_CFG" >&2
    BROXY_SESSION_MODE=manual XDG_CONFIG_HOME="$CAND_DIR" "$BROXY_BIN" doctor --config "$CAND_DIR/broxy.candidate.toml" >&2 || true
    exit 1
fi

mkdir -p "$CFG_DIR" "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"
if [[ ! -f "$STATE_FILE" ]]; then
    if [[ -e "$LIVE_CFG" || -L "$LIVE_CFG" ]]; then
        atomic_write_file "$LIVE_CFG" "$BACKUP_FILE"
        atomic_write_text "present" "$STATE_FILE"
    else
        rm -f "$BACKUP_FILE"
        atomic_write_text "absent" "$STATE_FILE"
    fi
fi

atomic_write_file "$CAND_DIR/broxy.candidate.toml" "$LIVE_CFG"
echo "Opt-in Gate 2 candidate activated. Instant rollback: bash $CAND_DIR/rollback.sh"
EOF

cat > "$stage/rollback.sh" <<'EOF'
#!/usr/bin/env bash
# Instant rollback: stops this candidate's Gate 2 daemon (verified by exact socket cmdline)
# and atomically restores or removes ~/.config/broxy/broxy.toml from the external backup dir
# according to the recorded pre-activation state (`present|absent`).
set -euo pipefail
umask 077

CAND_DIR="$(cd "$(dirname "$0")" && pwd)"
SOCK="$CAND_DIR/gate2.sock"
PID_FILE="$CAND_DIR/gate2d.pid"
CFG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/broxy"
LIVE_CFG="$CFG_DIR/broxy.toml"
BACKUP_DIR="$CFG_DIR/gate2-candidate-backup"
BACKUP_FILE="$BACKUP_DIR/broxy.toml.pre-gate2-candidate"
STATE_FILE="$BACKUP_DIR/backup-state"

atomic_restore_file() {
    local src="$1" dst="$2" dir tmp
    dir="$(dirname "$dst")"
    mkdir -p "$dir"
    tmp="$(mktemp "$dir/.broxy-restore.XXXXXX")"
    if ! cat "$src" > "$tmp" || ! chmod 600 "$tmp" || ! mv -f "$tmp" "$dst"; then
        rm -f "$tmp"
        return 1
    fi
}

if [[ -f "$PID_FILE" ]]; then
    pid="$(cat "$PID_FILE" 2>/dev/null || true)"
    if [[ -n "$pid" && "$pid" =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null; then
        if [[ -r "/proc/$pid/cmdline" ]]; then
            cmdline="$(tr '\0' '\n' < "/proc/$pid/cmdline")"
            if printf '%s\n' "$cmdline" | grep -Fq "broxy-gate2d" \
                && printf '%s\n' "$cmdline" | grep -Fxq "$SOCK"; then
                kill -TERM "$pid" 2>/dev/null || true
                for ((w=0; w<50; w++)); do
                    kill -0 "$pid" 2>/dev/null || break
                    sleep 0.1
                done
                kill -KILL "$pid" 2>/dev/null || true
            fi
        fi
    fi
    rm -f "$PID_FILE"
fi
rm -f "$SOCK"

state=""
if [[ -f "$STATE_FILE" ]]; then
    state="$(tr -d '[:space:]' < "$STATE_FILE")"
elif [[ -f "$BACKUP_FILE" ]]; then
    state="present"
fi

case "$state" in
    present)
        if [[ ! -f "$BACKUP_FILE" ]]; then
            echo "ERROR: backup-state=present but $BACKUP_FILE is missing!" >&2
            exit 1
        fi
        atomic_restore_file "$BACKUP_FILE" "$LIVE_CFG"
        rm -f "$STATE_FILE" "$BACKUP_FILE"
        echo "Restored original $LIVE_CFG atomically from $BACKUP_FILE"
        ;;
    absent)
        rm -f "$LIVE_CFG"
        rm -f "$STATE_FILE" "$BACKUP_FILE"
        echo "Removed candidate $LIVE_CFG (original config was absent before activation); daemon stopped."
        ;;
    "")
        echo "No active backup state found; candidate daemon stopped."
        ;;
    *)
        echo "ERROR: unrecognized backup-state '$state' in $STATE_FILE" >&2
        exit 1
        ;;
esac
EOF
chmod 700 "$stage/enable-opt-in.sh" "$stage/rollback.sh"

# Record candidate metadata & validate scripts + SHA256SUMS COMPLETELY inside staging first.
cat > "$stage/MANIFEST.txt" <<EOF
profile_label=$label
built_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)
source_evidence=$winner_dir
live_config_modified=false
EOF

bash -n "$stage/enable-opt-in.sh" "$stage/rollback.sh"
grep -Fq "gate2_socket = \"$cand_abs/gate2.sock\"" "$stage/broxy.candidate.toml"

(
    cd "$stage"
    find models profiles -type f | sort | xargs sha256sum \
        policy.json broxy.candidate.toml enable-opt-in.sh rollback.sh MANIFEST.txt > SHA256SUMS
    sha256sum --strict --quiet -c SHA256SUMS
)

# All validations passed inside staging; atomically install into $cand_abs (preserving previous
# active candidate untouched on any error above).
python3 - "$stage" "$cand_abs" <<'PY'
import ctypes, errno, os, shutil, sys

stage, target = sys.argv[1], sys.argv[2]
if not os.path.lexists(target):
    os.rename(stage, target)
    sys.exit(0)

libc = ctypes.CDLL(None, use_errno=True)
AT_FDCWD = -100
RENAME_EXCHANGE = 2
rc = -1
err = errno.ENOSYS
if hasattr(libc, "renameat2"):
    libc.renameat2.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    ]
    libc.renameat2.restype = ctypes.c_int
    rc = libc.renameat2(
        AT_FDCWD,
        os.fsencode(stage),
        AT_FDCWD,
        os.fsencode(target),
        RENAME_EXCHANGE,
    )
    err = ctypes.get_errno()

if rc == 0:
    shutil.rmtree(stage)
    sys.exit(0)

raise OSError(
    err,
    f"atomic renameat2(RENAME_EXCHANGE) required to replace active candidate ({os.strerror(err)})",
    target,
)
PY

(cd "$cand_abs" && sha256sum --strict --quiet -c SHA256SUMS)
echo "Candidate profile sealed atomically at $OUT_DIR (live ~/.config/broxy/broxy.toml untouched)"
