#!/usr/bin/env bash
# Assemble isolated opt-in candidate profile atomically via sibling staging dir before swapping
# into OUT_DIR (default .broxy/gate2-candidate) with SHA-256 manifest, 1-command enable script,
# and 1-command instant rollback. NEVER wipes an active candidate before validation succeeds,
# and NEVER modifies live ~/.config/broxy/broxy.toml!
set -euo pipefail
umask 077

allow_live=${ALLOW_LIVE_REPLACE:-0}
args=()
for arg in "$@"; do
    if [[ $arg == --allow-live-replace ]]; then allow_live=1; else args+=("$arg"); fi
done
set -- "${args[@]}"
winner_dir=${1:?winning evidence directory containing policy.json}
label=${2:?winning label (e.g. r5-dyn-newrust)}
alt_dir=${3:-}
alt_label=${4:-alt}
[[ $# -le 4 && $label =~ ^[a-zA-Z0-9_.-]+$ && $alt_label =~ ^[a-zA-Z0-9_.-]+$ ]]
[[ -z $alt_dir || $label != "$alt_label" ]] || { echo "duplicate profile label" >&2; exit 1; }

[[ -f "$winner_dir/policy.json" ]] || {
    echo "ERROR: winning policy.json not found at $winner_dir/policy.json" >&2
    exit 1
}

OUT_DIR="${OUT_DIR:-.broxy/gate2-candidate}"
parent_dir="$(dirname "$OUT_DIR")"
mkdir -p "$parent_dir"

cand_abs="$(python3 -c 'import sys; from pathlib import Path; print(Path(sys.argv[1]).resolve())' "$OUT_DIR")"
stage=$(mktemp -d "$cand_abs.staging.XXXXXXXX")
cleanup_stage() {
    local rc=$?
    if [[ -e "$stage" || -L "$stage" ]]; then
        rm -rf "$stage"
    fi
    return "$rc"
}
trap cleanup_stage EXIT

mkdir "$stage/profiles"

# Validate both profiles against the staged assets. Only the installed policies
# refer to the final path, which may still contain a different live candidate.
python3 - "$stage" "$cand_abs" "$winner_dir" "$label" "$alt_dir" "$alt_label" <<'PY'
import ctypes
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

stage, target = map(Path, sys.argv[1:3])
winner, label, alt, alt_label = sys.argv[3:]
daemon = shutil.which(os.environ.get("GATE2D_BIN") or "broxy-gate2d")
if daemon:
    help_text = subprocess.run([daemon, "--help"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout
    if not re.search(rb"\bcheck-policy\b", help_text):
        daemon = None


def require(ok, message):
    if not ok:
        raise SystemExit(f"ERROR: {source}: {message}")


def unique_object(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "duplicate JSON field")
    return result


def number(v):
    return type(v) in (float, int) and math.isfinite(v)


def f32(v):
    # serde deserializes these fields into f32 before validating bounds.
    return ctypes.c_float(v).value if number(v) else math.nan


def vector(values, size, valid):
    return isinstance(values, list) and len(values) == size and all(map(valid, values))


def calibration(c):
    require(isinstance(c, dict) and set(c) == {"temperature", "weights", "cuts"}, "invalid calibration fields")
    require(vector(c["temperature"], 2, lambda t: 0.125 <= f32(t) <= 10.0), "invalid calibration.temperature")
    require(vector(c["weights"], 18, lambda w: abs(f32(w)) < 100.0), "invalid calibration.weights")
    require(vector(c["cuts"], 4, lambda row: vector(row, 6, lambda v: 0 <= f32(v) <= 0.5)),
            "invalid calibration.cuts")


def cascade(c):
    fields = {"t_safe_low", "confidence", "crc_alpha_upper", "crc_expected_risk", "cal_positives", "cal_clean"}
    require(isinstance(c, dict) and set(c) == fields, "invalid cascade fields")
    require(0 < f32(c["t_safe_low"]) <= f32(0.05), "invalid cascade.t_safe_low")
    for key in ("cal_positives", "cal_clean"):
        require(type(c[key]) is int and 30 <= c[key] <= 0xffffffff, f"invalid cascade.{key}")
    n = c["cal_positives"]
    denom = min(n + 1, 0xffffffff)
    conf, p, risk = c["confidence"], c["crc_alpha_upper"], c["crc_expected_risk"]
    require(number(conf) and 0.90 <= conf < 1, "invalid cascade.confidence")
    require(number(p) and 0 < p <= 0.05, "invalid cascade.crc_alpha_upper")
    require(number(risk) and risk + 1e-12 >= 1 / denom and risk <= 0.05, "invalid cascade.crc_expected_risk")

    # Same implied loss count, log-space recurrence and tolerances as
    # CascadeConfig::validate and binomial_cdf in domain/cascade.rs.
    k = max(0, math.floor(risk * denom - 1.0 + 1e-9))
    q = 1.0 - p
    log_term, log_odds = n * math.log(q), math.log(p / q)
    tail = math.exp(log_term)
    for i in range(1, k + 1):
        log_term += math.log((n - i + 1) / i) + log_odds
        tail += math.exp(log_term)
    require(math.isfinite(tail) and tail <= 1.0 - conf + 1e-9, "invalid cascade risk bound")


def stream(src, dst=None):
    digest = hashlib.sha256()
    with src.open("rb") as f:
        while chunk := f.read(1 << 20):
            digest.update(chunk)
            if dst is not None:
                dst.write(chunk)
    return digest.hexdigest()


def copy_model(model, folder):
    fields = {"folder", "weights", "tokenizer"}
    require(isinstance(model, dict) and fields <= model.keys() <= fields | {"safe_below"}, "invalid model fields")
    require(isinstance(model["folder"], str) and model["folder"], "missing model folder")
    src = Path(model["folder"])
    require(isinstance(model["weights"], str) and model["weights"].count(":") == 1, "invalid weights")
    model_sha, policy_sha = model["weights"].split(":")
    assets = {"model.onnx": model_sha, "policy.json": policy_sha, "tokenizer.json": model["tokenizer"]}
    dest = stage / folder
    dest.mkdir(parents=True)
    for name, expected in assets.items():
        require(isinstance(expected, str) and re.fullmatch("[a-f0-9]{64}", expected), f"invalid sha256 for {name}")
        require((src / name).is_file() and (src / name).stat().st_size, f"missing or empty {src / name}")
        with (dest / name).open("xb") as out:
            require(stream(src / name, out) == expected, f"sha256 mismatch for {src / name}")
    for name in ("parity4.json", "outputs.sha256"):
        if (src / name).is_file():
            shutil.copyfile(src / name, dest / name)
    model["folder"] = str(dest)
    return assets


def prepare(profile, model_dir):
    policy = json.loads(source.read_text(encoding="utf-8"), object_pairs_hook=unique_object)
    fields = {"runtime", "models", "mode", "signals", "reserve"}
    optional = {"stage", "calibration", "cascade", "markers"}
    require(isinstance(policy, dict) and fields <= policy.keys() <= fields | optional, "invalid policy fields")
    kind = policy.get("stage", "legacy")
    require(kind in ("legacy", "union", "context", "calibrated", "guarded", "precision", "cascade"), "invalid stage")
    require(policy.get("markers", "words") in ("words", "codes"), "invalid markers")
    mode = policy["mode"]
    require(mode in ("exact", "hybrid", "adaptive", "strict"), "invalid mode")
    require(all(type(policy[k]) is bool for k in ("signals", "reserve")), "invalid signals or reserve")
    models = policy["models"]
    require(isinstance(models, list) and 1 <= len(models) <= 2, "one or two models required")
    if kind != "legacy":
        require(len(models) == 2 and mode == "adaptive" and not policy["signals"] and not policy["reserve"],
                "invalid arbiter config")
    cal, cas = policy.get("calibration"), policy.get("cascade")
    require((cal is not None) == (kind in ("calibrated", "guarded", "precision", "cascade"))
            and (cas is not None) == (kind == "cascade"), "calibration mode mismatch")
    if cal is not None:
        calibration(cal)
    if cas is not None:
        cascade(cas)
    runtime = policy["runtime"]
    require(isinstance(runtime, str) and Path(runtime).is_file(), "invalid runtime path")
    policy["runtime"] = str(Path(runtime).resolve())
    expected = []
    for role, model in zip(("student", "teacher"), models):
        assets = copy_model(model, model_dir / role)
        floor = model.get("safe_below")
        if floor is not None or policy["reserve"] or mode == "adaptive":
            require(0 <= f32(floor) <= 1, "missing or invalid safe_below")
        expected.append(assets)
    if daemon:
        profile.write_text(json.dumps(policy), encoding="utf-8")
        subprocess.run([daemon, "check-policy", profile], check=True)
    for model, assets in zip(models, expected):
        folder = Path(model["folder"])
        for name, digest in assets.items():
            require(stream(folder / name) == digest, f"staged sha256 mismatch for {folder / name}")
        model["folder"] = str(target / folder.relative_to(stage))
    profile.write_text(json.dumps(policy, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


source = Path(winner) / "policy.json"
prepare(stage / "policy.json", Path("models"))
shutil.copyfile(stage / "policy.json", stage / "profiles" / f"{label}.json")
if alt:
    source = Path(alt) / "policy.json"
    prepare(stage / "profiles" / f"{alt_label}.json", Path("models/alt"))
PY

# Isolated candidate broxy.toml (points to final candidate UDS socket; live ~/.config/broxy/broxy.toml UNTOUCHED!)
cat > "$stage/broxy.candidate.toml" <<EOF
# Broxy Gate 1 + Gate 2 isolated opt-in candidate profile ($label)
# Generated by Round 5 pipeline. Does NOT modify live ~/.config/broxy/broxy.toml.
profile = "strict"

[proxy]
upstream = "http://127.0.0.1:8000"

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
exec 8<"$CAND_DIR"
flock -n 8 || { echo "Candidate is busy" >&2; exit 1; }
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
    if ! cat "$src" > "$tmp" || ! chmod 600 "$tmp" || ! mv -fT "$tmp" "$dst"; then
        rm -f "$tmp"
        return 1
    fi
}

atomic_write_text() {
    local content="$1" dst="$2" dir tmp
    dir="$(dirname "$dst")"
    mkdir -p "$dir"
    tmp="$(mktemp "$dir/.broxy-atomic.XXXXXX")"
    if ! printf '%s\n' "$content" > "$tmp" || ! chmod 600 "$tmp" || ! mv -fT "$tmp" "$dst"; then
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

    nohup "$GATE2D_BIN" serve-policy "$CAND_DIR/policy.json" "$SOCK" 8<&- >"$CAND_DIR/gate2d.log" 2>&1 &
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
exec 8<"$CAND_DIR"
flock -n 8 || { echo "Candidate is busy" >&2; exit 1; }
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
    if ! cat "$src" > "$tmp" || ! chmod 600 "$tmp" || ! mv -fT "$tmp" "$dst"; then
        rm -f "$tmp"
        return 1
    fi
}

# Complete the config change first. Any missing state, unreadable backup or
# failed restore must leave the daemon and its socket available.
[[ -f "$STATE_FILE" && -r "$STATE_FILE" ]] || { echo "Missing backup state" >&2; exit 1; }
state=$(cat "$STATE_FILE")
case "$state" in
    present)
        [[ -f "$BACKUP_FILE" && -r "$BACKUP_FILE" ]] || { echo "Missing or unreadable backup" >&2; exit 1; }
        atomic_restore_file "$BACKUP_FILE" "$LIVE_CFG"
        ;;
    absent)
        [[ ! -e "$BACKUP_FILE" && ! -L "$BACKUP_FILE" ]] || { echo "Conflicting backup state" >&2; exit 1; }
        rm -f "$LIVE_CFG"
        ;;
    *)
        echo "ERROR: unrecognized backup-state in $STATE_FILE" >&2
        exit 1
        ;;
esac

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

rm -f "$STATE_FILE" "$BACKUP_FILE"
echo "Restored pre-activation config state ($state) and removed candidate socket."
EOF
chmod 700 "$stage/enable-opt-in.sh" "$stage/rollback.sh"

# Record candidate metadata & validate scripts + SHA256SUMS COMPLETELY inside staging first.
cat > "$stage/MANIFEST.txt" <<EOF
profile_label=$label
built_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)
source_evidence=$winner_dir
live_config_modified=false
EOF

bash -n "$stage/enable-opt-in.sh"
bash -n "$stage/rollback.sh"
grep -Fq "gate2_socket = \"$cand_abs/gate2.sock\"" "$stage/broxy.candidate.toml"

(
    cd "$stage"
    find models profiles -type f | sort | xargs sha256sum \
        policy.json broxy.candidate.toml enable-opt-in.sh rollback.sh MANIFEST.txt > SHA256SUMS
    sha256sum --strict --quiet -c SHA256SUMS
)

# All validations passed inside staging; atomically install into $cand_abs (preserving previous
# active candidate untouched on any error above).
# Serialize the final probe and exchange with activation and rollback.
if [[ -d "$cand_abs" ]]; then
    exec 8<"$cand_abs"
    flock -n 8 || { echo "Candidate is busy" >&2; exit 1; }
fi
python3 - "$stage" "$cand_abs" "$allow_live" <<'PY'
import ctypes, errno, os, shutil, socket, stat, sys

stage, target = sys.argv[1], sys.argv[2]
if not os.path.lexists(target):
    os.rename(stage, target)
    sys.exit(0)

# Fail closed on a full backlog, timeout or permission error. Only an
# absent or definitely stale UDS can be replaced without explicit consent.
sock = os.path.join(target, "gate2.sock")
if sys.argv[3] != "1":
    try:
        mode = os.stat(sock).st_mode
    except FileNotFoundError:
        pass
    else:
        if not stat.S_ISSOCK(mode):
            raise SystemExit(f"unexpected non-socket at {sock}")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
            probe.setblocking(False)
            result = probe.connect_ex(sock)
        if result not in (errno.ECONNREFUSED, errno.ENOENT):
            raise SystemExit(f"refusing to replace live or busy {sock} (use --allow-live-replace)")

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
