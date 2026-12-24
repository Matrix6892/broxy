#!/usr/bin/env bash
# Apples-to-apples empirical benchmark: Baseline (Stage::Precision) vs Axis B (Stage::Cascade)
# across ALL 10+ frozen eval sets (E2, BSL/SQL, E3, E4-152fz, E4-raw, 88, public4, E5, E6,
# E7-multinational, Diagonal, live8) on private /dev/shm UDS 0600 sockets.
#
# Strict no-leakage guarantee:
# - Calibration stacker is fit on .broxy/gate2-round45/cal/rows.tsv (same as R5.1).
# - Cascade threshold t_safe_low & 95% CRC/Clopper-Pearson bound are fit STRICTLY on
#   .broxy/gate2-round3/data1/val.jsonl + tools/gate2_lab/calibration-clean-r4.tsv.
# - Read the input policy only. Keep existing cascade and E8 evidence intact.
set -euo pipefail
umask 077

export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
export RUSTC_WRAPPER=""
export CARGO_INCREMENTAL=0
export CARGO_NET_OFFLINE=true
export CARGO_BUILD_JOBS=2
export OMP_NUM_THREADS=4
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/mnt/vint-build-arena/agent/broxy-main-r5}"
source "$(dirname "$0")/../lib_eval.sh"
run_id=${1:-cascade}
[[ $run_id =~ ^[a-z0-9_-]+$ ]]
profile=release
ALLOW_DOCTOR_FAIL=0
input_policy=${2:-.broxy/gate2-candidate/policy.json}
verify_corpora
begin_evidence ".broxy/gate2-round6-cascade/evidence/$run_id"

echo "=== Building release binaries (broxy-gate2d, broxy, r3, fit_r4, fit_cascade, live8) ==="
cargo build --release --locked --offline -qp broxy-gate2d \
    --bin broxy-gate2d --example r3 --example fit_r4 --example fit_cascade --example live8
cargo build --release --locked --offline -qp broxy-cli --bin broxy
select_binaries "$CARGO_TARGET_DIR/$profile/examples/fit_cascade"
jq 'del(.calibration,.cascade)|.stage="context"' "$input_policy" > "$out/context.json"
evaluate_r6
