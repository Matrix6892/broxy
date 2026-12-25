#!/usr/bin/env bash
# The local head sees only a predeclared split. No remote calls and no encoder training.
set -euo pipefail
umask 077
root=.broxy/gate2-round4
base=${1:?input policy}
label=${2:?new calibration label}
rows=${3:-local4}
[[ $label =~ ^[a-z][a-z0-9_-]+$ && ( $rows == local4 || $rows == cal4 ) ]]
source "$(git rev-parse --show-toplevel 2>/dev/null || pwd)/tools/build-slot.sh"
[[ $(stat -f -c %T "${TMPDIR:?}") == tmpfs && $(stat -f -c %T "${CARGO_TARGET_DIR:?}") == tmpfs ]]
dir=$root/$label
sha256sum --strict --quiet -c "$root/cal4/calibration.sha256" "$root/local4/split.sha256"
cargo --config 'profile.dev.package.broxy-gate2d.opt-level=3' \
    --config 'profile.dev.package.broxy-proxy.opt-level=3' --config 'profile.dev.package.daachorse.opt-level=3' \
    build --offline --locked -qp broxy-gate2d --example fit_r4
mkdir "$dir"
jq 'del(.calibration)|.stage="context"' "$base" > "$dir/context.json"
"$CARGO_TARGET_DIR/debug/examples/fit_r4" "$dir/context.json" "$root/$rows/rows.tsv" > "$dir/coefficients.json" 2> "$dir/times.txt" || {
    tail -3 "$dir/times.txt" >&2
    exit 1
}
jq --slurpfile cal "$dir/coefficients.json" '.stage="guarded"|.calibration=$cal[0]' "$base" > "$dir/policy.json"
cat "$dir/times.txt"
sha256sum "$base" "$root/$rows/rows.tsv" "$dir"/*.{json,txt} > "$dir/calibration.sha256"
