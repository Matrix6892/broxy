#!/usr/bin/env bash
# From the repo root. A review is mandatory between prepare and train.
set -euo pipefail
umask 077
lab=tools/gate2_lab
base=.broxy/gate2-round3
old=.broxy/gate2-round2
action=${1:?prepare, train, recover or compare}
data=${2:?new data label}
label=${3:?bundle label}
[[ $data =~ ^[a-z][a-z0-9_-]+$ && $label =~ ^[a-z][a-z0-9_-]+$ ]]
case "$action" in
    train|recover)
        [[ $# == 4 && $4 =~ ^[a-f0-9]{64}$ ]]
        if [[ $action == train ]]; then sha256sum --strict --quiet -c "$base/$data/split.sha256"; fi
        exec bash "$lab/matrix.sh" "$action" "$base" "$data" "$label" "$4" ;;
    prepare|compare)
        [[ $# == 3 ]]
        if [[ -z ${VINT_ARENA_SHIM_ACTIVE:-} && -z ${VINT_RAMSHIFT_ACTIVE:-} ]]; then
            exec "$HOME/.local/bin/vintctl-rs" arena run --name broxy-round3 --reserve-bytes 3221225472 -- \
                env VINT_ARENA_SHIM_ACTIVE=1 PATH="$HOME/.cargo/bin:$PATH" bash "$0" "$@"
        fi ;;
    *) exit 2 ;;
esac
export CARGO_BUILD_JOBS=2 CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 RUSTC_WRAPPER= RAYON_NUM_THREADS=2
for dir in "${CARGO_TARGET_DIR:?}" "${TMPDIR:?}"; do [[ $(stat -f -c %T "$dir") == tmpfs ]]; done
exec 9<"$0"
flock -n 9
mkdir -p "$base/evidence"
if [[ $action == prepare ]]; then
    [[ ! -e $base/$data && ! -e $base/$label ]]
    if [[ ! -d $base/names ]]; then bash "$lab/names-r3.sh" build; fi
    if [[ ! -d $base/public ]]; then bash "$lab/public-r3.sh" --create; fi
    bash "$lab/public-r3.sh" --verify
    (cd "$base/names"; sha256sum --strict --quiet -c SHA256SUMS)
    sha256sum --strict --quiet -c "$old/evidence/seal.sha256"
    if [[ ! -f $base/evidence/seal.sha256 ]]; then cp "$old/evidence/seal.sha256" "$base/evidence/"; fi
    bash "$lab/assemble-r3.sh" "$base" "$data"
    cargo build --offline --locked -q -p broxy-gate2d --example r3_split
    "$CARGO_TARGET_DIR/debug/examples/r3_split" "$base" "$base/$data" "$lab/calibration-r3.txt" "$base/$data/calibration.tsv"
    sha256sum "$base"/{names/e3.jsonl,public/medical.jsonl,public/offers.jsonl} "$base/$data/calibration.tsv" > "$base/$data/split.sha256"
    cfg="$base/$data/assembled.toml"
    setting() { awk -F'"' -v name="$1" '$1==name" = " {print $2}' "$cfg"; }
    bash "$lab/matrix.sh" bundle "$base" "$data" "$label" "$(setting model)" "$(setting loss)" "$(awk '/^jepa =/{print $3}' "$cfg")" "${R3_GPU:-$(setting gpu)}"
    exit
fi
sha256sum --strict --quiet -c "$base/$data/data.sha256"
sha256sum --strict --quiet -c "$base/$data/split.sha256"
(cd "$base/$label"; sha256sum --strict --quiet -c inputs.sha256 review.sha256 outputs.sha256; grep -Fxq confirmed released)
cmp "$base/$label/train.jsonl" "$base/$data/train.jsonl"
cmp "$base/$label/val.jsonl" "$base/$data/val.jsonl"
cargo build --offline --locked -q -p broxy-gate2d -p broxy-cli --bins
cargo build --offline --locked -q -p broxy-gate2d --example r3
export R3_CALIBRATION_DIR="$base/$data"
for mode in exact hybrid adaptive strict; do
    R3_SLICE=paired bash "$lab/bench-r3.sh" "$base" "$label-$mode" "$mode" false false "$old/smallv3" "$base/$label"
done
R3_SLICE=all bash "$lab/bench-r3.sh" "$base" "$label-solo" exact false false "$base/$label"
R3_SLICE=paired bash "$lab/bench-r3.sh" "$base" "$label-guard" adaptive true true "$old/smallv3" "$base/$label"

for split in diagonal e3; do
    bash "$lab/compare-r3.sh" "$base/evidence" "$split" "$label-"{exact,hybrid,adaptive,strict,guard} > "$TMPDIR/$split.json"
    cp "$TMPDIR/$split.json" "$base/evidence/$label-$split.json"
done
