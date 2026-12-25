#!/usr/bin/env bash
# From the repo root: bash tools/gate2_lab/names-r3.sh build | test | check TRAIN.jsonl [VAL.jsonl ...]
# Local-only NEREL v1.1 (https://github.com/nerel-ds/NEREL, revision in nerel.rev).
# Loukachevitch et al., RANLP 2021 §3.1 identifies Wikinews CC BY 2.5 as the
# main source. No blanket annotation license found. Never export this directory.
set -euo pipefail
umask 077
export LC_ALL=C
lab=$PWD/tools/gate2_lab
r2=$PWD/.broxy/gate2-round2
out=$PWD/.broxy/gate2-round3/names
case ${1:-} in
    build|test) [[ $# == 1 ]] ;;
    check) (( $# > 1 )) ;;
    *) exit 2 ;;
esac
if [[ -z ${VINT_RAMSHIFT_ACTIVE:-} && -z ${VINT_ARENA_SHIM_ACTIVE:-} ]]; then
    exec "$HOME/.local/bin/vint-ramshift" --reserve-bytes 1500000000 -- bash "$lab/names-r3.sh" "$@"
fi
exec 9<"$lab/names-r3.sh"
flock -n 9 || { echo 'names-r3 is busy' >&2; exit 1; }
for dir in "${TMPDIR:?}" "${CARGO_TARGET_DIR:?}"; do
    [[ $(stat -f -c %T "$dir") == tmpfs ]]
done
if ps -u "$USER" -o comm=,args= | awk '$1 ~ /^python/ && /--(resume-export|export-probe)/ {found=1} END{exit !found}'; then
    echo 'CPU export active' >&2
    exit 1
fi
export PATH=$HOME/.cargo/bin:$PATH CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 CARGO_NET_OFFLINE=true
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
examples=(--example r3_names --example r3_names_synth)
flags=(--locked --offline -p broxy-gate2d)
if [[ $1 == test ]]; then
    fplint crates/broxy-gate2d/examples/r3_names*.rs -- "${flags[@]}" "${examples[@]}"
    cargo test -q "${flags[@]}" "${examples[@]}"
    cargo test -q "${flags[@]}"
    exit
fi
if [[ $1 == build ]]; then
    [[ ! -e $out && ! -L $out ]] || { echo 'refusing to replace sealed results' >&2; exit 1; }
else
    (cd "$out"; sha256sum --strict -c e3.sha256)
fi
scratch=$(mktemp -d "$TMPDIR/names.XXXXXXXX")
trap 'rm -r -- "$scratch"' EXIT
src=$scratch/corpus
dest=$scratch/results
mkdir "$src" "$dest"
cp "$r2/sealed/nerel.tgz" "$src/"
rev=$(<"$lab/nerel.rev")
[[ $rev =~ ^[a-f0-9]{40}$ ]]
(
    cd "$src"
    sha256sum --strict -c "$lab/nerel.sha256"
    tar -xzf nerel.tgz --no-same-owner --no-same-permissions --strip-components=2 \
        --wildcards "NEREL-$rev/NEREL-v1.1/"{test,dev,train}"/*.txt" \
        "NEREL-$rev/NEREL-v1.1/train/*.ann" 2> "$scratch/tar.log" || { echo 'NEREL extraction failed' >&2; exit 1; }
)
bin=$CARGO_TARGET_DIR/debug/examples
if [[ $1 == check ]]; then
    shift
    cp "$out/e3.jsonl" "$dest/"
    (cd "$dest"; sha256sum --strict -c "$out/e3.sha256")
    cargo build -q "${flags[@]}" --example r3_names
    "$bin/r3_names" check "$src" "$dest" "$@"
    exit
fi
cp "$r2"/exclusions/{train,val}.jsonl "$src/"
(cd "$src"; sha256sum --strict -c "$r2/exclusions/checked.sha256")
cargo build -q "${flags[@]}" "${examples[@]}"
"$bin/r3_names" split "$src" "$dest"
(cd "$dest"; sha256sum e3.jsonl > e3.sha256)
"$bin/r3_names_synth" "$src" "$dest"
"$bin/r3_names" check "$src" "$dest" "$dest/local.jsonl" "$dest/synthetic.jsonl"
if "$bin/r3_names" check "$src" "$dest" "$dest/e3.jsonl" >"$scratch/rejection" 2>&1; then
    echo 'overlap control accepted' >&2
    exit 1
fi
grep -q 'protected overlap' "$scratch/rejection"
(
    cd "$dest"
    sha256sum --strict -c e3.sha256
    sha256sum e3.jsonl e3.sha256 local.jsonl synthetic.jsonl profile.json > SHA256SUMS
)
mkdir -p "$(dirname "$out")"
mkdir "$out"
cp "$dest"/{e3.jsonl,e3.sha256,local.jsonl,synthetic.jsonl,profile.json} "$out/"
(cd "$out"; sha256sum --strict -c "$dest/SHA256SUMS")
cp "$dest/SHA256SUMS" "$out/"
