#!/usr/bin/env bash
# Start from the project root. The only write target outside the RAM job is e4/.
set -euo pipefail
umask 077
dest=.broxy/gate2-round4/e4
lab=tools/gate2_lab
if [[ ${1:-} != --inside ]]; then
    exec 8<"$dest"
    flock -n 8 || { echo 'E4 is busy' >&2; exit 1; }
    exec "$HOME/.local/bin/vintctl-rs" arena run --name broxy-e4-freeze-v1 \
        --reserve-bytes 1500000000 --max-seconds 720 -- \
        env RUSTC_WRAPPER= CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 CARGO_NET_OFFLINE=true \
        CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 RAYON_NUM_THREADS=2 \
        bash "$lab/e4/run.sh" --inside "$@"
fi
shift
export PATH=$HOME/.cargo/bin:$PATH
if [[ -n ${E4_TARGET:-} ]]; then
    [[ $E4_TARGET =~ ^/mnt/vint-build-arena/agent/broxy-e4-freeze-v1-[[:alnum:]]{6}/cargo$ ]]
    [[ -O $E4_TARGET && $(realpath "$E4_TARGET") == "$E4_TARGET" ]]
    exec 7<"${E4_TARGET%/cargo}/.active.lock"
    flock -n 7
    export CARGO_TARGET_DIR=$E4_TARGET
fi
for dir in "${TMPDIR:?}" "${CARGO_TARGET_DIR:?}"; do
    [[ $(stat -f -c %T "$dir") == tmpfs ]]
done
examples=crates/broxy-gate2d/examples
flags=(--locked --offline -p broxy-gate2d)
case ${1:-} in
    probe|freeze|verify)
        fplint --no-clippy --limit 0 "$examples"/e4{.rs,/*.rs}
        bash "$lab/e4/freeze.sh" "$1"
        ;;
    format) rustfmt --edition 2024 "$examples/e4.rs" ;;
    lint) fplint --no-clippy --limit 0 "$examples"/e4{.rs,/*.rs} ;;
    test) cargo test -q "${flags[@]}" --example e4 ;;
    check)
        fplint "$examples"/e4{.rs,/*.rs} -- "${flags[@]}" --example e4
        cargo test -q "${flags[@]}" --example e4
        cargo test -q "${flags[@]}"
        ;;
    *) exit 2 ;;
esac
