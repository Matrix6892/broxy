#!/usr/bin/env bash
# Exercise the two opt-in stack tests against the same measured policy, without tracing.
set -euo pipefail
umask 077
name=${1:?sealed run name}
[[ $name =~ ^[a-z][a-z0-9_-]+$ ]]
for path in "${TMPDIR:?}" "${CARGO_TARGET_DIR:?}";do
    [[ $path == /* && $(stat -f -c %T "$path") == tmpfs ]]
done
dir=.broxy/gate2-round45/evidence/$name
(cd "$dir";sha256sum --strict --quiet -c measures.sha256)
sha256sum --strict --quiet -c .broxy/gate2-round2/evidence/runtime.sha256
cargo build --locked --offline -q -p broxy-gate2d --bin broxy-gate2d
cargo test --locked --offline -q -p broxy-gate2d --test stack --no-run
work=$(mktemp -d "$TMPDIR/stack.XXXXXXXX")
export GATE2_TEST_SOCKET="$work/g.sock"
"$CARGO_TARGET_DIR/debug/broxy-gate2d" serve-policy "$dir/policy.json" "$GATE2_TEST_SOCKET" &
pid=$!
cleanup(){
    kill -TERM "$pid" 2>/dev/null || true
    wait "$pid" || true
    rm -f -- "$GATE2_TEST_SOCKET"
    rmdir -- "$work"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
for ((i=0;i<600;i++)); do
    if [[ -S $GATE2_TEST_SOCKET ]];then break;fi
    kill -0 "$pid"
    sleep 0.1
done
[[ $(stat -c %a "$GATE2_TEST_SOCKET") == 600 ]]
cargo test --locked --offline -q -p broxy-gate2d --test stack -- --ignored --nocapture --test-threads=1
