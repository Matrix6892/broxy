#!/usr/bin/env bash
# Run inside vintctl-rs arena run, from the repository root.
set -euo pipefail
umask 077
root=.broxy/gate2-round4/oeg4
src=crates/broxy-gate2d/examples/oeg4.rs
work=$(mktemp -d "${TMPDIR:?}/oeg4-check.XXXXXX")
[[ $(stat -f -c %T "$work") == tmpfs && $(stat -f -c %T "${CARGO_TARGET_DIR:?}") == tmpfs ]]
(cd "$root" && sha256sum --strict -c outputs.sha256)
export CARGO_NET_OFFLINE=true
export CARGO_HOME="$work/cargo-home"
mkdir -p "$CARGO_HOME/registry"
for part in cache index src; do
    ln -s "$HOME/.cargo/registry/$part" "$CARGO_HOME/registry/$part"
done
rustfmt --edition 2024 --check "$src"
fplint --no-clippy "$src"
cargo test --locked --offline -q -p broxy-gate2d --example oeg4
cargo test --locked --offline -q -p broxy-gate2d --example oeg4 --no-run --message-format=json |
    jq -r 'select(.reason=="compiler-artifact" and .target.name=="oeg4" and .executable!=null)|.executable' > "$work/test-bin"
testbin=$(cat "$work/test-bin")
[[ -x $testbin ]]
"$testbin" --ignored --exact tests::synthetic_parity
cargo build --locked --offline -q -p broxy-gate2d --example oeg4 --example r3
bin="$CARGO_TARGET_DIR/debug/examples"
export OEG4_SOCKET="$work/g.sock" OEG4_TRACE="$work/route"
"$bin/oeg4" "$OEG4_SOCKET" "$OEG4_TRACE" > "$work/stdout" 2> "$work/stderr" &
pid=$!
cleanup() {
    kill -TERM "$pid" 2>/dev/null || true
    wait "$pid" || true
    rm -f "$OEG4_SOCKET" "$OEG4_TRACE"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
for ((i=0;i<1800;i++)); do
    [[ -S $OEG4_SOCKET ]] && break
    kill -0 "$pid"
    sleep 0.1
done
[[ $(stat -c %a "$OEG4_SOCKET") == 600 ]]
"$testbin" --ignored --exact tests::socket_routes
cat > "$work/synthetic.jsonl" <<'EOF'
{"id":"s","text":"Запускаем повторную проверку после обеда.","gold_spans":[],"must_preserve":[]}
{"id":"a","text":"Меня зовут Марина Лунная.","gold_spans":[{"substring":"Марина Лунная","kind":"person"}],"must_preserve":[]}
EOF
"$bin/r3" "$OEG4_SOCKET" "$OEG4_TRACE" "$work/synthetic.jsonl" | jq -e 'select(.n==2)|{n,counts}'
[[ ! -s $work/stdout && ! -s $work/stderr ]]
grep '^VmHWM:' "/proc/$pid/status"
cleanup
trap - EXIT
printf 'existing' > "$OEG4_TRACE"
if "$bin/oeg4" "$OEG4_SOCKET" "$OEG4_TRACE" > "$work/out" 2> "$work/err"; then
    exit 1
fi
[[ $(cat "$OEG4_TRACE") == existing ]]
grep -q 'AlreadyExists' "$work/err"
echo 'trace create_new OK'
fplint "$src" -- --locked --offline -p broxy-gate2d --example oeg4
cargo test --locked --offline -q -p broxy-gate2d
