#!/usr/bin/env bash
# Run in a CPU-limited Vint arena. Keep test traces on tmpfs.
set -euo pipefail
umask 077
job=.broxy/gate2-round4/gliner4
[[ $(findmnt -n -o FSTYPE --target "${TMPDIR:?arena required}") == tmpfs ]]
[[ $(findmnt -n -o FSTYPE --target "${CARGO_TARGET_DIR:?target required}") == tmpfs ]]
exec 9<"$job"
flock -n 9
(cd "$job/output" && sha256sum -c SHA256SUMS)
export PATH="$HOME/.cargo/bin:$PATH" RUSTC_WRAPPER="" CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" RAYON_NUM_THREADS=1 TOKENIZERS_PARALLELISM=false
[[ $CARGO_BUILD_JOBS == 1 || $CARGO_BUILD_JOBS == 2 ]]
example=crates/broxy-gate2d/examples/gliner4
rustfmt --edition 2024 --check "$example.rs"
flags=(--offline --locked -p broxy-gate2d)
lint=0
fplint "$example.rs" "$example" -- "${flags[@]}" --example gliner4 || lint=$?
cargo build "${flags[@]}" --example gliner4
cargo test "${flags[@]}" --example gliner4
export GLINER4_EXE="$CARGO_TARGET_DIR/debug/examples/gliner4"
cargo test "${flags[@]}" --example gliner4 -- --ignored --nocapture --test-threads=1
# This is a local laboratory binary. Keep its test result separate from
# the crate-wide report, which can also cover work in progress elsewhere.
fplint --no-clippy "$example.rs" "$example"
if [[ ! -e $job/gliner4 ]]; then cp "$GLINER4_EXE" "$job/gliner4"; fi
cmp "$GLINER4_EXE" "$job/gliner4"
(cd "$job" && sha256sum gliner4 > binary.sha256)
cargo test "${flags[@]}" --lib --tests --no-fail-fast -- --test-threads=2
exit "$lint"
