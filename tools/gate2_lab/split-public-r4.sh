#!/usr/bin/env bash
set -euo pipefail
umask 077
source "$(git rev-parse --show-toplevel 2>/dev/null || pwd)/tools/build-slot.sh"
[[ $(stat -f -c %T "${TMPDIR:?}") == tmpfs && $(stat -f -c %T "${CARGO_TARGET_DIR:?}") == tmpfs ]]
date -u
b=.broxy/gate2-round4
prev=.broxy/gate2-round3
old=.broxy/gate2-round2
lab=tools/gate2_lab
cargo build -q --locked --offline -p broxy-gate2d --example r4_data
(cd "$b/public4"
sha256sum --strict --quiet -c SHA256SUMS)
(cd "$b/e4"
sha256sum --strict --quiet -c SHA256SUMS)
dst=$b/local4
mkdir "$TMPDIR/ps"
"$CARGO_TARGET_DIR/debug/examples/r4_data" public "$TMPDIR/ps" "$b/public4/controls.jsonl" "$b/e4/e4.jsonl" "$lab/attack.toml" "$old/input/"{ru_gray_zone_corpus,challenge}.jsonl "$old/data1/holdout.jsonl" "$prev/data1/holdout.jsonl"|tee "$TMPDIR/ps/report.json"
cat "$b/cal4/rows.tsv" "$TMPDIR/ps/additional.tsv" > "$TMPDIR/ps/rows.tsv"
mkdir "$dst"
cp "$TMPDIR/ps"/* "$dst/"
sha256sum "$b"/{cal4/rows.tsv,e4/e4.jsonl,public4/controls.jsonl} "$lab/attack.toml" "$dst"/* >"$dst/split.sha256"
wc -l "$dst"/*
