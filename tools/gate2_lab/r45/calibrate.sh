#!/usr/bin/env bash
set -euo pipefail
umask 077
old=.broxy/gate2-round2
prev=.broxy/gate2-round3
b=.broxy/gate2-round4
d=.broxy/gate2-round45
lab=tools/gate2_lab
[[ $(stat -f -c %T "${TMPDIR:?}") == tmpfs && ! -e $d/cal ]]
work=$(mktemp -d "$TMPDIR/controls.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
sha256sum --quiet --strict -c "$b/local4/split.sha256" "$b/data1/data.sha256"
(cd "$b/e4"; sha256sum --quiet --strict -c SHA256SUMS)
cargo build --offline --locked -qp broxy-gate2d --example r4_data
jq -Rc '{text:split("\t")[1]}' "$b/local4/rows.tsv" > "$work/cal.jsonl"
jq -Rnc 'inputs|{id:("control-"+(input_line_number|tostring)),text:.,gold_spans:[],must_preserve:[]}' "$lab/r45/clean.txt" > "$work/input.jsonl"
"$CARGO_TARGET_DIR/debug/examples/r4_data" public "$work" "$work/input.jsonl" "$work/cal.jsonl" \
    "$b/data1/train.jsonl" "$lab/attack.toml" "$b/e4/e4.jsonl" "$b/public4/controls.jsonl" "$prev/names/e3.jsonl" \
    "$prev/public"/{medical,offers}.jsonl "$prev/data1"/{val,holdout}.jsonl "$old/input"/{ru_gray_zone_corpus,challenge}.jsonl "$old/data1/holdout.jsonl"
jq -r '"0\t"+.text' "$work/local.jsonl" >> "$work/additional.tsv"
jq -Rc '{text:split("\t")[1]}' "$work/additional.tsv" > "$work/extra.jsonl"
bash "$lab/names-r3.sh" check "$work/extra.jsonl" > "$work/nerel.txt"
mkdir "$d/cal"
cp "$work"/{nerel.txt,additional.tsv} "$d/cal/"
cat "$b/local4/rows.tsv" "$work/additional.tsv" > "$d/cal/rows.tsv"
wc -l "$d/cal/rows.tsv"
sha256sum "$lab/r45/clean.txt" "$b/local4/split.sha256" "$d/cal/"*.tsv "$d/cal/nerel.txt" > "$d/cal/frozen.sha256"
