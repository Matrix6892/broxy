#!/usr/bin/env bash
# Freeze independent Zero-PII holdout E7-multinational with 0 5-gram overlaps against ALL prior
# corpora (including NEREL, Hive, Redmadrobot, E2, E3, E4, E5, E6, 88, public4, diagonal, cal, data1).
set -euo pipefail
umask 077
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
lab=tools/gate2_lab
old=.broxy/gate2-round2
b=.broxy/gate2-round4
r45=.broxy/gate2-round45
d=.broxy/gate2-round5
rm -rf "$d/e7"
mkdir -p "$d"
work=$(mktemp -d "${TMPDIR:-/dev/shm}/e7-freeze.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT

python3 "$lab/r5/build_e7.py" "$d/e7-raw.jsonl"

sha256sum --strict --quiet -c "$b/e4/comparisons.sha256" "$r45/cal/frozen.sha256" "$b/data1/data.sha256"
(cd "$b/e4"; sha256sum --strict --quiet -c SHA256SUMS)
(cd "$r45/e5"; sha256sum --strict --quiet -c SHA256SUMS)
(cd "$d/e6"; sha256sum --strict --quiet -c SHA256SUMS)

mapfile -t refs < <(cut -c67- "$b/e4/comparisons.sha256" | grep -E '\.(jsonl|tsv|txt|ru|os|sql)$')
refs+=("$b/data1"/{train,new,consensus}.jsonl "$r45/cal/rows.tsv" "$b/e4/e4.jsonl" "$b/public4/controls.jsonl" "$lab/r45/clean.txt" "$r45/e5/holdout.jsonl" "$d/e6/holdout.jsonl")

mkdir -p "$work"/{inputs,nerel}
cp "$b"/e4/inputs/* "$work/inputs/"
if [[ ! -e $work/inputs/train.csv ]]; then
    bash "$lab/e4/fetch.sh" train "$work/inputs"
fi
spec=$PWD/$lab/e4
(cd "$work/inputs"; sha256sum --quiet --strict -c "$spec/downloads.sha256")
rev=$(cat "$lab/nerel.rev")
tar -xzf "$old/sealed/nerel.tgz" --no-same-owner --no-same-permissions --strip-components=2 -C "$work/nerel" \
    --wildcards "NEREL-$rev/NEREL-v1.1/"{dev,test,train}"/*.txt"

export RUSTC_WRAPPER="" CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=2
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/mnt/vint-build-arena/agent/broxy-main-r5}"
cargo build -q --locked --offline -p broxy-gate2d --example e5
"$CARGO_TARGET_DIR/debug/examples/e5" "$d/e7-raw.jsonl" "$work/selected" "$work/nerel" "${refs[@]}" > "$work/summary.json"
jq -c 'del(.shared_before,.reference_counts)' "$work/summary.json"
jq -e '.rows>=140 and .sensitive>=70 and .safe>=70 and .remaining_overlaps==0' "$work/summary.json" >/dev/null

jq -s '[.[] | [.gold_spans[].kind]]' "$work/selected" > "$work/e7-labels.json"

sha256sum "${refs[@]}" "$old/sealed/nerel.tgz" "$lab/attack.toml" "$d/e7-raw.jsonl" "$0" "$lab/r5/build_e7.py" crates/broxy-gate2d/examples/e5.rs > "$work/compared.sha256"
mkdir -p "$d/e7"
cp "$work"/{summary.json,compared.sha256,e7-labels.json} "$d/e7/"
cp "$work/selected" "$d/e7/holdout.jsonl"
(cd "$d/e7"; sha256sum compared.sha256 holdout.jsonl summary.json e7-labels.json > SHA256SUMS; sha256sum --strict --quiet -c SHA256SUMS)
echo "E7-multinational frozen cleanly at $d/e7/holdout.jsonl"
