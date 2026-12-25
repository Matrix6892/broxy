#!/usr/bin/env bash
# Only generated rows enter the reviewed GPU bundle. Keep local public corpora out.
set -euo pipefail
umask 077
base=${1:?experiment}
label=${2:?data label}
[[ $base =~ ^\.broxy/gate2-[a-z0-9_-]+$ && $label =~ ^[a-z][a-z0-9_-]+$ ]]
out="$base/$label"
old=.broxy/gate2-round2
lab=tools/gate2_lab
config="$lab/round3.toml"
source "$(git rev-parse --show-toplevel 2>/dev/null || pwd)/tools/build-slot.sh"
bin="${CARGO_TARGET_DIR:?}/debug/broxy-gate2d"
scratch=$(mktemp -d "${TMPDIR:?}/corpus.XXXXXX")
[[ ! -e $out ]]
(cd "$base/names"; sha256sum --strict --quiet -c SHA256SUMS)
(cd "$old/models"; sha256sum --strict --quiet -c checked.sha256)
files=("$lab"/{train,astra,neon,mined,pairs-r2,pairs-r3,prose-r2,val,holdout}.txt)
cp "${files[@]}" "$scratch/"
cp "$config" "$scratch/experiment.toml"
cargo build --offline --locked -q -p broxy-gate2d
"$bin" generate "$scratch" "$scratch/gen" "$old/models/RuModernBERT-base/tokenizer.json"
v=$(awk '/^variants /{print $3}' "$config")
start=$(awk '/^paired_from /{print $3}' "$config")
n=$(wc -l < "$base/names/synthetic.jsonl")
(( v>0 && n>=v && n%v==0 ))
mkdir "$scratch/ready"
# Extra singletons must precede the entire paired region with its shared substitutions.
jq -cn --argjson v "$v" --slurpfile more "$base/names/synthetic.jsonl" --slurpfile rows "$scratch/gen/train.jsonl" '
    ($more+$rows) as $all |
    if ($all|map(.text)|unique|length)!=($all|length) then error("duplicate training input") else
    range(0;$all|length) as $i | $all[$i] | .id="train-\(($i/$v)|floor)-\($i%$v)" end' > "$scratch/ready/train.jsonl"
cp "$scratch"/gen/{val,holdout}.jsonl "$scratch/ready/"
sed -e "s/^paired_from = .*/paired_from = $((start+n/v))/" "$config" > "$scratch/ready/assembled.toml"
tok="$old/models/mmBERT-base/tokenizer.json"
"$bin" preflight "$tok" "$scratch/ready/train.jsonl" 2048
"$bin" preflight "$tok" "$scratch/ready/val.jsonl" 512
bash "$lab/names-r3.sh" check "$scratch/ready/train.jsonl" "$scratch/ready/val.jsonl"
mkdir "$out"
cp "$scratch/ready/"* "$out/"
sha256sum "${files[@]}" "$config" "$tok" "$base/names/synthetic.jsonl" "$out"/*.jsonl "$out/assembled.toml" > "$out/data.sha256"
wc -l "$out"/*.jsonl
