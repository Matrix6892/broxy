#!/usr/bin/env bash
# Local training preflight. Only generated train and validation may enter the GPU bundle.
set -euo pipefail
umask 077
lab=tools/gate2_lab
b=.broxy/gate2-round4
prev=.broxy/gate2-round3
old=.broxy/gate2-round2
label=${1:?new data label}
[[ $label =~ ^[a-z][a-z0-9_-]+$ && ! -e $b/$label ]]
dest=$b/$label
source "$(git rev-parse --show-toplevel 2>/dev/null || pwd)/tools/build-slot.sh"
for path in "${TMPDIR:?}" "${CARGO_TARGET_DIR:?}"; do [[ $(stat -f -c %T "$path") == tmpfs ]]; done
export CARGO_NET_OFFLINE=true
exec 7<"$0"
flock -n 7
cfg=$lab/round4.toml
scratch=$(mktemp -d "$TMPDIR/assembly.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
ready=$scratch/ready
mkdir "$ready"
bin=$CARGO_TARGET_DIR/debug
sha256sum --strict --quiet -c "$prev/data1/data.sha256" "$prev/data1/split.sha256" "$b/cal4/calibration.sha256"
(cd "$b/e4"; sha256sum --strict --quiet -c SHA256SUMS)
(cd "$b/public4"; sha256sum --strict --quiet -c SHA256SUMS)
(cd "$old/models"; sha256sum --strict --quiet -c checked.sha256)
sha256sum --strict --quiet -c "$b/flash/batch-replies.sha256" "$b/flash/review.sha256"
[[ $(find "$b/flash/batch" -name '*.sent' |wc -l) == 768 ]]
[[ $(find "$b/flash/batch" -name '*.json' |wc -l) == "$(grep -c '\.json$' "$b/flash/batch-replies.sha256")" ]]
cargo build -q --offline --locked -p broxy-gate2d --example distill4 --example quality4 --example r4_data --bin broxy-gate2d
"$bin/examples/distill4" "$b/flash/batch" "$ready/new.jsonl" | tee "$ready/decode.json"
jq -e '.accepted_pairs>=384 and (.gate1_changes==0 or .rejected.gate1>0)' "$ready/decode.json" >/dev/null
"$bin/examples/quality4" "$ready/new.jsonl" "$ready/cleaned"
q=$ready/cleaned
export UV_CACHE_DIR=$scratch/uv UV_PROJECT_ENVIRONMENT=$scratch/venv UV_PYTHON_DOWNLOADS=never
export UV_CONCURRENT_DOWNLOADS=2 OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 NUMEXPR_NUM_THREADS=1 PYTHONNOUSERSITE=1
uv sync -q --locked --project "$lab/quality4"
uv run --locked --project "$lab/quality4" python "$lab/train4.py" --quality "$q" | tee "$ready/confidence.json"
# Quarantine a complete pair on a disputed label. No probabilities are sent to the GPU.
{ awk -F '\t' 'NF!=2 || $1!~/^[0-9]+$/ || $1>767 {exit 1} {print $1}' "$lab/flash4/quarantine.tsv"
jq -nr --slurpfile pred "$q/predictions.jsonl" --slurpfile report "$q/report.json" '
    $report[0].suspicious_indices[] as $i | $pred[$i].id | split("-")[1]'
} |sort -un > "$ready/quarantine.txt"
jq -c --rawfile ids "$ready/quarantine.txt" '
    select((.id|split("-")[1]) as $id | ($ids|split("\n")|index($id))==null)' "$q/accepted.jsonl" > "$ready/consensus.jsonl"
(( $(wc -l < "$ready/consensus.jsonl") >= 600 ))
"$bin/examples/r4_data" draft "$cfg" "$scratch" "$ready/consensus.jsonl"
if ! bash "$lab/names-r3.sh" check "$scratch/draft.jsonl" > "$ready/precheck.txt"; then
    grep -Eq '^input=1 rows=[1-9][0-9]* overlaps=[1-9][0-9]*$' "$ready/precheck.txt"
fi
awk -F= '$1=="collision_row"{print $2}' "$ready/precheck.txt" > "$scratch/exclude.txt"
jq -Rc '{text:split("\t")[1]}' "$b/cal4/rows.tsv" > "$scratch/cal.jsonl"
protected=("$lab/attack.toml" "$b/e4/e4.jsonl" "$b/public4/controls.jsonl" "$prev/names/e3.jsonl" "$prev/public"/{medical,offers}.jsonl
    "$prev/data1"/{val,holdout}.jsonl "$old/input"/{ru_gray_zone_corpus,challenge}.jsonl "$old/data1/holdout.jsonl")
"$bin/examples/r4_data" finish "$scratch" "$scratch/cal.jsonl" "${protected[@]}" | tee "$ready/assembly.json"
jq -e '.train>=15000 and .train<=30000 and .pairs>0 and .clean*100>=48*.train' "$ready/assembly.json" >/dev/null
mv "$scratch/train.jsonl" "$ready/"
cp "$prev/data1"/{val,holdout}.jsonl "$ready/"
start=$(jq -er .paired_from "$ready/assembly.json")
sed "s/^paired_from = .*/paired_from = $start/" "$cfg" > "$ready/assembled.toml"
tok=$old/models/RuModernBERT-base/tokenizer.json
cmp "$tok" "$old/models/RuModernBERT-small/tokenizer.json"
"$bin/broxy-gate2d" preflight "$tok" "$ready/train.jsonl" 2048
"$bin/broxy-gate2d" preflight "$tok" "$ready/val.jsonl" 512
bash "$lab/names-r3.sh" check "$ready/train.jsonl" "$ready/val.jsonl" |tee "$ready/nerel.txt"
mkdir "$dest"
cp -r "$ready/." "$dest/"
sha256sum "$cfg" "$lab"/{controls4.txt,contrast4.tsv,flash4/quarantine.tsv,quality4/uv.lock} "$b/flash/review.sha256" "$tok" "$prev/data1/train.jsonl" "$b/flash/batch-replies.sha256" \
    "$dest"/*.{json,jsonl,txt,toml} "$dest/cleaned/"* > "$dest/data.sha256"
sha256sum "${protected[@]}" "$b/cal4/rows.tsv" "$dest/data.sha256" > "$dest/split.sha256"
sha256sum --strict --quiet -c "$dest/split.sha256" "$dest/data.sha256"
wc -l "$dest"/*.jsonl
