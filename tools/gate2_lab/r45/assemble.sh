#!/usr/bin/env bash
# Local training preflight. Only generated train and validation may enter the GPU bundle.
set -euo pipefail
umask 077
lab=tools/gate2_lab
d=.broxy/gate2-round45
b=.broxy/gate2-round4
prev=.broxy/gate2-round3
old=.broxy/gate2-round2
label=${1:?new data label}
[[ $label =~ ^[a-z][a-z0-9_-]+$ && ! -e $d/$label ]]
dest=$d/$label
for path in "${TMPDIR:?}" "${CARGO_TARGET_DIR:?}"; do [[ $(stat -f -c %T "$path") == tmpfs ]]; done
export VINT_ARENA_SHIM_ACTIVE=1 CARGO_NET_OFFLINE=true
exec 7<"$0"
flock -n 7
cfg=$lab/r45/experiment.toml
scratch=$(mktemp -d "$TMPDIR/assembly.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
ready=$scratch/ready
mkdir "$ready"
bin=$CARGO_TARGET_DIR/debug
sha256sum --strict --quiet -c "$d/e5/compared.sha256" "$d/flash/replies.sha256" "$b/data1/data.sha256" "$d/cal/frozen.sha256"
(cd "$d/e5";sha256sum --strict --quiet -c SHA256SUMS)
(cd "$b/e4";sha256sum --strict --quiet -c SHA256SUMS)
(cd "$old/models";sha256sum --strict --quiet -c checked.sha256)
cargo build -q --offline --locked -p broxy-gate2d --example quality4 --example r4_data --bin broxy-gate2d
# The external generator occasionally put a birthday slot in a sentence about another event.
# Remove ambiguous dates before cross-validation. Add contrastive pairs with explicit semantics.
jq -c 'select((.id|split("-")[1]|tonumber) as $id | $id<192 or ($id%8)!=4 or (.text|test("рожд|родил|рожден";"i")))' "$d/flash/synthetic.jsonl" > "$ready/candidates.jsonl"
jq -Rnc 'inputs|split("\t") as $v|input_line_number as $i |
    if ($v|length)!=2 or any($v[];([scan("\\[X\\]")]|length)!=1) then error("malformed date pair") else
    ("0"+($i|tostring))[-2:] as $day |
    range(2) as $k | ($day+".07."+((1988+2*$i)|tostring)) as $date |
    {id:("pair-date-"+($i|tostring)+"-"+(if $k==0 then "private" else "public" end)),
      text:($v[$k]|sub("\\[X\\]";$date)),gold_spans:(if $k==0 then [{kind:"person",substring:$date}] else [] end),must_preserve:[]} end' "$lab/r45/dates.tsv" >> "$ready/candidates.jsonl"
"$bin/examples/quality4" "$ready/candidates.jsonl" "$ready/cleaned"
q=$ready/cleaned
export UV_CACHE_DIR=$scratch/uv UV_PROJECT_ENVIRONMENT=$scratch/venv UV_PYTHON_DOWNLOADS=never
export UV_CONCURRENT_DOWNLOADS=2 OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 NUMEXPR_NUM_THREADS=1 PYTHONNOUSERSITE=1
uv sync -q --locked --project "$lab/quality4"
uv run --locked --project "$lab/quality4" python "$lab/train4.py" --quality "$q" | tee "$ready/confidence.json"
# Cleanlab flags quarantine both sides of a date contrast. Manual IDs only apply to the audited batch.
{
if [[ $(sha256sum "$d/flash/synthetic.jsonl"|cut -c1-64) == 0b1d3bcf856d99512d093f89767fa35cc0aeed18bc1237d0f67ec4e6513a216b ]];then
    cut -f1 "$lab/r45/quarantine.tsv"
fi
jq -nr --slurpfile pred "$q/predictions.jsonl" --slurpfile report "$q/report.json" '
    $report[0].suspicious_indices[] as $i | $pred[$i].id | if startswith("pair-date-") then (sub("-(private|public)$";"")+"-"+("private","public")) else . end'
} |sort -u > "$ready/quarantine.txt"
jq -c --rawfile ids "$ready/quarantine.txt" '
    select(.id as $id | ($ids|split("\n")|index($id))==null)' "$q/accepted.jsonl" > "$ready/consensus.jsonl"
bash "$lab/r45/independent.sh" additions "$ready/consensus.jsonl" "$ready/extra.jsonl"
jq -e '.safe >= .sensitive and .sensitive>=100 and .rows>=500 and .remaining_overlaps==0' "$ready/extra.jsonl.json" >/dev/null
n=$(wc -l < "$ready/extra.jsonl")
base=$(jq -er .paired_from "$b/data1/assembly.json")
printf '%d' "$((n+base))" > "$scratch/start.txt"
cat "$ready/extra.jsonl" "$b/data1/train.jsonl" > "$scratch/draft.jsonl"
: > "$scratch/exclude.txt"
jq -Rc '{text:split("\t")[1]}' "$d/cal/rows.tsv" > "$scratch/cal.jsonl"
protected=("$d/e5/holdout.jsonl" "$lab/attack.toml" "$b/e4/e4.jsonl" "$b/public4/controls.jsonl" "$prev/names/e3.jsonl" "$prev/public"/{medical,offers}.jsonl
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
sha256sum "$cfg" "$lab/r45/"{quarantine,dates}.tsv "$lab/quality4/uv.lock" "$lab/train4.py" "$lab/r45/independent.sh" "$tok" "$b/data1/train.jsonl" "$d/flash/replies.sha256" \
    "$dest"/*.{json,jsonl,txt,toml} "$dest/cleaned/"* > "$dest/data.sha256"
sha256sum "${protected[@]}" "$d/cal/rows.tsv" "$dest/data.sha256" > "$dest/split.sha256"
sha256sum --strict --quiet -c "$dest/split.sha256" "$dest/data.sha256"
wc -l "$dest"/*.jsonl
