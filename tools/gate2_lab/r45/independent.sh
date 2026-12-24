#!/usr/bin/env bash
# One-way exclusion. No reference rows enter the output, including rejected candidates.
set -euo pipefail
umask 077
lab=tools/gate2_lab
old=.broxy/gate2-round2
b=.broxy/gate2-round4
d=.broxy/gate2-round45
for path in "${TMPDIR:?}" "${CARGO_TARGET_DIR:?}"; do [[ $(stat -f -c %T "$path") == tmpfs ]];done
exec 5<"$0";flock -n 5
work=$(mktemp -d "$TMPDIR/disjoint.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
# E4 was frozen at R4 phase 1, before the trace code in r3.rs changed.
f=crates/broxy-gate2d/examples/r3.rs
tar -xOf "$b/baseline/phase1.tgz" "$f" > "$work/r3.rs"
sed "s|  $f$|  $work/r3.rs|" "$b/e4/code.sha256" |sha256sum --strict --quiet -c -
sha256sum --strict --quiet -c "$b/e4/comparisons.sha256" "$d/cal/frozen.sha256" "$b/data1/data.sha256"
(cd "$b/e4";sha256sum --strict --quiet -c SHA256SUMS)
mapfile -t refs < <(cut -c67- "$b/e4/comparisons.sha256"|grep -E '\.(jsonl|tsv|txt|ru|os|sql)$')
refs+=("$b/data1"/{train,new,consensus}.jsonl "$d/cal/rows.tsv" "$b/e4/e4.jsonl" "$b/public4/controls.jsonl" "$lab/r45/clean.txt")
case "${1:?freeze or additions}" in
    freeze)
        [[ ! -e "$d/e5" ]]
        cat "$d"/independent-{a,b}.jsonl > "$work/raw.jsonl"
        input=$work/raw.jsonl
        ;;
    additions)
        (cd "$d/e5";sha256sum --strict --quiet -c SHA256SUMS)
        refs+=("$d/e5/holdout.jsonl")
        input=${2:?synthetic candidates}
        [[ $input == "$TMPDIR/"* && $3 == "$TMPDIR/"* && ! -e $3 ]]
        ;;
    *) exit 2;;
esac
mkdir "$work"/{inputs,nerel}
cp "$b"/e4/inputs/* "$work/inputs/"
if [[ ! -e $work/inputs/train.csv ]];then bash "$lab/e4/fetch.sh" train "$work/inputs";fi
spec=$PWD/$lab/e4
(cd "$work/inputs";sha256sum --quiet --strict -c "$spec/downloads.sha256")
rev=$(cat "$lab/nerel.rev")
tar -xzf "$old/sealed/nerel.tgz" --no-same-owner --no-same-permissions --strip-components=2 -C "$work/nerel" \
    --wildcards "NEREL-$rev/NEREL-v1.1/"{dev,test,train}"/*.txt"
cargo build -q --locked --offline -p broxy-gate2d --example e5
"$CARGO_TARGET_DIR/debug/examples/e5" "$input" "$work/selected" "$work/nerel" "${refs[@]}" > "$work/summary.json"
jq -c 'del(.shared_before,.reference_counts)' "$work/summary.json"
if [[ $1 == additions ]];then
    cp "$work/selected" "$3"
    cp "$work/summary.json" "$3.json"
    exit
fi
jq -e '.rows>=80 and .sensitive>=30 and .safe>=30' "$work/summary.json" >/dev/null
sha256sum "${refs[@]}" "$old/sealed/nerel.tgz" "$lab/attack.toml" "$d"/independent-{a,b}.jsonl "$0" crates/broxy-gate2d/examples/e5.rs > "$work/compared.sha256"
mkdir "$d/e5"
cp "$work"/{summary.json,compared.sha256} "$d/e5/"
cp "$work/selected" "$d/e5/holdout.jsonl"
(cd "$d/e5";sha256sum compared.sha256 holdout.jsonl summary.json > SHA256SUMS;sha256sum --strict --quiet -c SHA256SUMS)
