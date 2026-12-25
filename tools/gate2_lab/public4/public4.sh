#!/usr/bin/env bash
# Run with vint-ramshift from the Broxy root. Never emit document bodies.
set -euo pipefail
umask 077
export LC_ALL=C.UTF-8 PATH=$HOME/.cargo/bin:$PATH
lab=tools/gate2_lab
tool=$lab/public4
release=$PWD/$tool/release.sha256
out=.broxy/gate2-round4/public4
[[ $# == 1 && $1 =~ ^--(create|test|verify|refetch)$ ]] || { echo 'expected --test, --create, --verify or --refetch' >&2; exit 2; }
mode=$1
[[ -n ${VINT_RAMSHIFT_ACTIVE:-} || -n ${VINT_ARENA_SHIM_ACTIVE:-} ]]
[[ $(stat -f -c %T "${TMPDIR:?}") == tmpfs && -d $tool && ! -L $tool ]]
exec 9<"$tool/public4.sh"
flock -n 9 || { echo 'public4 is busy' >&2; exit 1; }
work=$(mktemp -d "$TMPDIR/public4.XXXXXXXX")
refs=$work/refs
result=$work/result
mkdir "$result"
rustc --edition=2024 -C codegen-units=1 -D warnings "$tool/words.rs" -o "$work/words"
if [[ $mode == --test ]]; then source "$tool/test.sh"; exit 0; fi
source "$tool/references.sh"

fetch() {
    local key url start finish title act html page sig
    while IFS=$'\t' read -r key url start finish title act; do
        [[ $key =~ ^[CLM][0-9]$ && $url =~ ^https://rg\.ru/documents/[0-9]{4}/[0-9]{2}/[0-9]{2}/[a-z0-9-]+\.html$ ]]
        html="$work/$key.html"
        curl -q -fsS --proto '=https' --connect-timeout 8 --max-time 22 --max-filesize 3000000 \
            --output "$html" -- "$url" </dev/null
        page=$(xmllint --html --xpath 'string(//h1)' "$html" 2>"$work/html-errors")
        [[ $page == *"$title"* ]] || { echo "unexpected title $key" >&2; exit 1; }
        sig=$(sha256sum "$html" | cut -d' ' -f1)
        printf '%s\t%s\t%s\n' "$key" "$(date -u +%FT%TZ)" "$sig" >> "$work/pages.tsv"
        printf '%s  %s\n' "$sig" "$html" | sha256sum --quiet --strict -c -
        xmllint --html --xpath0 '//p' "$html" 2>"$work/html-errors" |
            gawk -v key="$key" -v start="$start" -v finish="$finish" -f "$tool/extract.awk" >> "$work/pool.tsv"
    done < "$tool/sources.tsv"
}

select_controls() {
    cut -f4 "$work/pool.tsv" | "$work/words" > "$work/pool.tokens"
    gawk -v keep="$work/keep" -f "$tool/overlap.awk" "$work/pool.tokens" "$refs"/* > "$result/selection.tsv"
    gawk 'NR==FNR {keep[$1]=1; next} FNR in keep' "$work/keep" "$work/pool.tsv" > "$work/selected.tsv"
    jq -Rc 'split("\t") | {id:.[0],text:.[3],gold_spans:[],must_preserve:[]}' \
        "$work/selected.tsv" > "$result/controls.jsonl"
    cut -f1-3 "$work/selected.tsv" > "$result/positions.tsv"
    cp "$tool/sources.tsv" "$work/pages.tsv" "$result/"
}

# Hash exactly the UTF-8 string, without its JSON quotes or final LF.
row_hashes() {
    mkdir "$work/text"
    gawk -F'\t' -v root="$work/text/" '
        NF!=2 || seen[$1]++ || $1!~/^p4-[MCL][0-9]-[0-9]{4}$/ {exit 1}
        {file=root $1; printf "%s",$2 > file; close(file)}
        END {if (NR<200 || NR>800) exit 1}
    ' "$work/rows.tsv"
    (cd "$work/text"; sha256sum p4-*) > "$work/text.sha256"
}

check_controls() {
    jq -Rer 'fromjson |
        if keys==["gold_spans","id","must_preserve","text"] and .gold_spans==[] and .must_preserve==[]
        and (.id|test("^p4-[MCL][0-9]-[0-9]{4}$")) and (.text|type=="string" and length>=65 and length<=460
            and test("^[А-Яа-яЁё0-9 №(),.;:%«»\"–—/-]+$") and (test("[0-9]{5}")|not))
        then [.id,.text] | @tsv else error("invalid control") end' \
        "$result/controls.jsonl" > "$work/rows.tsv"
    row_hashes
    cut -f1 "$work/rows.tsv" > "$work/ids"
    cut -f1 "$result/positions.tsv" | cmp - "$work/ids"
    gawk -F'\t' 'NR==FNR {lo[$1]=$3;hi[$1]=$4;next}
        {split($1,a,"-"); k=a[2]; p=a[3]+0; if(!(k in lo)||p<lo[k]||p>hi[k]) exit 1;used[k]++}
        END {if(length(used)!=13) exit 1}' "$tool/sources.tsv" "$work/ids"
    cut -f2 "$work/rows.tsv" | "$work/words" > "$work/tokens"
    gawk -v keep="$work/all" -f "$tool/overlap.awk" "$work/tokens" "$refs"/* > "$work/overlap.tsv"
    [[ $(wc -l < "$work/all") == "$(wc -l < "$work/ids")" ]]
    gawk -F'\t' 'NR>1 && ($3!=0 || $4!=0) {exit 1} END {if(NR!=11) exit 1}' "$work/overlap.tsv"
    cat "$work/overlap.tsv"
}

files=(controls.jsonl positions.tsv sources.tsv pages.tsv selection.tsv references.sha256 text.sha256 overlap.tsv README.md)
if [[ $mode == --create ]]; then
    [[ -d .broxy/gate2-round4 && ! -e $out && ! -L $out ]]
else
    [[ -d $out && ! -L $out ]]
    (cd "$out"; sha256sum --strict --quiet -c "$release" SHA256SUMS)
    cmp "$tool/sources.tsv" "$out/sources.tsv"
    cmp "$tool/README.md" "$out/README.md"
fi

references
if [[ $mode == --verify ]]; then
    cp "$out/controls.jsonl" "$out/positions.tsv" "$result/"
else
    fetch
    select_controls
    (cd "$result"; sha256sum --strict --quiet -c "$release")
    if [[ $mode == --refetch ]]; then
        for f in controls.jsonl positions.tsv selection.tsv; do cmp "$out/$f" "$result/$f"; done
        gawk 'NR==FNR {first[$1]=$3;next} $3!=first[$1] {n++}
            END {print "changed HTML pages",n+0}' "$out/pages.tsv" "$result/pages.tsv"
    fi
fi
check_controls
[[ $(wc -l < "$work/rows.tsv") == 650 ]]
if [[ $mode == --create ]]; then
    cp "$work"/{references.sha256,text.sha256,overlap.tsv} "$tool/README.md" "$result/"
    (cd "$result"; sha256sum "${files[@]}" > SHA256SUMS; sha256sum --quiet --strict -c SHA256SUMS)
    mkdir "$out"
    for f in "${files[@]}" SHA256SUMS; do cp "$result/$f" "$out/$f"; done
    (cd "$out"; sha256sum --quiet --strict -c "$release" SHA256SUMS)
else
    for f in references.sha256 text.sha256 overlap.tsv; do cmp "$work/$f" "$out/$f"; done
fi
echo "public4 $mode passed"
