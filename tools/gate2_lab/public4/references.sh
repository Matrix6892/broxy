# Sourced by public4.sh. Only fingerprints and row counts persist.
copy_reference() {
    local source=$1 list=$2 name=$3 entry=${4:-$1} digest
    digest=$(gawk -v file="$entry" '$2==file {n++; print $1} END {if (n!=1) exit 1}' "$list")
    [[ $digest =~ ^[0-9a-f]{64}$ && -f $source && ! -L $source ]]
    cp -- "$source" "$work/$name"
    printf '%s  %s\n' "$digest" "$work/$name" | sha256sum --strict --quiet -c -
    printf '%s  %s\n' "$digest" "$source" >> "$work/references.sha256"
}

normalize_json() {
    # A document may contain line breaks. Preserve its boundaries before normalization.
    jq -Rer 'fromjson | .text | if type=="string" and length>0 then gsub("[\r\n]";" ") else error("bad reference row") end' \
        "$1" | "$work/words" > "$refs/$2"
    [[ $(wc -l < "$refs/$2") == "$3" ]]
}

nerel_documents() {
    local rev doc
    rev=$(<"$lab/nerel.rev")
    [[ $rev =~ ^[0-9a-f]{40}$ ]]
    mkdir "$work/nerel"
    tar -xzf "$work/nerel.tgz" --no-same-owner --no-same-permissions -C "$work/nerel" \
        --strip-components=2 --wildcards "NEREL-$rev/NEREL-v1.1/"{dev,train}"/*.txt" \
        2>"$work/tar.log" || { echo 'NEREL extraction failed' >&2; return 1; }
    # All E2 snippets are complete lines of these 94 dev documents.
    (cd "$work/nerel/dev"
        gawk -v RS='\0' '{gsub(/[\n\r]/," ");print}' ./*.txt
    ) | "$work/words" > "$refs/e2-dev"
    [[ $(wc -l < "$refs/e2-dev") == 94 ]]
    for doc in "$work/strings.os" "$work/select.sql"; do
        gawk -v RS='\0' '{gsub(/[\n\r]/," ");print}' "$doc"
    done | "$work/words" > "$refs/e2-code"
    [[ $(wc -l < "$refs/e2-code") == 2 ]]
    # E3 IDs are full-document SHA-256 values. Keep filenames and all content inside RAM.
    (cd "$work/nerel/train"
        jq -er '.id | capture("^e3-(?<sha>[0-9a-f]{64})$") | .sha' "$work/e3" > "$work/digests"
        sha256sum ./*.txt | gawk 'NR==FNR{wanted[$0];next}
            $1 in wanted {print substr($0,67);delete wanted[$1]}
            END{if(length(wanted)) exit 1}' "$work/digests" - > "$work/selected"
        mapfile -t docs < "$work/selected"
        [[ ${#docs[@]} == 340 ]]
        gawk -v RS='\0' '{gsub(/[\n\r]/," ");print}' "${docs[@]}"
    ) | "$work/words" > "$refs/e3-docs"
    [[ $(wc -l < "$refs/e3-docs") == 340 ]]
}

references() {
    local r2=.broxy/gate2-round2/sealed r3=.broxy/gate2-round3 r4=.broxy/gate2-round4/cal4
    mkdir "$refs"
    copy_reference "$r2/nerel.tgz" "$lab/nerel.sha256" nerel.tgz nerel.tgz
    copy_reference "$r2/strings.os" "$lab/controls.sha256" strings.os strings.os
    copy_reference "$r2/select.sql" "$lab/controls.sha256" select.sql select.sql
    copy_reference "$r3/names/e3.jsonl" "$r3/data1/split.sha256" e3
    copy_reference "$r3/public/medical.jsonl" "$r3/data1/split.sha256" medical
    copy_reference "$r3/public/offers.jsonl" "$r3/data1/split.sha256" offers
    copy_reference "$r3/data1/train.jsonl" "$r3/data1/data.sha256" train
    copy_reference "$r3/data1/val.jsonl" "$r3/data1/data.sha256" val
    copy_reference "$r4/rows.tsv" "$r4/calibration.sha256" cal4
    normalize_json "$work/e3" e3 340
    normalize_json "$work/medical" medical 37
    normalize_json "$work/offers" offers 51
    normalize_json "$work/train" r3-train 22544
    normalize_json "$work/val" r3-val 128
    gawk -F '\t' 'NF!=2 || $1!~/^[01]$/ || $2=="" {exit 1} {print $2}' "$work/cal4" |
        "$work/words" > "$refs/cal4"
    [[ $(wc -l < "$refs/cal4") == 632 ]]
    nerel_documents
}
