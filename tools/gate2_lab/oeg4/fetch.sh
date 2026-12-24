#!/usr/bin/env bash
# From the repo root in an admitted RAM slot. Only the model's data files.
set -euo pipefail
umask 077
repo=OEGtech/oeg-pii-ru-lite
rev=55df7847af023a3b1ba2db547ae7ce136133978d
weights=d1b055c96c012d01242a9b0b255eb884164c7baf56b694ef9826fe5c37ab263c
dest=.broxy/gate2-round4/oeg4
mkdir -p "$dest"
exec 9<"$dest"
flock -n 9
[[ ! -e $dest/input && ! -L $dest/input ]]
work=$(mktemp -d "${TMPDIR:?}/oeg4-fetch.XXXXXX")
[[ $(stat -f -c %T "$work") == tmpfs ]]
get() {
    curl -q --proto '=https' --proto-redir '=https' -fsSL --retry 2 --connect-timeout 15 --max-time 360 -o "$2" "$1"
}
(
    cd "$work"
    get "https://huggingface.co/api/models/$repo/revision/$rev?blobs=true" hf.json
    jq -e --arg repo "$repo" --arg rev "$rev" --arg sha "$weights" '
        .id==$repo and .sha==$rev and .cardData.license=="apache-2.0"
        and any(.siblings[]; .rfilename=="model.safetensors" and .lfs.sha256==$sha)
    ' hf.json >/dev/null
    files=(LICENSE NOTICE README.md config.json tokenizer_config.json tokenizer.json model.safetensors)
    for file in "${files[@]}"; do
        get "https://huggingface.co/$repo/resolve/$rev/$file" "$file"
        [[ $(stat -c %s "$file") == "$(jq -er --arg f "$file" '.siblings[]|select(.rfilename==$f)|.size' hf.json)" ]]
        if [[ $file == model.safetensors ]]; then
            echo "$weights  $file" | sha256sum --strict -c -
        else
            [[ $(git hash-object --no-filters "$file") == "$(jq -er --arg f "$file" '.siblings[]|select(.rfilename==$f)|.blobId' hf.json)" ]]
        fi
    done
    grep -Fq 'Apache License' LICENSE
    grep -Fq 'Version 2.0, January 2004' LICENSE
    grep -Fq 'OEG PII RU Lite 0.1.0 (preview)' README.md
    sha256sum hf.json "${files[@]}" > inputs.sha256
)
cp -rT "$work" "$dest/input"
(cd "$dest/input" && sha256sum --strict -c inputs.sha256)
