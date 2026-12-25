#!/usr/bin/env bash
# From the repository root. The pinned tree is data only.
set -euo pipefail
umask 077
manifest=$(realpath tools/gate2_lab/gliner4/input.json)
cd .broxy/gate2-round4/gliner4
exec 9<.
flock -n 9
mkdir -p input/encoder_config
cd input
revision=$(jq -er 'select(.id=="metrika-labs/ru-pii-ner-gliner2.5" and .license=="apache-2.0") | .sha' "$manifest")
[[ $revision =~ ^[a-f0-9]{40}$ ]]
url="https://huggingface.co/metrika-labs/ru-pii-ner-gliner2.5/resolve/$revision"
files=(LICENSE NOTICE README.md config.json encoder_config/config.json tokenizer_config.json tokenizer.json model.safetensors)
for name in "${files[@]}"; do
    meta=$(jq -ce --arg name "$name" '.siblings[] | select(.rfilename==$name)' "$manifest")
    if [[ ! -e $name ]]; then
        curl -q --proto '=https' --retry 2 -fsSL --max-time 480 -o "$name.partial" "$url/$name"
        file=$name.partial
    else
        file=$name
    fi
    [[ -f $file && ! -L $file && $(stat -c %s "$file") == "$(jq -er '.size' <<< "$meta")" ]]
    if digest=$(jq -er '.lfs.sha256' <<< "$meta"); then
        echo "$digest  $file" | sha256sum -c -
    else
        [[ $(git hash-object --no-filters "$file") == "$(jq -er '.blobId' <<< "$meta")" ]]
    fi
    if [[ $name == LICENSE ]]; then
        grep -Fq 'Apache License' "$file"
        grep -Fq 'Version 2.0, January 2004' "$file"
    fi
    if [[ $file != "$name" ]]; then mv -T "$file" "$name"; fi
    echo "verified $name"
done
sha256sum "${files[@]}" > SHA256SUMS
sha256sum -c SHA256SUMS
