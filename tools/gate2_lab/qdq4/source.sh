#!/usr/bin/env bash
# Run from the repository root in a Vint arena slot. Only the public weight file is missing locally.
set -euo pipefail
umask 077
dest=.broxy/gate2-round4/qdq4
exec 9<"$dest"
flock -n 9
base=.broxy/gate2-round2/models/mmBERT-base
model=jhu-clsp/mmBERT-base
commit_sha=$(awk -F'"' -v key="$model" '$2==key && NF==5 {print $4}' tools/gate2_lab/round3.toml)
[[ $commit_sha =~ ^[0-9a-f]{40}$ ]]
jq -e --arg pin "$commit_sha" --arg model "$model" '.sha==$pin and .id==$model' "$base/hf.json" >/dev/null
[[ $(stat -f -c %T "${TMPDIR:?}") == tmpfs ]]
scratch=$(mktemp -d "$TMPDIR/qdq4-source.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
mkdir -p "$dest/input"
files=(config.json tokenizer_config.json special_tokens_map.json tokenizer.json pytorch_model.bin)
for name in "${files[@]}"; do
    file=$dest/input/$name
    meta=$(jq -ce --arg n "$name" '.siblings[]|select(.rfilename==$n)' "$base/hf.json")
    if [[ ! -e $file ]]; then
        if [[ -f $base/$name ]]; then
            cp "$base/$name" "$scratch/$name"
        else
            [[ $name == pytorch_model.bin ]]
            curl -q --proto '=https' --retry 2 --max-time 480 -fsSL \
                "https://huggingface.co/$model/resolve/$commit_sha/$name" -o "$scratch/$name"
        fi
        file=$scratch/$name
    fi
    [[ -f $file && ! -L $file && $(stat -c %s "$file") == "$(jq -er '.size' <<< "$meta")" ]]
    if digest=$(jq -er '.lfs.sha256' <<< "$meta"); then
        [[ $digest =~ ^[a-f0-9]{64}$ ]]
        echo "$digest  $file" | sha256sum -c -
    else
        [[ $(git hash-object --no-filters "$file") == "$(jq -er '.blobId' <<< "$meta")" ]]
    fi
    if [[ $file == "$scratch/$name" ]]; then cp "$file" "$dest/input/$name"; fi
    echo "verified $name"
done
cp "$base/hf.json" "$dest/input/hf.json"
(cd "$dest/input"; sha256sum hf.json "${files[@]}" > SHA256SUMS; sha256sum -c SHA256SUMS)
