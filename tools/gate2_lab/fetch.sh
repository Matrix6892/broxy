#!/usr/bin/env bash
# Verified local CPU inputs. Supply a fresh private directory.
set -euo pipefail
umask 077
cd "$1"
exec 9<.
flock -n 9
release() {
    local repo=$1 tag=$2 name=$3 sha
    sha=$(curl -fsSL --max-time 30 "https://api.github.com/repos/$repo/releases/tags/$tag" |
        jq -er --arg n "$name" '.assets[]|select(.name==$n)|.digest|ltrimstr("sha256:")')
    [[ $sha =~ ^[0-9a-f]{64}$ ]]
    if [[ ! -f $name ]]; then
        curl -fsSL --max-time 180 "https://github.com/$repo/releases/download/$tag/$name" -o "$name.part"
        mv "$name.part" "$name"
    fi
    echo "$sha  $name" | sha256sum -c -
    tar -xzf "$name" --no-same-owner
}
case "$2" in
    openmp)
        if [[ ! -f libgomp.deb ]]; then
            curl -fsSL --max-time 90 https://deb.debian.org/debian/pool/main/g/gcc-14/libgomp1_14.2.0-19_amd64.deb -o libgomp.deb
        fi
        sha256sum -c "$3"
        ar p libgomp.deb data.tar.xz | tar -xJf - --wildcards './usr/lib/x86_64-linux-gnu/libgomp*' ;;
    ort) release microsoft/onnxruntime v1.32.0 onnxruntime-linux-x64-1.32.0.tgz ;;
    llama) release ggml-org/llama.cpp b13581 llama-b13581-bin-ubuntu-x64.tar.gz ;;
    0.8B|2B)
        repo="unsloth/Qwen3.5-$2-GGUF"
        name="Qwen3.5-$2-Q4_K_M.gguf"
        if [[ ! -f $name.json ]]; then
            curl -fsSL --max-time 30 "https://huggingface.co/api/models/$repo?blobs=true" -o "$name.json"
        fi
        rev=$(jq -er .sha "$name.json")
        sha=$(jq -er --arg n "$name" '.siblings[]|select(.rfilename==$n)|.lfs.sha256' "$name.json")
        [[ $rev =~ ^[0-9a-f]{40}$ && $sha =~ ^[0-9a-f]{64}$ ]]
        if [[ ! -f $name ]]; then
            curl -fsSL --limit-rate 1M --max-time 2700 -C - "https://huggingface.co/$repo/resolve/$rev/$name" -o "$name.part"
            echo "$sha  $name.part" | sha256sum -c -
            mv "$name.part" "$name"
        fi
        echo "$sha  $name" | sha256sum -c - ;;
    *) exit 2 ;;
esac
