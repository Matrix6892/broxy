#!/usr/bin/env bash
# Extract only the audited public test archive inside the private RAM slot.
set -euo pipefail
umask 077
dir=$(realpath "$1")
lab=$(realpath tools/gate2_lab)
export LC_ALL=C
rev=$(cat "$lab/nerel.rev")
[[ "$rev" =~ ^[a-f0-9]{40}$ ]]
if [[ ${2:-} == fetch ]]; then
    if [[ ! -e $dir/nerel.tgz ]]; then
        curl -fsSL --max-time 120 "https://codeload.github.com/nerel-ds/NEREL/tar.gz/$rev" -o "$dir/nerel.tgz"
    fi
    mapfile -t urls < "$lab/controls.urls"
    if [[ ! -e $dir/strings.os ]]; then curl -fsSL --max-time 30 "${urls[0]}" -o "$dir/strings.os"; fi
    if [[ ! -e $dir/select.sql ]]; then curl -fsSL --max-time 30 "${urls[1]}" -o "$dir/select.sql"; fi
    (cd "$dir" && sha256sum -c "$lab/nerel.sha256" "$lab/controls.sha256")
    exit 0
fi
(cd "$dir" && sha256sum -c "$lab/nerel.sha256" "$lab/controls.sha256" >/dev/null)
scratch=$(mktemp -d "${TMPDIR:?}/external.XXXXXX")
trap 'rm -r -- "$scratch"' EXIT
cp "$dir/strings.os" "$dir/select.sql" "$scratch/"
manifest=selection.json
split=test
if [[ ${4:-test} == r2 ]]; then
    manifest=selection-r2.json
    split=dev
    mkdir "$scratch/prior"
    tar -xzf "$dir/nerel.tgz" --no-same-owner -C "$scratch/prior" --strip-components=3 --wildcards '*/NEREL-v1.1/test/*.txt'
elif [[ ${4:-test} != test ]]; then exit 2; fi
tar -xzf "$dir/nerel.tgz" --no-same-owner -C "$scratch" --strip-components=3 --wildcards "*/NEREL-v1.1/$split/*.ann" "*/NEREL-v1.1/$split/*.txt"
"${GATE2_CLIENT_BIN:-$CARGO_TARGET_DIR/debug/broxy-gate2d}" sealed "$2" "$scratch" "$3/train.jsonl" "$3/val.jsonl" "$dir/$manifest"
