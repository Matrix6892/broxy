#!/usr/bin/env bash
# Called by export.sh while the exclusive lock is held.
set -euo pipefail
umask 077
root=.broxy/gate2-round4/gliner4
source=$(realpath "${1:?verified export folder}")
names=(model.onnx embedding.bin tokenizer.json fixtures.json fp32.bin parity.json)
[[ ! -e $root/output && ! -e $root/pending ]]
jq -e '.device == "cpu" and (.cases|length) >= 15' "$source/parity.json" >/dev/null
mkdir "$root/pending"
(cd "$source" && sha256sum "${names[@]}") >"$root/pending/SHA256SUMS"
for name in "${names[@]}"; do
    cp "$source/$name" "$root/pending/$name"
done
(cd "$root/pending" && sha256sum -c SHA256SUMS)
mv -T "$root/pending" "$root/output"
