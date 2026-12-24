#!/usr/bin/env bash
# Write aggregate counts and a line-indexed ledger. No document or predicted substring enters the ledger.
set -euo pipefail
umask 077
src=${1:?measurement directory}
dest=${2:?new output directory}
(cd "$src"; sha256sum --strict --quiet -c measures.sha256)
mkdir "$dest"
for slice in e3 medical offers; do
    jq -e '.n==(.routes|length)' "$src/$slice.json" > /dev/null
    jq -c --arg slice "$slice" '
    def reason: ({
      "1":"first_model","2":"second_model","m":"first_margin","M":"second_margin",
      "u":"first_risk_without_span","U":"second_risk_without_span",
      "v":"first_span_without_risk","V":"second_span_without_risk",
      "T":"type_conflict","D":"models_disagree","X":"ambiguous_overlap",
      "L":"lock","G":"broken_sentence","f":"residual_floor","q":"quasi",
      "r":"residual_prediction","d":"budget","Z":"error","C":"abstain",
      "B":"clause","A":"exact","S":"safe","-":"no_call"
    }[.] // error("unknown trace"));
    .routes|to_entries[]|{source:$slice,row:(.key+1),cause:([.value[0]]|implode|reason),outcome:.value[1]}
    ' "$src/$slice.json" > "$dest/$slice.jsonl"
done
jq -s 'group_by([.source,.outcome,.cause])|map(.[0]|del(.row)) as $keys |
   [range(0;length) as $i | $keys[$i]+{n:(.[$i]|length)}]' "$dest"/*.jsonl > "$dest/summary.json"
(cd "$dest"; sha256sum *.json *.jsonl > SHA256SUMS)
