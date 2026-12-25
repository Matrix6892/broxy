#!/usr/bin/env bash
# Read-only aggregate comparison of the frozen experiments in the R4.5 report.
set -euo pipefail
umask 077
d=.broxy/gate2-round45
lab=tools/gate2_lab
e=$d/evidence
[[ $(stat -f -c %T "${TMPDIR:?}") == tmpfs ]]
out=$(mktemp -d "$TMPDIR/paired45.XXXXXXXX")
trap 'rm -rf -- "$out"' EXIT
(cd "$d/e5";sha256sum --strict --quiet -c SHA256SUMS)
for name in safety-dual3-dynamic safety-r3fixed control-safety-dual3-dynamic control-safety-r3fixed final-dynamic final-cross;do
    (cd "$e/$name";sha256sum --strict --quiet -c measures.sha256)
done
for name in safety-dual3-dynamic safety-r3fixed;do
    cmp "$e/$name/policy.json" "$e/control-$name/policy.json"
done
jq -n -c --slurpfile rows "$d/e5/holdout.jsonl" '$rows|map(. as $r|[.gold_spans[]|.kind as $k| .substring as $lit | range(($r.text|split($lit)|length)-1)|$k])' > "$out/e5-labels.json"
for name in control-safety-dual3-dynamic control-safety-r3fixed final-dynamic final-cross;do
    jq --slurpfile labels "$out/e5-labels.json" -f "$lab/r45/missed.jq" "$e/$name/e5.json" >"$out/$name-e5-misses.json"
    jq -c --arg name "$name" --slurpfile missed "$out/$name-e5-misses.json" '[$name,.counts,.p95_us,$missed[0].by_type]' "$e/$name/e5.json"
done
for split in e3 e4 e5 diagonal;do
  src=safety-dual3-dynamic; if [[ $split == e5 ]];then src=control-safety-dual3-dynamic;fi
  for name in final-dynamic final-cross;do
  jq -cs --arg split "$split" --arg name "$name" 'map(.total//.) | .[0] as $a|.[1] as $b|
    if $a.n!=$b.n or ($a.missing|length)!=$a.n or ($b.missing|length)!=$b.n then error("different lengths") else
    [range($a.n) as $i|[($a.missing[$i]|length>0),($b.missing[$i]|length>0)]] as $doc |
    {split:$split,run:$name,prior_only:([$doc[]|select(.==[true,false])]|length),both:([$doc[]|select(.==[true,true])]|length),new_only:([$doc[]|select(.==[false,true])]|length)} end' "$e"/{$src,$name}/"$split.json"
  done
done |jq -sc '.' |tee "$out/paired.json"
for f in "$out"/*.json;do cmp "$f" "$e/$(basename "$f")";done
