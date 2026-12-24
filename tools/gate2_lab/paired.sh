#!/usr/bin/env bash
# Pair on synthetic row identifiers only. Do not persist text or identifiers.
set -euo pipefail
base=${1:?experiment}
data=${2:?data label}
left=${3:?first model}
right=${4:?second model}
for name in "$data" "$left" "$right"; do [[ $name =~ ^[a-z][a-z0-9_-]+$ ]]; done
[[ $left != "$right" ]]
sha256sum --quiet -c "$base/$data/data.sha256"
sha256sum --quiet -c "$base/evidence/runtime.sha256"
for corpus in "$base/input/ru_gray_zone_corpus.jsonl" "$base/$data/holdout.jsonl" "$base/input/challenge.jsonl"; do
    split=$(basename "$corpus" .jsonl)
    jq -ecn --arg split "$split" --arg left "$left" --arg right "$right" \
        --slurpfile input "$corpus" --slurpfile first "$base/evidence/$left-$split.json" \
        --slurpfile second "$base/evidence/$right-$split.json" '
        def ids($kind): [$input[] | select((.gold_spans|length>0)==$kind) | .id];
        def valid($ids;$n;$domain):
            ($ids|type=="array") and ($ids|length)==$n and ($ids|unique|length)==$n
            and ($ids - $domain|length)==0;
        def complete:
            length==1 and .[0].errors==0 and .[0].invalid_predictions==0 and
            (.[0].score | .cases==($input|length) and .sensitive==(ids(true)|length)
              and .clean==(ids(false)|length) and valid(.leak_ids;.leaks;ids(true))
              and valid(.clean_fp_ids;.false_positives;ids(false)));
        def overlap($x;$y):
            {left_only:($x-$y|length),right_only:($y-$x|length),
             both:($x-($x-$y)|length),either:($x+$y|unique|length)};
        if ($input|length)==0 or ($input|map(.id)|unique|length)!=($input|length)
            or any($input[]; (.id|type)!="string" or (.gold_spans|type)!="array")
            or ([$first,$second]|all(.[]; complete)|not) then error("unpaired cases") else
            $first[0].score as $a | $second[0].score as $b |
            {split:$split,left:$left,right:$right,sensitive:$a.sensitive,clean:$a.clean,
             missed:overlap($a.leak_ids;$b.leak_ids),
             clean_intervention:overlap($a.clean_fp_ids;$b.clean_fp_ids)}
        end'
done | jq -es 'if length==3 then . else error("missing split") end'
