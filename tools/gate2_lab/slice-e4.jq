# jq -n --slurpfile cases e4.jsonl --slurpfile run e4-results.json -f slice-e4.jq
# Only aggregate outcomes, no IDs or source texts.
if ($cases|length) != 248 or ($run[0].routes|length) != ($cases|length)
then error("incomplete E4")
else [range($cases|length) as $i | $cases[$i] as $row |
      {group: ($row.id|if startswith("e4-hive-entity-") then sub("^e4-hive-entity-pii-";"") | sub("-[0-9]+$";"")
             elif startswith("e4-hive-domain-") then "HiveDomain"
             elif startswith("e4-red-") then "Redmadrobot"
             else error("unexpected group") end),
       label: (if ($row.gold_spans|length)>0 then "sensitive" else "control" end),
       result: $run[0].routes[$i][1]}] |
    group_by([.group,.label]) | map({group:.[0].group,label:.[0].label,n:length,
        outcomes:(group_by(.result)|map({key:.[0].result,value:length})|from_entries)})
end
