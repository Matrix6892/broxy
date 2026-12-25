# Aggregate synthetic dev rows only. Never feed a failed row back to training.
def has_id($ids): .id as $k | ($ids | index($k)) != null;
def counts($s):
  {
    total: length,
    sensitive: map(select(.gold_spans | length > 0)) | length,
    leaked: map(select(has_id($s.leak_ids))) | length,
    clean_false_positive: map(select(has_id($s.clean_fp_ids))) | length,
    blocked: map(select(has_id($s.block_ids))) | length,
    passed: map(select(has_id($s.failed_ids) | not)) | length
  };
($report[0].score) as $s |
if length != $s.cases or (map(.id) | unique | length) != length or
   (($s.failed_ids - map(.id)) | length) > 0 then error("report/input mismatch")
else
  {
    domain: (group_by(.category // "other") | map({key:.[0].category // "other",value:counts($s)}) | from_entries),
    by_expected_class: (map(. as $r | ([.gold_spans[] | .kind // .risk_class] | unique | if length == 0 then ["clean"] else . end)[] as $k | $r + {kind:$k})
       | group_by(.kind) | map({key:.[0].kind, value:counts($s)}) | from_entries)
  }
end
