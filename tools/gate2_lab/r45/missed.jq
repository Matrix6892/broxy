# The stored ordinals refer to literal occurrences, including repeated values.
$labels[0] as $types |
if (.n!=($types|length) or .n!=(.missing|length) or
    (.counts.leaked!=([.missing[]|select(length>0)]|length))) then error("coverage mismatch")
else [. as $report|range(.n) as $i|$report.missing[$i] as $ordinals|select($ordinals|length>0)|
    [$ordinals[] as $j|($types[$i][$j] // error("missing class"))] | unique] as $missed |
    {leaked:($missed|length),documents:($missed|group_by(.)|map({classes:.[0],count:length})),
    by_type:($missed|flatten|group_by(.)|map({key:.[0],value:length})|from_entries)}
end
