#!/usr/bin/env bash
# Run after the read-only audit of the entire batch. No further network I/O.
set -euo pipefail
umask 077
lab=tools/gate2_lab
dir=.broxy/gate2-round4/flash
exec 9<"$dir/batch"
flock -n 9
[[ ! -e $dir/review.sha256 && ! -e $dir/batch-replies.sha256 ]]
(cd "$dir";sha256sum --strict --quiet -c batch.sha256)
[[ $(wc -l < "$lab/flash4/quarantine.tsv") -gt 0 ]]
awk -F '\t' 'NF!=2 || $1!~/^[0-9]+$/ || $1>767 || ($1<=prev && NR>1) {exit 1} {prev=$1}' "$lab/flash4/quarantine.tsv"
marks=("$dir/batch/"*.sent)
replies=("$dir/batch/"*.json)
((${#marks[@]} == 768 && ${#replies[@]} >= 384))
for n in {0000..0767}; do
    [[ -f $dir/batch/$n.sent && ! -L $dir/batch/$n.sent && $(stat -c %s "$dir/batch/$n.sent") == 64 ]]
done
for path in "${replies[@]}"; do
    [[ -f ${path%.json}.sent && ! -L $path && -s $path ]]
done
# Also compare both halves before slot substitution. A different replacement must
# not turn a repeated prompt template into a second independent example.
jq -ne --rawfile ban "$lab/flash4/quarantine.tsv" '
    ($ban|split("\n")|map(split("\t")[0])) as $ids |
    [inputs|select(.choices[0].finish_reason=="stop")
        | (input_filename|split("/")[-1]|split(".")[0]|tonumber|tostring) as $id
        | select(($ids|index($id))==null) | .choices[0].message.content | fromjson?] |
    (length>0 and (map(.private)|unique|length)==length and (map(.public)|unique|length)==length)
' "${replies[@]}" >/dev/null
jq -esc '
    if all(.[]; .model=="deepseek-flash" and (.choices|length)==1)
    then {requested:768,responses:length,unknown:(768-length),
          reasons:(group_by(.choices[0].finish_reason)|map({key:.[0].choices[0].finish_reason,value:length})|from_entries),
          cache_hit:map(.usage.prompt_cache_hit_tokens)|add,cache_miss:map(.usage.prompt_cache_miss_tokens)|add,
          completion:map(.usage.completion_tokens)|add,reasoning:map(.usage.completion_tokens_details.reasoning_tokens)|add}
    else error("unexpected envelope") end' "${replies[@]}" |tee "$dir/usage.json"
sha256sum "${marks[@]}" "${replies[@]}" > "$dir/batch-replies.sha256"
sha256sum "$dir/batch-replies.sha256" "$dir/usage.json" "$lab/flash4"/{compact.txt,quarantine.tsv,transport.sh} \
    crates/broxy-gate2d/examples/{flash4.rs,distill4.rs,distill4/catalogue.rs} > "$dir/review.sha256"
sha256sum --strict --quiet -c "$dir/review.sha256" "$dir/batch-replies.sha256"
