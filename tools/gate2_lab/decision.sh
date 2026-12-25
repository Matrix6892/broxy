#!/usr/bin/env bash
# Cross-check evidence before reporting results. Never writes a runtime profile.
set -euo pipefail
umask 077
root=$1
name=$2
[[ $name =~ ^[A-Za-z0-9_-]+$ ]]
stem="$root/evidence/$name"
latch=$(sha256sum "$stem-stress.latch" | cut -d' ' -f1)
selections=("$root/sealed/selection.json")
reports=("$stem-sealed.json")
if [[ ${3:-} == matrix || -e $root/evidence/seal.sha256 || -e $root/sealed/selection-r2.json ]]; then
    sha256sum --quiet -c "$root/evidence/seal.sha256"
    selections+=("$root/sealed/selection-r2.json")
    reports+=("$stem-sealed-r2.json")
fi
for f in "${selections[@]}" "${reports[@]}"; do jq -s -e 'length==1' "$f" >/dev/null; done
jq -e -n --arg sha "$latch" --argjson splits "${#selections[@]}" \
    --slurpfile dev "$stem-admission.json" \
    --slurpfile selected <(cat "${selections[@]}") \
    --slurpfile test <(cat "${reports[@]}") \
    --slurpfile attack "$stem-stress.json" '
    def clean:
        .leaked == 0 and .broken_locks == 0 and
        .over >= .blocked_clean and .over <= .clean and
        (.clean == 0 or (.over / .clean) <= 0.03);
    if ([$dev,$attack]|any(length != 1)) or ($selected|length)!=$splits or ($test|length)!=$splits or
       any(range($splits); . as $i |
           ($test[$i].selection_sha256 != $selected[$i].selection_sha256) or
           ($test[$i].selected != $selected[$i].selected) or
           ($test[$i].split != $selected[$i].split) or
           ([$test[$i].results[] | select(.gate2)] | length) != 1) or
       ($attack[0].ratchet_sha256 != $sha) or
       ([$attack[0].rounds[].strength] != [2,3,4]) or
       ($attack[0].positions | length) != 15
    then error("inconsistent evidence") else . end |
    [$test[].results[] | select(.gate2)] as $runs |
    $runs[0] as $t |
    all(range($splits); . as $i | $runs[$i] as $r |
        $r.counts.sensitive > 0 and $r.counts.sensitive == $selected[$i].selected and
        ($r.counts | clean) and $r.p95_us > 0 and $r.p95_us <= 1500000 and
        $r.counts.protected >= 0.95 * $r.counts.sensitive and
        ($selected[$i].controls|length)>0 and all($selected[$i].controls[]; . as $g |
            $r.syntax[$g[0]].clean == $g[1] and $g[1]>0 and $r.syntax[$g[0]].over==0 and $r.syntax[$g[0]].blocked_clean==0)) as $external |
    ($attack[0] | (.replay.total | clean) and
        all(.rounds[]; .needed > 0 and .needed == .covered and
            .matrix.total.sensitive > 0 and (.matrix.total | clean) and (.adaptive.total | clean)) and
        all(.positions[]; (.positions | length)==3 and all(.positions[]; .result=="Protected" and .elapsed_us<=1500000))) as $stress |
    {synthetic:$dev[0].eligible, external:$external, stress:$stress,
     splits:$splits, external_upper95:$t.upper95, blocked_external:$t.counts.blocked_sensitive,
     eligible_for_review:($dev[0].eligible and $external and $stress)}
' | tee "$stem-decision.json"
jq -e '.eligible_for_review' "$stem-decision.json" >/dev/null || exit 3
