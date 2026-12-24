#!/usr/bin/env bash
# Produce only aggregate counts. No deployment or modification of the source runs.
set -euo pipefail
root=${1:?evidence directory}
split=${2:?diagonal or e3}
shift 2
[[ $split == diagonal || $split == e3 ]]
(( $# >= 4 ))
files=()
for name in "$@"; do
    [[ $name =~ ^[a-z0-9_-]+$ ]]
    dir="$root/$name"
    (
        cd "$dir"
        sha256sum --strict --quiet -c measures.sha256
        grep -Fqx "$(sha256sum policy.json)" measures.sha256
        grep -Fqx "$(sha256sum "$split.json")" measures.sha256
        grep -Fqx "$(sha256sum doctor.txt)" measures.sha256
        grep -Fq "Gate 2 local verifier: READY" doctor.txt
    )
    files+=("$dir/policy.json" "$dir/$split.json")
done
jq -se --arg split "$split" '
    def signature: [.runtime, (.markers // "words"), [.models[] | [.folder,.weights,.tokenizer]]];
    def pct($n;$d): if $d>0 then (10000*$n/$d |round)/100 else null end;
    [range(0;length;2) as $i |
        {policy:.[$i],r:(.[$i+1].total//.[$i+1])}] as $all |
    ($all[0].r) as $base |
    if [$all[0:4][].policy.mode] != ["exact","hybrid","adaptive","strict"] or
       any($all[0:4][]; .policy.reserve or .policy.signals) or
       any($all[]; (.policy|signature) != ($all[0].policy|signature)
        or .r.counts.sensitive != (if $split=="diagonal" then 400 else 340 end)
        or .r.counts.clean != (if $split=="diagonal" then 400 else 0 end)
        or .r.useful != $base.useful or .r.useful<=0 or .r.kept > .r.useful or .r.kept<0
        or .r.n != (.r.counts.sensitive + .r.counts.clean)
        or .r.blocked != (.r.counts.blocked_sensitive + .r.counts.blocked_clean)
        or .r.counts.sensitive != (.r.counts.leaked + .r.counts.protected + .r.counts.blocked_sensitive)
        or .r.protected_a + .r.protected_b > .r.counts.protected)
    then error("incomparable measurements") else
    $all |map(.policy as $p | .r | .counts as $c | {
        mode:$p.mode, reserve:$p.reserve, signals:$p.signals,
        sensitive:$c.sensitive, leaks:$c.leaked, leak_pct:pct($c.leaked;$c.sensitive),
        protected_a_pct:pct(.protected_a;$c.sensitive), protected_b_pct:pct(.protected_b;$c.sensitive),
        promoted_rows:.expanded, promoted_pct:pct(.expanded;.n),
        full_block_pct:pct($c.blocked_sensitive;$c.sensitive), all_block_pct:pct(.blocked;.n),
        over_clean_pct:pct($c.over;$c.clean), kept_pct:pct(.kept;.useful),
        p95_ms:(.p95_us/1000), delta_p95_ms:((.p95_us-$base.p95_us)/1000),
        lock_violations:$c.broken_locks, late:.late, upper95:.upper95
    }) end' "${files[@]}"
