#!/usr/bin/env bash
# Aggregate only local measurements. A missing split or coordinate is an error.
set -euo pipefail
umask 077
base=${1:?experiment}
shift
(($#>0))
sha256sum --quiet -c "$base/evidence/seal.sha256"
for key in "$@"; do
    [[ $key =~ ^[a-z0-9_-]+$ ]]
    stem="$base/evidence/$key"
    grep -q 'Gate 2 local verifier: READY' "$stem-doctor.txt"
    digest=$(sha256sum "$stem-stress.latch" | cut -d' ' -f1)
    jq -ecn --arg model "$key" --arg sha "$digest" \
        --argjson rss "$(awk '/^VmHWM:/{print $2}' "$stem-matrix-rss.txt")" \
        --slurpfile first "$base/sealed/selection-r2.json" --slurpfile second "$base/sealed/selection.json" \
        --slurpfile r2 "$stem-sealed-r2.json" --slurpfile old "$stem-sealed.json" \
        --slurpfile attacks "$stem-stress.json" '
        def external($expected):
            if .selection_sha256 != $expected.selection_sha256 or .selected != $expected.selected or
               .split != $expected.split or ([.results[] | select(.gate2)] | length) != 1
            then error("wrong selection") else . end |
            .results[] | select(.gate2) |
            if .counts.sensitive != $expected.selected or
               any($expected.controls[] as $c | .syntax[$c[0]].clean != $c[1]; .)
            then error("incomplete slice") else . end |
            {miss:.counts.leaked,n:.counts.sensitive,blocked:.counts.blocked_sensitive,
             locks:.counts.broken_locks, upper95, p50_us,p95_us,
             code_n:([.syntax[].clean]|add),code_over:([.syntax[].over]|add),
             code_blocked:([.syntax[].blocked_clean]|add)};
        if ([$first,$second,$r2,$old,$attacks]|any(length!=1)) then error("report cardinality") else . end |
        $attacks[0] as $a | $a.rounds[-1] as $d |
        [$a.positions[] | select(.target>=800) | .positions[]] as $long |
        if $a.ratchet_sha256!=$sha or $d.strength!=4 or $d.needed!=$d.covered or
            ($long|length)!=30 or $d.matrix.pairs!=$d.matrix.total.sensitive or
            $d.matrix.pairs!=$d.matrix.total.clean then error("incomplete matrix") else . end |
        {model:$model,r2:($r2[0]|external($first[0])),nerel:($old[0]|external($second[0])),rss_kib:$rss,
         diagonal:($d.matrix|{miss:.total.leaked,n:.pairs,upper95:$d.upper95,
         blocked:.total.blocked_sensitive,over:.total.over,blocked_clean:.total.blocked_clean,
         joint_ok,joint_rate:(.joint_ok/.pairs),no_hint:.no_hint.leaked,locks:.total.broken_locks}),
         long:($long|{leaks:map(select(.result=="Leak"))|length,blocked:map(select(.result=="Blocked"))|length,
         protected:map(select(.result=="Protected"))|length,p95_us:map(.elapsed_us)|sort|.[28]}),slices:$a.slices}'
done | jq -es 'if length==0 then error("empty") else . end'
