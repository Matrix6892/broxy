#!/usr/bin/env bash
# Read sealed results only. Emit a machine-readable comparison with explicit denominators.
set -euo pipefail
root=.broxy/gate2-round4/evidence
for run in "$@"; do
    [[ $run =~ ^[a-z0-9_-]+$ ]]
    dir=$root/$run
    (cd "$dir";sha256sum --quiet --strict -c measures.sha256)
    grep -Fq 'Gate 2 local verifier: READY' "$dir/doctor.txt"
    jq -ne --arg run "$run" --slurpfile e2 "$dir/e2.json" --slurpfile e3 "$dir/e3.json" \
        --slurpfile e4 "$dir/e4.json" --slurpfile medical "$dir/medical.json" --slurpfile offers "$dir/offers.json" \
        --slurpfile norm "$dir/local.json" --slurpfile diag "$dir/diagonal.json" --slurpfile base "$dir/baseline.json" \
        --slurpfile held "$dir/holdout.json" --slurpfile challenge "$dir/challenge.json" '
        def score: . as $x | .counts as $c |
            if $c.sensitive!=($c.protected+$c.leaked+$c.blocked_sensitive)
               or ($c.broken_locks > ($c.leaked+$c.over))
               or ($x.gate2!=true and ($x.n!=($c.sensitive+$c.clean) or ($x.routes|length)!=$x.n
                   or any($x.routes[]; (.[0]|type)!="number" or .[0]==45)))
               or ($c.over>$c.clean) or ($c.blocked_clean>$c.over)
            then error("inconsistent counts")
            else $c + {p50_us:$x.p50_us,p95_us:$x.p95_us,kept:$x.kept,useful:$x.useful,
                 a:$x.protected_a,b:$x.protected_b,late:$x.late,upper95:$x.upper95} end;
        ($e2[0].results|map(select(.gate2))|if length==1 then .[0] else error("E2 run") end) as $proxy |
        {e2:$proxy,e3:$e3[0],e4:$e4[0],medical:$medical[0],offers:$offers[0],local:$norm[0],
            diagonal:$diag[0].total,baseline:$base[0],holdout:$held[0],challenge:$challenge[0]} |
        map_values(score) as $m |
        if ([$m.e2.sensitive,$m.e3.sensitive,$m.e4.sensitive,$m.e4.clean,$m.medical.clean,$m.offers.clean,
                 $m.local.clean,$m.diagonal.sensitive,$m.diagonal.clean,$m.e3.useful] != [91,340,172,76,37,51,519,400,400,43165])
            or ([$m.baseline.sensitive,$m.baseline.clean,$m.holdout.sensitive,$m.holdout.clean,$m.challenge.sensitive,
                 $m.challenge.clean,$m.medical.sensitive,$m.offers.sensitive,$m.local.sensitive,$m.e3.clean]!=[35,13,13,13,16,16,0,0,0,0])
            or $diag[0].needed != $diag[0].covered or $proxy.syntax["strings.os"].clean!=28 or $proxy.syntax["select.sql"].clean!=9
        then error("missing split") else
            ($m.medical.over+$m.offers.over) as $fp |
            ($m.e3.kept/$m.e3.useful) as $kept |
            ($proxy.syntax|map(.over)|add) as $code |
            ([$m[]|.clean]|add + 37) as $clean |
            ([$m[]|.over]|add + $code) as $over |
            {run:$run,slices:$m,syntax:$proxy.syntax,public88_errors:$fp,e3_retention:$kept,
             joint_pairs:$diag[0].joint,clean_rows:$clean,over_rows:$over,over_rate:($over/$clean),
             targets:{no_late_traces:([$m[]|.late|select(.!=null)]|all(.==0)),
                over3:(100*$over<=3*$clean),clean_norms:($m.medical.over==0),
                zero_leaks:([$m[]|.leaked]|add==0),
                locks:(([$m[]|.broken_locks]|add)==0 and ($proxy.syntax|map(.broken_locks)|add)==0),
                clean_code:($code==0),public88:($fp<10),retention60:($kept>.60),retention75:($kept>.75),
                p95:([$m[]|.p95_us]|all(type=="number" and .<=500000))}}
        end'
done | jq -es 'if length==0 then error("no runs") else . end'
