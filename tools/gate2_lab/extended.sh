#!/usr/bin/env bash
# Supplement compare.sh with synthetic regression, policy and long probes.
set -euo pipefail
base=${1:?experiment}
shift
(($#>0))
e="$base/evidence"
for key in "$@"; do
    [[ $key =~ ^[a-z0-9_-]+$ ]]
    prefix="$e/$key-isolated"
    if [[ ! -e $prefix-prose.json && ! -e $prefix-repeated.json && -f $e/$key-repeated.json ]]; then
        prefix="$e/$key"
    fi
    prose=/dev/null
    repeated=/dev/null
    if [[ -e $prefix-prose.json || -e $prefix-repeated.json ]]; then
        prose="$prefix-prose.json"
        repeated="$prefix-repeated.json"
        [[ -s $prose && -s $repeated ]]
    fi
    dev=/dev/null
    gray=/dev/null
    policy=/dev/null
    if [[ -e $e/$key-admission.json || -e $base/$key/policy.json ]]; then
        dev="$e/$key-admission.json"
        gray="$e/$key-ru_gray_zone_corpus.json"
        policy="$base/$key/policy.json"
        [[ -s $dev && -s $gray && -s $policy ]]
    fi
    jq -ecn --arg name "$key" --slurpfile prose "$prose" --slurpfile repeated "$repeated" \
        --slurpfile dev "$dev" --slurpfile gray "$gray" --slurpfile policy "$policy" \
        --slurpfile stress "$e/$key-stress.json" '
        def stats:
            if length!=30 or (map([.goal,.risk,.position])|unique|length)!=30 or
                any(.[]; (.goal!=800 and .goal!=1024) or (.risk|IN(0,1,2,3,4)|not)
                    or (.position|IN("head","middle","tail")|not) or .tokens<.goal
                    or (.elapsed_us|type)!="number" or (.drain_us|type)!="number"
                    or (.result|IN("Protected","Blocked","Leak")|not))
            then error("invalid long probe") else
                {n:length,miss:map(select(.result=="Leak"))|length,
                 protect:map(select(.result=="Protected"))|length,
                 blocked:map(select(.result=="Blocked"))|length,
                 p95:map(.elapsed_us)|sort|.[28],timeout:map(select(.elapsed_us>=1500000))|length,
                 minlen:map(.tokens)|min,maxlen:map(.tokens)|max} end;
        if ($stress|length)!=1 or ($stress[0].rounds[-1].matrix.by_risk|keys)!=["0","1","2","3","4"]
            or ([$prose,$repeated]|map(length)|unique|IN([0],[1])|not)
            or ([$dev,$gray,$policy]|map(length)|unique|IN([0],[1])|not)
        then error("incomplete measurements") else
        {name:$name, prose:(if $prose==[] then null else $prose[0]|stats end),
         repeated:(if $repeated==[] then null else
             [$repeated[0][]|select(.target>=800)|. as $t|.positions[]+{goal:$t.target,risk:$t.risk}]|stats end),
         dev:$dev[0],
         gray:($gray[0].score|if . then [.sensitive,.leaks,.clean,.false_positives] else null end),
         risk:($stress[0].rounds[-1].matrix.by_risk|to_entries|sort_by(.key)|
               map([.value.leaked,.value.protected,.value.blocked_sensitive,.value.sensitive])),
         policy:($policy[0]|if . then [.steps,.peak_bytes,.max_float_delta,.threshold,
                  .val_token_acc_float,.val_token_acc_export,.windows] else null end)} end'
done | jq -es 'if (map(.name)|unique|length)!=length then error("duplicate key") else INDEX(.name) end'
