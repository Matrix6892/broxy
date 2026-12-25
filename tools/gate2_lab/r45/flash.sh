#!/usr/bin/env bash
# Sealed catalogue with a separate durable send marker per job.
set -euo pipefail
umask 077
lab=tools/gate2_lab
d=.broxy/gate2-round45
dir=$d/flash
if [[ ${1:-} == prepare ]];then
    [[ $(stat -f -c %T "${CARGO_TARGET_DIR:?}") == tmpfs && ! -e $dir ]]
    (cd "$d/e5";sha256sum --strict --quiet -c SHA256SUMS)
    cargo build -q --offline --locked -p broxy-gate2d --example flash45
    mkdir "$dir"
    cp "$CARGO_TARGET_DIR/debug/examples/flash45" "$dir/sender"
    "$dir/sender" catalog > "$dir/catalog"
    sha256sum "$dir/sender" "$dir/catalog" "$lab/r45/prompt.txt" "$lab/flash4/transport.sh" crates/broxy-gate2d/examples/flash45.rs "$d/e5/SHA256SUMS" > "$dir/request.sha256"
    exit
fi
exec 6<"$dir";flock -n 6
sha256sum --strict --quiet -c "$dir/request.sha256"
[[ ! -e $dir/replies.sha256 ]]
case ${1:-} in
    submit)
        # Resume a partially attempted batch, never retry an ambiguous external side effect.
        awk '{print $1}' "$dir/catalog" |while read -r k;do
            if [[ ! -e $dir/$k.sent ]];then printf '%d\n' "$((10#$k))";fi
        done |xargs -r -P 8 -n1 "$dir/sender" submit || echo "partial transport, inspect counts before sealing"
        printf 'marked=%d answers=%d\n' "$(find "$dir" -name '*.sent'|wc -l)" "$(find "$dir" -name '*.json'|wc -l)"
        ;;
    seal)
        [[ $(find "$dir" -name '*.sent'|wc -l) == 320 && $(find "$dir" -name '*.json'|wc -l) -ge 280 ]]
        jq -sc '{received:length,models:(map(.model)|unique),stop:(map(select(.choices[0].finish_reason=="stop"))|length),usage:([.[].usage|[.prompt_cache_hit_tokens,.prompt_cache_miss_tokens,.completion_tokens]]|transpose|map(add))}' "$dir"/[0-9]*.json |tee "$dir/usage.json"
        "$dir/sender" decode |tee "$dir/decode.json"
        sha256sum "$dir/request.sha256" "$dir/"*.{json,sent,jsonl} > "$dir/replies.sha256"
        ;;
    *) exit 2;;
esac
