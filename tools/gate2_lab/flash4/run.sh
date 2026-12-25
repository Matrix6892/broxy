#!/usr/bin/env bash
# Reviewed presets only. Each request gets a durable send marker before I/O.
set -euo pipefail
umask 077
root=.broxy/gate2-round4/flash
aggregate() {
    jq -sc '{requests:length,model:(map(.model)|unique),stop:(group_by(.choices[0].finish_reason)|map([.[0].choices[0].finish_reason,length])),usage:([.[].usage|[.prompt_cache_hit_tokens,.prompt_cache_miss_tokens,.completion_tokens,.completion_tokens_details.reasoning_tokens]]|transpose|map(add))}' "$root/$stage"/*.json
}
run_batch() {
    stage=${1:?low high refined compact batch}
    case $stage in
        low|high|refined|compact) limit=24 ;;
        batch) limit=768 ;;
        *) exit 2 ;;
    esac
    [[ ! -f $root/review.sha256 ]]
    cd "$root"
    sha256sum -c --quiet --strict "$stage.sha256"
    mkdir -p "$stage"
    exec 9<"$stage"
    flock -n 9
    cd - > /dev/null
    begin=${2:-0}
    end=${3:-$limit}
    [[ $begin =~ ^[0-9]{1,3}$ && $end =~ ^[0-9]{1,3}$ ]]
    ((begin<end && end<=limit))
    seq "$begin" "$((end-1))" | xargs -P 8 -n1 "$root/$stage.bin" "$stage"
    aggregate
}
if [[ ${1:-} == report && ${2:-} =~ ^(low|high|refined|compact|batch)$ ]]; then
    stage=$2
    aggregate
else
    run_batch "$@"
fi
