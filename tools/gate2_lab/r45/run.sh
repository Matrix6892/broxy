#!/usr/bin/env bash
# From the repository root. The hash authorizing GPU use is never auto-derived.
set -euo pipefail
umask 077
lab=tools/gate2_lab
p=$lab/r45
root=.broxy/gate2-round45
e=$root/evidence
action=${1:?freeze, prepare, smoke, train, recover, export, evaluate}
data=${2:?data label}
id=${3:?job label}
[[ $id =~ ^[a-z][a-z0-9_-]+$ && $data =~ ^[a-z][a-z0-9_-]+$ ]]
job=$root/$id
case "$action" in
    train|recover)
        [[ $# == 4 && $4 =~ ^[a-f0-9]{64}$ ]]
        if [[ $action == train ]];then
            sha256sum --strict --quiet -c "$root/phase1.sha256" "$root/$data/split.sha256" "$job/smoke.sha256"
            cmp "$root/$data/train.jsonl" "$job/train.jsonl"
            cmp "$root/$data/val.jsonl" "$job/val.jsonl"
        fi
        exec bash "$lab/matrix.sh" "$action" "$root" "$data" "$id" "$4" ;;
    freeze|prepare|evaluate) reserve=3221225472 ;;
    smoke|export) reserve=6750000000 ;;
    *) exit 2 ;;
esac
if [[ -z ${VINT_ARENA_SHIM_ACTIVE:-} && -z ${VINT_RAMSHIFT_ACTIVE:-} ]]; then
    exec "$HOME/.local/bin/vintctl-rs" arena run --name broxy-r45-local --reserve-bytes "$reserve" -- \
        env VINT_ARENA_SHIM_ACTIVE=1 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_NET_OFFLINE=true \
        RUSTC_WRAPPER= CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 OMP_NUM_THREADS=4 bash "$0" "$@"
fi
for dir in "${CARGO_TARGET_DIR:?}" "${TMPDIR:?}"; do [[ $(stat -f -c %T "$dir") == tmpfs ]];done
exec 4<"$0";flock -n 4
if [[ $action == freeze ]];then
    bash "$p/independent.sh" freeze
    bash "$p/flash.sh" prepare
    exit
fi
if [[ $action == prepare ]];then
    bash "$p/assemble.sh" "$data"
    exec bash "$p/bundle.sh" "$data" "$id" T4
fi
sha256sum --strict --quiet -c "$root/$data/data.sha256" "$root/$data/split.sha256"
cmp "$root/$data/train.jsonl" "$job/train.jsonl"
cmp "$root/$data/val.jsonl" "$job/val.jsonl"
case $action in
    smoke)
        [[ ! -e "$job/smoke.sha256" ]]
        bash "$p/export.sh" "$job" smoke |tee "$job/smoke.log"
        sha256sum "$job/smoke.log" "$job/review.sha256" > "$job/smoke.sha256" ;;
    export) exec bash "$p/promote.sh" "$job" export ;;
    evaluate)
        bash "$p/promote.sh" "$job" verify
        sha256sum --strict --quiet -c "$root/phase1.sha256" "$e/seal.sha256"
        exec bash "$p/evaluate.sh" "$id" "${4:?fresh prefix}" ;;
esac
