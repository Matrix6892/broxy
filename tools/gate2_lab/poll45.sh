#!/usr/bin/env bash
# Keep the long-lived network client outside build scopes. Recovery uses the durable UUID.
set -euo pipefail
umask 077
base=/mnt/vint-build-arena/agent
[[ $(stat -f -c %T "$base") == tmpfs && -O $base ]]
(( $(df -B1 --output=avail "$base" |tail -1) >= 536870912 ))
work=$(mktemp -d "$base/broxy-r45-colab.XXXXXXXX")
child=
cleanup() {
    trap - EXIT
    trap '' INT TERM HUP
    if [[ -n $child ]]; then
        kill -TERM "$child" 2>/dev/null || true
        wait "$child" || true
    fi
    [[ -O $work && ! -L $work && $work == "$base"/broxy-r45-colab.???????? ]]
    rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
export TMPDIR=$work
if [[ $1 == --check ]]; then
    if grep -Eq 'vint(build|check)\.slice' /proc/self/cgroup; then exit 1;fi
    echo "outside build and quick scopes, private tmpfs"
    exit
fi
job=$1
[[ $job =~ ^\.broxy/gate2-[a-zA-Z0-9_-]+/[a-z][a-z0-9_-]+$ ]]
bash "$job/colab.sh" "$@" </dev/null &
child=$!
code=0
wait "$child" || code=$?
child=
exit "$code"
