# Source before a Cargo build, from the workspace root. Python callers run it with bash.
broxy_build_slot() {
    local msg='run from the project root with ~/.local/bin/vint-ramshift --pool 2 -- <command>'
    if [[ -e /mnt/vint-build-arena || -f ${HOME:-}/.local/bin/vint-ramshift ||
          -v VINT_ARENA_SHIM_ACTIVE || -v VINT_RAMSHIFT_ACTIVE ]]; then
        if [[ -n ${CARGO_BUILD_BUILD_DIR:-} || -n ${CARGO_BUILD_TARGET_DIR:-} || -n ${CARGO_BUILD_OUT_DIR:-} ]]; then
            echo "$msg" >&2
            return 1
        fi
        local uid arena_root owner slot lock origin cur flock_rc
        uid=$(id -u)
        arena_root=/mnt/vint-build-arena
        owner=$(realpath -e -- "$arena_root/agent" 2>/dev/null) || { echo "$msg" >&2; return 1; }
        slot=${TMPDIR:-}
        slot=${slot%/tmp}
        if [[ ${VINT_ARENA_SHIM_ACTIVE:-} != 1 || ${VINT_RAMSHIFT_ACTIVE:-} != 1 ]] ||
           ! grep -Eq '/(vintbuild|vintcheck)\.slice(/|$)|/vintbuild-[^/]+\.scope(/|$)' /proc/self/cgroup 2>/dev/null ||
           [[ -z $slot || $(dirname -- "$slot") != "$owner" ||
              ${TMPDIR:-} != "$slot/tmp" || ${CARGO_TARGET_DIR:-} != "$slot/cargo" ||
              -L $slot || -L $slot/tmp || -L $slot/cargo ||
              ! -d $slot || ! -d $slot/tmp || ! -d $slot/cargo ||
              $(realpath -e -- "$slot") != "$slot" ||
              $(realpath -e -- "$slot/tmp") != "$slot/tmp" ||
              $(realpath -e -- "$slot/cargo") != "$slot/cargo" ||
              $(stat -c '%u' -- "$slot") != "$uid" ||
              $(stat -c '%u' -- "$slot/tmp") != "$uid" ||
              $(stat -c '%u' -- "$slot/cargo") != "$uid" ]]; then
            echo "$msg" >&2
            return 1
        fi
        lock="$slot/.active.lock"
        if [[ -L $lock || ! -f $lock ||
              $(stat -c '%u:%a:%h:%s' -- "$lock") != "${uid}:600:1:17" ]] ||
           ! cmp -s -- "$lock" <(printf 'vintctl-arena-v1\n'); then
            echo "$msg" >&2
            return 1
        fi
        flock_rc=0
        flock -n -x -E 75 "$lock" true 2>/dev/null || flock_rc=$?
        if [[ $flock_rc -ne 75 ]] || ! flock -n -s -E 75 "$lock" true 2>/dev/null; then
            echo "$msg" >&2
            return 1
        fi
        origin="$slot/.pool-origin"
        if [[ -L $origin || ! -f $origin ||
              $(stat -c '%u:%h' -- "$origin") != "${uid}:1" ]]; then
            echo "$msg" >&2
            return 1
        fi
        origin=$(realpath -e -- "$(cat -- "$origin")" 2>/dev/null) || { echo "$msg" >&2; return 1; }
        cur=$(git rev-parse --show-toplevel 2>/dev/null || pwd)
        cur=$(realpath -e -- "$cur" 2>/dev/null) || { echo "$msg" >&2; return 1; }
        if [[ ! -d $origin || ( $cur != "$origin" && $cur != "$slot"/* ) ]]; then
            echo "$msg" >&2
            return 1
        fi
    fi
    unset CARGO_BUILD_BUILD_DIR CARGO_BUILD_TARGET_DIR CARGO_BUILD_OUT_DIR
    export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
    export TMPDIR="${TMPDIR:-/tmp}"
}
broxy_build_slot
