#!/usr/bin/env bash
# Private stand. No user bus, host config, network endpoint or live daemon.
set -euo pipefail
umask 077
kit=$(cd -- "$(dirname -- "$0")" && pwd -P)
source_dir=${1:-"$(cd "$kit/../.." && pwd)/.broxy/gate2-candidate"}
prebuilt=/mnt/vint-build-arena/agent/broxy-main-r5/release/broxy-gate2d
[[ -x $prebuilt ]] || prebuilt=$HOME/.local/bin/broxy-gate2d
binary=${2:-"$prebuilt"}
runtime=${3:-$(jq -er .runtime "$source_dir/policy.json")}
stand=$(mktemp -d /tmp/broxy-drill.XXXXXXXX)
manager_pid=
cleanup() {
    if [[ -n $manager_pid ]]; then
        kill "$manager_pid" 2>/dev/null || :
        wait "$manager_pid" 2>/dev/null || :
    fi
    [[ $stand == /tmp/broxy-drill.???????? ]] && rm -rf -- "$stand"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
export HOME=$stand/home XDG_RUNTIME_DIR=$stand/run XDG_CONFIG_HOME=$stand/config
export XDG_DATA_HOME=$stand/data XDG_CACHE_HOME=$stand/cache XDG_STATE_HOME=$stand/state
export DBUS_SESSION_BUS_ADDRESS=unix:path=$stand/no-bus TMPDIR=$stand/tmp
export PATH="$stand/bin:$PATH" DRILL=$stand
unset BROXY_POLICY_PATH UV_PROJECT_ENVIRONMENT UV_CACHE_DIR
mkdir -p "$HOME" "$XDG_RUNTIME_DIR" "$XDG_CONFIG_HOME" "$stand/bin" "$TMPDIR"
ln -s "$kit/mock-systemctl.sh" "$stand/bin/systemctl"
[[ $(command -v systemctl) == "$stand/bin/systemctl" ]]
mkfifo "$stand/request" "$stand/reply"
base=$HOME/.local/share/broxy
sock=$XDG_RUNTIME_DIR/broxy-gate2d/gate2.sock
cfg=$XDG_CONFIG_HOME/broxy/broxy.toml
unit=$XDG_CONFIG_HOME/systemd/user/broxy-gate2d.service
drop=$XDG_CONFIG_HOME/systemd/user/broxy-proxy.service.d/20-gate2d.conf
run=$kit/rollout.sh

stop_gate() {
    if [[ -n $child ]]; then
        kill "$child" 2>/dev/null || :
        wait "$child" 2>/dev/null || :
        child=
    fi
    rm -f "$sock"
}

# One parent owns and reaps all stand daemons, including during injected failures.
manager() {
    local child= proxy=inactive loaded_gate=0 reply verb name key
    trap stop_gate EXIT
    trap 'exit 0' TERM INT HUP
    exec 3<>"$stand/request"
    while read -r verb name key <&3; do
        reply=
        printf '%s %s %s\n' "$verb" "$name" "$key" >>"$stand/calls"
        case "$verb $name $key" in
            "show broxy-gate2d.service FragmentPath") if [[ -f $unit ]]; then reply=$unit; fi ;;
            "show broxy-gate2d.service DropInPaths") ;;
            "show broxy-gate2d.service LoadState")
                if (( loaded_gate )); then reply=loaded; else reply=not-found; fi ;;
            "show broxy-gate2d.service ActiveState")
                reply=inactive
                if [[ -n $child ]] && kill -0 "$child" 2>/dev/null; then reply=active; fi ;;
            "show broxy-gate2d.service MainPID") reply=$child ;;
            "show broxy-proxy.service LoadState") reply=loaded ;;
            "show broxy-proxy.service ActiveState") reply=$proxy ;;
            "show broxy-proxy.service FragmentPath") reply=$stand/proxy.service ;;
            "daemon-reload  ")
                if [[ -f $stand/fail-reload-once ]]; then
                    rm "$stand/fail-reload-once"
                    reply=FAIL
                elif [[ -f $unit ]]; then
                    loaded_gate=1
                else
                    loaded_gate=0
                fi ;;
            "stop broxy-gate2d.service ")
                if (( ! loaded_gate )); then reply=FAIL5; else stop_gate; fi ;;
            "stop broxy-proxy.service ") proxy=inactive ;;
            "start broxy-proxy.service "|"restart broxy-proxy.service ")
                if [[ -f $stand/fail-once ]]; then rm "$stand/fail-once"; reply=FAIL
                else proxy=active; fi ;;
            "start broxy-gate2d.service "|"restart broxy-gate2d.service ")
                if (( ! loaded_gate )); then
                    reply=FAIL5
                else
                    stop_gate
                    mkdir -p "${sock%/*}"
                    "$base/current/broxy-gate2d" serve-policy "$base/current/policy.json" "$sock" \
                        </dev/null >>"$stand/gate.log" 2>&1 3>&- &
                    child=$!
                fi ;;
            *) reply=FAIL ;;
        esac
        printf '%s\n' "$reply" >"$stand/reply"
    done
}
manager &
manager_pid=$!
sha() { sha256sum "$1" | cut -d' ' -f1; }
inputs=("$source_dir" "$binary" "$runtime" "$(sha "$source_dir/SHA256SUMS")" "$(sha "$binary")" "$(sha "$runtime")")
stage() { "$run" stage "$1" "${inputs[@]}"; }
expect_failure() {
    if "$@"; then echo 'unexpected success' >&2; exit 1; fi
}
assert_unchanged() {
    [[ $(stat -c '%d:%i' "$sock") == "$inode" ]]
    [[ $(sha "$stand/calls") == "$calls" ]]
    kill -0 "$live"
}

echo 'Isolated HOME/XDG, mocked systemctl, real gate2d and ONNX'
printf 'source=%s binary=%s runtime=%s\n' "${inputs[@]:3}"
expect_failure "$run" stage bad-pin "$source_dir" "$binary" "$runtime" \
    "$(printf '%064d' 0)" "${inputs[4]}" "${inputs[5]}"
[[ ! -e $base/releases/bad-pin ]]
echo 'PASS untrusted source manifest rejected'
stage v1
"$run" verify v1
for role in student teacher; do
    (cd "$base/releases/v1/models/$role"; [[ $(wc -l <outputs.sha256) == 4 ]]
     sha256sum --strict -c outputs.sha256)
done
echo 'PASS stage, check-policy, isolated v1 probe, 8 dynamic files'
touch "$stand/fail-reload-once"
expect_failure "$run" apply v1
[[ ! -e $cfg && ! -e $unit && ! -e $drop && ! -L $base/current && ! -e $sock && ! -e $base/rollout.json && ! -f $stand/fail-reload-once ]]
echo 'PASS first-time apply rollback when gate unit LoadState=not-found (no rc=5 deadlock)'
"$run" apply v1
[[ -S $sock && $(stat -c %a "$cfg") == 600 ]]
grep -Fxq 'upstream = "http://127.0.0.1:8000"' "$cfg"
grep -Fxq 'egress = "ru_sovereign"' "$cfg"
grep -Fxq "gate2_socket = \"$sock\"" "$cfg"
cmp "$kit/broxy-gate2d.service" "$unit"
cmp "$kit/broxy-proxy.service.d/20-gate2d.conf" "$drop"
"$run" status
"$run" rollback
[[ ! -e $cfg && ! -e $unit && ! -e $drop && ! -L $base/current && ! -e $sock ]]
echo 'PASS absent config, unit, drop-in and link restored to absence'
systemctl --user start broxy-proxy.service
"$run" apply v1
touch "$stand/fail-once"
expect_failure "$run" rollback
grep -Fq '"phase": "restoring"' "$base/rollout.json"
[[ $(systemctl --user show broxy-gate2d.service -p LoadState --value) == not-found ]]
"$run" rollback
[[ ! -e $cfg && ! -e $unit && ! -e $drop && ! -L $base/current && ! -e $sock && ! -e $base/rollout.json ]]
[[ $(systemctl --user show broxy-proxy.service -p ActiveState --value) == active ]]
systemctl --user stop broxy-proxy.service
echo 'PASS restoring retry succeeded after gate unit unloaded (LoadState=not-found)'

ln -s releases/v1 "$base/current"
cp "$kit/broxy-gate2d.service" "$unit"
cp "$kit/broxy-proxy.service.d/20-gate2d.conf" "$drop"
printf '# previous unit\n' >>"$unit"
printf '# previous drop-in\n' >>"$drop"
cp "$unit" "$stand/original-unit"
cp "$drop" "$stand/original-drop"
cat >"$cfg" <<EOF
# retained settings
profile = "strict"
[proxy]
upstream = "http://127.0.0.1:8123"
[[proxy.routes]]
prefix = "/local"
upstream = "http://127.0.0.1:8444"
[compliance.ru_152fz]
enabled = true
visual_socket = "$stand/visual.sock"
gate2_socket = "$stand/previous.sock"
EOF
cp "$cfg" "$stand/original"
systemctl --user daemon-reload
systemctl --user start broxy-gate2d.service
systemctl --user start broxy-proxy.service
stage v2
"$run" apply v2
[[ $(readlink "$base/current") == "$base/releases/v2" ]]
diff -u <(grep -v '^gate2_socket' "$stand/original") <(grep -v '^gate2_socket' "$cfg")
grep -Fxq "gate2_socket = \"$sock\"" "$cfg"
echo 'PASS apply v2 preserved routes, upstream and visual'
inode=$(stat -c '%d:%i' "$sock")
live=$(systemctl --user show broxy-gate2d.service -p MainPID --value)
calls=$(sha "$stand/calls")
stage v3
assert_unchanged
echo "PASS staged v3 while v2 live, socket device:inode=$inode and PID unchanged"
(
    exec 8<"$HOME"
    flock -n 8
    rc=0
    stage locked || rc=$?
    [[ $rc == 75 && ! -e $base/releases/locked ]]
)
expect_failure stage v2
assert_unchanged
echo 'PASS lock contention and immutable version collision'
backup=$base/backups/$(jq -er .backup "$base/rollout.json")
grep -Fxq present "$backup/backup-state"
mv "$backup/broxy.toml" "$stand/held"
expect_failure "$run" rollback
assert_unchanged
cp "$stand/held" "$backup/broxy.toml"
printf 'damaged\n' >>"$backup/broxy.toml"
expect_failure "$run" rollback
expect_failure "$run" apply v3
assert_unchanged
mv "$stand/held" "$backup/broxy.toml"
echo 'PASS missing/corrupt backup, no service calls, socket and PID intact'
cp "$base/rollout.json" "$stand/state-saved"
: >"$base/rollout.json"
expect_failure "$run" apply v3
assert_unchanged
mv "$stand/state-saved" "$base/rollout.json"
echo 'PASS empty transaction record cannot bypass backup'
"$run" rollback
cmp "$stand/original" "$cfg"
cmp "$stand/original-unit" "$unit"
cmp "$stand/original-drop" "$drop"
[[ $(readlink "$base/current") == releases/v1 && -S $sock ]]
echo 'PASS rollback exact bytes, relative link, original units and gate readiness'
touch "$stand/fail-once"
expect_failure "$run" apply v3
cmp "$stand/original" "$cfg"
[[ $(readlink "$base/current") == releases/v1 && -S $sock && ! -f $stand/fail-once ]]
echo 'PASS post-switch proxy failure rolled back automatically'
bad=$base/releases/v3/models/student/parity4.json
chmod u+w "$bad"
printf 'damage' >>"$bad"
expect_failure "$run" verify v3
echo 'PASS tampered dynamic payload rejected'
systemctl --user stop broxy-gate2d.service
echo 'PASS isolated drill complete'
