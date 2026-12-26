#!/usr/bin/env bash
# Private stand. No user bus, host config, network endpoint or live daemon.
set -euo pipefail
umask 077
kit=$(cd -- "$(dirname -- "$0")" && pwd -P)
source_dir=${1:-"$(cd "$kit/../.." && pwd)/.broxy/gate2-candidate"}
binary=${2:-"$HOME/.local/bin/broxy-gate2d"}
runtime=${3:-$(jq -er .runtime "$source_dir/policy.json")}
stand_root=/tmp
if [[ -n ${TMPDIR:-} && $TMPDIR == /* && $TMPDIR != *..* && -d $TMPDIR && ! -L $TMPDIR && ( -O $TMPDIR || -k $TMPDIR ) && -w $TMPDIR && ${#TMPDIR} -le 55 ]]; then
    stand_root=$TMPDIR
fi
stand=$(mktemp -d "$stand_root/broxy-drill.XXXXXXXX")
manager_pid=
ext_gate_pid=
cleanup() {
    if [[ -n $ext_gate_pid ]]; then
        kill "$ext_gate_pid" 2>/dev/null || :
        wait "$ext_gate_pid" 2>/dev/null || :
    fi
    if [[ -n $manager_pid ]]; then
        kill "$manager_pid" 2>/dev/null || :
        wait "$manager_pid" 2>/dev/null || :
    fi
    [[ $stand == "$stand_root"/broxy-drill.???????? ]] && rm -rf -- "$stand"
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
    local child= proxy=inactive loaded_gate=0 reply verb name key dpath
    trap stop_gate EXIT
    trap 'exit 0' TERM INT HUP
    exec 3<>"$stand/request"
    while read -r verb name key <&3; do
        reply=
        printf '%s %s %s\n' "$verb" "$name" "$key" >>"$stand/calls"
        case "$verb $name $key" in
            "show broxy-gate2d.service FragmentPath") if [[ -f $unit ]]; then reply=$unit; fi ;;
            "show broxy-gate2d.service DropInPaths")
                if [[ -f $stand/mock-dropins ]]; then
                    IFS= read -r reply <"$stand/mock-dropins" || :
                elif [[ -d $unit.d ]]; then
                    for dpath in "$unit.d"/*.conf; do
                        if [[ -e $dpath || -L $dpath ]]; then
                            reply+="${reply:+ }$dpath"
                        fi
                    done
                fi ;;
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
stop_ext_gate() {
    local target_sock=${1:-}
    if [[ -n $ext_gate_pid ]]; then
        kill "$ext_gate_pid" 2>/dev/null || :
        wait "$ext_gate_pid" 2>/dev/null || :
        ext_gate_pid=
    fi
    if [[ -n $target_sock ]]; then
        rm -f -- "$target_sock"
    fi
}

start_ext_gate() {
    local rel_dir=$1 target_sock=$2 i
    stop_ext_gate "$target_sock"
    "$rel_dir/broxy-gate2d" serve-policy "$rel_dir/policy.json" "$target_sock" \
        </dev/null >>"$stand/ext-gate.log" 2>&1 &
    ext_gate_pid=$!
    for (( i = 0; i < 200; i++ )); do
        kill -0 "$ext_gate_pid" 2>/dev/null || { echo 'external gate exited early' >&2; exit 1; }
        if [[ -S $target_sock && $(stat -c %a "$target_sock") == 600 ]]; then
            return 0
        fi
        sleep 0.1
    done
    echo "external gate readiness timeout: $target_sock" >&2
    exit 1
}

cp "$cfg" "$stand/original"
start_ext_gate "$base/releases/v1" "$stand/previous.sock"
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

# --- Wave 4 GC drill: 5 releases, pinned active + previous_release, fail-closed checks, post-gc rollback ---
stage v4
stage v5
"$run" apply v2
"$run" apply v3
detached_backup=$(jq -er .backup "$base/rollout.json")
"$run" rollback
[[ $(readlink "$base/current") == "$base/releases/v2" && -S $sock ]]
inode=$(stat -c '%d:%i' "$sock")
live=$(systemctl --user show broxy-gate2d.service -p MainPID --value)
calls=$(sha "$stand/calls")

# Invalid --keep / unknown flags fail closed with 0 deletions
expect_failure "$run" gc --keep 0
expect_failure "$run" gc --keep -1
expect_failure "$run" gc --keep true
expect_failure "$run" gc --keep abc
expect_failure "$run" gc --unknown-flag
expect_failure "$run" gc --keep 2 --keep 1
assert_unchanged
for rel in v1 v2 v3 v4 v5; do [[ -d $base/releases/$rel ]]; done
echo 'PASS gc invalid flags and --keep 0 rejected fail-closed'

# Lock contention on gc returns exit 75 with 0 deletions
(
    exec 8<"$HOME"
    flock -n 8
    rc=0
    "$run" gc --keep 2 || rc=$?
    [[ $rc == 75 ]]
)
for rel in v1 v2 v3 v4 v5; do [[ -d $base/releases/$rel ]]; done
echo 'PASS gc respects exclusive HOME flock (rc=75)'

# Unfinished transition state in rollout.json fails closed
cp "$base/rollout.json" "$stand/gc-state-saved"
jq '.phase = "restoring"' "$stand/gc-state-saved" >"$base/rollout.json"
expect_failure "$run" gc --keep 2
mv "$stand/gc-state-saved" "$base/rollout.json"
echo 'PASS gc refuses unfinished transition phase'

# Symlinked release directory inside releases/ is rejected fail-closed (outside target untouched)
mkdir -p "$stand/outside-secret"
printf 'keep-me\n' >"$stand/outside-secret/sentinel"
ln -s "$stand/outside-secret" "$base/releases/v-symlink"
expect_failure "$run" gc --keep 2
[[ -f $stand/outside-secret/sentinel && -L $base/releases/v-symlink ]]
for rel in v1 v2 v3 v4 v5; do [[ -d $base/releases/$rel ]]; done
rm -f "$base/releases/v-symlink"
echo 'PASS gc symlinked release dir rejected fail-closed, outside target untouched'

# gc --keep 2 --dry-run reports exact protected/prune sets and deletes nothing
gc_dry=$("$run" gc --keep 2 --dry-run)
jq -e '.dry_run == true and .keep == 2 and .deleted_count == 0 and .deleted == []
       and .kept == ["v1","v2","v4","v5"] and .prune_candidates == ["v3"]
       and (.protected.v1 | index("previous_release") != null)
       and (.protected.v2 | index("current") != null and index("rollout_active") != null)
       and (.protected.v4 | index("recent") != null)
       and (.protected.v5 | index("recent") != null)' <<<"$gc_dry" >/dev/null
for rel in v1 v2 v3 v4 v5; do [[ -d $base/releases/$rel ]]; done
assert_unchanged
echo 'PASS gc --keep 2 --dry-run exact protected/prune plan, 0 deleted'

# gc --keep 2 prunes only v3 while preserving active v2, previous_release v1, and recent v4/v5
gc_real=$("$run" gc --keep 2)
jq -e '.dry_run == false and .keep == 2 and .deleted_count == 1
       and .deleted == ["v3"] and .prune_candidates == ["v3"]
       and .kept == ["v1","v2","v4","v5"]' <<<"$gc_real" >/dev/null
[[ ! -e $base/releases/v3 ]]
for rel in v1 v2 v4 v5; do [[ -d $base/releases/$rel ]]; done
assert_unchanged
echo 'PASS gc --keep 2 pruned exact unpinned release v3, protected v1/v2/v4/v5'

# Rollback STILL works after gc (v2 -> v1)
"$run" rollback
cmp "$stand/original" "$cfg"
cmp "$stand/original-unit" "$unit"
cmp "$stand/original-drop" "$drop"
[[ $(readlink "$base/current") == releases/v1 && -S $sock && ! -e $base/rollout.json ]]
echo 'PASS rollback still works cleanly after gc (v2 -> v1)'

# P1 #1: Detached backup snapshot still pins v2 after rollout.json is removed
gc_detached=$("$run" gc --keep 2)
jq -e '.dry_run == false and .deleted == [] and .deleted_count == 0
       and .kept == ["v1","v2","v4","v5"]
       and (.protected.v1 | index("current") != null)
       and (.protected.v2 | index("backup_snapshot") != null)' <<<"$gc_detached" >/dev/null
for rel in v1 v2 v4 v5; do [[ -d $base/releases/$rel ]]; done
echo 'PASS gc pins release referenced by detached backup snapshot (v2 preserved)'

# P1 #1: Corrupt detached backup snapshot metadata fails closed with 0 deletions
cp "$base/backups/$detached_backup/meta.json" "$stand/detached-meta-saved"
printf 'corrupt\n' >>"$base/backups/$detached_backup/meta.json"
expect_failure "$run" gc --keep 2
for rel in v1 v2 v4 v5; do [[ -d $base/releases/$rel ]]; done
mv "$stand/detached-meta-saved" "$base/backups/$detached_backup/meta.json"
echo 'PASS gc fails closed on corrupt detached backup metadata'

# P1 #2: Damaged newest release v6 fails full payload integrity check before retention (cannot displace v5 or prune v4)
stage v6
bad=$base/releases/v6/models/student/parity4.json
chmod u+w "$bad"
printf 'damage' >>"$bad"
expect_failure "$run" verify v6
expect_failure "$run" gc --keep 2
for rel in v1 v2 v4 v5 v6; do [[ -d $base/releases/$rel ]]; done
echo 'PASS tampered dynamic payload v6 rejected by verify and before gc retention (v4/v5 intact)'
stop_ext_gate "$stand/previous.sock"

# --- Wave 5 P1 #1: Rollback must verify restored Gate 2 endpoint readiness (fail-closed) ---
systemctl --user stop broxy-gate2d.service
rm -f "$unit" "$drop" "$base/current"
systemctl --user daemon-reload
systemctl --user start broxy-proxy.service
cat >"$cfg" <<EOF
profile = "strict"
[proxy]
upstream = "http://127.0.0.1:8123"
[compliance.ru_152fz]
enabled = true
gate2_socket = "$stand/retired.sock"
EOF
cp "$cfg" "$stand/retired-cfg"
start_ext_gate "$base/releases/v1" "$stand/retired.sock"
"$run" apply v1
[[ -S $sock && $(systemctl --user show broxy-gate2d.service -p ActiveState --value) == active ]]

# Kill previous Gate 2 daemon and leave a stale 0600 Unix socket file returning kernel ECONNREFUSED
stop_ext_gate "$stand/retired.sock"
python3 -IOB - "$stand/retired.sock" <<'PY'
import os, socket, sys
sock_path = sys.argv[1]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(sock_path)
os.chmod(sock_path, 0o600)
s.close()
PY
[[ -S $stand/retired.sock ]]

rb_refused_rc=0
rb_refused_out=$("$run" rollback 2>&1) || rb_refused_rc=$?
[[ $rb_refused_rc -ne 0 ]]
[[ $rb_refused_out != *"rollback OK"* ]]
[[ $rb_refused_out == *"restored Gate 2 endpoint readiness failed"* ]]
[[ $rb_refused_out == *"Connection refused"* ]]
[[ -f $base/rollout.json ]]
grep -Fq '"phase": "restoring"' "$base/rollout.json"
[[ $(systemctl --user show broxy-proxy.service -p ActiveState --value) == inactive ]]
[[ $(systemctl --user show broxy-gate2d.service -p ActiveState --value) == inactive ]]
echo 'PASS rollback to dead restored Gate 2 socket (ECONNREFUSED, gate=false proxy=true) fails closed preserving state'

# Missing restored Gate 2 socket (ENOENT) retry also fails closed preserving transaction state
rm -f "$stand/retired.sock"
rb_missing_rc=0
rb_missing_out=$("$run" rollback 2>&1) || rb_missing_rc=$?
[[ $rb_missing_rc -ne 0 ]]
[[ $rb_missing_out != *"rollback OK"* ]]
[[ $rb_missing_out == *"restored Gate 2 endpoint readiness failed"* ]]
[[ -f $base/rollout.json ]]
grep -Fq '"phase": "restoring"' "$base/rollout.json"
echo 'PASS rollback to missing restored Gate 2 socket (ENOENT) fails closed preserving state'

# Once restored Gate 2 endpoint is brought back online, rollback retry succeeds cleanly
start_ext_gate "$base/releases/v1" "$stand/retired.sock"
rb_ok_out=$("$run" rollback 2>&1)
[[ $rb_ok_out == *"rollback OK:"* ]]
cmp "$stand/retired-cfg" "$cfg"
[[ ! -e $base/rollout.json && ! -L $base/current && ! -e $unit ]]
[[ $(systemctl --user show broxy-proxy.service -p ActiveState --value) == active ]]
[[ $(systemctl --user show broxy-gate2d.service -p ActiveState --value) == inactive ]]
echo 'PASS rollback retry succeeds cleanly once restored Gate 2 endpoint is ready'

# Explicit --force-offline escape hatch works when operator intentionally rolls back offline; --force rejected
stop_ext_gate "$stand/retired.sock"
"$run" apply v1
expect_failure "$run" rollback
grep -Fq '"phase": "restoring"' "$base/rollout.json"
expect_failure "$run" rollback --force
rb_force_out=$("$run" rollback --force-offline 2>&1)
[[ $rb_force_out == *"WARNING: --force-offline bypassed restored Gate 2 endpoint readiness probe"* ]]
[[ $rb_force_out == *"rollback OK (--force-offline:"* ]]
[[ ! -e $base/rollout.json ]]
[[ $(systemctl --user show broxy-proxy.service -p ActiveState --value) == active ]]
echo 'PASS rollback --force-offline explicit override works while default and abbreviated --force fail closed'

# Wave 5 R2 P2 #1: Flaky one-shot restored Gate 2 socket (passes 1st pre-start probe, dies before 2nd post-start probe)
# Rollback MUST fail closed AND stop broxy-proxy.service so proxy is never left running against a dead Gate 2!
cat >"$cfg" <<EOF
profile = "strict"
[proxy]
upstream = "http://127.0.0.1:8123"
[compliance.ru_152fz]
enabled = true
gate2_socket = "$stand/flaky.sock"
EOF
"$run" apply v1
rm -f "$stand/flaky.sock" "$stand/flaky.ready"
python3 -IOB - "$stand/flaky.sock" "$stand/flaky.ready" <<'PY' &
import json, os, socket, sys
sock_path, ready_path = sys.argv[1], sys.argv[2]
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
os.chmod(sock_path, 0o600)
srv.listen(1)
open(ready_path, "w").close()
conn, _ = srv.accept()
with conn:
    with conn.makefile("rb") as r:
        req = json.loads(r.readline())
    reply = {
        "protocol": "broxy.gate2.v1",
        "request_id": req["request_id"],
        "verdict": "safe",
        "spans": [],
    }
    conn.sendall((json.dumps(reply) + "\n").encode())
srv.close()
PY
ext_gate_pid=$!
for (( i = 0; i < 100; i++ )); do
    [[ -f $stand/flaky.ready ]] && break
    sleep 0.05
done
[[ -f $stand/flaky.ready && -S $stand/flaky.sock ]]

calls_before_flaky=$(wc -l <"$stand/calls")
rb_flaky_rc=0
rb_flaky_out=$("$run" rollback 2>&1) || rb_flaky_rc=$?
flaky_calls=$(tail -n +"$((calls_before_flaky + 1))" "$stand/calls")
wait "$ext_gate_pid" 2>/dev/null || :
ext_gate_pid=
[[ $rb_flaky_rc -ne 0 ]]
[[ $rb_flaky_out != *"rollback OK"* ]]
[[ $rb_flaky_out == *"restored Gate 2 endpoint readiness failed"* ]]
[[ $rb_flaky_out == *"Connection refused"* ]]
[[ -f $base/rollout.json ]]
grep -Fq '"phase": "restoring"' "$base/rollout.json"
[[ $(systemctl --user show broxy-proxy.service -p ActiveState --value) == inactive ]]
[[ $(systemctl --user show broxy-gate2d.service -p ActiveState --value) == inactive ]]
# Verify proxy WAS started after 1st probe and then stopped fail-closed after 2nd probe failed
grep -Fqx 'start broxy-proxy.service ' <<<"$flaky_calls"
grep -Fqx 'stop broxy-proxy.service ' <<<"$flaky_calls"
[[ $(grep -F 'broxy-proxy.service' <<<"$flaky_calls" | tail -n 1) == 'stop broxy-proxy.service ' ]]
rm -f "$stand/flaky.sock" "$stand/flaky.ready"
"$run" rollback --force-offline >/dev/null 2>&1
echo 'PASS rollback post-start Gate 2 failure stops broxy-proxy.service fail-closed and preserves restoring state'

# Wave 5 R2 P2 #2: Omitted enabled under [compliance.ru_152fz] defaults to false (matching ru_compliance.rs:94)
cat >"$cfg" <<EOF
profile = "strict"
[proxy]
upstream = "http://127.0.0.1:8123"
[compliance.ru_152fz]
gate2_socket = "$stand/omitted-enabled-missing.sock"
EOF
cp "$cfg" "$stand/omitted-enabled-cfg"
"$run" apply v1
rb_omit_out=$("$run" rollback 2>&1)
[[ $rb_omit_out == *"rollback OK:"* ]]
cmp "$stand/omitted-enabled-cfg" "$cfg"
[[ ! -e $base/rollout.json ]]
[[ $(systemctl --user show broxy-proxy.service -p ActiveState --value) == active ]]
[[ $(systemctl --user show broxy-gate2d.service -p ActiveState --value) == inactive ]]
echo 'PASS rollback treats omitted compliance.ru_152fz.enabled as false (runtime parity with ru_compliance.rs:94)'

# --- Wave-7 QoS-only systemd drop-in allowlist & fail-closed regression drill ---
mkdir -p -m 0700 "$unit.d"
cat >"$unit.d/60-vint-cpu-qos.conf" <<'EOF'
# Host-wide Wave-7 CPU/IO QoS drop-in
[Service]
AllowedCPUs=3-5,9-11
CPUWeight=25
IOWeight=20
EOF
chmod 0600 "$unit.d/60-vint-cpu-qos.conf"
cp "$unit.d/60-vint-cpu-qos.conf" "$stand/qos-dropin-orig"

# 1. Valid QoS drop-in passes first-time apply, status, and rollback (meta.gate=false), untouched
"$run" apply v1
[[ -S $sock && $(readlink "$base/current") == "$base/releases/v1" ]]
cmp "$stand/qos-dropin-orig" "$unit.d/60-vint-cpu-qos.conf"
[[ $(stat -c %a "$unit.d/60-vint-cpu-qos.conf") == 600 ]]
"$run" status
"$run" rollback
[[ ! -e $unit && ! -L $base/current && ! -e $base/rollout.json ]]
cmp "$stand/qos-dropin-orig" "$unit.d/60-vint-cpu-qos.conf"
[[ $(stat -c %a "$unit.d/60-vint-cpu-qos.conf") == 600 ]]
echo 'PASS valid QoS drop-in tolerated and preserved across first-time apply, status, and rollback'

# 2. Valid QoS drop-in passes active-gate upgrade apply (v1 -> v2), status, and rollback (meta.gate=true)
"$run" apply v1
"$run" apply v2
[[ -S $sock && $(readlink "$base/current") == "$base/releases/v2" ]]
cmp "$stand/qos-dropin-orig" "$unit.d/60-vint-cpu-qos.conf"
[[ $(stat -c %a "$unit.d/60-vint-cpu-qos.conf") == 600 ]]
"$run" status
"$run" rollback
[[ -S $sock && $(readlink "$base/current") == "$base/releases/v1" ]]
cmp "$stand/qos-dropin-orig" "$unit.d/60-vint-cpu-qos.conf"
[[ $(stat -c %a "$unit.d/60-vint-cpu-qos.conf") == 600 ]]
"$run" status
echo 'PASS valid QoS drop-in tolerated and preserved across active-gate upgrade apply and rollback'

# 3. Unsafe drop-ins ALL fail closed with "external Gate unit or overrides" and zero live mutations
qos_inode=$(stat -c '%d:%i' "$sock")
qos_live=$(systemctl --user show broxy-gate2d.service -p MainPID --value)
qos_link=$(readlink "$base/current")
qos_cfg_sha=$(sha "$cfg")
qos_unit_sha=$(sha "$unit")
qos_drop_sha=$(sha "$drop")
qos_state_sha=$(sha "$base/rollout.json")
qos_backups=$(find "$base/backups" -mindepth 1 -maxdepth 1 | wc -l)

expect_qos_reject() {
    local label=$1 cmd=$2 arg=${3:-} calls_before out rc=0 new_calls
    calls_before=$(wc -l <"$stand/calls")
    if [[ -n $arg ]]; then
        out=$("$run" "$cmd" "$arg" 2>&1) || rc=$?
    else
        out=$("$run" "$cmd" 2>&1) || rc=$?
    fi
    [[ $rc -ne 0 ]] || { echo "FAIL [$label]: expected failure, got rc=0" >&2; exit 1; }
    [[ $out == *"external Gate unit or overrides"* ]] || {
        echo "FAIL [$label]: unexpected error: $out" >&2
        exit 1
    }
    new_calls=$(tail -n +"$((calls_before + 1))" "$stand/calls")
    if grep -Eqv '^show ' <<<"$new_calls"; then
        echo "FAIL [$label]: mutating systemctl call observed: $new_calls" >&2
        exit 1
    fi
    [[ $(stat -c '%d:%i' "$sock") == "$qos_inode" ]]
    kill -0 "$qos_live"
    [[ $(readlink "$base/current") == "$qos_link" ]]
    [[ $(sha "$cfg") == "$qos_cfg_sha" ]]
    [[ $(sha "$unit") == "$qos_unit_sha" ]]
    [[ $(sha "$drop") == "$qos_drop_sha" ]]
    [[ $(sha "$base/rollout.json") == "$qos_state_sha" ]]
    [[ $(find "$base/backups" -mindepth 1 -maxdepth 1 | wc -l) == "$qos_backups" ]]
}

# 3a. ExecStart override
printf '[Service]\nExecStart=/bin/true\n' >"$unit.d/99-bad.conf"
chmod 0600 "$unit.d/99-bad.conf"
expect_qos_reject 'ExecStart in 99-bad.conf (apply)' apply v2
expect_qos_reject 'ExecStart in 99-bad.conf (status)' status
rm -f "$unit.d/99-bad.conf"

# 3b. Environment override
printf '[Service]\nEnvironment=FOO=bar\n' >"$unit.d/99-env.conf"
chmod 0600 "$unit.d/99-env.conf"
expect_qos_reject 'Environment in 99-env.conf' apply v2
rm -f "$unit.d/99-env.conf"

# 3c. [Unit] section
printf '[Unit]\nDescription=bad\n' >"$unit.d/99-unit.conf"
chmod 0600 "$unit.d/99-unit.conf"
expect_qos_reject '[Unit] section in 99-unit.conf' apply v2
rm -f "$unit.d/99-unit.conf"

# 3d. [Install] section
printf '[Install]\nWantedBy=default.target\n' >"$unit.d/99-install.conf"
chmod 0600 "$unit.d/99-install.conf"
expect_qos_reject '[Install] section in 99-install.conf' apply v2
rm -f "$unit.d/99-install.conf"

# 3e. Backslash line continuation smuggling
printf '[Service]\nCPUWeight=25 \\\nIOWeight=20\n' >"$unit.d/99-cont.conf"
chmod 0600 "$unit.d/99-cont.conf"
expect_qos_reject 'backslash line continuation in 99-cont.conf' apply v2
rm -f "$unit.d/99-cont.conf"

# 3f. Duplicate directive key
printf '[Service]\nCPUWeight=25\nCPUWeight=50\n' >"$unit.d/99-dup.conf"
chmod 0600 "$unit.d/99-dup.conf"
expect_qos_reject 'duplicate directive key in 99-dup.conf' apply v2
rm -f "$unit.d/99-dup.conf"

# 3g. Empty directive value (limit reset)
printf '[Service]\nMemoryMax=\n' >"$unit.d/99-emptyval.conf"
chmod 0600 "$unit.d/99-emptyval.conf"
expect_qos_reject 'empty directive value in 99-emptyval.conf' apply v2
rm -f "$unit.d/99-emptyval.conf"

# 3g2. Inline # and ; comments in QoS values (systemd ignores invalid values)
printf '[Service]\nCPUWeight=25 # weight\n' >"$unit.d/99-inline-hash.conf"
chmod 0600 "$unit.d/99-inline-hash.conf"
expect_qos_reject 'inline # comment in 99-inline-hash.conf' apply v2
rm -f "$unit.d/99-inline-hash.conf"

printf '[Service]\nCPUWeight=25 ; weight\n' >"$unit.d/99-inline-semi.conf"
chmod 0600 "$unit.d/99-inline-semi.conf"
expect_qos_reject 'inline ; comment in 99-inline-semi.conf' apply v2
rm -f "$unit.d/99-inline-semi.conf"

# 3h. Control character in value
printf '[Service]\nCPUWeight=25\033\n' >"$unit.d/99-ctrl.conf"
chmod 0600 "$unit.d/99-ctrl.conf"
expect_qos_reject 'control char in 99-ctrl.conf' apply v2
rm -f "$unit.d/99-ctrl.conf"

# 3i. Oversized drop-in (> 65536 bytes)
python3 -IOB - "$unit.d/99-oversized.conf" <<'PY'
import sys
with open(sys.argv[1], "wb") as f:
    f.write(b"[Service]\n# " + b"A" * 65536 + b"\nCPUWeight=25\n")
PY
chmod 0600 "$unit.d/99-oversized.conf"
expect_qos_reject 'oversized >65536B drop-in' apply v2
rm -f "$unit.d/99-oversized.conf"

# 3j. External DropInPaths (/etc/systemd/user/...)
printf '%s\n' '/etc/systemd/user/broxy-gate2d.service.d/60-vint-cpu-qos.conf' >"$stand/mock-dropins"
expect_qos_reject 'external /etc/systemd/user drop-in path' apply v2
rm -f "$stand/mock-dropins"

# 3k. Unreloaded unsafe drop-in on disk (DropInPaths empty before daemon-reload)
: >"$stand/mock-dropins"
printf '[Service]\nExecStart=/bin/true\n' >"$unit.d/99-unreloaded.conf"
chmod 0600 "$unit.d/99-unreloaded.conf"
expect_qos_reject 'unreloaded unsafe drop-in on disk' apply v2
rm -f "$stand/mock-dropins" "$unit.d/99-unreloaded.conf"

# 3l. Symlinked drop-in file (even pointing to valid QoS content)
ln -s "$stand/qos-dropin-orig" "$unit.d/99-link.conf"
expect_qos_reject 'symlinked drop-in file' apply v2
rm -f "$unit.d/99-link.conf"

# 3m. Symlinked broxy-gate2d.service.d directory (even containing valid QoS drop-in)
mv "$unit.d" "$stand/qos-dir-real"
ln -s "$stand/qos-dir-real" "$unit.d"
expect_qos_reject 'symlinked broxy-gate2d.service.d dir' apply v2
rm -f "$unit.d"
mv "$stand/qos-dir-real" "$unit.d"

# 3n. Group-writable (0664), world-writable (0666) file and group-writable (0775) dir
chmod 0664 "$unit.d/60-vint-cpu-qos.conf"
expect_qos_reject 'group-writable 0664 drop-in file' apply v2
chmod 0666 "$unit.d/60-vint-cpu-qos.conf"
expect_qos_reject 'world-writable 0666 drop-in file' apply v2
chmod 0600 "$unit.d/60-vint-cpu-qos.conf"
chmod 0775 "$unit.d"
expect_qos_reject 'group-writable 0775 drop-in dir' apply v2
chmod 0700 "$unit.d"

# 3o. Rollback from active state (meta.gate=true) also fails closed on unsafe drop-in without stopping live service
"$run" apply v2
qos_inode=$(stat -c '%d:%i' "$sock")
qos_live=$(systemctl --user show broxy-gate2d.service -p MainPID --value)
qos_link=$(readlink "$base/current")
qos_cfg_sha=$(sha "$cfg")
qos_unit_sha=$(sha "$unit")
qos_drop_sha=$(sha "$drop")
qos_state_sha=$(sha "$base/rollout.json")
qos_backups=$(find "$base/backups" -mindepth 1 -maxdepth 1 | wc -l)
printf '[Service]\nExecStart=/bin/true\n' >"$unit.d/99-bad.conf"
chmod 0600 "$unit.d/99-bad.conf"
expect_qos_reject 'ExecStart in 99-bad.conf (rollback)' rollback
rm -f "$unit.d/99-bad.conf"
"$run" rollback
"$run" rollback
cmp "$stand/qos-dropin-orig" "$unit.d/60-vint-cpu-qos.conf"
rm -rf "$unit.d" "$stand/qos-dropin-orig"
echo 'PASS all unsafe drop-in classes (ExecStart, Environment, [Unit], [Install], continuation, duplicate, empty, ctrl, >64KiB, external, unreloaded, symlinks, 0664/0666/0775) fail closed with zero live mutations'

systemctl --user stop broxy-proxy.service
ln -s releases/v1 "$base/current"
cp "$kit/broxy-gate2d.service" "$unit"
systemctl --user daemon-reload

# --- Wave 4 Healthcheck templates & systemd-analyze verify drill ---
mkdir -p "$HOME/.local/bin" "$XDG_CONFIG_HOME/systemd/user" "$stand/hc-bin"
cp "$kit/broxy-healthcheck.sh" "$HOME/.local/bin/broxy-healthcheck.sh"
chmod 700 "$HOME/.local/bin/broxy-healthcheck.sh"
cp "$kit/broxy-healthcheck.service" "$XDG_CONFIG_HOME/systemd/user/broxy-healthcheck.service"
cp "$kit/broxy-healthcheck.timer" "$XDG_CONFIG_HOME/systemd/user/broxy-healthcheck.timer"
systemd-analyze --user verify --man=no \
    "$XDG_CONFIG_HOME/systemd/user/broxy-gate2d.service" \
    "$XDG_CONFIG_HOME/systemd/user/broxy-healthcheck.service" \
    "$XDG_CONFIG_HOME/systemd/user/broxy-healthcheck.timer"
echo 'PASS systemd-analyze --user verify gate2d + healthcheck service/timer'

cat >"$stand/hc-config.toml" <<'EOF'
# CANARY_CONFIG_SECRET_888
[proxy]
upstream = "http://127.0.0.1:8000"
EOF
cat >"$stand/hc-bin/mock-broxy" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
mode=${MOCK_DOCTOR_MODE:-json_ok}
case "$mode" in
    json_ok)
        [[ $1 == doctor && $2 == --json ]]
        printf '{"ok":true,"gate2_socket":"ready","egress_route":"allowed","note":"CANARY_DOCTOR_SECRET_999"}\n'
        printf 'CANARY_STDERR_SECRET_777\n' >&2
        exit 0 ;;
    json_empty)
        [[ $1 == doctor && $2 == --json ]]
        printf '{}\n'
        exit 0 ;;
    json_fail)
        printf '{"ok":false,"gate2_socket":"unreachable","egress_route":"allowed","error":"CANARY_DOCTOR_SECRET_999"}\n'
        printf 'CANARY_STDERR_SECRET_777\n' >&2
        exit 1 ;;
    json_contradict_g2)
        [[ $1 == doctor && $2 == --json ]]
        printf '{"ok":true,"gate2_socket":"DEGRADED","gate2":"ready","egress_route":"allowed","note":"CANARY_DOCTOR_SECRET_999"}\n'
        exit 0 ;;
    json_contradict_g2_rev)
        [[ $1 == doctor && $2 == --json ]]
        printf '{"ok":true,"gate2_socket":"ready","gate2":"unreachable","egress_route":"allowed"}\n'
        exit 0 ;;
    json_contradict_eg)
        [[ $1 == doctor && $2 == --json ]]
        printf '{"ok":true,"gate2_socket":"ready","egress_route":"DEGRADED","egress":"allowed"}\n'
        exit 0 ;;
    json_nested_subkey)
        [[ $1 == doctor && $2 == --json ]]
        printf '{"ok":true,"gate2_socket":{"status":"ready","state":"DEGRADED"},"egress_route":"allowed"}\n'
        exit 0 ;;
    json_nested_checks_dict)
        [[ $1 == doctor && $2 == --json ]]
        printf '{"ok":true,"gate2_socket":"ready","egress_route":"allowed","checks":{"gate2_socket":"DEGRADED"}}\n'
        exit 0 ;;
    json_nested_checks_list)
        [[ $1 == doctor && $2 == --json ]]
        printf '{"ok":true,"gate2_socket":"ready","egress_route":"allowed","checks":[{"name":"ipc","status":"DEGRADED"}]}\n'
        exit 0 ;;
    json_dup_key)
        [[ $1 == doctor && $2 == --json ]]
        printf '{"ok":true,"gate2_socket":"DEGRADED","gate2_socket":"ready","egress_route":"allowed"}\n'
        exit 0 ;;
    json_checks_array_dict_fail)
        [[ $1 == doctor && $2 == --json ]]
        printf '{"ok":true,"gate2_socket":"READY","egress_route":"ALLOWED","checks":[{"database":"FAIL"}]}\n'
        exit 0 ;;
    json_checks_nested_array_fail)
        [[ $1 == doctor && $2 == --json ]]
        printf '{"ok":true,"gate2_socket":"READY","egress_route":"ALLOWED","checks":[["FAIL"]]}\n'
        exit 0 ;;
    json_checks_array_false)
        [[ $1 == doctor && $2 == --json ]]
        printf '{"ok":true,"gate2_socket":"READY","egress_route":"ALLOWED","checks":[false]}\n'
        exit 0 ;;
    json_checks_array_null)
        [[ $1 == doctor && $2 == --json ]]
        printf '{"ok":true,"gate2_socket":"READY","egress_route":"ALLOWED","checks":[null]}\n'
        exit 0 ;;
    json_checks_array_dict_false)
        [[ $1 == doctor && $2 == --json ]]
        printf '{"ok":true,"gate2_socket":"READY","egress_route":"ALLOWED","checks":[{"database":false}]}\n'
        exit 0 ;;
    json_checks_array_dict_null)
        [[ $1 == doctor && $2 == --json ]]
        printf '{"ok":true,"gate2_socket":"READY","egress_route":"ALLOWED","checks":[{"database":null}]}\n'
        exit 0 ;;
    json_checks_deep_nested_fail)
        [[ $1 == doctor && $2 == --json ]]
        printf '{"ok":true,"gate2_socket":"READY","egress_route":"ALLOWED","checks":[{"nested":{"sub":["FAIL"]}}]}\n'
        exit 0 ;;
    json_nested_healthy)
        [[ $1 == doctor && $2 == --json ]]
        printf '{"ok":true,"checks":[{"name":"gate2_socket","status":"ready","socket":"/tmp/CANARY_DOCTOR_SECRET_999"},{"name":"egress_route","status":"allowed","mode":"ru_sovereign","upstreams":["http://127.0.0.1:8000"]}]}\n'
        exit 0 ;;
    text_compat)
        if [[ ${2:-} == --json ]]; then
            printf 'broxy: unknown option or command. See broxy --help\n' >&2
            exit 2
        fi
        printf 'Check gate2_socket: READY | protocol=broxy.gate2.v1 | socket=/tmp/CANARY_DOCTOR_SECRET_999\n'
        printf 'Check egress_route (Egress policy & upstream route): ALLOWED | mode=ru_sovereign\n'
        exit 0 ;;
    text_realistic_healthy)
        if [[ ${2:-} == --json ]]; then
            printf 'broxy: unknown option or command. See broxy --help\n' >&2
            exit 2
        fi
        printf 'CA /tmp/ca.pem valid=true key_mode=0600 system_trust=false\n'
        printf 'Policy root-locked=false | nftables Broxy table absent; direct web egress unrestricted by Broxy\n'
        printf 'RU-152FZ contour: active | egress=ru_sovereign | free_text=strict_drop | clinical=false\n'
        printf 'Gate 2 local verifier: READY (broxy.gate2.v1 verified on /tmp/CANARY_DOCTOR_SECRET_999)\n'
        printf 'Check gate2_socket: READY | protocol=broxy.gate2.v1 | socket=/tmp/CANARY_DOCTOR_SECRET_999\n'
        printf 'Check egress_route (Egress policy & upstream route): ALLOWED | mode=ru_sovereign | upstreams=http://127.0.0.1:8000\n'
        printf 'Git hooks (/tmp/hooks): pre-commit=missing commit-msg=missing\n'
        printf 'Level 2 (evidence from current process): live daemon, private IPC, CA and watched-host MITM configured\n'
        exit 0 ;;
    text_overall_pure_ok)
        if [[ ${2:-} == --json ]]; then
            printf 'broxy: unknown option or command. See broxy --help\n' >&2
            exit 2
        fi
        printf 'Check gate2_socket: READY\n'
        printf 'Check egress_route: ALLOWED\n'
        printf 'Overall: OK | duration_ms=3\n'
        printf 'Status: HEALTHY\n'
        exit 0 ;;
    text_overall_fail_code)
        if [[ ${2:-} == --json ]]; then
            printf 'broxy: unknown option or command. See broxy --help\n' >&2
            exit 2
        fi
        printf 'Check gate2_socket: READY\n'
        printf 'Check egress_route: ALLOWED\n'
        printf 'Overall: OK | FAIL code=1\n'
        exit 0 ;;
    text_status_error_code)
        if [[ ${2:-} == --json ]]; then
            printf 'broxy: unknown option or command. See broxy --help\n' >&2
            exit 2
        fi
        printf 'Check gate2_socket: READY\n'
        printf 'Check egress_route: ALLOWED\n'
        printf 'Status: OK | ERROR code=1\n'
        exit 0 ;;
    text_overall_dur_status_fail)
        if [[ ${2:-} == --json ]]; then
            printf 'broxy: unknown option or command. See broxy --help\n' >&2
            exit 2
        fi
        printf 'Check gate2_socket: READY\n'
        printf 'Check egress_route: ALLOWED\n'
        printf 'Overall: OK | duration_ms=3 status=FAIL\n'
        exit 0 ;;
    text_gate2_verifier_paren_degraded)
        if [[ ${2:-} == --json ]]; then
            printf 'broxy: unknown option or command. See broxy --help\n' >&2
            exit 2
        fi
        printf 'Gate 2 local verifier: READY (DEGRADED)\n'
        printf 'Check gate2_socket: READY\n'
        printf 'Check egress_route: ALLOWED\n'
        exit 0 ;;
    text_benign_prefix_smuggle_error)
        if [[ ${2:-} == --json ]]; then
            printf 'broxy: unknown option or command. See broxy --help\n' >&2
            exit 2
        fi
        printf 'Policy root-locked=false | ERROR\n'
        printf 'Check gate2_socket: READY\n'
        printf 'Check egress_route: ALLOWED\n'
        exit 0 ;;
    text_overall_ok_slash_fail)
        if [[ ${2:-} == --json ]]; then
            printf 'broxy: unknown option or command. See broxy --help\n' >&2
            exit 2
        fi
        printf 'Check gate2_socket: READY\n'
        printf 'Check egress_route: ALLOWED\n'
        printf 'Overall: OK / FAIL\n'
        exit 0 ;;
    text_status_ok_paren_error)
        if [[ ${2:-} == --json ]]; then
            printf 'broxy: unknown option or command. See broxy --help\n' >&2
            exit 2
        fi
        printf 'Check gate2_socket: READY\n'
        printf 'Check egress_route: ALLOWED\n'
        printf 'Status: OK (ERROR)\n'
        exit 0 ;;
    text_health_ok_critical)
        if [[ ${2:-} == --json ]]; then
            printf 'broxy: unknown option or command. See broxy --help\n' >&2
            exit 2
        fi
        printf 'Check gate2_socket: READY\n'
        printf 'Check egress_route: ALLOWED\n'
        printf 'Health: OK - CRITICAL\n'
        exit 0 ;;
    text_verdict_ok_down)
        if [[ ${2:-} == --json ]]; then
            printf 'broxy: unknown option or command. See broxy --help\n' >&2
            exit 2
        fi
        printf 'Check gate2_socket: READY\n'
        printf 'Check egress_route: ALLOWED\n'
        printf 'Verdict: OK / DOWN\n'
        exit 0 ;;
    text_overall_ok_false)
        if [[ ${2:-} == --json ]]; then
            printf 'broxy: unknown option or command. See broxy --help\n' >&2
            exit 2
        fi
        printf 'Check gate2_socket: READY\n'
        printf 'Check egress_route: ALLOWED\n'
        printf 'Overall: OK / FALSE\n'
        exit 0 ;;
    text_degraded_line)
        if [[ ${2:-} == --json ]]; then
            printf 'broxy: unknown option or command. See broxy --help\n' >&2
            exit 2
        fi
        printf 'DEGRADED\n'
        exit 0 ;;
    text_gate2_degraded)
        if [[ ${2:-} == --json ]]; then
            printf 'broxy: unknown option or command. See broxy --help\n' >&2
            exit 2
        fi
        printf 'Check gate2_socket: DEGRADED | socket=/tmp/CANARY_DOCTOR_SECRET_999\n'
        printf 'Check egress_route (Egress policy & upstream route): ALLOWED | mode=ru_sovereign\n'
        exit 0 ;;
    text_ready_slash_degraded)
        if [[ ${2:-} == --json ]]; then
            printf 'broxy: unknown option or command. See broxy --help\n' >&2
            exit 2
        fi
        printf 'Check gate2_socket: READY/DEGRADED | protocol=broxy.gate2.v1 | socket=/tmp/CANARY_DOCTOR_SECRET_999\n'
        printf 'Check egress_route (Egress policy & upstream route): ALLOWED | mode=ru_sovereign\n'
        exit 0 ;;
    text_ready_dash_fail)
        if [[ ${2:-} == --json ]]; then
            printf 'broxy: unknown option or command. See broxy --help\n' >&2
            exit 2
        fi
        printf 'Check gate2_socket: READY-FAIL | protocol=broxy.gate2.v1\n'
        printf 'Check egress_route (Egress policy & upstream route): ALLOWED | mode=ru_sovereign\n'
        exit 0 ;;
    text_egress_slash_denied)
        if [[ ${2:-} == --json ]]; then
            printf 'broxy: unknown option or command. See broxy --help\n' >&2
            exit 2
        fi
        printf 'Check gate2_socket: READY | protocol=broxy.gate2.v1\n'
        printf 'Check egress_route (Egress policy & upstream route): ALLOWED/DENIED | mode=ru_sovereign\n'
        exit 0 ;;
    text_other_check_unhealthy)
        if [[ ${2:-} == --json ]]; then
            printf 'broxy: unknown option or command. See broxy --help\n' >&2
            exit 2
        fi
        printf 'Check gate2_socket: READY | protocol=broxy.gate2.v1\n'
        printf 'Check egress_route (Egress policy & upstream route): ALLOWED | mode=ru_sovereign\n'
        printf 'Check visual_socket: UNREACHABLE | reason=socket_missing\n'
        exit 0 ;;
    text_pipe_status_degraded)
        if [[ ${2:-} == --json ]]; then
            printf 'broxy: unknown option or command. See broxy --help\n' >&2
            exit 2
        fi
        printf 'Check gate2_socket: READY | status=DEGRADED\n'
        printf 'Check egress_route (Egress policy & upstream route): ALLOWED | mode=ru_sovereign\n'
        exit 0 ;;
    *) exit 99 ;;
esac
EOF
cat >"$stand/hc-bin/mock-systemctl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
[[ $1 == --user && $2 == show && $3 == broxy-gate2d.service && $4 == broxy-proxy.service ]]
cat <<OUT
ActiveState=${MOCK_G2_ACTIVE:-active}
SubState=${MOCK_G2_SUB:-running}
NRestarts=${MOCK_G2_RESTARTS:-0}
MemoryCurrent=${MOCK_G2_MEM_CUR:-500000000}
MemoryMax=${MOCK_G2_MEM_MAX:-2147483648}

ActiveState=${MOCK_PX_ACTIVE:-active}
SubState=${MOCK_PX_SUB:-running}
NRestarts=${MOCK_PX_RESTARTS:-0}
MemoryCurrent=${MOCK_PX_MEM_CUR:-10000000}
MemoryMax=${MOCK_PX_MEM_MAX:-infinity}
OUT
EOF
chmod 700 "$stand/hc-bin/mock-broxy" "$stand/hc-bin/mock-systemctl"

check_zero_trace() {
    local text=$1
    [[ $text != *CANARY_* && $text != *hc_canary_* ]]
    [[ $(printf '%s\n' "$text" | wc -l) == 1 ]]
}

# 1. Healthy JSON doctor + healthy units + Zero-Trace canary suppression
hc_out=$(BROXY_BIN="$stand/hc-bin/mock-broxy" BROXY_CONFIG="$stand/hc-config.toml" \
    SYSTEMCTL_BIN="$stand/hc-bin/mock-systemctl" \
    "$kit/broxy-healthcheck.sh" 2>&1)
check_zero_trace "$hc_out"
jq -e '.status == "ok" and .doctor.ok == true and .doctor.mode == "json"
       and .doctor.gate2 == "ready" and .doctor.egress == "allowed"
       and .units["broxy-gate2d.service"].active == true
       and .units["broxy-gate2d.service"].memory_ok == true
       and .units["broxy-proxy.service"].active == true
       and .units["broxy-proxy.service"].memory_max == null
       and .units["broxy-proxy.service"].memory_ok == true
       and .reasons == []' <<<"$hc_out" >/dev/null
echo 'PASS healthcheck healthy JSON + Zero-Trace canary non-leak'

# 2. Boundary memory check: 84.9% (<85%) passes, exact 85.0% fails
hc_849=$(BROXY_BIN="$stand/hc-bin/mock-broxy" BROXY_CONFIG="$stand/hc-config.toml" \
    SYSTEMCTL_BIN="$stand/hc-bin/mock-systemctl" \
    MOCK_G2_MEM_CUR=849 MOCK_G2_MEM_MAX=1000 \
    "$kit/broxy-healthcheck.sh" 2>&1)
check_zero_trace "$hc_849"
jq -e '.status == "ok" and .units["broxy-gate2d.service"].memory_ok == true' <<<"$hc_849" >/dev/null

hc_850_rc=0
hc_850=$(BROXY_BIN="$stand/hc-bin/mock-broxy" BROXY_CONFIG="$stand/hc-config.toml" \
    SYSTEMCTL_BIN="$stand/hc-bin/mock-systemctl" \
    MOCK_G2_MEM_CUR=850 MOCK_G2_MEM_MAX=1000 \
    "$kit/broxy-healthcheck.sh" 2>&1) || hc_850_rc=$?
[[ $hc_850_rc -ne 0 ]]
check_zero_trace "$hc_850"
jq -e '.status == "degraded" and .units["broxy-gate2d.service"].memory_ok == false
       and (.reasons | index("gate2d_mem_high") != null)' <<<"$hc_850" >/dev/null
echo 'PASS healthcheck memory boundary 84.9% OK vs 85.0% degraded'

# 3. Inactive proxy unit fails closed
hc_inact_rc=0
hc_inact=$(BROXY_BIN="$stand/hc-bin/mock-broxy" BROXY_CONFIG="$stand/hc-config.toml" \
    SYSTEMCTL_BIN="$stand/hc-bin/mock-systemctl" \
    MOCK_PX_ACTIVE=inactive MOCK_PX_SUB=dead \
    "$kit/broxy-healthcheck.sh" 2>&1) || hc_inact_rc=$?
[[ $hc_inact_rc -ne 0 ]]
check_zero_trace "$hc_inact"
jq -e '.status == "failed" and .units["broxy-proxy.service"].active == false
       and (.reasons | index("proxy_inactive") != null)' <<<"$hc_inact" >/dev/null
echo 'PASS healthcheck inactive service fails closed'

# 4. Doctor failure fails closed without leaking canaries
hc_dfail_rc=0
hc_dfail=$(BROXY_BIN="$stand/hc-bin/mock-broxy" BROXY_CONFIG="$stand/hc-config.toml" \
    SYSTEMCTL_BIN="$stand/hc-bin/mock-systemctl" \
    MOCK_DOCTOR_MODE=json_fail \
    "$kit/broxy-healthcheck.sh" 2>&1) || hc_dfail_rc=$?
[[ $hc_dfail_rc -ne 0 ]]
check_zero_trace "$hc_dfail"
jq -e '.status == "degraded" and .doctor.ok == false and .doctor.gate2 == "unreachable"
       and (.reasons | index("doctor_failed") != null)' <<<"$hc_dfail" >/dev/null
echo 'PASS healthcheck doctor failure Zero-Trace fail-closed'

# 5. Broxy 0.2.7 text-compat fallback (when doctor --json returns rc=2 unknown option)
hc_txt=$(BROXY_BIN="$stand/hc-bin/mock-broxy" BROXY_CONFIG="$stand/hc-config.toml" \
    SYSTEMCTL_BIN="$stand/hc-bin/mock-systemctl" \
    MOCK_DOCTOR_MODE=text_compat \
    "$kit/broxy-healthcheck.sh" 2>&1)
check_zero_trace "$hc_txt"
jq -e '.status == "ok" and .doctor.ok == true and .doctor.mode == "text"
       and .doctor.gate2 == "ready" and .doctor.egress == "allowed"' <<<"$hc_txt" >/dev/null
echo 'PASS healthcheck broxy 0.2.7 text fallback + Zero-Trace'

# 6. P1 #3: Unknown ActiveState/SubState canary strings map strictly to "unknown" and fail closed
hc_act_c_rc=0
hc_act_c=$(BROXY_BIN="$stand/hc-bin/mock-broxy" BROXY_CONFIG="$stand/hc-config.toml" \
    SYSTEMCTL_BIN="$stand/hc-bin/mock-systemctl" \
    MOCK_G2_ACTIVE=hc_canary_731 \
    "$kit/broxy-healthcheck.sh" 2>&1) || hc_act_c_rc=$?
[[ $hc_act_c_rc -ne 0 ]]
check_zero_trace "$hc_act_c"
jq -e '.status == "failed" and .units["broxy-gate2d.service"].state == "unknown"
       and .units["broxy-gate2d.service"].active == false
       and (.reasons | index("gate2d_state_unknown") != null)' <<<"$hc_act_c" >/dev/null

hc_sub_c_rc=0
hc_sub_c=$(BROXY_BIN="$stand/hc-bin/mock-broxy" BROXY_CONFIG="$stand/hc-config.toml" \
    SYSTEMCTL_BIN="$stand/hc-bin/mock-systemctl" \
    MOCK_G2_ACTIVE=active MOCK_G2_SUB=hc_canary_731 \
    "$kit/broxy-healthcheck.sh" 2>&1) || hc_sub_c_rc=$?
[[ $hc_sub_c_rc -ne 0 ]]
check_zero_trace "$hc_sub_c"
jq -e '.status == "failed" and .units["broxy-gate2d.service"].substate == "unknown"
       and (.reasons | index("gate2d_substate_unknown") != null)' <<<"$hc_sub_c" >/dev/null
echo 'PASS healthcheck ActiveState/SubState canary mapped to unknown and failed closed'

# 7. P1 #4: Exit-0 empty JSON {}, text "DEGRADED", and "Check gate2_socket: DEGRADED" fail closed
for bad_mode in json_empty text_degraded_line text_gate2_degraded; do
    bad_rc=0
    bad_out=$(BROXY_BIN="$stand/hc-bin/mock-broxy" BROXY_CONFIG="$stand/hc-config.toml" \
        SYSTEMCTL_BIN="$stand/hc-bin/mock-systemctl" \
        MOCK_DOCTOR_MODE="$bad_mode" \
        "$kit/broxy-healthcheck.sh" 2>&1) || bad_rc=$?
    [[ $bad_rc -ne 0 ]]
    check_zero_trace "$bad_out"
    jq -e '.doctor.ok == false and (.reasons | index("doctor_unhealthy") != null)' <<<"$bad_out" >/dev/null
done
echo 'PASS healthcheck rejects exit-0 empty JSON {}, text DEGRADED, and gate2_socket DEGRADED'

# 8. Wave 5 P1 #2 + R2 P1 #1/#2: Contradictory JSON/array-nested checks and compound/overall text verdicts fail closed (incl. --quiet-ok)
for bad_mode in \
    json_contradict_g2 \
    json_contradict_g2_rev \
    json_contradict_eg \
    json_nested_subkey \
    json_nested_checks_dict \
    json_nested_checks_list \
    json_dup_key \
    json_checks_array_dict_fail \
    json_checks_nested_array_fail \
    json_checks_array_false \
    json_checks_array_null \
    json_checks_array_dict_false \
    json_checks_array_dict_null \
    json_checks_deep_nested_fail \
    text_ready_slash_degraded \
    text_ready_dash_fail \
    text_egress_slash_denied \
    text_other_check_unhealthy \
    text_pipe_status_degraded \
    text_overall_ok_slash_fail \
    text_status_ok_paren_error \
    text_health_ok_critical \
    text_verdict_ok_down \
    text_overall_ok_false \
    text_overall_fail_code \
    text_status_error_code \
    text_overall_dur_status_fail \
    text_gate2_verifier_paren_degraded \
    text_benign_prefix_smuggle_error; do
    bad_rc=0
    bad_out=$(BROXY_BIN="$stand/hc-bin/mock-broxy" BROXY_CONFIG="$stand/hc-config.toml" \
        SYSTEMCTL_BIN="$stand/hc-bin/mock-systemctl" \
        MOCK_DOCTOR_MODE="$bad_mode" \
        "$kit/broxy-healthcheck.sh" 2>&1) || bad_rc=$?
    [[ $bad_rc -eq 1 ]]
    check_zero_trace "$bad_out"
    jq -e '.status == "degraded" and .doctor.ok == false and (.reasons | index("doctor_unhealthy") != null)' <<<"$bad_out" >/dev/null

    bad_q_rc=0
    bad_q_out=$(BROXY_BIN="$stand/hc-bin/mock-broxy" BROXY_CONFIG="$stand/hc-config.toml" \
        SYSTEMCTL_BIN="$stand/hc-bin/mock-systemctl" \
        MOCK_DOCTOR_MODE="$bad_mode" \
        "$kit/broxy-healthcheck.sh" --quiet-ok 2>&1) || bad_q_rc=$?
    [[ $bad_q_rc -eq 1 ]]
    [[ -n $bad_q_out ]]
    check_zero_trace "$bad_q_out"
    jq -e '.doctor.ok == false and (.reasons | index("doctor_unhealthy") != null)' <<<"$bad_q_out" >/dev/null
done

# Nested healthy JSON, pure positive overall/status, and full realistic healthy broxy doctor text pass cleanly without false positives
for ok_mode in json_nested_healthy text_realistic_healthy text_overall_pure_ok; do
    ok_out=$(BROXY_BIN="$stand/hc-bin/mock-broxy" BROXY_CONFIG="$stand/hc-config.toml" \
        SYSTEMCTL_BIN="$stand/hc-bin/mock-systemctl" \
        MOCK_DOCTOR_MODE="$ok_mode" \
        "$kit/broxy-healthcheck.sh" 2>&1)
    check_zero_trace "$ok_out"
    jq -e '.status == "ok" and .doctor.ok == true and .doctor.gate2 == "ready" and .doctor.egress == "allowed" and .reasons == []' <<<"$ok_out" >/dev/null
    ok_q=$(BROXY_BIN="$stand/hc-bin/mock-broxy" BROXY_CONFIG="$stand/hc-config.toml" \
        SYSTEMCTL_BIN="$stand/hc-bin/mock-systemctl" \
        MOCK_DOCTOR_MODE="$ok_mode" \
        "$kit/broxy-healthcheck.sh" --quiet-ok 2>&1)
    [[ -z $ok_q ]]
done
echo 'PASS healthcheck rejects contradictory JSON/nested checks & READY/DEGRADED text (incl. --quiet-ok) without false positives'

# 9. P2 #3: --quiet-ok is silent on healthy ticks and still emits Zero-Trace JSON alert on degraded ticks
hc_qok=$(BROXY_BIN="$stand/hc-bin/mock-broxy" BROXY_CONFIG="$stand/hc-config.toml" \
    SYSTEMCTL_BIN="$stand/hc-bin/mock-systemctl" \
    "$kit/broxy-healthcheck.sh" --quiet-ok 2>&1)
[[ -z $hc_qok ]]

hc_qdeg_rc=0
hc_qdeg=$(BROXY_BIN="$stand/hc-bin/mock-broxy" BROXY_CONFIG="$stand/hc-config.toml" \
    SYSTEMCTL_BIN="$stand/hc-bin/mock-systemctl" \
    MOCK_G2_MEM_CUR=850 MOCK_G2_MEM_MAX=1000 \
    "$kit/broxy-healthcheck.sh" --quiet-ok 2>&1) || hc_qdeg_rc=$?
[[ $hc_qdeg_rc -ne 0 ]]
check_zero_trace "$hc_qdeg"
jq -e '.status == "degraded" and (.reasons | index("gate2d_mem_high") != null)' <<<"$hc_qdeg" >/dev/null
echo 'PASS healthcheck --quiet-ok silent when healthy and emits JSON alert when degraded'

# 10. Invalid threshold and unexpected/duplicate CLI args fail closed
expect_failure env BROXY_MAX_MEM_PCT=0 "$kit/broxy-healthcheck.sh" >/dev/null
expect_failure "$kit/broxy-healthcheck.sh" --unexpected >/dev/null
expect_failure "$kit/broxy-healthcheck.sh" --quiet-ok --quiet-ok >/dev/null
echo 'PASS healthcheck rejects invalid threshold and unexpected args'

systemctl --user stop broxy-gate2d.service
echo 'PASS isolated drill complete'
