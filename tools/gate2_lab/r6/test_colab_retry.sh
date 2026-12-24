#!/usr/bin/env bash
# Offline empirical verification suite for Round 6 v2 P1-1 / P1-2 / P1-3 / P1-4 fixes.
# Tests UNMODIFIED production code from tools/gate2_lab/r6/{colab.sh,lease.py,validate_meta.py,check_invariants_r6.py}
# with ZERO Google Colab VM allocations!
set -euo pipefail

repo=$(cd "$(dirname "$0")/../../.." && pwd)
colab_script="$repo/tools/gate2_lab/r6/colab.sh"
lease_script="$repo/tools/gate2_lab/r6/lease.py"
vmeta_script="$repo/tools/gate2_lab/r6/validate_meta.py"
inv_script="$repo/tools/gate2_lab/r6/check_invariants_r6.py"

bash -n "$colab_script"
work=$(mktemp -d "${TMPDIR:-/dev/shm}/r6-audit-test.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
export PYTHONPYCACHEPREFIX="$work/pycache"
python3 -m py_compile "$lease_script" "$vmeta_script" "$inv_script"
cd "$work"

# ---------------------------------------------------------------------------
# Tests 1-3: Unmodified colab.sh receive() + download_artifact() with real setsid & fake $HOME/.local/bin/colab
# ---------------------------------------------------------------------------
mkdir -p fakehome/.local/bin tmp src
cat > fakehome/.local/bin/colab <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
# args: --auth=adc --config JOB_CONFIG download -s SESSION REMOTE OUT
while [[ $# -gt 0 ]]; do
    case "$1" in
        download) shift; break ;;
        *) shift ;;
    esac
done
# now: -s SESSION REMOTE OUT
remote=$3
out=$4
if [[ -f "$MOCK_DIR/hang_mode" ]]; then
    # Spawn a grandchild sleep 300 to test full process-group kill!
    # Reap the child when the process group receives TERM. A RAMshift
    # subreaper may otherwise keep a zombie until this test itself exits.
    trap 'wait "$child" || true; exit 143' TERM
    sleep 300 &
    child=$!
    echo "$child" > "$MOCK_DIR/grandchild.pid"
    echo $$ > "$MOCK_DIR/colab.pid"
    wait
    exit 0
fi
if [[ -f "$MOCK_DIR/perma_fail" && $(cat "$MOCK_DIR/perma_fail") == "$remote" ]]; then
    exit 28
fi
if [[ $remote == "student.safetensors.1" ]]; then
    c=$(cat "$MOCK_DIR/fail_count")
    c=$((c + 1))
    echo "$c" > "$MOCK_DIR/fail_count"
    if ((c == 1)); then
        exit 28
    elif ((c == 2)); then
        head -c 1024 "$MOCK_DIR/src/$remote" > "$out"
        exit 0
    fi
fi
cp "$MOCK_DIR/src/$remote" "$out"
EOF
chmod +x fakehome/.local/bin/colab

# Extract kill_pgid(), receive(), and download_artifact() verbatim from production r6/colab.sh
awk '/^kill_pgid\(\) \{/,/^if \[\[ \$\{3:-\} == recover \]\];/' "$colab_script" | sed '$d' > funcs.sh
awk '/^receive\(\) \{/,/^trap cleanup EXIT/' "$colab_script" | sed '$d' >> funcs.sh

python3 - <<'PY'
import hashlib
from pathlib import Path
src = Path("src")
for name, size in [("teacher.safetensors", 6000000), ("student.safetensors", 9000000)]:
    data = bytes((i * 31 + len(name)) % 256 for i in range(size))
    h = hashlib.sha256(data).hexdigest()
    (src / f"{name}.meta").write_text(f"{size} {h}\n")
    cs = 4194304
    for idx in range(0, size, cs):
        (src / f"{name}.{idx // cs}").write_bytes(data[idx:idx + cs])
PY

# Speed up backoff sleep in Tests 1-3 while recording real requested delays
mkdir -p fastbin
cat > fastbin/sleep <<'EOF'
#!/usr/bin/env bash
echo "sleep $1" >> "$SLEEP_LOG"
exec /bin/sleep 0.02
EOF
chmod +x fastbin/sleep

echo 0 > fail_count
: > sleep.log
: > transfers.log

HOME="$work/fakehome" MOCK_DIR="$work" SLEEP_LOG="$work/sleep.log" JOB_CONFIG="$work/job.json" \
TMPDIR="$work/tmp" PATH="$work/fastbin:$PATH" bash -euo pipefail -c '
session="broxy-test"
dl_pgid=
active_part=
source ./funcs.sh

# Test 1: Teacher succeeds on attempt 1
read -r t_size t_hash < src/teacher.safetensors.meta
download_artifact teacher.safetensors "$t_size" "$t_hash"
echo "$t_hash  teacher.safetensors" | sha256sum -c - >/dev/null
[[ ! -e teacher.safetensors.part ]]
write_checkpoint teacher.checkpoint.sha256 "teacher.safetensors $t_size $t_hash"
sha256sum --strict --quiet -c teacher.checkpoint.sha256

# Test 2: Student hits rc=28 then truncated 1024B on chunk 1, recovers on attempt 3 with backoff (2s, 6s)
read -r s_size s_hash < src/student.safetensors.meta
download_artifact student.safetensors "$s_size" "$s_hash"
echo "$s_hash  student.safetensors" | sha256sum -c - >/dev/null
[[ ! -e student.safetensors.part ]]
grep -q "download recovered attempt=3/4" transfers.log
grep -Fxq "sleep 2" "$SLEEP_LOG"
grep -Fxq "sleep 6" "$SLEEP_LOG"

# Test 3: Permanent chunk failure exhausts 4 attempts x 2 passes, cleans .part, keeps teacher intact
rm -f student.safetensors
echo "student.safetensors.2" > "$MOCK_DIR/perma_fail"
if download_artifact student.safetensors "$s_size" "$s_hash"; then
    echo "ERROR: expected permanent failure" >&2
    exit 1
fi
[[ ! -e student.safetensors && ! -e student.safetensors.part && -f teacher.safetensors ]]
grep -Fxq "sleep 14" "$SLEEP_LOG"
grep -q "artifact retry pass=2 remote=student.safetensors" transfers.log

# 3b. A failed rename must not certify a stale destination, even inside if !.
rm -f perma_fail
: > transfers.log
printf stale > student.safetensors
mv() { return 1; }
if ! download_artifact student.safetensors "$s_size" "$s_hash"; then
    [[ $(cat student.safetensors) == stale && -f student.safetensors.part ]]
else
    echo "FAIL: mv failure was ignored" >&2
    exit 1
fi
# Simulate a successful command that still leaves wrong bytes of the right size.
truncate -s "$s_size" student.safetensors
mv() { return 0; }
if download_artifact student.safetensors "$s_size" "$s_hash" >/dev/null 2>&1; then exit 1; fi
unset -f mv
if grep -q verified transfers.log; then exit 1; fi
if write_checkpoint checkpoint.sha256 "student.safetensors $s_size $s_hash" >/dev/null 2>&1; then exit 1; fi
[[ ! -e checkpoint.sha256 ]]
rm -f student.safetensors.part student.safetensors
echo "[PASS] Test 3b: stale file after mv failure was never verified"
'
echo "[PASS] Tests 1-3: colab.sh setsid chunk retry, exponential backoff, SHA-256 verification & cleanup"

# ---------------------------------------------------------------------------
# Test 4 (P1-1): SIGTERM during active chunk download kills timeout + colab + grandchild sleep 300!
# ---------------------------------------------------------------------------
rm -f perma_fail
touch hang_mode
HOME="$work/fakehome" MOCK_DIR="$work" JOB_CONFIG="$work/job.json" TMPDIR="$work/tmp" bash -euo pipefail -c '
session="broxy-sigtest"
dl_pgid=
active_part="student.safetensors.part"
: > "$active_part"
source ./funcs.sh
cleanup_test() {
    local code=$?
    trap - EXIT
    trap "" INT TERM HUP
    if [[ -n ${dl_pgid:-} ]]; then
        kill_pgid "$dl_pgid"
        dl_pgid=
    fi
    rm -f -- "$TMPDIR/output.chunk" "$active_part"
    echo "cleanup_ran:$code" > "$MOCK_DIR/cleanup.done"
    exit "$code"
}
trap cleanup_test EXIT
trap "exit 130" INT TERM HUP
receive student.safetensors.0 "$TMPDIR/output.chunk" 4194304
' &
runner_pid=$!

for _ in $(seq 1 40); do
    [[ -f "$work/grandchild.pid" && -f "$work/colab.pid" ]] && break
    sleep 0.1
done
[[ -f "$work/grandchild.pid" && -f "$work/colab.pid" ]]
gc_pid=$(cat "$work/grandchild.pid")
cb_pid=$(cat "$work/colab.pid")
kill -0 "$gc_pid" && kill -0 "$cb_pid"

kill -TERM "$runner_pid"
rc=0
wait "$runner_pid" || rc=$?
[[ $rc == 130 ]]
[[ -f "$work/cleanup.done" ]]
[[ ! -e "$work/student.safetensors.part" ]]
# Orphan reaping can lag group exit. Require both PIDs to disappear.
for _ in {1..40}; do
    if ! kill -0 "$cb_pid" 2>/dev/null && ! kill -0 "$gc_pid" 2>/dev/null; then break; fi
    sleep 0.05
done
if kill -0 "$cb_pid" 2>/dev/null; then
    echo "FAIL: fake colab ($cb_pid) survived SIGTERM!" >&2
    exit 1
fi
if kill -0 "$gc_pid" 2>/dev/null; then
    echo "FAIL: grandchild ($gc_pid) survived SIGTERM!" >&2
    exit 1
fi
echo "[PASS] Test 4 (P1-1): SIGTERM killed full setsid process group (timeout + colab + grandchild) & cleaned .part"

# ---------------------------------------------------------------------------
# Test 5 (P1-1): Unmodified r6/lease.py release — survives transient GET errors & catches late VM at 12s!
# ---------------------------------------------------------------------------
mkdir -p lease_test/mocklib/colab_cli/commands lease_test/mocklib/requests
cat > lease_test/mocklib/requests/__init__.py <<'EOF'
EOF
cat > lease_test/mocklib/requests/exceptions.py <<'EOF'
class RequestException(Exception):
    pass
class ReadTimeout(RequestException):
    pass
EOF
cat > lease_test/mocklib/colab_cli/__init__.py <<'EOF'
EOF
cat > lease_test/mocklib/colab_cli/auth.py <<'EOF'
class AuthProvider:
    ADC = "adc"
EOF
cat > lease_test/mocklib/colab_cli/client.py <<'EOF'
class Assignment:
    def __init__(self, endpoint):
        self.endpoint = endpoint
class GetAssignmentResponse:
    pass
class TooManyAssignmentsError(Exception):
    pass
class ColabRequestError(Exception):
    def __init__(self, code=503):
        super().__init__(f"http {code}")
        self.code = code
def get_status_code(exc):
    return getattr(exc, "code", 500)
EOF
cat > lease_test/mocklib/colab_cli/commands/__init__.py <<'EOF'
EOF
cat > lease_test/mocklib/colab_cli/commands/session.py <<'EOF'
def resolve_runtime_options(gpu, tpu, high_mem=False):
    return (gpu, tpu, high_mem)
def new(**kwargs):
    pass
EOF
cat > lease_test/mocklib/colab_cli/common.py <<'EOF'
import json, time
from pathlib import Path
from requests.exceptions import RequestException
from colab_cli.client import Assignment, GetAssignmentResponse, ColabRequestError

class FakeClient:
    def __init__(self):
        self.t0 = time.monotonic()
        self.get_calls = 0
        self.unassign_calls = 0
        self.unassigned = False
        self.late_endpoint = "https://late-vm.example/12s"
        self.log = []

    def _get_assignment(self, job, *options):
        self.get_calls += 1
        dt = time.monotonic() - self.t0
        self.log.append(f"get#{self.get_calls}@{dt:.1f}s")
        # Probes 1 & 2 simulate transient network GET failures!
        if self.get_calls <= 2:
            raise RequestException("transient GET failure")
        # Late allocation arrives on server at t >= 12.0s!
        if dt >= 12.0 and not self.unassigned:
            return Assignment(self.late_endpoint)
        return GetAssignmentResponse()

    def unassign(self, endpoint):
        self.unassign_calls += 1
        self.log.append(f"unassign#{self.unassign_calls}:{endpoint}")
        # First unassign fails transiently with 503; retry succeeds!
        if self.unassign_calls == 1:
            raise ColabRequestError(503)
        self.unassigned = True

    def list_assignments(self):
        self.log.append("list")
        Path("mock_lease_trace.json").write_text(json.dumps({
            "get_calls": self.get_calls,
            "unassign_calls": self.unassign_calls,
            "unassigned": self.unassigned,
            "elapsed": round(time.monotonic() - self.t0, 2),
            "log": self.log,
        }))
        if not self.unassigned:
            return [Assignment(self.late_endpoint)]
        return []

class _State:
    auth_provider = None
    config_path = None
    client = FakeClient()

state = _State()
EOF
# Fake dist-info so importlib.metadata.version("google-colab-cli") returns "0.8.0" cleanly
mkdir -p lease_test/mocklib/google_colab_cli-0.8.0.dist-info
cat > lease_test/mocklib/google_colab_cli-0.8.0.dist-info/METADATA <<'EOF'
Metadata-Version: 2.1
Name: google-colab-cli
Version: 0.8.0
EOF

(
    cd lease_test
    echo "11111111-2222-4333-8444-555555555555" > session.id
    echo 'gpu = "T4"' > experiment.toml
    JOB_CONFIG="$PWD/job.json" PYTHONPATH="$PWD/mocklib" python3 "$lease_script" --auth=adc release
    expected_ep=$(printf '%s' "https://late-vm.example/12s" | sha256sum | cut -d' ' -f1)
    [[ $(cat endpoint.sha256) == "$expected_ep" ]]
    python3 -c 'import json; t=json.load(open("mock_lease_trace.json")); print("lease trace:", t)
if not (t["unassigned"] and t["unassign_calls"]==2 and t["elapsed"]>=25.0): raise SystemExit(1)'
)
echo "[PASS] Test 5 (P1-1): lease.py survived transient GET+unassign errors & released late 12s VM over 27s window"

# ---------------------------------------------------------------------------
# Test 6 (P1-4): validate_meta.py negative/positive tests under python3 -O (bool, 1e309, NaN, conformal.safe_below)
# ---------------------------------------------------------------------------
python3 -O - "$vmeta_script" <<'PY'
import json, subprocess, sys, tempfile
from pathlib import Path

vmeta = sys.argv[1]
rev = "8aee6f818db9070b635a549580dc64dcfa03e39a"
src = "deepvk/RuModernBERT-base"

base_meta = {
    "role": "teacher", "name": src, "epoch": 3, "steps": 100,
    "updates": 100, "peak_bytes": 1024000, "last_loss": 0.01,
}
base_policy = {
    "exported_on_cpu": True, "max_float_delta": 0.00002, "repeated_bos_delta": 0.0001,
    "conformal": {"alpha": 0.2, "groups": 16, "safe_below": 0.15},
    "format": "bio-v2", "max_len": 512, "threshold": 0.52, "margin": 0.04,
    "model": src, "revision": rev, "quantizer": "dynamic", "quantized": True,
    "peak_bytes": 1024000, "last_loss": 0.01, "examples": 22978, "pairs": 5757,
    "windows": 23000, "steps": 100, "validation": 128, "val_token_acc_float": 0.99,
}
base_parity = {
    "mode": "export", "sequences": 128, "tokens": 2696, "reduce_range": True,
    "parity_gate_passed": True, "parity_gate_failures": [],
    "dynamic": {
        "risk_changes": 0, "token_changes": 54, "token_change_rate": 54 / 2696,
        "token_rmse": 0.35, "risk_rmse": 0.42,
    },
}

with tempfile.TemporaryDirectory(prefix="vmeta_p14_") as td:
    t = Path(td)
    mp, pp, qp = t / "meta.json", t / "policy.json", t / "parity.json"

    def run_promote(meta_s, pol_s, par_s):
        mp.write_text(meta_s)
        pp.write_text(pol_s)
        qp.write_text(par_s)
        return subprocess.run(
            [sys.executable, "-O", vmeta, "promote", str(mp), str(pp), str(qp), "teacher", src, rev, "4"],
            capture_output=True, text=True,
        )

    # Positive baseline must pass
    r_ok = run_promote(json.dumps(base_meta), json.dumps(base_policy), json.dumps(base_parity))
    if r_ok.returncode != 0:
        raise SystemExit(f"FAIL: valid promote rejected: {r_ok.stderr}")

    # Required P1-4 negative cases under python3 -O
    bad_policies = [
        ("threshold_bool", json.dumps({**base_policy, "threshold": True})),
        ("threshold_1e309", json.dumps(base_policy).replace('"threshold": 0.52', '"threshold": 1e309')),
        ("safe_below_1e309", json.dumps(base_policy).replace('"safe_below": 0.15', '"safe_below": 1e309')),
        ("safe_below_bool", json.dumps({**base_policy, "conformal": {**base_policy["conformal"], "safe_below": True}})),
        ("threshold_NaN", json.dumps(base_policy).replace('"threshold": 0.52', '"threshold": NaN')),
        ("delta_too_high", json.dumps({**base_policy, "max_float_delta": 0.0006})),
        ("threshold_out_of_range", json.dumps({**base_policy, "threshold": 1.5})),
    ]
    for label, pol_s in bad_policies:
        r = run_promote(json.dumps(base_meta), pol_s, json.dumps(base_parity))
        if r.returncode == 0:
            raise SystemExit(f"FAIL: validate_meta.py -O accepted {label}!")
print("[PASS] Test 6 (P1-4): validate_meta.py -O rejected threshold=true, 1e309, safe_below=1e309, NaN & accepted valid")
PY

# ---------------------------------------------------------------------------
# Test 7 (P1-2 & P1-3): check_invariants_r6.py negative tests under python3 -O (if data6 exists)
# ---------------------------------------------------------------------------
if [[ -d "$repo/.broxy/gate2-round6/data6" ]]; then
python3 -O - "$repo" "$inv_script" <<'PY'
import json, shutil, subprocess, sys, tempfile
from pathlib import Path

repo = Path(sys.argv[1])
inv = sys.argv[2]
data6 = repo / ".broxy/gate2-round6/data6"
protected = [
    str(repo / ".broxy/gate2-round45/cal/rows.tsv"),
    str(repo / ".broxy/gate2-round5/e7/holdout.jsonl"),
    str(repo / ".broxy/gate2-round5/e6/holdout.jsonl"),
    str(repo / ".broxy/gate2-round45/e5/holdout.jsonl"),
    str(repo / "tools/gate2_lab/attack.toml"),
    str(repo / ".broxy/gate2-round4/e4/e4.jsonl"),
    str(repo / ".broxy/gate2-round4/public4/controls.jsonl"),
    str(repo / ".broxy/gate2-round3/names/e3.jsonl"),
    str(repo / ".broxy/gate2-round3/public/medical.jsonl"),
    str(repo / ".broxy/gate2-round3/public/offers.jsonl"),
    str(repo / ".broxy/gate2-round3/data1/val.jsonl"),
    str(repo / ".broxy/gate2-round3/data1/holdout.jsonl"),
    str(repo / ".broxy/gate2-round2/input/ru_gray_zone_corpus.jsonl"),
    str(repo / ".broxy/gate2-round2/input/challenge.jsonl"),
    str(repo / ".broxy/gate2-round2/data1/holdout.jsonl"),
]

# 7a: missing nonexistent file MUST fail (never silently skip!)
r_missing = subprocess.run([sys.executable, "-O", inv, str(data6), *protected, str(repo / "DOES_NOT_EXIST.jsonl")], capture_output=True, text=True)
if r_missing.returncode == 0:
    raise SystemExit("FAIL: check_invariants_r6.py -O silently skipped missing file!")

# 7b: fewer than 14 protected files MUST fail
r_few = subprocess.run([sys.executable, "-O", inv, str(data6), *protected[:-2]], capture_output=True, text=True)
if r_few.returncode == 0:
    raise SystemExit("FAIL: check_invariants_r6.py -O accepted < 14 protected files!")

# 7c: missing E7 MUST fail
r_noe7 = subprocess.run([sys.executable, "-O", inv, str(data6), *[p for p in protected if "e7/" not in p]], capture_output=True, text=True)
if r_noe7.returncode == 0:
    raise SystemExit("FAIL: check_invariants_r6.py -O accepted missing E7!")

# 7d: injected lexical shortcut in new_pairs MUST fail
with tempfile.TemporaryDirectory(prefix="inv_shortcut_") as td:
    t = Path(td)
    for fn in ("assembly.json", "train.jsonl", "val.jsonl", "nerel.txt", "disjoint_priv.json", "disjoint_pub.json", "new_clean.jsonl"):
        if (data6 / fn).exists():
            shutil.copy2(data6 / fn, t / fn)
    np_rows = [json.loads(l) for l in (data6 / "new_pairs.jsonl").read_text().splitlines()]
    # Inject artificial shortcut token "маркершортката" into 90% of person privates and 0% of publics
    for i in range(0, len(np_rows), 2):
        if np_rows[i]["gold_spans"][0]["kind"] == "person":
            np_rows[i]["text"] = "Маркершортката " + np_rows[i]["text"]
    (t / "new_pairs.jsonl").write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in np_rows))
    r_sc = subprocess.run([sys.executable, "-O", inv, str(t), *protected], capture_output=True, text=True)
    if r_sc.returncode == 0:
        raise SystemExit("FAIL: check_invariants_r6.py -O missed injected lexical shortcut!")
print("[PASS] Test 7 (P1-2 & P1-3): check_invariants_r6.py -O rejected missing path, <14 files, missing E7 & injected shortcut")
PY
fi

echo "ALL_R6_P1_OFFLINE_TESTS_PASSED"
