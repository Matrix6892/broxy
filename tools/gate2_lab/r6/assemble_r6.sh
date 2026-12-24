#!/usr/bin/env bash
# Assemble Round 6 balanced dataset strictly on R4 data1 (21,960 rows) + new 1:1 counterfactual pairs.
# Enforces 0 5-gram overlaps across ALL frozen eval sets including E7-multinational, E6, E5, E4, E3, E2,
# 88, public4, Diagonal, NEREL (train/dev/test), Hive, and Redmadrobot.
set -euo pipefail
umask 077

lab=tools/gate2_lab
d=.broxy/gate2-round6
r5=.broxy/gate2-round5
r45=.broxy/gate2-round45
b=.broxy/gate2-round4
prev=.broxy/gate2-round3
old=.broxy/gate2-round2
label=${1:?new data label}
[[ $label =~ ^[a-z][a-z0-9_-]+$ && ! -e $d/$label ]]
dest=$d/$label

export TMPDIR="${TMPDIR:-/dev/shm}"
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
cfg=$lab/r6/experiment.toml
scratch=$(mktemp -d "$TMPDIR/r6asm.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
ready=$scratch/ready
mkdir -p "$ready"

# Verify all sealed upstream corpora & frozen holdouts before assembling
sha256sum --strict --quiet -c "$b/data1/data.sha256" "$r45/cal/frozen.sha256"
(cd "$r5/e7"; sha256sum --strict --quiet -c SHA256SUMS)
(cd "$r5/e6"; sha256sum --strict --quiet -c SHA256SUMS)
(cd "$r45/e5"; sha256sum --strict --quiet -c SHA256SUMS)
(cd "$b/e4"; sha256sum --strict --quiet -c SHA256SUMS)
(cd "$old/models"; sha256sum --strict --quiet -c checked.sha256)

# Use verified prebuilt binaries if provided/present to avoid racing parallel cargo tracks;
# otherwise build offline into isolated scratch cargo dir.
bin_dir="${BROXY_BIN_DIR:-/mnt/vint-build-arena/agent/broxy-main-r5/debug}"
if [[ -x $bin_dir/broxy-gate2d && -x $bin_dir/examples/quality4 && -x $bin_dir/examples/r4_data && -x $bin_dir/examples/e5 && -x $bin_dir/examples/r3_names ]]; then
    bin=$bin_dir
else
    export RUSTC_WRAPPER= CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=2
    export CARGO_TARGET_DIR="$scratch/cargo"
    cargo build -q --offline --locked -p broxy-gate2d --example quality4 --example r4_data --example e5 --example r3_names --bin broxy-gate2d
    bin="$CARGO_TARGET_DIR/debug"
fi

# 1. Combine shortcut-free candidates: non-address pairs from flash/flash_pat_topup/flash_topup2
#    + shortcut-free address v2 pairs (flash_addr_v2) + non-pamyatka patient v2 pairs (flash_pat_v2)
python3 - "$d/flash/pairs.jsonl" "$d/flash_pat_topup/pairs.jsonl" "$d/flash_topup2/pairs.jsonl" \
    "$d/flash_addr_v2/pairs.jsonl" "$d/flash_pat_v2/pairs.jsonl" "$ready/candidates.jsonl" <<'PY'
import json, sys
from pathlib import Path

legacy_paths = [Path(p) for p in sys.argv[1:4]]
addr_v2_path = Path(sys.argv[4])
pat_v2_path = Path(sys.argv[5])
out_path = Path(sys.argv[6])

kept = []
for p in legacy_paths:
    lines = [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines() if l.strip()]
    for i in range(0, len(lines), 2):
        priv, pub = lines[i], lines[i + 1]
        if any(h["kind"] == "address" for h in priv["gold_spans"]):
            continue  # replaced by shortcut-free flash_addr_v2 (P1-3)
        kept.append(priv)
        kept.append(pub)

for p in (addr_v2_path, pat_v2_path):
    lines = [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines() if l.strip()]
    kept.extend(lines)

out_path.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in kept), encoding="utf-8")
print(json.dumps({"combined_candidate_rows": len(kept), "combined_candidate_pairs": len(kept) // 2}))
PY
"$bin/examples/quality4" "$ready/candidates.jsonl" "$ready/cleaned"
q=$ready/cleaned

export UV_CACHE_DIR=$scratch/uv UV_PROJECT_ENVIRONMENT=$scratch/venv UV_PYTHON_DOWNLOADS=never
export UV_CONCURRENT_DOWNLOADS=2 OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 NUMEXPR_NUM_THREADS=1 PYTHONNOUSERSITE=1
uv sync -q --locked --project "$lab/quality4"
uv run --locked --project "$lab/quality4" python "$lab/train4.py" --quality "$q" | tee "$ready/confidence.json"

# 2. Pair-atomic quarantine: if EITHER side of pair-r6-J-I is dropped by MinHash or flagged by Cleanlab, drop BOTH sides
python3 - "$q/accepted.jsonl" "$q/predictions.jsonl" "$q/report.json" "$ready/consensus.jsonl" <<'PY'
import json, sys
from pathlib import Path

acc = [json.loads(l) for l in Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()]
preds = [json.loads(l) for l in Path(sys.argv[2]).read_text(encoding="utf-8").splitlines()]
rep = json.loads(Path(sys.argv[3]).read_text(encoding="utf-8"))
susp_ids = {preds[i]["id"] for i in rep["suspicious_indices"]}

def pair_stem(cid: str):
    if cid.startswith("pair-r6-"):
        return cid.rsplit("-", 1)[0]
    return None

bad_stems = {pair_stem(cid) for cid in susp_ids if pair_stem(cid)}
by_stem = {}
for r in acc:
    cid = r["id"]
    if cid in susp_ids:
        continue
    st = pair_stem(cid)
    if st is None or st in bad_stems:
        continue
    by_stem.setdefault(st, {})[cid.rsplit("-", 1)[1]] = r

kept_pairs = 0
with Path(sys.argv[4]).open("w", encoding="utf-8") as f:
    for st in sorted(by_stem):
        pair = by_stem[st]
        if "private" in pair and "public" in pair:
            f.write(json.dumps(pair["private"], ensure_ascii=False) + "\n")
            f.write(json.dumps(pair["public"], ensure_ascii=False) + "\n")
            kept_pairs += 1
print(json.dumps({"consensus_pairs": kept_pairs, "quarantined_stems": len(bad_stems),
                  "minhash_flagged_rows": rep.get("flagged_rows", 0),
                  "groups_by_reason": rep.get("groups_by_reason", {})}))
PY

# 3. 5-gram exclusion via e5 against NEREL (train/dev/test) + Hive + Redmadrobot + ALL frozen corpora + E5 + E6 + E7-multinational
mkdir -p "$scratch"/{inputs,nerel}
cp "$b"/e4/inputs/* "$scratch/inputs/"
if [[ ! -e $scratch/inputs/train.csv ]]; then
    bash "$lab/e4/fetch.sh" train "$scratch/inputs"
fi
(cd "$scratch/inputs"; sha256sum --quiet --strict -c "$(realpath "$OLDPWD/$lab/e4/downloads.sha256")")
rev=$(cat "$lab/nerel.rev")
tar -xzf "$old/sealed/nerel.tgz" --no-same-owner --no-same-permissions --strip-components=2 -C "$scratch/nerel" \
    --wildcards "NEREL-$rev/NEREL-v1.1/"{dev,test,train}"/*.txt"

mapfile -t refs < <(cut -c67- "$b/e4/comparisons.sha256" | grep -E '\.(jsonl|tsv|txt|ru|os|sql)$')
refs+=(
    "$b/data1"/{train,new,consensus}.jsonl
    "$r45/cal/rows.tsv"
    "$b/e4/e4.jsonl"
    "$b/public4/controls.jsonl"
    "$lab/r45/clean.txt"
    "$r45/e5/holdout.jsonl"
    "$r5/e6/holdout.jsonl"
    "$r5/e7/holdout.jsonl"
)

# Split into privates and publics so minimal-edit counterfactual twins do not self-collide in e5
# (every row is still checked for 0 5-gram overlaps against ALL external/protected corpora & distinct peers).
python3 - "$ready/consensus.jsonl" "$scratch/in_priv.jsonl" "$scratch/in_pub.jsonl" <<'PY'
import json, sys
from pathlib import Path
rows = [json.loads(l) for l in Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()]
privs = [r for r in rows if r["gold_spans"]]
pubs = [r for r in rows if not r["gold_spans"]]
sent_clean = {"id": "__sentinel_clean__", "text": "Краткая служебная заглушка для раздельной проверки списков без совпадений.", "gold_spans": [], "must_preserve": []}
sent_priv = {"id": "__sentinel_priv__", "text": "Служебная метка Заглушка Тестовая для раздельной проверки списков.", "gold_spans": [{"kind": "person", "substring": "Заглушка Тестовая"}], "must_preserve": []}
Path(sys.argv[2]).write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in privs + [sent_clean]), encoding="utf-8")
Path(sys.argv[3]).write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in pubs + [sent_priv]), encoding="utf-8")
PY

"$bin/examples/e5" "$scratch/in_priv.jsonl" "$scratch/kept_priv.jsonl" "$scratch/nerel" "${refs[@]}" > "$ready/disjoint_priv.json"
"$bin/examples/e5" "$scratch/in_pub.jsonl" "$scratch/kept_pub.jsonl" "$scratch/nerel" "${refs[@]}" > "$ready/disjoint_pub.json"
jq -c 'del(.shared_before,.reference_counts)' "$ready/disjoint_priv.json" "$ready/disjoint_pub.json"
jq -e '.remaining_overlaps==0' "$ready/disjoint_priv.json" >/dev/null
jq -e '.remaining_overlaps==0' "$ready/disjoint_pub.json" >/dev/null
jq -c 'select(.id != "__sentinel_clean__" and .id != "__sentinel_priv__")' "$scratch/kept_priv.jsonl" "$scratch/kept_pub.jsonl" > "$scratch/e5_kept.jsonl"

# 4. Pair-atomic merge after e5 filter, appending all surviving 1:1 pairs to R4 data1's PAIRED tail!
python3 - "$scratch/e5_kept.jsonl" "$b/data1/train.jsonl" "$b/data1/assembly.json" \
    "$ready/new_pairs.jsonl" "$ready/new_clean.jsonl" "$scratch/draft.jsonl" "$scratch/start.txt" <<'PY'
import json, sys
from pathlib import Path

kept = [json.loads(l) for l in Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()]
r4_rows = [json.loads(l) for l in Path(sys.argv[2]).read_text(encoding="utf-8").splitlines()]
r4_asm = json.loads(Path(sys.argv[3]).read_text(encoding="utf-8"))
base_pf = int(r4_asm["paired_from"])

by_stem = {}
for r in kept:
    cid = r["id"]
    if cid.startswith("pair-r6-"):
        st, side = cid.rsplit("-", 1)
        by_stem.setdefault(st, {})[side] = r

new_pairs = []
for st in sorted(by_stem):
    p = by_stem[st]
    if "private" in p and "public" in p:
        new_pairs.append(p["private"])
        new_pairs.append(p["public"])

Path(sys.argv[4]).write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in new_pairs), encoding="utf-8")
Path(sys.argv[5]).write_text("", encoding="utf-8")

r4_singles = r4_rows[:base_pf]
r4_pairs = r4_rows[base_pf:]
new_pf = len(r4_singles)
Path(sys.argv[7]).write_text(str(new_pf), encoding="utf-8")

with Path(sys.argv[6]).open("w", encoding="utf-8") as f:
    for r in r4_singles + r4_pairs + new_pairs:
        f.write(json.dumps(r, ensure_ascii=False) + "\n")

print(json.dumps({"r4_singles": len(r4_singles), "r4_pairs": len(r4_pairs) // 2,
                  "new_pairs": len(new_pairs) // 2, "new_pf": new_pf}))
PY

: > "$scratch/exclude.txt"
jq -Rc '{text:split("\t")[1]}' "$r45/cal/rows.tsv" > "$scratch/cal.jsonl"
protected=(
    "$r5/e7/holdout.jsonl"
    "$r5/e6/holdout.jsonl"
    "$r45/e5/holdout.jsonl"
    "$lab/attack.toml"
    "$b/e4/e4.jsonl"
    "$b/public4/controls.jsonl"
    "$prev/names/e3.jsonl"
    "$prev/public"/{medical,offers}.jsonl
    "$prev/data1"/{val,holdout}.jsonl
    "$old/input"/{ru_gray_zone_corpus,challenge}.jsonl
    "$old/data1/holdout.jsonl"
)

"$bin/examples/r4_data" finish "$scratch" "$scratch/cal.jsonl" "${protected[@]}" | tee "$ready/assembly.json"
mv "$scratch/train.jsonl" "$ready/"
cp "$prev/data1"/{val,holdout}.jsonl "$ready/"
start=$(jq -er .paired_from "$ready/assembly.json")
sed "s/^paired_from = .*/paired_from = $start/" "$cfg" > "$ready/assembled.toml"

# 5. Tokenizer preflight + NEREL check (all 3 splits + E3) + hard R6 balance/overlap invariants (no assert)
tok=$old/models/RuModernBERT-base/tokenizer.json
cmp "$tok" "$old/models/RuModernBERT-small/tokenizer.json"
"$bin/broxy-gate2d" preflight "$tok" "$ready/train.jsonl" 2048
"$bin/broxy-gate2d" preflight "$tok" "$ready/val.jsonl" 512
mkdir -p "$scratch/nerel_full" "$scratch/nerel_e3"
cp "$old/sealed/nerel.tgz" "$scratch/nerel_full/"
(
    cd "$scratch/nerel_full"
    sha256sum --strict -c "$(realpath "$OLDPWD/$lab/nerel.sha256")"
    tar -xzf nerel.tgz --no-same-owner --no-same-permissions --strip-components=2 \
        --wildcards "NEREL-$rev/NEREL-v1.1/"{test,dev,train}"/*.txt" \
        "NEREL-$rev/NEREL-v1.1/train/*.ann"
)
cp "$prev/names/e3.jsonl" "$scratch/nerel_e3/"
(cd "$scratch/nerel_e3"; sha256sum --strict -c "$(realpath "$OLDPWD/$prev/names/e3.sha256")")
"$bin/examples/r3_names" check "$scratch/nerel_full" "$scratch/nerel_e3" "$ready/train.jsonl" "$ready/val.jsonl" | tee "$ready/nerel.txt"

python3 "$lab/r6/check_invariants_r6.py" "$ready" "$r45/cal/rows.tsv" "${protected[@]}"

# 6. Seal Round 6 evidence manifest (including E7-multinational) and immutable data6 directory
mkdir -p "$d/evidence"
sha256sum \
    "$old/evidence/seal.sha256" \
    "$old/evidence/runtime.sha256" \
    "$r45/e5/SHA256SUMS" "$r45/e5/holdout.jsonl" \
    "$r5/e6/SHA256SUMS" "$r5/e6/holdout.jsonl" \
    "$r5/e7/SHA256SUMS" "$r5/e7/holdout.jsonl" \
    "$b/e4/e4.jsonl" \
    "$r45/cal/rows.tsv" \
    "$r45/evidence/e4-labels.json" > "$d/evidence/seal.sha256"
sha256sum --strict --quiet -c "$d/evidence/seal.sha256"

mkdir -p "$dest"
cp -r "$ready/." "$dest/"
sha256sum "$cfg" "$lab/quality4/uv.lock" "$lab/train4.py" "$lab/r6/check_invariants_r6.py" "$tok" \
    "$b/data1/train.jsonl" "$d/flash/decode.json" "$d/flash_pat_topup/decode.json" "$d/flash_topup2/decode.json" \
    "$d/flash_addr_v2/decode.json" "$d/flash_pat_v2/decode.json" "$dest"/*.{json,jsonl,txt,toml} "$dest/cleaned/"* > "$dest/data.sha256"
sha256sum "${protected[@]}" "$r45/cal/rows.tsv" "$dest/data.sha256" > "$dest/split.sha256"
sha256sum --strict --quiet -c "$dest/split.sha256" "$dest/data.sha256"
wc -l "$dest"/*.jsonl
