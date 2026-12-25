# Broxy Gate 2 · Round 6 · Track 1 (Axis A): Counterfactual Boundary Distillation & `ft6` Pre-Colab Prep (v2 — Post-Audit Hardened)

**Date:** 2026-12-24  
**Status:** **READY FOR FINAL PRE-COLAB APPROVAL (`Sol 6.2 XHigh`) — HARD STOP BEFORE COLAB ENFORCED** (`0` Colab VMs allocated; no `session.id`, `endpoint.sha256`, or `released` in `.broxy/gate2-round6/ft6/`).  
**Exact v2 `review.sha256`:**
```text
81a84ced94fa2d25d675e8d9aceef81d091b743880b32dbb1e80e2d7fc694e88  .broxy/gate2-round6/ft6/review.sha256
```
*(Grouped: `81a84ced 94fa2d25 d675e8d9 aceef81d 091b7438 80b32dbb 1e80e2d7 fc694e88`)*

---

## 1. Ownership, Safety Boundary & Pre-Colab Audit Closure (`Sol 6.2 XHigh`)

- **Exclusive write paths honored:** ONLY `tools/gate2_lab/r6/` and `.broxy/gate2-round6/`.
- **Untouched:** `crates/`, `tools/visual-lab/`, `tools/bitwarden-lab/`, `tools/gate2_lab/r6_cascade/`, `tools/gate2_lab/colab.sh`, `tools/gate2_lab/lease.py`, `Cargo.toml`/`Cargo.lock`, `.broxy/gate2-candidate/`, `~/.config/broxy/broxy.toml`, and `.git/`.
- **Zero-PII DeepSeek API discipline:** All API calls ran strictly through `tools/gate2_lab/flash4/transport.sh` (`model: "deepseek-flash"`, `thinking: {"type": "enabled"}`, `reasoning_effort: "high"`) with abstract `[X]` slots and public geographic region names only; `DEEPSEEK_API_KEY` was never read or printed; all raw responses including `reasoning_content` remain exclusively inside `.broxy/gate2-round6/{pilot,flash,flash_pat_topup,flash_topup2,flash_addr_v2,flash_pat_v2}/` and **never** enter `train.jsonl` or `val.jsonl` (`leak_hits = 0`).

### Closure of All 4 P1 Blockers from `Sol 6.2 XHigh` Pre-Colab Audit

| Blocker | Finding | Concrete v2 Fix | Empirical Verification |
|---|---|---|---|
| **P1-3 (Chief ML Fix)** | 100% `адрес` + `кв.` + `д.` shortcut in 122 v1 `address` pairs (plus `лет` 83% in `employee` and `памят*` 70% in `patient`). | Replaced all v1 `address` pairs with 165 fresh shortcut-free pairs (`flash_r6_addr_v2.py`: 80% zero-`адрес` + 20% symmetric-`адрес`, 7 residential formats); diversified `employee` slots (birth year / hire year / badge / pass / shift); added 18 non-`памятка` `patient` pairs (`flash_r6_pat_v2.py`); added automated per-class token+stem shortcut detector in `check_invariants_r6.py`. | In final `data6` (`110` `address` pairs): `кв. = 9.1%`, `д. = 9.1%`, `ул. = 18.2%`, **no-apartment = `79.1%`** (`>= 60%`), **no-`адрес` = `84.5%`** (`>= 60%`), **`адрес*` = `15.5%` priv vs `15.5%` pub (`0.0%` gap!)**; across ALL 5 classes **`shortcut_violations = 0`**; `Test 7d` under `python3 -O` rejects injected shortcut (`PASS`). |
| **P1-1 (Colab Reliability & Release)** | Subshell backgrounding in `colab.sh` risked leaving `timeout`/`colab` alive on `SIGINT`/`SIGTERM`; `lease.py` aborted on first transient `GET` error and only watched 11s for late allocations. | `tools/gate2_lab/r6/colab.sh` runs chunk download, backoff sleep, and training cell directly via `setsid` (own process group, no function subshell) with `kill_pgid()` (`kill -TERM -- -$pgid` + `kill -KILL -- -$pgid`) in `cleanup()`. Hardened `tools/gate2_lab/r6/lease.py` (bundled into `ft6/lease.py`) retries transient `GET`/`unassign`/`list_assignments` errors and observes over **27 seconds** (`delays=(0, 3, 6, 8, 10)`). | `test_colab_retry.sh`: `Test 4` confirms `SIGTERM` kills full `setsid` tree (`timeout` + fake `colab` + grandchild `sleep 300`) and cleans `.part`; `Test 5` runs unmodified `r6/lease.py` over real `28.01s`, survives 2 transient `GET` errors + 1 transient `unassign` 503, catches & unassigns late `12s` VM (`PASS`). |
| **P1-2 (Holdout Presence Gate)** | `check_invariants_r6.py` silently skipped nonexistent paths in `protected_paths`. | Removed silent skip: every path must be a regular non-empty file; enforces all 12 mandatory holdout families (`E2..E7`, `public4`, `88`, `Diagonal`, `cal`), `protected_files_checked >= 14`, `diagonal_toml_checked >= 1`, plus verified `nerel.txt` (`overlaps=0`) and `disjoint_{priv,pub}.json` (`remaining_overlaps=0`). | `Test 7a–7c` under `python3 -O`: nonexistent path, `< 14` files, and missing `e7/holdout.jsonl` all fail with `ValueError` (`PASS`). |
| **P1-4 (Strict Numeric Policy + Smoke Parity)** | `parse_constant` alone does not catch JSON float overflow like `1e309`; `threshold` / `conformal.safe_below` not range/bool-checked; `max_float_delta` not printed to `smoke.log`. | `tools/gate2_lab/r6/validate_meta.py` uses both `parse_constant` and `parse_float` + recursive `_check_tree_finite` + strict `type(v) in (int, float)` (rejects `bool`) and explicit range checks on `threshold`, `margin`, `conformal.{alpha,groups,safe_below}`, `max_float_delta`, `repeated_bos_delta`, `val_token_acc_float`. `export_r6.sh` logs exact `max_float_delta` JSON to `smoke.log`. | `Test 6` under `python3 -O` rejects `threshold: true`, `threshold: 1e309`, `conformal.safe_below: 1e309`, `safe_below: true`, `NaN`, and `max_float_delta: 0.0006` (`PASS`). Exact `smoke.log` shows `teacher max_float_delta = 1.79e-5` and `student max_float_delta = 1.70e-5` (`<= 5e-4`). |

---

## 2. Stage 1 — 30-Pair DeepSeek Reasoning Pilot & Before → After Insights

**Artifacts:**
- Prompt v1: `tools/gate2_lab/r6/prompt_pilot_v1.txt`
- Runner: `tools/gate2_lab/r6/pilot_r6.py`
- Raw traces (`reasoning_content` preserved): `.broxy/gate2-round6/pilot/0000.json`..`0029.json` + `.sent` markers + `pilot_analysis.json`

### Pilot Telemetry (`30` jobs × `1` pair, `max_tokens=6144`, `reasoning_effort="high"`)
- **Completion:** `30 / 30` (`100%` `finish_reason == "stop"`), `avg_reasoning_tokens = 1,059.6` (max `2,464`), `avg_content_tokens = 110.8`, wall-clock `21s`.
- **Empirical Before → After Improvements:**
  1. **R5 `"нда"` substring bug (`6/30` false rejections on `"стандартный"`):** replaced with `\b(?:нда|дсп)\b` → `0` false rejections.
  2. **`employee` role-doubling (`4/5` in pilot) & `лет` shortcut (`83%` in v1):** explicitly defined `[X]` as full employee subject with strict prohibition on adjacent role titles/settlements (`80% → 0.9%`), parenthesized appositives, and diversified slots across birth year / hire year / badge / pass / shift (`max_stem_gap = 35.3%`, `0` shortcut violations).
  3. **Omitted target macro-regions (`6/10` in pilot):** required explicit macro-region stem on both sides + hard regex check → missing rate `60% → 0.7%`; `208` surviving `data6` pairs cover all 22 target RF/CIS regional groups on both sides.
  4. **`address` shortcuts (`100%` `адрес`/`кв.`/`д.` in v1) & `"Курьер"` monotony (`5/5` in pilot):** replaced with `flash_r6_addr_v2.py` (80% zero-`адрес` + 20% symmetric-`адрес`, 7 realistic residential formats without `кв.`, 22 diverse scenes) → `no_apt = 79.1%`, `no_addr_word = 84.5%`, `адрес* = 15.5% vs 15.5%`, avg span `5.60` words.
  5. **`commercial_secret` metric drift (`Jaccard 0.270`) & `"внутренн*"`/`"открыт*"` shortcuts (`8/10`, `7/10` in pilot):** aligned both sides on the exact same product/metric with explicit unit (`pct`/`rub`/`days`) and banned bare short participles (`указан [X]`) → Jaccard `0.270 → 0.512`, `внутренн = 0/89`, `открыт = 0/89`, `max_stem_gap = 30.3%`, avg span `1.94` words (vs `10.30` in R4 `data1`).
  6. **`patient` `памят*` skew (`70%` in v1):** added 18 non-`памятка` pairs (`flash_r6_pat_v2.py`) across lectures, reviews, clinic websites, FAQ, podcasts, articles → `shortcut_violations = 0`, avg span `1.11` words (vs `5.55` in R4 `data1`).
  7. **`tight_person_prose` & `quality4` twin grouping:** mid-paragraph `[X]` placement in 26–42 word mixed prose (`Jaccard = 0.859`) + `pair-r6-...` IDs so `quality4` groups minimal-edit twins atomically (`0` MinHash false-duplicate flags).

---

## 3. Stage 2 — Scaled Generation, Filtering & `data6` v2 Breakdown

### DeepSeek API Accounting (`deepseek-flash`, `reasoning_effort="high"`, durable `.sent` markers)
| Batch | Script | Calls | `stop` | Cache Hit | Cache Miss | Completion Tokens | Reasoning Tokens | Decoded Pairs |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Stage 1 Pilot | `pilot_r6.py` | 30 | 30 | 16,896 | 17,628 | 35,112 | 31,787 | *(analysis only)* |
| Stage 2 Main (non-addr kept) | `flash_r6.py` | 260 | 237 | 327,680 | 130,458 | 1,239,566 | 1,160,305 | 482 non-addr kept |
| Stage 2 Patient Top-up | `flash_r6_pat_topup.py` | 18 | 18 | 10,240 | 20,865 | 84,920 | 79,997 | 31 |
| Stage 2 Unique-Scene Top-up (non-addr kept) | `flash_r6_topup2.py` | 50 | 48 | 64,384 | 21,726 | 248,937 | 235,437 | 95 non-addr kept |
| **Stage 2 v2 Shortcut-Free Address** | `flash_r6_addr_v2.py` | 56 | 55 | 45,056 | 35,958 | 220,852 | 202,305 | **165** |
| **Stage 2 v2 Non-`памятка` Patient** | `flash_r6_pat_v2.py` | 14 | 11 | 17,920 | 6,407 | 78,958 | 75,563 | **18** |
| **Combined v2 Candidates** | `assemble_r6.sh` | **398** | **369** | **465,280** | **215,414** | **1,873,233** | **1,753,607** | **791 pairs (1,582 rows)** |

### Filtering Funnel (`assemble_r6.sh data6`)
1. **Combined shortcut-free candidates:** `791` pairs (`1,582` rows).
2. **`quality4` (pair-grouped MinHash + protocol validation) + Cleanlab (`train4.py --quality`):**
   - `minhash_flagged_rows = 0`, `groups_by_reason = {}`
   - `predictions = 1,582`, `off_diagonal = 18`, `suspicious = 18`, **`rust_cleanlab_agree = true`**
   - Pair-atomic quarantine dropped `18` stems → **`773` consensus pairs** (`1,546` rows).
3. **`e5` 5-gram disjointness filter** (NEREL train/dev/test + Hive + Redmadrobot + all `comparisons.sha256` refs + R4 `data1` + `cal` + `E4` + `public4` + `E5` + `E6` + `E7-multinational` + internal 5-gram dedup):
   - Privates: `774 → 567` (`remaining_overlaps = 0`), Publics: `774 → 576` (`remaining_overlaps = 0`).
   - Pair-atomic intersection → **`523` pure 1:1 counterfactual pairs (`1,046` rows)** appended to R4 `data1`'s paired tail (`paired_from = 11,464`).
4. **`r4_data finish`** (against `cal.jsonl` + all 14 protected files + `attack.toml` Diagonal): `excluded = 0`, **`train = 23,006`**.
5. **Tokenizer preflight (`RuModernBERT-base/small`):** `validated 23,006 cases, longest 1,004 tokens`; `val`: `validated 128 cases, longest 49 tokens`.

### Final `data6` v2 Balance, Span-Tightness & Per-Class Shortcut Audit (`.broxy/gate2-round6/data6/invariants.json`)
- **Total train rows:** **`23,006`** (`21,960` R4 `data1` + `1,046` R6 counterfactual paired rows)
- **SAFE / SENSITIVE balance:** **`11,734` SAFE (`51.00%`)** / `11,272` SENSITIVE (`49.00%`) — dead center of **`[48.0%, 54.0%]`**.
- **Paired region:** `paired_from = 11,464`, **`5,771` total 1:1 pairs** (`5,248` R4 + **`523` R6**).
- **Minimal-edit quality:** `new_pairs_avg_word_jaccard = 0.671`.

| Class | New R6 Pairs | Total Pairs in `data6` | R4 `data1` Avg Span (w) | **New R6 Avg Span (w)** | Max Stem Gap (`priv` vs `pub`) | Shortcut Violations |
|---|---:|---:|---:|---:|---|---:|
| `person` | **190** | 710 | 2.34 | **2.41** | `44.7%` (`отдел`: 1.1% vs 45.8%) | **0** |
| `address` | **110** | 432 | 5.84 | **5.60** | `50.9%` (`дом`: 50.9% vs 0.0%) | **0** |
| `employee` | **68** | 996 | 7.09 | **7.78** | `35.3%` (`единс`: 36.8% vs 1.5%) | **0** |
| `patient` | **66** | 2,020 | 5.55 | **1.11** | `63.6%` (`пацие`: 83.3% vs 19.7%) | **0** |
| `commercial_secret` | **89** | 1,621 | 10.30 | **1.94** | `30.3%` (`базов`: 2.2% vs 32.6%) | **0** |
| **Total** | **523** | **5,771** | — | — | **All `< 70% vs <=10%` gate** | **0** |

### Address Diversity Audit (`n = 110` new `address` pairs — P1-3 Verified)
- `кв.`: `10/110 (9.1%)` priv vs `0/110 (0.0%)` pub (down from `100%`)
- `квартира`: `13/110 (11.8%)` priv vs `1/110 (0.9%)` pub → **`79.1%` private addresses have NO apartment at all** (`>= 60%` gate!)
- `адрес*`: **`17/110 (15.5%)` priv vs `17/110 (15.5%)` pub** (`0.0%` asymmetry; **`84.5%` have NO `адрес` word at all** — down from `100% vs 0%`!)
- `д.`: `10/110 (9.1%)` priv vs `0/110 (0.0%)` pub (down from `100%`)
- `ул.`: `20/110 (18.2%)` priv vs `0/110 (0.0%)` pub (down from `73%`)

### Target RF / CIS Regional Counterfactual Coverage (`208` pairs with target region stem in BOTH `private` & `public`)
`Башкортостан` (`9`), `Хакасия` (`12`), `Чукотка` (`9`), `Северная/Южная Осетия` (`21`), `ЯНАО/НАО` (`19`), `Карелия / Петрозаводск / Онега` (`11`), `Армения` (`10`), `Азербайджан` (`9`), `Кыргызстан` (`9`), `Беларусь` (`9`), `Калмыкия` (`8`), `Дагестан` (`8`), `Чечня` (`6`), `ХМАО-Югра` (`6`), `Якутия/Саха` (`10`), `Камчатка` (`8`), `Тыва/Тува` (`8`), `Бурятия` (`6`), `Татарстан` (`9`), `Коми/Удмуртия/Чувашия/Мордовия/Алтай` (`8`), `КБР/Ингушетия` (`2`), `Казахстан/Узбекистан/Таджикистан/Грузия/Молдова` (`13`).

---

## 4. Zero 5-Gram Overlap Proof Across ALL Frozen Eval Sets (Including `E7-multinational`)

Verified strictly (`0` silent skips, `protected_files_checked = 14`, `diagonal_toml_checked = 1`, `total_5gram_overlaps = 0`):

| Eval / Protected Dataset | Verifier | Overlaps with `data6/train.jsonl` |
|---|---|---:|
| **`E7-multinational`** (`.broxy/gate2-round5/e7/holdout.jsonl`) | `e5` + `r4_data` + `check_invariants_r6.py` | **0** |
| **`E6`** (`.broxy/gate2-round5/e6/holdout.jsonl`) | `e5` + `r4_data` + `check_invariants_r6.py` | **0** |
| **`E5`** (`.broxy/gate2-round45/e5/holdout.jsonl`) | `e5` + `r4_data` + `check_invariants_r6.py` | **0** |
| **`E4`** (`.broxy/gate2-round4/e4/e4.jsonl`) | `e5` + `r4_data` + `check_invariants_r6.py` | **0** |
| **`public4`** (`.broxy/gate2-round4/public4/controls.jsonl`) | `e5` + `r4_data` + `check_invariants_r6.py` | **0** |
| **`E3`** (`.broxy/gate2-round3/names/e3.jsonl`) | `r3_names` + `r4_data` + `check_invariants_r6.py` | **0** |
| **`88` medical & offers** (`.broxy/gate2-round3/public/{medical,offers}.jsonl`) | `r4_data` + `check_invariants_r6.py` | **0** |
| **`E2` / Gray Zone & Challenge** (`ru_gray_zone_corpus.jsonl`, `challenge.jsonl`) | `e5` + `r4_data` + `check_invariants_r6.py` | **0** |
| **`Diagonal` (`400+400`)** (`tools/gate2_lab/attack.toml`) | `r4_data finish` (`excluded = 0`) + `check_invariants_r6.py` | **0** |
| **`NEREL v1.1` (`train`, `dev`, `test`)** (`nerel.tgz`) | `e5` + `r3_names check` (`rows=23006 overlaps=0`, `val=128 overlaps=0`) | **0** |
| **`Hive` (`domain` + `entity`) & `Redmadrobot` (`train` + `test`)** | `e5` (`remaining_overlaps = 0`) | **0** |
| **Calibration & Historical Val/Holdouts** (`cal/rows.tsv`, `r3/data1/{val,holdout}`, `r2/data1/holdout`) | `r4_data` + `check_invariants_r6.py` | **0** |

---

## 5. Offline P1 Verification Log (`bash tools/gate2_lab/r6/test_colab_retry.sh`, `0` Colab VMs)

```text
[PASS] Tests 1-3: colab.sh setsid chunk retry, exponential backoff, SHA-256 verification & cleanup
[PASS] Test 4 (P1-1): SIGTERM killed full setsid process group (timeout + colab + grandchild) & cleaned .part
lease trace: {'get_calls': 6, 'unassign_calls': 2, 'unassigned': True, 'elapsed': 28.01, 'log': ['get#1@0.0s', 'get#2@3.0s', 'get#3@9.0s', 'get#4@17.0s', 'unassign#1:https://late-vm.example/12s', 'unassign#2:https://late-vm.example/12s', 'get#5@28.0s', 'get#6@28.0s', 'list']}
[PASS] Test 5 (P1-1): lease.py survived transient GET+unassign errors & released late 12s VM over 27s window
[PASS] Test 6 (P1-4): validate_meta.py -O rejected threshold=true, 1e309, safe_below=1e309, NaN & accepted valid
[PASS] Test 7 (P1-2 & P1-3): check_invariants_r6.py -O rejected missing path, <14 files, missing E7 & injected shortcut
ALL_R6_P1_OFFLINE_TESTS_PASSED
```

---

## 6. `ft6` v2 Bundle, Full CPU-Smoke Log & Exact Seals

### Full CPU-Smoke Log (`.broxy/gate2-round6/ft6/smoke.log`, run under `set -euo pipefail`, exit code `0`)
```text
["teacher",2,2,2.9192705154418945]
["student",2,2,2.1008810997009277]
export complete
{"role":"teacher","max_float_delta":0.000017881393432617188,"repeated_bos_delta":0.0003895759582519531,"val_token_acc_float":0.04549180327868853}
export complete
{"role":"student","max_float_delta":0.00001704692840576172,"repeated_bos_delta":0.0000025033950805664062,"val_token_acc_float":0.3487704918032787}
{"mode": "smoke", "dynamic": {"token_changes": 933, "token_change_rate": 0.3460682492581602, "risk_changes": 0, "token_rmse": 0.3073514401912689, "risk_rmse": 0.07190719246864319}, "sequences": 128, "tokens": 2696, "reduce_range": true, "thresholds": {"max_risk_changes": 2, "max_token_change_rate": 0.06, "max_token_rmse": 0.75, "max_risk_rmse": 1.25}, "parity_gate_passed": false, "parity_gate_failures": ["token_change_rate 0.3461 > 0.06"]}
{"mode": "smoke", "dynamic": {"token_changes": 689, "token_change_rate": 0.2555637982195846, "risk_changes": 0, "token_rmse": 0.14921560883522034, "risk_rmse": 0.010141631588339806}, "sequences": 128, "tokens": 2696, "reduce_range": true, "thresholds": {"max_risk_changes": 2, "max_token_change_rate": 0.06, "max_token_rmse": 0.75, "max_risk_rmse": 1.25}, "parity_gate_passed": false, "parity_gate_failures": ["token_change_rate 0.2556 > 0.06"]}
Thu Dec 24 17:32:16 UTC 2026
```
> **Note on CPU-smoke vs Production Export Gate:** On the 2-step untrained CPU-smoke checkpoints (`seed = 734`), the verified gates are end-to-end training (`teacher` + `student` KL distillation), strict `validate_meta.py` checkpoint validation, **FP32 PyTorch vs ONNX parity `<= 5e-4`** (measured **`1.79e-5`** for `teacher` and **`1.70e-5`** for `student`, both ~28× below `5e-4`), and Dynamic INT8 export/calibration pipeline health (`risk_changes = 0`). The `<= 6%` `token_change_rate` Dynamic INT8 acceptance gate (`parity_gate_passed == true`) applies strictly to the trained 4-epoch Colab checkpoints during `export_r6.sh ... export` + `promote_r6.sh` (`validate_meta.py promote`), where any violation hard-fails export and blocks promotion.

### Exact Sealed Manifests Ready for `Sol 6.2 XHigh` Final Approval
- **All manifests verified (`sha256sum --strict -c`):** `data.sha256`, `split.sha256`, `evidence/seal.sha256`, `inputs.sha256` (`8/8 OK`), `review.sha256` (`5/5 OK`), `export.sha256` (`10/10 OK`), `smoke.sha256` (`2/2 OK`).
- **`review.sha256` SHA-256:**
  - `81a84ced94fa2d25d675e8d9aceef81d091b743880b32dbb1e80e2d7fc694e88` (`.broxy/gate2-round6/ft6/review.sha256`)
- **`review.sha256` contents:**
```text
e83902b863a21c8434aa13f2137a399cb077c7442edc36af1c64e4ffc64756ef  inputs.sha256
2fee5b6e036f2ec5cc544d02f444865a1afe63ee5754f6015b1ba13f41cd0891  job.py
515c535eec13761aada553306a855c1b2b8d53a6efed302f30e326f2b960220b  lease.py
8da4b67e0bf70282883b2b43c8dc6dd8971c8dc9718bd58392ae6d9d08e313b7  colab.sh
8fe46fc292912e988238b50fba46192d87839f487f553efb9a80aa9bc911baba  export.sha256
```
- **`smoke.sha256` contents:**
```text
81a84ced94fa2d25d675e8d9aceef81d091b743880b32dbb1e80e2d7fc694e88  .broxy/gate2-round6/ft6/review.sha256
42ee12592fd58489ce2d15bd038581cef187d2a32511eb75068daeb60275016e  .broxy/gate2-round6/ft6/smoke.log
```
- **Post-approval Colab launch command (DO NOT run until `Sol 6.2 XHigh` returns explicit `VERDICT: APPROVED`):**
```bash
bash tools/gate2_lab/matrix.sh train .broxy/gate2-round6 data6 ft6 81a84ced94fa2d25d675e8d9aceef81d091b743880b32dbb1e80e2d7fc694e88
```
