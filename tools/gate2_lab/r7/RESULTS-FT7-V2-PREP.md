# Broxy Gate 2 · Round 7 v2 (`ft7_v2`) — Clean Data Generation, Unified Zero-Overlap Registry & Sealed Pre-Colab Bundle

**Date:** 2026-12-25 · **Mode:** HARD STOP BEFORE GOOGLE COLAB (**`0` Colab VM allocations**, `237` DeepSeek API calls / **`$0.404932`** total spend `<= $0.75` cap)
**Write Boundary Enforced:** Strictly `tools/gate2_lab/r7/` and `.broxy/gate2-round7-v2/` only (`0` edits to `crates/`, `tools/{bench_v2,data_sourcing,visual-lab,bitwarden-lab}/`, `tools/gate2_lab/{r5,r6,r6_cascade}/`, `.broxy/gate2-round7/`, `.broxy/public-ru-ood-v2/`, `.broxy/bench-v2/`, `.git/`, `~/.config/broxy/`, or live services).

---

## 1. Astra 6.3 Max §§6.3–6.4 P0 Blocker Closure Matrix

| Astra 6.3 Max Blocker | Concrete Resolution in `tools/gate2_lab/r7/` & `.broxy/gate2-round7-v2/` | Empirical Verification |
|---|---|---|
| **§6.4 · Canary overlaps & schema collision** | Built clean, explicitly versioned [canary_dev_r7_v2.jsonl](/srv/agents/agent-home/.t3-vint/projects/broxy/.broxy/gate2-round7-v2/canary_dev_r7_v2.jsonl) (`256` rows, `schema_version="canary_r7_v2"`, IDs `canary-r7-v2-000..255`) via [build_canary_dev_r7_v2.py](/srv/agents/agent-home/.t3-vint/projects/broxy/tools/gate2_lab/r7/build_canary_dev_r7_v2.py), replacing the `4` leaky legacy rows (`208`, `238`, `239`, `253`). Wrote unified [dataset_registry_r7_v2.json](/srv/agents/agent-home/.t3-vint/projects/broxy/.broxy/gate2-round7-v2/dataset_registry_r7_v2.json) registering all `37` datasets with explicit `role`, `schema_version`, `row_count`, and `sha256`. | **`0` exact & `0` normalized 5-gram overlaps** across all **`32` text corpora + `3` Track 3 hash journals (`35` total)** incl. `train_seeds.jsonl` (`629`), `ood_cal`, `ood_audit`, `ood_cal-pairs`, `ood_audit-pairs`, `bench-v2` dev/audit/e8, `NEREL 933`, `Hive 1810`, `Redmadrobot 2841`, `R4 train`, `R3 val`, `E2..E7`, `E8-jigsaw`, `Diagonal 800`. |
| **§6.3 · Legacy `pilot35` unverified provenance & separate v2 directory** | Built clean [gen_data7_v2.py](/srv/agents/agent-home/.t3-vint/projects/broxy/tools/gate2_lab/r7/gen_data7_v2.py) + raw-byte pinned [prompt_data7_v2.txt](/srv/agents/agent-home/.t3-vint/projects/broxy/tools/gate2_lab/r7/prompt_data7_v2.txt) (`SHA-256 = 9c8a23889e3a3cff803b059737a397a35cf60b72078fb103a17d0a9bf8c5f973`) writing strictly to `.broxy/gate2-round7-v2/data7_v2/` (`0` mixing with immutable `.broxy/gate2-round7/pilot35/`). Anchored `100%` of pairs to verified Phase 2B `train_seeds.jsonl` (`629` rows, ALL `11/11` `doc_id`s, `432` unique `seed_id`s) on BOTH `private` AND `public` sides with ZERO raw seed text sent outbound. | `python3 -O check_invariants_r7.py --pairs ... --strict-provenance --fail-on-shortcuts` **PASS**: `674/674` pairs bound (`11/11` `doc_id`s, `432` `seed_id`s, `0` OOD holdout leaks), **`0` exact & `0` 5-gram overlaps across `33` text holdouts + `3` hash journals**, **`0` lexical/punctuation/slot flags** across `ALL_POOLED` and all `7` strata, **`0` files containing `reasoning_content`**. |
| **§6.3 · Contiguous re-indexing, ID mapping & complete sealed pre-Colab bundle** | Built reproducible [assemble_r7_v2.py](/srv/agents/agent-home/.t3-vint/projects/broxy/tools/gate2_lab/r7/assemble_r7_v2.py) + [bundle_r7_v2.sh](/srv/agents/agent-home/.t3-vint/projects/broxy/tools/gate2_lab/r7/bundle_r7_v2.sh). Pair-atomically decontaminated `33` legacy R4 rows overlapping `Redmadrobot 2841` (`9` singles + `12` pairs -> `21,927` clean R4 replay rows), appended `674` `data7_v2` pairs (`1,348` rows) as contiguous `train-0-0..train-23274-0`, wrote [id_mapping_v2.jsonl](/srv/agents/agent-home/.t3-vint/projects/broxy/.broxy/gate2-round7-v2/id_mapping_v2.jsonl), staged ALL `colab_r7.sh` inputs + FP32 `R4 dual3` masters into `.broxy/gate2-round7-v2/ft7_v2/`, and sealed `review.sha256`. | Assembled `train.jsonl` (`23,275`) + `val.jsonl` (`128`) verified **`0` exact & `0` 5-gram overlaps across `31` text holdouts + `3` hash journals**. `train_r7.py` loaded the real `ft7_v2` bundle (`484` hard positives at `3.5x`, `190` routine at `2.5x`), completed full offline CPU smoke + FP32/INT8 ONNX parity with `0` errors / `0` NaNs, and `colab_r7.sh ... dry-run` exited `0` with **`colab_vms_allocated=0`**. |

---

## 2. Clean `data7_v2` DeepSeek Synthesis Metrics (Zero-PII, Sanitized, `<= $0.75`)

- **API calls:** `237` total (`91` `high` effort + `146` `low` effort; `228/237` `finish_reason == "stop"`, `0` HTTP errors, `0` pre-persistence sanitizer rejections).
- **Token usage & exact USD spend:**
  - `prompt_cache_hit_tokens`: `412,160` (`78.6%` cache hit rate)
  - `prompt_cache_miss_tokens`: `111,950`
  - `completion_tokens`: `862,012` (`high`: `402,632` incl. `384,461` reasoning; `low`: `459,380` incl. `421,016` reasoning)
  - **Exact USD spend:** **`$0.404932`** (`$0.000601` per accepted filtered unique pair; strictly within the `$0.75` hard cap and `$0.70` in-code spend breaker).
- **Survival rates:**
  - Raw decoded pairs: **`680 / 711` (`95.64%`)** (`high`: `249/273 = 91.21%`; `low`: `431/438 = 98.40%`; reject breakdown: `finish_length=27`, `low_jaccard=3` on job `0000`, `slot_count_0_expected_1=1`).
  - Final filtered unique pairs (after self-dedup `-3`, protected-corpus 5-gram filter `-3`, and RuModernBERT tokenizer alignment `-0`): **`674 / 711` (`94.80%`)** = **`1,348` rows**.
- **Raw `reasoning_content` on disk:** **`0` files** (`grep -rl "reasoning_content" .broxy/gate2-round7-v2/data7_v2/` returned empty).

### Per-Stratum Breakdown & Upgraded Shortcut / LOOCV Audit (`invariants_data7_v2.json`)

| Stratum | Effort | Risk Weight | Jobs | Target Pairs | Filtered Kept Pairs | Lexical Flags | Punct Flags | Slot Flags | Slot Positions (`start/mid/end`) | Masked-Ctx LOOCV Acc | Masked-Ctx LOOCV AUC | Cost (USD) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|
| `icd10_and_short_patient` | `high` | `3.5×` | 53 | 159 | **135** | 0 | 0 | 0 | `51 / 58 / 26` | `0.9815` | `0.9980` | `$0.129214` |
| `typo_and_split_doc_ids` | `high` | `3.5×` | 38 | 114 | **111** | 0 | 0 | 0 | `40 / 41 / 30` | `0.5946` | `0.6501` | `$0.055809` |
| `short_and_procurement_commercial` | `low` | `3.5×` | 38 | 114 | **106** | 0 | 0 | 0 | `45 / 58 / 3` | `0.7123` | `0.8007` | `$0.071870` |
| `bsl_1c_query_clean_vs_pii` | `low` | `2.5×` | 38 | 114 | **112** | 0 | 0 | 0 | `20 / 62 / 30` | `0.6518` | `0.7482` | `$0.055771` |
| `addr_city_fullspan` | `low` | `3.5×` | 22 | 66 | **66** | 0 | 0 | 0 | `25 / 41 / 0` | `0.8561` | `0.9688` | `$0.030184` |
| `unparenthesized_employee_quasi` | `low` | `3.5×` | 22 | 66 | **66** | 0 | 0 | 0 | `30 / 36 / 0` | `0.9015` | `0.9653` | `$0.021243` |
| `regional_and_prose_person` | `low` | `2.5×` | 26 | 78 | **78** | 0 | 0 | 0 | `33 / 29 / 16` | `0.7949` | `0.9006` | `$0.040841` |
| **`ALL_POOLED`** | mixed | `3.5×/2.5×` | **237** | **711** | **674** | **0** | **0** | **0** | **`244 / 325 / 105`** | **`0.7218`** | **`0.7935`** | **`$0.404932`** |

- **Pooled punctuation balance (`priv` vs `pub`):** `digits` `99.1% vs 100.0%` (`0.9%` gap vs pilot35 `54.8% vs 3.2%`), `line_comment` `8.8% vs 8.8%` (`0.0%`), `parens` `9.5% vs 9.5%` (`0.0%`), `colon` `50.0% vs 48.5%` (`1.5%`), `dash` `47.8% vs 44.2%` (`3.6%`), `quotes` `11.4% vs 11.9%` (`0.5%`), `question` `0.0% vs 0.0%` (`0.0%`).
- **Note on `icd10_and_short_patient` masked-context AUC (`0.9980`):** Because `both_slot=True` places the exact same ICD-10 code or condition on both sides, the entire classification signal is intentionally carried in the non-span attribution context (`у обратившегося` / `мой результат` vs `в таблице критериев` / `в графе рубрикатора`), with `0` single-stem shortcut flags (`lex_flags = 0`, `punct_flags = 0`, `slot_flags = 0`).

---

## 3. Reproducible Assembly (`assemble_r7_v2.py`) & Sealed Pre-Colab Bundle (`ft7_v2`)

### 3.1 Dataset Assembly Summary
- **R4 replay decontamination:** Pair-atomically removed `33` legacy R4 rows (`9` singles + `12` pairs = `24` paired rows) that shared normalized 5-grams with `Redmadrobot-pii-bench-2841` (logged in `.broxy/gate2-round7-v2/assembled/r4_decontamination_log.json`), yielding **`21,927`** clean R4 replay rows (`11,455` legacy singles + `5,236` legacy pairs).
- **Contiguous training set (`train.jsonl`):** **`23,275` rows** (`train-0-0..train-23274-0`), `replay_count = 21927`, `legacy_paired_from = 11455`, `paired_from = 11455`, `5,910` total counterfactual pairs (`5,236` R4 replay + `674` `data7_v2`), `23,490` encoded token windows, and **`484`** hard `data7_v2` positives weighted at `3.5×` (`190` routine positives at `2.5×`, `674` clean at `1.0×`).
- **Provenance mapping (`id_mapping_v2.jsonl`):** Maps all `23,275` re-indexed rows back to `original_id`, `pair_id`, `doc_id`, `seed_id`, `source_family_id`, `template_id`, `template_version`, and `text_sha256`.
- **Final `train.jsonl` + `val.jsonl` zero-overlap verification:** **`0` exact & `0` normalized 5-gram overlaps** across all **`31` text holdouts + `3` Track 3 hash journals (`308` eval hashes)** including `canary_dev_r7_v2.jsonl`, `bench-v2` dev/audit/e8, `ood_cal`, `ood_audit`, `ood_cal-pairs`, `ood_audit-pairs`, `NEREL 933`, `Hive 1810`, `Redmadrobot 2841`, `E2..E7`, `E8-jigsaw`, `Diagonal 800`, `public4`, `88`, `cal/rows.tsv`, `R3/R2 holdout`, and `bsl_sql_clean`.

### 3.2 Offline CPU Smoke (`python3 -O`) & `colab_r7.sh` Dry-Run (`smoke_ft7_v2.log`)
- Executed `bash tools/gate2_lab/r7/export_r7.sh .broxy/gate2-round7-v2/ft7_v2 smoke recall-anchor` under `python3 -O` (`0` errors, `0` NaNs):
  - **Teacher:** `max_init_weight_delta = 0.0`, `decoder_errors = 0`, `last_loss = 0.827145`, `last_l2sp_loss = 3.948e-5`, FP32 ONNX `max_float_delta = 1.43e-5 <= 5e-4`, `val_token_acc_float = 98.40%`, Dynamic INT8 B4 parity **PASS** (`risk_changes = 0`, `token_change_rate = 1.34%`, `token_rmse = 0.440`, `risk_rmse = 0.773`).
  - **Student:** `max_init_weight_delta = 0.0`, `decoder_errors = 0`, `cascade_leaks = 0`, `last_loss = 0.336233`, `last_l2sp_loss = 9.60e-6`, FP32 ONNX `max_float_delta = 2.77e-5 <= 5e-4`, `val_token_acc_float = 94.96%`, Dynamic INT8 B4 parity **PASS** (`risk_changes = 0`, `token_change_rate = 4.15%`, `token_rmse = 0.382`, `risk_rmse = 0.600`).
- **Colab dry-run:** `bash tools/gate2_lab/r7/colab_r7.sh .broxy/gate2-round7-v2/ft7_v2 a2ec09a377b7ea8be5f87356aa12edef313e36563b92d276aba8f71c7749014d dry-run` -> **`colab_r7_dry_run_ok review_sha256=a2ec09a377b7ea8be5f87356aa12edef313e36563b92d276aba8f71c7749014d colab_vms_allocated=0`**.
- **Audit regression suite:** `test_audit_fixes_r7.py` **PASS** & `check_invariants_r7.py --self-test` **PASS** under `python3 -OB`.

---

## 4. Sealed Pre-Colab Digests — HARD STOP PENDING ASTRA 6.3 XHIGH SIGN-OFF

- **Colab VMs allocated:** **`0`** (verified: no `session.id`, `refused`, or `endpoint.sha256` inside `.broxy/gate2-round7-v2/ft7_v2/`).
- **Exact SHA-256 of `.broxy/gate2-round7-v2/ft7_v2/review.sha256`:**
  `a2ec09a377b7ea8be5f87356aa12edef313e36563b92d276aba8f71c7749014d`
- **Key sealed artifact digests:**
  - `.broxy/gate2-round7-v2/canary_dev_r7_v2.jsonl`: `b6cd7bd6842441fa81c14c0ab493cbcc42cf45df024a0f3c1fdc8c8dd7d41375`
  - `.broxy/gate2-round7-v2/dataset_registry_r7_v2.json`: `5053e5ae6b9757940a48b773f4f020b9a8d8ca73c52d96b50224649f4427e34f`
  - `.broxy/gate2-round7-v2/id_mapping_v2.jsonl`: `06fc0022f0a387b4354f1f308227ab3b8208c5ffb288f2ddf68e9f7e115a67a8`
  - `.broxy/gate2-round7-v2/ft7_v2/train.jsonl`: `044549d6ade92090c5898e3b2812f4e3f1dbb5e0bbfe7f570ad4ceeafd82984a`
  - `.broxy/gate2-round7-v2/ft7_v2/val.jsonl`: `abc5393239cb2266fb10c8e7d8faae91965b2d01868bc8875bc1037c7457e3dd`
  - `.broxy/gate2-round7-v2/ft7_v2/experiment.toml` (= `experiment_r7.toml`): `5d80451cff6535cf04a673c5c3de60dd4f7634bfba962ca8afea253a1f4ddcaa`
  - `.broxy/gate2-round7-v2/ft7_v2/init_teacher.safetensors` (`R4 dual3` FP32): `3ebae6cc85e541eb7a2700f9c137efdacf0346f8af9996a028a167dbefe40c87`
  - `.broxy/gate2-round7-v2/ft7_v2/init_student.safetensors` (`R4 dual3` FP32): `0223d994d4f10d111e14896980208f1f9c53f66b6928b1d85cd3dda797c8c460`
  - `.broxy/gate2-round7-v2/ft7_v2/inputs.sha256`: `b9be62b6976e0fcd0e81d70aec03c832b7c5183c47cbdf6c84fc7295250ceed1`
  - `.broxy/gate2-round7-v2/ft7_v2/export.sha256`: `304ed076991037e527f7b3542ae9f8b55f2595f992ca8c578f4f8a808bd25e78`
  - `.broxy/gate2-round7-v2/ft7_v2/review.sha256`: `a2ec09a377b7ea8be5f87356aa12edef313e36563b92d276aba8f71c7749014d`

---

## 5. Astra 6.3 High Pre-Colab Audit P1 Closure Addendum (`ft7_v2_r2`)

All three P1 blockers (`P1-1`, `P1-2`, `P1-3`) from Astra 6.3 High's Pre-Colab Audit are closed and empirically proven **100% offline** with **`$0.00` additional DeepSeek spend** (local re-render of all `237` cryptographically verified cached frames into `.broxy/gate2-round7-v2/data7_v2_r2/`) and **`0` Google Colab VMs allocated**. Legacy `.broxy/gate2-round7-v2/ft7_v2/` (`review.sha256 = a2ec09a377b7ea8be5f87356aa12edef313e36563b92d276aba8f71c7749014d`) remains **100% intact** for side-by-side comparison.

### 5.1 P1 Closure Matrix

| P1 Finding | Concrete Closure | Empirical Verification |
|---|---|---|
| **P1-1 · Unchecked punctuation shortcuts (`__` 78.4 pp & `№` 59.1 pp)** | Extended `check_invariants_r7.py` `PUNCT_FEATURES` with `double_underscore` (`__`), `numero` (`№`), `ellipsis` (`...`/`…`), `brackets` (`[]`), `angle_brackets` (`<>`), and `em_en_dash` (`—`/`–`) enforced across BOTH `ALL_POOLED` and every stratum (`--self-test` proves `__` and `№` fail closed). Hardened `gen_data7_v2.py` prompts (`prompt_mode="r2"`) and local re-renderer (`--rerender-cached`): replaced blank `____` underscores in `typo_and_split_doc_ids` with 24 diversified non-PII OKUD/GOST/SNIP/TU/OKOF format controls (`NON_PII_FORMAT_CONTROLS`) and balanced `№` in `unparenthesized_employee_quasi` public substitutes. | **`data7_v2_r2`** (`666` pairs / `1,332` rows, **`$0.00` additional spend**): **`__` gap = `0.0 pp`** (`0.0% vs 0.0%`, down from `78.4 pp`); **`№` gap in `unparenthesized_employee_quasi` = `0.0 pp`** (`40.9% vs 40.9%`, down from `59.1 pp`); max punctuation gap across ALL `13` features & ALL `7` strata = **`13.4 pp`** (`ALL_POOLED` max gap = **`3.9 pp`**); `0` flags under `--fail-on-shortcuts`. |
| **P1-2 · Russian substitution quality defects & symmetric masked-context CV** | Added clause-level morphological Russian gender detector (`detect_clause_gender` covering verbs `-ла`/`-лась` vs `-л`/`-лся`, pronouns `она`/`её`/`ей`/`сама` vs `он`/`его`/`ему`/`сам`, human nouns, predicate participles, rejecting mixed-gender clauses) and medical human-identity-slot semantic validator (`validate_medical_semantic_slot` rejecting `владелец полиса — [X]`, `[X] — застрахованное лицо`, `Врач [X] подписал`, etc.). Added explicit `public_slot` metadata + symmetric masking (`mask_pair_symmetric`) in `check_invariants_r7.py` reporting BOTH symmetric and legacy LOOCV Acc/AUC. | Automated scan across all `666` pairs: **`gender_mismatches = 0`**, **`medical_human_slot_errors = 0`**. Formerly defective `pair-r7-v2-0018-2`, `0012-1`, `0023-0`, `0023-1` (`9` pairs total) rejected fail-closed; `pair-r7-v2-0206-1` fixed to feminine `Никитина Ольга Фёдоровна подтвердила и уточнила данные реестра № 24.`. Stratified 21-pair sample (`3/stratum`) confirmed clean Russian. Pooled symmetric LOOCV = **`0.5968 / 0.6622`** (down from legacy `0.7365 / 0.8138`). |
| **P1-3 · Subprocess timeout enforcement, sealed `2400 s` cap & partial output contract** | Hard-sealed `MAX_WALL_BUDGET_S = 2400.0` in `job_r7.py` (`parse_wall_budget` & `run_roles` fail closed on `> 2400 s` before launching any role). Enforced process-group-isolated `Popen(..., start_new_session=True)` + `wait(timeout=rem)` + `SIGTERM -> 5 s grace -> SIGKILL` on expiry, writing atomic `partial_status.json` + chunked verified teacher artifacts and exiting non-zero on any partial/failed run. Updated `colab_r7.sh` with `wall_start_ts` dynamic `remaining_outer` timeout bound and `partial_outputs/` verified download & SHA-256 recovery without writing `executed`/`checkpoint.sha256`. | `test_audit_fixes_r7.py` (`item_6_p1_pre_colab_hardening`) **PASS**: reproduced all `5` simulated clock scenarios (`1000+1200` OK `rc=0`; `2401+0` killed at `<= 2405 s` `rc=124`; `2300+250` student killed at rem `100 s` / total `<= 2405 s` with teacher preserved `rc=124`; student `rc=2` with teacher preserved `rc=2`; env `3200 s` rejected with `0` roles launched) + real OS PGID `SIGTERM -> SIGKILL` (child ignoring `SIGTERM` hard-killed in `0.605 s`). |

### 5.2 `data7_v2_r2` Per-Stratum Punctuation & Symmetric vs Legacy LOOCV (`invariants_data7_v2_r2.json`)

| Stratum | Pairs | Lex / Punct / Slot Flags | `__` Gap (`priv vs pub`) | `№` Gap (`priv vs pub`) | Max Punct Gap (All 13) | Symmetric LOOCV Acc / AUC | Legacy Priv-Only Acc / AUC |
|---|---:|---|---:|---:|---:|---:|---:|
| `icd10_and_short_patient` | 126 | `0 / 0 / 0` | `0.0 vs 0.0` (`0.0 pp`) | `92.9 vs 92.9` (`0.0 pp`) | `1.6 pp` (`em_en_dash`) | `0.9484 / 0.9940` | `0.9762 / 0.9971` |
| `typo_and_split_doc_ids` | 112 | `0 / 0 / 0` | **`0.0 vs 0.0` (`0.0 pp`)** | `100.0 vs 100.0` (`0.0 pp`) | `13.4 pp` (`dash`) | **`0.5357 / 0.5647`** | `0.8884 / 0.9456` |
| `short_and_procurement_commercial` | 106 | `0 / 0 / 0` | `0.0 vs 0.0` (`0.0 pp`) | `86.8 vs 87.7` (`0.9 pp`) | `7.6 pp` (`em_en_dash`) | `0.6604 / 0.7146` | `0.6981 / 0.7981` |
| `bsl_1c_query_clean_vs_pii` | 112 | `0 / 0 / 0` | `0.0 vs 0.0` (`0.0 pp`) | `7.1 vs 8.9` (`1.8 pp`) | `5.4 pp` (`digits`) | `0.5446 / 0.5610` | `0.6473 / 0.7465` |
| `addr_city_fullspan` | 66 | `0 / 0 / 0` | `0.0 vs 0.0` (`0.0 pp`) | `100.0 vs 100.0` (`0.0 pp`) | `0.0 pp` | **`0.5000 / 0.5000`** | `0.8485 / 0.9679` |
| `unparenthesized_employee_quasi` | 66 | `0 / 0 / 0` | `0.0 vs 0.0` (`0.0 pp`) | **`40.9 vs 40.9` (`0.0 pp`)** | `1.5 pp` (`dash`) | **`0.5227 / 0.5269`** | `0.9091 / 0.9665` |
| `regional_and_prose_person` | 78 | `0 / 0 / 0` | `0.0 vs 0.0` (`0.0 pp`) | `98.7 vs 98.7` (`0.0 pp`) | `0.0 pp` | **`0.5192 / 0.5293`** | `0.7949 / 0.9015` |
| **`ALL_POOLED`** | **666** | **`0 / 0 / 0`** | **`0.0 vs 0.0` (`0.0 pp`)** | **`74.9 vs 75.4` (`0.5 pp`)** | **`3.9 pp` (`dash`)** | **`0.5968 / 0.6622`** | **`0.7365 / 0.8138`** |

### 5.3 Sealed `ft7_v2_r2` Bundle & Fresh Offline CPU Smoke Verification (`smoke_ft7_v2_r2.log`)
- **Assembled `ft7_v2_r2` dataset:** **`23,259` train rows** (`21,927` decontaminated R4 replay + `1,332` `data7_v2_r2` rows), `128` val rows, `5,902` total counterfactual pairs (`5,236` R4 + `666` `data7_v2_r2`), `23,474` encoded windows, **`476`** hard `data7_v2_r2` positives (`3.5×`) + `190` routine (`2.5×`), **`0` exact & `0` normalized 5-gram overlaps across `31` text holdouts + `3` Track 3 hash journals (`308` eval hashes)**.
- **Fresh offline CPU smoke (`smoke_ft7_v2_r2.log`, `python3 -O`):** `0` errors / `0` NaNs, `max_init_weight_delta = 0.0`, `decoder_errors = 0`, `cascade_leaks = 0`, FP32 ONNX `max_float_delta = 1.43e-5` (teacher) / `2.77e-5` (student) `<= 5e-4`, Dynamic INT8 parity **PASS** (`risk_changes = 0` on both).
- **`colab_r7.sh` dry-run:** `colab_r7_dry_run_ok review_sha256=cef743707023cbe33530e316a7ac24c6103dbd3fedd93d604cbd37f87af43f82 colab_vms_allocated=0` (`0` Colab VMs allocated).
- **Exact SHA-256 of `.broxy/gate2-round7-v2/ft7_v2_r2/review.sha256`:**
  **`cef743707023cbe33530e316a7ac24c6103dbd3fedd93d604cbd37f87af43f82`**
- **Key `ft7_v2_r2` sealed artifact digests:**
  - `.broxy/gate2-round7-v2/ft7_v2_r2/train.jsonl`: `cf22d4c7754762231d212589ee754dfd3ce5c9512d2fe0d3179a2b98c1d8e1c4`
  - `.broxy/gate2-round7-v2/ft7_v2_r2/val.jsonl`: `abc5393239cb2266fb10c8e7d8faae91965b2d01868bc8875bc1037c7457e3dd`
  - `.broxy/gate2-round7-v2/ft7_v2_r2/canary_dev_r7_v2.jsonl`: `b6cd7bd6842441fa81c14c0ab493cbcc42cf45df024a0f3c1fdc8c8dd7d41375`
  - `.broxy/gate2-round7-v2/ft7_v2_r2/dataset_registry_r7_v2.json`: `83ef196ffee1ec0a58da91bd9148cb2dbd67e0c4160b830223c5b2bd2f890fd5`
  - `.broxy/gate2-round7-v2/id_mapping_v2_r2.jsonl`: `1bb9d0a6a7658189dc747b61b2d91ae762f6398b032e5a3c5e45a4d1d8f73433`
  - `.broxy/gate2-round7-v2/ft7_v2_r2/inputs.sha256`: `ccab31acfc7f0fee09f66d7aeadc55490c1f350dbff7fa236d15dcbbb3f1d48f`
  - `.broxy/gate2-round7-v2/ft7_v2_r2/export.sha256`: `304ed076991037e527f7b3542ae9f8b55f2595f992ca8c578f4f8a808bd25e78`
  - `.broxy/gate2-round7-v2/ft7_v2_r2/review.sha256`: `cef743707023cbe33530e316a7ac24c6103dbd3fedd93d604cbd37f87af43f82`

---

## 6. Astra 6.3 High Pre-Colab Re-Audit Surgical Closure Addendum (`ft7_v2_r3`)

All three remaining P1 findings (`P1-1`, `P1-2`, `P1-3`) plus both P2 manifest/registry findings from Astra 6.3 High's R2 re-audit are closed and empirically proven **100% offline** with **`$0.00` additional DeepSeek spend** and **`0` Google Colab VMs allocated**. Both prior bundles — `.broxy/gate2-round7-v2/ft7_v2/` (`review.sha256 = a2ec09a377b7ea8be5f87356aa12edef313e36563b92d276aba8f71c7749014d`) and `.broxy/gate2-round7-v2/ft7_v2_r2/` (`review.sha256 = cef743707023cbe33530e316a7ac24c6103dbd3fedd93d604cbd37f87af43f82`) — as well as legacy `.broxy/gate2-round7/pilot35/` and restored R1 `.broxy/gate2-round7-v2/SHA256SUMS` remain **100% intact and cryptographically verified**.

### 6.1 R3 Closure Matrix

| Finding | Concrete Closure | Empirical Proof |
|---|---|---|
| **P1-1 · Medical semantic validator (`gen_data7_v2.py`)** | Exhaustively audited all `126` `icd10_and_short_patient` pairs in `data7_v2_r2`. Expanded `validate_medical_semantic_slot` with passive human-patient participles (`осмотрен*`, `обследован*`, `госпитализирован*`, `выписан*`, `направлен*`, `принят*`, `проконсультирован*`, etc. before & after `[X]`), active human/record-agent actions (`внёс*`, `подписал*`, `фиксирует`, `подтверждает`, `уточняет`, `содержит запись`, `открывает`, `записал*`, `обратился`, `поступил*`, `жалуется`, etc.), and multi-word human roles (`участник осмотра [X]`, `застрахованное лицо [X]`). Re-rendered cached frames locally into `.broxy/gate2-round7-v2/data7_v2_r3/` (`$0.00` spend, `template_version = prompt_data7_v2_r3`). | Rejected **`19/19`** defective medical pairs (`0012-0`, `0012-2`, `0013-0`, `0013-1`, `0016-0` L53, `0016-1` L55, `0023-2`, `0027-0`, `0028-0`, `0029-0`, `0029-1`, `0034-0`, `0040-0`, `0043-0`, `0044-0` L199, `0225-0`, `0231-0`, `0231-1`, `0232-0`), leaving **`107/107`** manually audited clean `icd10_and_short_patient` pairs (`0` unnatural human-role/action substitutions) and **`647`** total filtered pairs (`91.0%` survival rate). `check_invariants_r7.py --strict-provenance --fail-on-shortcuts` **PASS** (`0` overlaps across `33` text holdouts + `3` Track 3 hash journals, `0` lexical/punct/slot flags, `0.0 pp` on `__` across all 7 strata, `0.0 pp` on `№` in employee/icd10/typo/addr/regional, `4.3 pp` pooled max punct gap, `13.4 pp` max per-stratum gap, `0` gender mismatches across all `647` pairs, pooled symmetric LOOCV `0.5912 / 0.6505`). |
| **P1-2 · Real `google-colab-cli 0.8.0` `rc=0` partial recovery & status cap (`colab_r7.sh`)** | Raised bounded status file cap in `receive()` from `< 1024` bytes to `<= 65536` bytes (`64 KiB`). Unconditionally download and strictly validate `partial_status.json` via `python3 -OB` regardless of `colab-cli` exit code. Write `checkpoint.sha256` and `executed` **ONLY** when `cli_rc == 0 && status_valid == 1 && teacher_ok == true && student_ok == true && exit_code == 0` AFTER all 4 artifacts verify. On any partial/failure/missing status, NEVER write `executed`/`checkpoint.sha256`, preserve verified teacher artifacts + `partial_status.json` + verified `partial_checkpoint.sha256` under `partial_outputs/`, release lease cleanly, and exit non-zero. | `test_audit_fixes_r7.py` (`item_7_r3_surgical_fixes`) replayed real `colab_r7.sh` with stubbed `colab-cli 0.8.0` returning **`rc=0`** on `exec` and realistic `> 1,500`-byte `partial_status.json`: (a) student timeout `rc=124` (`1,564 B`) -> exits `124`, no `executed`/`checkpoint.sha256`, verified teacher in `partial_outputs/`, lease released; (b) student fail `rc=2` (`1,561 B`) -> exits `2`, no `executed`/`checkpoint.sha256`, verified teacher preserved, lease released; (c) both OK `rc=0` (`1,940 B`) -> exits `0`, `executed=confirmed`, all 4 artifacts verified in `checkpoint.sha256`, lease released; (d) missing status (`rc=0`) -> fails closed non-zero, no `executed`, lease released. |
| **P1-3 · PGID cleanup after leader exit (`job_r7.py`)** | Rewrote `_terminate_process_group` to poll BOTH `proc.poll()` AND `_pgid_alive(pgid)` (`os.killpg(pgid, 0)`) every `0.05 s` up to `grace_secs` (never returning early when only the leader exits!), escalating to `os.killpg(pgid, signal.SIGKILL)` past grace and polling until `ESRCH`. | Real isolated OS process test in `test_audit_fixes_r7.py` spawned a `SIGTERM`-responsive leader + a `SIGTERM`-ignoring child in the same PGID (`start_new_session=True`): after `_terminate_process_group(..., grace_secs=0.35)` returned (`0.402 s`), BOTH `proc.poll() is not None` AND `os.kill(child_pid, 0)` / `os.killpg(pgid, 0)` raised `ProcessLookupError` (`ESRCH`). |
| **P2 · R1 manifest restore & R3 registry `jsonl_id_mapping` loader** | Restored `.broxy/gate2-round7-v2/dataset_registry_r7_v2.json` byte-for-byte from `ft7_v2/dataset_registry_r7_v2.json`. Built `.broxy/gate2-round7-v2/dataset_registry_r7_v2_r3.json` (bundled into `ft7_v2_r3/dataset_registry_r7_v2.json` via updated `bundle_r7_v2.sh` 4th arg) using `"loader_schema": "jsonl_id_mapping"` & `"schema_version": "id_mapping_r7_v2"` for `id_mapping_v2_r3.jsonl`. | R1 `(cd .broxy/gate2-round7-v2 && sha256sum --strict -c SHA256SUMS)` **9/9 OK**. Exhaustive registry verifier validated **`40/40`** entries in `dataset_registry_r7_v2_r3.json` against disk SHA-256, exact `row_count`, and per-row loader schema (`jsonl_id_mapping` confirmed no `"text"` field, required `new_id`/`original_id`/`source`/`text_sha256`). |

### 6.2 Sealed `ft7_v2_r3` Bundle & Fresh Offline CPU Smoke Verification (`smoke_ft7_v2_r3.log`)
- **Assembled `ft7_v2_r3` dataset:** **`23,221` train rows** (`21,927` decontaminated R4 replay + `1,294` `data7_v2_r3` rows), `128` val rows, `5,883` total counterfactual pairs (`5,236` R4 + `647` `data7_v2_r3`), `23,436` encoded windows, **`457`** hard `data7_v2_r3` positives (`3.5×`) + `190` routine (`2.5×`), **`0` exact & `0` normalized 5-gram overlaps across `31` text holdouts + `3` Track 3 hash journals (`308` eval hashes)**.
- **Fresh offline CPU smoke (`smoke_ft7_v2_r3.log`, `python3 -O`):** `0` errors / `0` NaNs, `max_init_weight_delta = 0.0`, `decoder_errors = 0`, `cascade_leaks = 0`, FP32 ONNX `max_float_delta = 1.43e-5` (teacher) / `2.77e-5` (student) `<= 5e-4`, Dynamic INT8 parity **PASS** (`risk_changes = 0` on both).
- **`colab_r7.sh` dry-run:** `colab_r7_dry_run_ok review_sha256=a4861493781350e19439ed8ba22a7a2d1f9fba5a15acf01618f403af84732fb9 colab_vms_allocated=0` (`0` Colab VMs allocated).
- **Exact SHA-256 of `.broxy/gate2-round7-v2/ft7_v2_r3/review.sha256`:**
  **`a4861493781350e19439ed8ba22a7a2d1f9fba5a15acf01618f403af84732fb9`**
- **Key `ft7_v2_r3` sealed artifact digests:**
  - `.broxy/gate2-round7-v2/ft7_v2_r3/train.jsonl`: `8288b72f4e17af763b04f2c4ac2d1661d334cecfb6a821dd5a7da9a3d9335085`
  - `.broxy/gate2-round7-v2/ft7_v2_r3/val.jsonl`: `abc5393239cb2266fb10c8e7d8faae91965b2d01868bc8875bc1037c7457e3dd`
  - `.broxy/gate2-round7-v2/ft7_v2_r3/canary_dev_r7_v2.jsonl`: `b6cd7bd6842441fa81c14c0ab493cbcc42cf45df024a0f3c1fdc8c8dd7d41375`
  - `.broxy/gate2-round7-v2/dataset_registry_r7_v2_r3.json` (= `ft7_v2_r3/dataset_registry_r7_v2.json`): `a7cb03230c74c4f55d033fa7f4cf65ea292381359263d2634f2017ee121694d9`
  - `.broxy/gate2-round7-v2/id_mapping_v2_r3.jsonl`: `e98f0a96f6da8c80dcef643ab0fe49813097151305d6f6db765e3be77fc68e60`
  - `.broxy/gate2-round7-v2/ft7_v2_r3/inputs.sha256`: `44dd0af75080793097a4f74c1aacce35a578174c167aac8878af83bcfb5730d7`
  - `.broxy/gate2-round7-v2/ft7_v2_r3/export.sha256`: `304ed076991037e527f7b3542ae9f8b55f2595f992ca8c578f4f8a808bd25e78`
  - `.broxy/gate2-round7-v2/ft7_v2_r3/review.sha256`: `a4861493781350e19439ed8ba22a7a2d1f9fba5a15acf01618f403af84732fb9`

---

## 7. Forensic `ft7_v2_r4` Calibration, Observability, `r4_fallback` & Registry Closure Addendum (`ft7_v2_r4`)

Applied Neon #4's complete 40-step CPU forensic diagnosis blueprint ([TEACHER-EPOCH2-DIAGNOSIS.md](/srv/agents/agent-home/.t3-vint/projects/broxy/.broxy/gate2-round7-v2/TEACHER-EPOCH2-DIAGNOSIS.md) §§4.1–4.3), Wave 2 remote observability & Astra R3 P2 registry fixes, and sealed `.broxy/gate2-round7-v2/ft7_v2_r4/` **100% offline** with **`$0.00` additional DeepSeek spend**, **`0` Google Colab VMs allocated**, **`0` Cargo builds**, and zero edits to prior bundles (`ft7_v2/`, `ft7_v2_r2/`, `ft7_v2_r3/`, `pilot35/`, or R1 `SHA256SUMS`).

### 7.1 `ft7_v2_r4` Forensic Closure Matrix

| Defect / Requirement | Concrete Implementation in `tools/gate2_lab/r7/` | Empirical Offline Verification |
|---|---|---|
| **P0 · `GradScaler` backoff bug (`train_r7.py:825–834`)** | Extracted `step_with_scaler()` in [train_r7.py](/srv/agents/agent-home/.t3-vint/projects/broxy/tools/gate2_lab/r7/train_r7.py): enforces `require(torch.isfinite(grad_norm))` **only** when `not scaler.is_enabled()` (CPU / BF16). When FP16 AMP `GradScaler` IS enabled, captures `before = scaler.get_scale()`, runs `scaler.step(optim)` + `scaler.update()`, and advances `scheduler.step()` + `updates += 1` only when `scaler.get_scale() >= before` (retaining `require(updates >= steps * 0.95)`). | `test_audit_fixes_r7.py` (`item_9_r4_calibration_and_fallback`) **PASS**: enabled AMP scaler with `inf` grad halves scale `64.0 -> 32.0`, does not raise, preserves weights, and skips `scheduler.step()`; subsequent finite step advances `scheduler.step()`; disabled scaler fails closed on `inf` grad. |
| **§4.2 · Calibration, symmetric clean replay anchor, `3×` oversampling & teacher selection (`experiment_r7.toml`, `train_r7.py`, `train4_r7.py`, `canary_cb_r7.py`, `assemble_r7_v2.py`)** | Updated [experiment_r7.toml](/srv/agents/agent-home/.t3-vint/projects/broxy/tools/gate2_lab/r7/experiment_r7.toml) & [train_r7.py](/srv/agents/agent-home/.t3-vint/projects/broxy/tools/gate2_lab/r7/train_r7.py): `logit_m_cap_teacher = 10.5` / `student = 5.5`, `logit_beta_cal_teacher = 0.002` / `student = 0.01`, `risk_replay_pos_weight = 1.0` (`2.5` on `data7` routine pos, `3.5` on `data7` hard pos), `lr_base_teacher = 8e-6`, `lr_head_teacher = 2.0e-5`, `l2sp_base = 0.01`, `l2sp_head = 0.002`, `r4_pos_risk_weight = 0.25` clamped at `10.5` plus symmetric clean replay anchor `r4_clean_risk_weight = 0.10` clamped at `-10.5` (`train4_r7.r4_teacher_replay_risk_anchor_loss`). Added `--data7-oversample 3` (`647 -> 1,941` pairs = `3,882` rows, contiguous `train-0-0..train-25808-0`, full `oversample_copy` provenance in `id_mapping_v2_r4.jsonl`) in [assemble_r7_v2.py](/srv/agents/agent-home/.t3-vint/projects/broxy/tools/gate2_lab/r7/assemble_r7_v2.py). Updated teacher selection in [canary_cb_r7.py](/srv/agents/agent-home/.t3-vint/projects/broxy/tools/gate2_lab/r7/canary_cb_r7.py) to `max_recall_leaks = 14`, `max_fullspan_misses = 1`, `max_cascade_leaks = 0`, `max_clean_fp = 6`, `T* ∈ [2.00, 4.50]`, `collapse_min_t_star = 1.625` (keeping student rules strict). | `item_9` verifies exact `1.0×` replay positive weight, symmetric clean replay anchor (`0.0` at `-11.0`, `5.82169` penalty on `-11.94 -> -2.87` collapse), positive anchor (`6.25` on `+12.5 -> +5.5`), and `CanarySelector` acceptance of `(leaks=14, clean_fp=6)` vs rejection of `clean_fp=7>6` and `leaks=15>14`. `assemble_r7_v2.py` verified `25,809` train rows (`1,371` hard `3.5×`, `570` routine `2.5×`, all `21,927` R4 replay rows at `1.0×`) with **`0` exact & `0` normalized 5-gram overlaps across `31` text holdouts + `3` Track 3 hash journals (`308` eval hashes)**. |
| **P0 · Remote observability & `r4_fallback` student distillation (`job_r7.py`, `colab_r7.sh`, `train4_r7.py`, `train_r7.py`)** | Redirected child `stdout+stderr` with `PYTHONUNBUFFERED=1` into line-buffered `{role}.log`, atomically preserving bounded `{role}.failed.json` (`<= 256 KiB`) + UTF-8-safe `{role}.log` tail (`<= 128 KiB`) and recording SHA-256/size metadata in `partial_status.json` for both roles. Added verified `r4_fallback` in [job_r7.py](/srv/agents/agent-home/.t3-vint/projects/broxy/tools/gate2_lab/r7/job_r7.py) + `train4_r7.load_r4_fallback_teacher` (`--r4-teacher-fallback init_teacher.safetensors`): if `teacher` exits non-zero (not timed out) with `> 120 s` budget remaining, preserves `teacher.failed.json` + `teacher.log`, stages verified FP32 `init_teacher.safetensors`, launches `student` under remaining budget, publishes verified `student.safetensors` + `student.meta.json`, and exits `10` (`student_only_r4_fallback`). Updated [colab_r7.sh](/srv/agents/agent-home/.t3-vint/projects/broxy/tools/gate2_lab/r7/colab_r7.sh) to unconditionally download & SHA-256 verify `{role}.failed.json` + `{role}.log` (`<= 256 KiB`), verify `partial_outputs/student_checkpoint.sha256` on `r4_fallback` without writing `executed` or full `checkpoint.sha256`, print concise failure diagnostics to `stderr`, release the lease, and exit `10`. | `item_8_observability_and_registry` + `item_9_r4_calibration_and_fallback` replayed real `colab_r7.sh` + real `job_r7.run_roles()` under `colab-cli rc=0`: proved `> 128 KiB` Cyrillic UTF-8 log truncation (`131,072 B`), SHA-256 verification before `colab stop` / `lease.py release`, fail-closed rejection on 1-byte log tamper, and full `teacher_fail (rc=1) -> r4_fallback -> student_ok` exit `10` with verified `partial_outputs/{student.safetensors,student.meta.json,student_checkpoint.sha256,teacher.failed.json,teacher.log,student.log}` and no `executed`. |
| **Astra R3 P2 · Registry `allowed_roles` & `jsonl_id_mapping` (`build_canary_dev_r7_v2.py`, `check_invariants_r7.py`)** | Added all `3` training roles (`train_synthetic_v2`, `train_assembled_v2`, `train_provenance_map_v2`) to `ALLOWED_ROLES` (`8` total) in [build_canary_dev_r7_v2.py](/srv/agents/agent-home/.t3-vint/projects/broxy/tools/gate2_lab/r7/build_canary_dev_r7_v2.py). Added explicit `jsonl_id_mapping` schema handler (validating unique `new_id`, required metadata fields, 64-hex `text_sha256`, forbidding raw `text`, and supporting `3×` oversampled row counts) + `validate_dataset_registry()` / `--registry` CLI in [check_invariants_r7.py](/srv/agents/agent-home/.t3-vint/projects/broxy/tools/gate2_lab/r7/check_invariants_r7.py). | `check_invariants_r7.py --self-test` **PASS**; `check_invariants_r7.py --registry .broxy/gate2-round7-v2/dataset_registry_r7_v2_r4.json` validated **`40/40`** entries strictly (`all_roles_in_allowed_roles: true`, `unlisted_roles: []`, `jsonl_id_mapping: 1`, `id_mapping_v2_r4.jsonl`: `25,809` rows verified). |

### 7.2 Sealed `ft7_v2_r4` Bundle & Fresh Offline CPU Smoke Verification (`smoke_ft7_v2_r4.log`)
- **Assembled `ft7_v2_r4` dataset:** **`25,809` train rows** (`21,927` decontaminated R4 replay + `3,882` `3×`-oversampled `data7_v2_r3` rows = `1,941` pairs from `647` unique pairs), `128` val rows, `7,177` total counterfactual pairs (`5,236` R4 + `1,941` `data7_v2_r3`), `26,024` encoded windows, **`1,371`** hard `data7_v2_r3` positives (`3.5×`) + `570` routine (`2.5×`) + all `21,927` R4 replay rows (`1.0×`), **`0` exact & `0` normalized 5-gram overlaps across `31` text holdouts + `3` Track 3 hash journals (`308` eval hashes)**.
- **Fresh offline CPU smoke (`smoke_ft7_v2_r4.log`, `python3 -O`):** `0` errors / `0` NaNs, `max_init_weight_delta = 0.0`, `decoder_errors = 0`, `cascade_leaks = 0`:
  - **Teacher:** `last_loss = 1.184688`, `last_l2sp_loss = 3.506e-5`, FP32 ONNX `max_float_delta = 2.72e-5 <= 5e-4`, `val_token_acc_float = 98.20%`, Dynamic INT8 parity **PASS** (`risk_changes = 0`, `token_change_rate = 1.30%`, `token_rmse = 0.435`, `risk_rmse = 0.803`).
  - **Student:** `last_loss = 4.037883`, `last_l2sp_loss = 4.80e-6`, FP32 ONNX `max_float_delta = 1.23e-4 <= 5e-4`, `val_token_acc_float = 95.33%`, Dynamic INT8 parity **PASS** (`risk_changes = 0`, `token_change_rate = 4.64%`, `token_rmse = 0.381`, `risk_rmse = 0.534`).
- **`colab_r7.sh` dry-run:** `colab_r7_dry_run_ok review_sha256=57f6ed556b24bbff2d8d90fea9b8884372bcd8c3029416a71e1b97e68710865a colab_vms_allocated=0` (`0` Colab VMs allocated).
- **Regression & hygiene gates:** `test_audit_fixes_r7.py` (all `9/9` items **PASS**), `check_invariants_r7.py --self-test` **PASS**, `check_invariants_r7.py --registry .broxy/gate2-round7-v2/dataset_registry_r7_v2_r4.json` **40/40 PASS**, `SHA256SUMS_r4` **9/9 OK**, `bash -n` OK, `py_compile -OB` OK, `0` AST `assert`s, `0` `__pycache__`/`.pyc`, `broxy check tools/gate2_lab/r7/*` CLEAN, `git diff --check -- tools/gate2_lab/r7/` CLEAN.
- **Exact SHA-256 of `.broxy/gate2-round7-v2/ft7_v2_r4/review.sha256`:**
  **`57f6ed556b24bbff2d8d90fea9b8884372bcd8c3029416a71e1b97e68710865a`**
- **Key `ft7_v2_r4` sealed artifact digests:**
  - `.broxy/gate2-round7-v2/ft7_v2_r4/train.jsonl`: `fd48980f724f810a1909c808ed3f7a807b2537fb436c17f5bbb1558b7cb0125a`
  - `.broxy/gate2-round7-v2/ft7_v2_r4/val.jsonl`: `abc5393239cb2266fb10c8e7d8faae91965b2d01868bc8875bc1037c7457e3dd`
  - `.broxy/gate2-round7-v2/ft7_v2_r4/canary_dev_r7_v2.jsonl`: `b6cd7bd6842441fa81c14c0ab493cbcc42cf45df024a0f3c1fdc8c8dd7d41375`
  - `.broxy/gate2-round7-v2/dataset_registry_r7_v2_r4.json` (= `ft7_v2_r4/dataset_registry_r7_v2.json`): `2a3cb1f9f1087798705cc1ab729672c1c6f7f7def5fef52d46e2737493eb0cd2`
  - `.broxy/gate2-round7-v2/id_mapping_v2_r4.jsonl`: `7b0340df26e6269d5cf6002ad6c62f638f481783503a054194b57f796c3faff5`
  - `.broxy/gate2-round7-v2/ft7_v2_r4/experiment.toml` (= `experiment_r7.toml`): `1376ea6e94f72b22408e461d2406f7f5d06cfae9a02417362df5d82f05737bc0`
  - `.broxy/gate2-round7-v2/ft7_v2_r4/inputs.sha256`: `9c53c1d2ab2cbfd8159a11ab25b0fb68db5b72c4fb2558c6bf4c6b9dc171747b`
  - `.broxy/gate2-round7-v2/ft7_v2_r4/export.sha256`: `a535c478e36c1ec54552068cc4ba1a70dad2cc4fa7ce26d269d3a2187c567946`
  - `.broxy/gate2-round7-v2/ft7_v2_r4/review.sha256`: `57f6ed556b24bbff2d8d90fea9b8884372bcd8c3029416a71e1b97e68710865a`
  - `.broxy/gate2-round7-v2/smoke_ft7_v2_r4.log`: `097a24fd2a563595ea87a4f861da1ed6133ec91cc5db3a439502091ecb10495c`

### 7.3 Astra 6.3 High `ft7_v2_r4` Surgical P1/P2 Closure (`ft7_v2_r5`)
Closed the 2 remaining P1s + 2 P2s from Astra 6.3 High's `ft7_v2_r4` audit with **zero data changes** (reusing exact verified `assembled_r4` + `dataset_registry_r7_v2_r4.json`, preserving `ft7_v2/`..`ft7_v2_r4/` untouched):
- **[P1-1] `colab_r7.sh`:** Track `diag_failed` across every `download_diag_artifact`; if `diag_failed != 0` on a run that otherwise succeeded (`rc=0`) or on `r4_fallback` (`rc=10`), preserve independently verified model artifacts, refuse `executed` and `0`/`10`, release the lease, and exit `75`.
- **[P1-2] `colab_r7.sh`:** Track exact distinct filenames (`seen_weights`, `seen_meta`) in both `student_only_r4_fallback` (`student.safetensors` + `student.meta.json`) and partial teacher recovery (`teacher.safetensors` + `teacher.json`/`teacher.meta.json`), rejecting duplicates or unexpected filenames with `rc=75` and publishing no checkpoint manifest.
- **[P2-1] `job_r7.py` & `train4_r7.py`:** Fail closed independently whenever `init_weights.sha256` manifest is missing.
- **[P2-2] `job_r7.py`:** Always `json.loads()` validate short `failed.json` files (`<= 256 KiB`), wrapping truncated/malformed JSON in a valid bounded diagnostic envelope (`{"status": "malformed_failed_json", "raw_bytes": ..., "raw_preview": ...}`).
- **Exact SHA-256 of `.broxy/gate2-round7-v2/ft7_v2_r5/review.sha256`:**
  **`c949910e86baeccb85ec73a75316286ef182ebae3a0fb0a861dbc7067438c6a7`** (`inputs.sha256`: `83455885ad74e7cfc09962d74a71a400f78f1b78b901089edc3dcc238831838f`, `export.sha256`: `19b30e55cdfedec877dd93d0adcc4e79afe0a113b29eff4f0ea617fe242c3402`, `SHA256SUMS_r5` 9/9 OK, `colab_r7.sh ... dry-run` `colab_vms_allocated=0`).
