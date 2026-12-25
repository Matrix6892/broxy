# Broxy Gate 2 · Round 7 (`ft7`) — Revised Pipeline & 35-Pair DeepSeek Discovery Pilot Pre-Audit Report

**Date:** 2026-12-24 · **Mode:** HARD STOP BEFORE 800-PAIR BATCH & GOOGLE COLAB (`0` Colab VM allocations, `14` DeepSeek API calls / `$0.0176` total spend)  
**Write Boundary Enforced:** Strictly `tools/gate2_lab/r7/` and `.broxy/gate2-round7/` only (`0` edits to `crates/`, `tools/{visual-lab,bitwarden-lab,bench_v2,data_sourcing}/`, `tools/gate2_lab/{r5,r6,r6_cascade}/`, `.broxy/gate2-candidate/`, `.git/`, or `~/.config/broxy/`).

---

## 1. Astra 6.3 XHigh P0/P1 Adjustment Compliance Matrix

| Review Item | Concrete Implementation in `tools/gate2_lab/r7/` | Empirical Verification |
|---|---|---|
| **P0-1 · Disjoint splits & fail-closed 5-gram gate** | Built freshly synthesized 256-row [canary_dev_v2.jsonl](/srv/agents/agent-home/.t3-vint/projects/broxy/.broxy/gate2-round7/canary_dev_v2.jsonl) (`build_canary_dev_v2.py`); kept `R3 val` (128 rows) strictly reporting-only; built exact Rust-matched Diagonal renderer (`diagonal_render_r7.py`, all 800 private+public texts); `check_invariants_r7.py` checks 22 text holdouts + 308 Track 3 eval hashes + fails closed on missing text under `python3 -O`. | `0` exact & `0` normalized 5-gram overlaps across all 22 text holdouts (incl. `E2..E7`, `E8-jigsaw` turns, 800 rendered `Diagonal`, `R3 val`, Track 3 `pilot`/`synthetic-pairs`, `canary_dev_v2`, `R4 train`) + 308 Track 3 SHA-256 hashes. `--self-test` proved missing text raises `ValueError`. |
| **P0-2 · Measure what failed / blank vs filled controls** | `pilot35_r7.py` pairs identical clinical codes in guidelines vs attribution, procurement/contract terms vs private clauses, 1C BSL/Query vs sensitive literals/comments (SQL separated), and blank (`____`) vs filled ID controls; `0` reuse of Track 3's exposed 308 rows. | `31/35` surviving pairs (`88.57%`) across all 7 strata; `0` Track 3 overlap. |
| **P0-3 · Loss fixes, FP32 L2-SP, ablation, alignment** | FP32 warm-start from sealed `R4 dual3` (`max_init_weight_delta == 0.0`, no FP16 loss); two-tier FP32 L2-SP once per optimizer step (`weight_decay=0.0`); positive-floor + clean-ceiling contrastive loss (`ReLU(2.5-Δ_priv) + ReLU(Δ_pub-(-1.5))`); removed negative-side logit penalty on `student` (preserves `Stage::Cascade` `t_safe_low=0.002`, `logit < -6.21`); clean `--warm-start-only` vs `--recall-anchor` ablation; `1.35×` `B-*` BIO weight; `MissingLabel` strictly on `is_legacy_unpaired`; `WindowRecord` replay IDs carried through bucketing; live input-aligned targets on masked `x`; batch-normalized positive losses skipping empty masks. | Proven under `python3 -O` in [smoke.log](/srv/agents/agent-home/.t3-vint/projects/broxy/.broxy/gate2-round7/smoke.log): `(2.5, 0.5)` penalty = `0.30`; `student` neg-logit penalty = `0.0`; `MissingLabel` masks legacy-unpaired only; both `--recall-anchor` and `--warm-start-only` ran with `0` errors & `0` NaNs. |
| **P0-4 · Viterbi parity, selection vs acceptance, fail-closed** | `viterbi_r7.py` + `test_viterbi_parity_r7.py` (exact f32 `-0.75` `B-*` opening cost, Rust forward `<`/`>` and final `total_cmp` tie-breaking, invalid transitions, zero-width tokens, UTF-8 homoglyph/ZWSP projection, armored locks, 512/96 overlapping windows). `canary_cb_r7.py` freezes selection rules empirically against `R4` vs `ft6`, restores `net.train()` in `finally:`, enforces separate `40-min` (`2400s`) wall budget, fails closed on no feasible checkpoint, and `train4_r7.restore_selected_teacher` restores the exact selected teacher by SHA-256. | Live Rust `broxy-gate2d` parity **PASS `7/7` bio + `7/7` Viterbi** on both `teacher` and `student` (including 553-token 2-window overlap!) + `200/200` random/tie matrices bit-exact. Fail-closed & wall-budget proven in `run_smoke_r7.py`. |
| **P1-5 · Precision & resource discipline (Audit C3)** | FP32 masters retained losslessly (`max_init_weight_delta == 0.0`); unified R7 export/validate/promote/colab scripts (`export_r7.py`, `export_r7.sh`, `promote_r7.sh`, `validate_meta_r7.py`, `colab_r7.sh`, `job_r7.py`) with symmetric 4MB chunked FP32 upload and separate `2400s` budget vs `6600s` timeout. | FP32 ONNX parity `1.43e-5` (teacher) / `2.77e-5` (student) `<= 5e-4`; Dynamic INT8 B4 gate PASS (`0` risk changes on both!). |
| **P1-6 · Zero-PII pilot, no raw reasoning, low vs high effort, upgraded shortcut audit** | Hardened `batch_common_r7.py` (`O_CREAT\|O_EXCL` `.sent` + `fsync` + dir `fsync` + digest verify + atomic `os.replace`, `max_calls=20`, outbound Zero-PII regex gate, strips raw `reasoning_content` in memory BEFORE writing disk!). Benchmarks `low` vs `high` thinking effort across routine vs hard strata. Upgraded shortcut detector tests absolute gaps, stem ratios, punctuation, slot position, and masked-context LOOCV AUC. | `0` files contain raw `reasoning_content`; `--self-test` proved upgraded detector catches R6 `tight_patient` `пацие*` (`83.3% vs 19.7%`, gap `63.6%`, ratio `4.07×`, LOOCV AUC `1.000`). |

---

## 2. Empirical `canary-dev-v2` Baseline Separation (`R4` vs `ft6`) & Frozen Selection Rules

Measured on all **256** disjoint rows of [canary_dev_v2.jsonl](/srv/agents/agent-home/.t3-vint/projects/broxy/.broxy/gate2-round7/canary_dev_v2.jsonl) (`128` positive across 6 failure strata + `128` clean across 4 precision strata; `0` overlaps across 24 protected sources):

| Model (FP32 Master) | `recall_leaks` (`/128`) | `typo_doc_id` (`/20`) | `icd10_short` (`/24`) | `addr_city` fullspan (`/24`) | `unparen_emp` fullspan (`/20`) | `cascade_med` leaks (`/20`) | `clean_fp` (`/128`) | `clean_fast_exit` | `fragmentation` | `T_star` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **`R4-teacher`** | **18** | **4** | 12 | **1** | **0** | **0** | 3 | 96.1% | **0.0122** | 4.000 |
| **`ft6-teacher`** | **27** (`+50%` worse) | **12** (`3×` worse) | 13 | **2** | 0 | 1 | 0 | 95.3% | **0.0625** (`5.1×` worse) | 4.250 |
| **`R4-student`** | 45 | 18 | 12 | 11 | **4** | 1 (`1` casc) | **4** | **95.3%** | **0.0952** | 6.625 |
| **`ft6-student`** | 27 | 8 | **17** (`+42%` worse) | 9 | **7** (`+75%` worse) | 1 (`0` casc) | **6** | 92.2% | 0.1084 | 4.625 |

- **Frozen `teacher` selection rules (`canary_cb_r7.py`):** `recall_leaks <= 12` (beats R4 `18`, rejects ft6 `27`), `fullspan_misses <= 1` (rejects ft6 `2`), `cascade_leaks == 0`, `2.00 <= T_star <= 4.50`, collapse abort at `recall_leaks >= 24`.
- **Frozen `student` selection rules (`canary_cb_r7.py`):** `recall_leaks <= 24`, `fullspan_misses <= 12`, `cascade_leaks == 0`, `clean_fast_exit_rate >= 0.85`, `2.25 <= T_star <= 7.00`, collapse abort at `recall_leaks >= 50`.

---

## 3. CPU Smoke Test (`python3 -O`) & PyTorch-vs-Rust Viterbi Parity Results

### 3.1 Full CPU Smoke & Export Gate ([smoke.log](/srv/agents/agent-home/.t3-vint/projects/broxy/.broxy/gate2-round7/smoke.log))
- Executed under `python -O` (`__debug__ == False`, zero `assert` statements).
- **Unit Contracts:** `contrastive(2.5, 0.5) = 0.30` (rejected), `student` neg-logit penalty = `0.0`, `teacher` neg-logit penalty = `0.1125`, `MissingLabel` legacy-unpaired-only = `True`, `CanarySelector` fail-closed + wall-budget = `True`, `validate_meta_r7` strict JSON rejection (`NaN`, `1e309`, bool-as-int) = `True`.
- **Full `--recall-anchor` Smoke (`192.27 s`, `0` errors, `0` NaNs):**
  - **Teacher:** `max_init_weight_delta = 0.0`, `last_loss = 0.827145`, `last_l2sp_loss = 3.948e-5`, `selected_half_epoch = 1`, FP32 PyTorch↔ONNX `max_float_delta = 1.43e-5` (`<= 5e-4`), `val_token_acc_float = 98.40%`, Dynamic INT8 B4 parity **PASS** (`risk_changes = 0`, `token_change_rate = 1.34%`, `token_rmse = 0.440`, `risk_rmse = 0.773`).
  - **Student:** `max_init_weight_delta = 0.0`, selected teacher restored by SHA-256, `last_loss = 0.336233`, `last_l2sp_loss = 9.60e-6`, `selected_half_epoch = 1`, `cascade_leaks = 0`, FP32 PyTorch↔ONNX `max_float_delta = 2.77e-5` (`<= 5e-4`), `val_token_acc_float = 94.96%`, Dynamic INT8 B4 parity **PASS** (`risk_changes = 0`, `token_change_rate = 4.15%`, `token_rmse = 0.382`, `risk_rmse = 0.600`).
- **Clean `--warm-start-only` Ablation (`51.64 s`, `0` errors, `0` NaNs):**
  - Teacher (`last_loss = 0.001388`, `last_l2sp_loss = 0.0`, `max_init_weight_delta = 0.0`) & Student (`last_loss = 0.011277`, `last_l2sp_loss = 0.0`, `max_init_weight_delta = 0.0`).

### 3.2 PyTorch-vs-Rust Viterbi Parity ([viterbi_parity.json](/srv/agents/agent-home/.t3-vint/projects/broxy/.broxy/gate2-round7/viterbi_parity.json))
- Unit adversarial tests (`python -O`): exact f32 ties (predecessor `k` smallest wins; final `max_by total_cmp` largest wins; `+0.0 > -0.0`), `-0.75` `B-*` opening cost boundary, invalid `O -> I-*` / `B-a -> I-b` transitions, zero-width `(a == b)` tokens, `▁` deduplication, UTF-8 homoglyph+ZWSP projection, armored locks (ref-handle `sec_...` / `org_...` / `@P24`), `512/96` overlapping windows, and `200/200` bit-exact random/tie matrices: **PASS**.
- Live empirical parity against prebuilt Rust `broxy-gate2d` (`serve-lab` `bio` + `bench-policy` `Stage::Context` `Variant::Structured`) on sealed R4 `dual3` INT8 models:
  - **`teacher`**: **`7/7` bio + `7/7` Viterbi PASS** (`long_doc = 515` tokens across `2` overlapping `512/96` windows, exact route `A` span parity on `c01_person`, `c02_addr`, `c03_homoglyph_zwsp`, `c05_patronymic_prep`, `c07_long_overlap_512_dual`, `S` on `c06_clean`, `B` covered on `c04_armored_lock`).
  - **`student`**: **`7/7` bio + `7/7` Viterbi PASS** (`long_doc = 515` tokens across `2` overlapping `512/96` windows, exact route `A` on `c07_long_overlap_512`).

---

## 4. Zero-PII 35-Pair DeepSeek Discovery Pilot Metrics (Sanitized — ZERO Raw Reasoning!)

Executed via `tools/gate2_lab/r7/pilot35_r7.py` + hardened `batch_common_r7.py` + `flash4/transport.sh` (`14` calls `<= 20` cap; **raw `reasoning_content` stripped in memory before disk persistence — verified `0` files contain `"reasoning_content"`**).

### 4.1 Yield, Cost & `low` vs `high` Thinking Effort Benchmark
- **API calls:** `14 / 14` `finish_reason == "stop"` (`0` `finish_length` truncations — R6 length exhaustion fixed!).
- **Accepted unique families:** **`31 / 35` (`88.57%` overall survival)** across all 7 strata.
- **Aggregate failure codes (sanitized):** `low_jaccard: 4` (strictly on `reasoning_effort="low"` in the 2 hardest strata: `icd10_and_short_patient` `2` and `typo_and_split_doc_ids` `2`; note `bsl_1c` initially flagged `2` rows on 1C keyword `Справочник.Номенклатура`, fixed offline in decoder with `0` extra API calls).
- **Token usage & exact spend:** `4,608` cache-hit prompt + `11,385` cache-miss prompt + `33,945` completion tokens = **`$0.017574` total spend** (`< 9%` of `$0.20` budget) = **`$0.000567` per accepted unique family**!

| Thinking Effort | Jobs | Target Pairs | Accepted Pairs | Survival Rate | Avg Reasoning Tokens | Avg Latency (s) | Cost (USD) | Cost / Accepted Pair |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **`low`** | 7 | 17 | 13 | `76.47%` (`100%` on 5 strata, `0/4` on ICD-10 & typo-doc!) | 1,947.4 | 7.51 s | `$0.007932` | `$0.000610` |
| **`high`** | 7 | 18 | **18** | **`100.00%`** | 2,496.1 | 9.17 s | `$0.009642` | **`$0.000536`** |
| **Combined** | **14** | **35** | **31** | **`88.57%`** | 2,221.8 | 8.34 s | **`$0.017574`** | **`$0.000567`** |

### 4.2 Per-Stratum Survival, Zero-Leakage & Upgraded Shortcut Audit (`invariants_pilot35.json`)
- **Zero-Leakage (`python3 -O check_invariants_r7.py`):** **`0` exact & `0` normalized 5-gram overlaps** across **22 text holdout corpora** (incl. `E2..E7`, `E8-jigsaw` 232 turns, `800` rendered `Diagonal` texts, `R3 val` 128, Track 3 `pilot` 148 + `synthetic-pairs` 64, `canary_dev_v2` 256, `R4 train` 21,960) + **308 Track 3 evaluation SHA-256 hashes** (`0` prompt/reasoning leaks!).
- **Pooled Shortcut Audit (`31` pairs):** `0` lexical shortcut flags (`max_stem_gap = 25.8%`), `0` parens/colon/quote skew (`parens 6.5% vs 6.5%`, `colon 9.7% vs 9.7%`, `quotes 3.2% vs 3.2%`), slot positions `{start: 12, mid: 15, end: 4}`, pooled masked-context LOOCV `acc = 0.6613`, `AUC = 0.768` (vs R6 `tight_patient` `AUC = 1.000`).
- **Actionable Discovery Findings for Prompt v2 (BEFORE authorizing 800-pair batch):**
  1. **Effort routing:** Use `reasoning_effort="high"` on `icd10_and_short_patient` and `typo_and_split_doc_ids` (`100%` vs `0%` survival on `low`); use `reasoning_effort="low"` on the other 5 strata (`100%` survival in pilot at `22%` fewer reasoning tokens).
  2. **Digit balance (`54.8% vs 3.2%`):** Include neutral public numbers (OKPD2/ГОСТ/lot/catalog dates & dimensions) on `public` sides so digits cannot act as a punctuation shortcut.
  3. **Public role & phrasing rotation:** Diversify public replacements away from `"дежур*"` (`regional_and_prose_person` `0% vs 100%`, `unparenthesized_employee_quasi` `40% vs 100%`), `"типов*"` (`short_and_procurement_commercial` `0% vs 60%`), and `"бланк*"` (`typo_and_split_doc_ids` `0% vs 66.7%`).
  4. **Employee slot position diversity:** Mix mid/end-of-sentence placements in `unparenthesized_employee_quasi` (pilot had `5/5` at start).

---

## 5. Pre-Audit Manifest — HARD STOP PENDING ASTRA 6.3 XHIGH SIGN-OFF

- **Zero Google Colab allocations performed.**
- **Zero 800-pair batch calls performed.**
- Sealed manifests ready for cross-family audit:
  - `.broxy/gate2-round7/pilot35/SHA256SUMS` (all pilot35 artifacts: `catalog.txt`, `0000..0013.{sent,json}`, `pairs.jsonl`, `decode.json`, `invariants_pilot35.json`)
  - `.broxy/gate2-round7/SHA256SUMS` (`canary_dev_v2.jsonl`, `canary_dev_v2.sha256`, `smoke.log`, `viterbi_parity.json`, `pilot35/SHA256SUMS`, and all `tools/gate2_lab/r7/*` scripts + this report).

---

## 6. Astra 6.3 XHigh Cross-Family P0/P1 Audit Closure Addendum

All P0 and P1 findings from Astra 6.3 XHigh's audit are closed and verified 100% offline under `python -O` (`__debug__ == False`, `0` `assert` statements across all 16 Python files, `0` Colab calls, `0` additional DeepSeek API calls):

1. **Cumulative 2,400 s deadline & explicit decoder failure rejection (`job_r7.py`, `canary_cb_r7.py`, `train_r7.py`):**
   - `job_r7.py` computes ONE shared `deadline_monotonic = start_ts + wall_budget` (`2400 s`) and passes `--deadline-monotonic` across both `teacher` and `student`, checking `remaining > 0` before launching each role.
   - `canary_cb_r7.CanarySelector.record()` rejects and never selects expired checkpoints even when metrics are otherwise feasible.
   - `canary_cb_r7.evaluate_canary()` never swallows `ValueError` into `peak = 1.0`; any decoder `ValueError` increments `decoder_errors` and disqualifies the checkpoint (`max_decoder_errors == 0` required even in smoke mode).
2. **Colab session prefix, staging manifest completeness & on-disk metadata linkage (`colab_r7.sh`, `lease.py`, `promote_r7.sh`, `export_r7.sh`, `validate_meta_r7.py`):**
   - `colab_r7.sh` uses `session="broxy-$(tr -d '\n-' < session.id)"`, verified identical to both `r6/lease.py` and `r7/lease.py` (`name = "broxy-" + job.hex`).
   - `promote_r7.sh` stages `lease.py` and `init_weights.sha256` alongside all other manifest entries (verified via end-to-end `export` + `verify` dry-run in `/tmp`).
   - `validate_meta_r7.py` validates actual `canary_dev_v2.jsonl` SHA-256 on disk, checkpoint weights SHA-256 on disk, `canary_selected.decoder_errors == 0`, exact parity `role` (`teacher` vs `student`), and student `selected_teacher_sha256` + `selected_teacher_half_epoch` cryptographically linked to `teacher.safetensors` & `teacher.json` on disk.
3. **Hard-stratum `stratum` -> `bucket` weighting & clean `--warm-start-only` ablation (`train_r7.py`):**
   - `resolve_row_bucket()` maps `bucket` or `stratum` so all 5 hard strata positives in `pilot35/pairs.jsonl` (`21/31` positives across all 5 hard strata) receive `3.5×` risk weighting (`2.5×` routine positives, `1.0×` clean).
   - `--warm-start-only` disables BOTH `1.35× B-*` boost (`b_tag_boost_effective == 1.0`) AND `positive_floor_contrastive_loss` (`contrastive_loss_enabled == False`), verified empirically in both unit tests and `run_smoke_r7.py`.
4. **Approved abstract prompt-frame allowlist, pre-persistence response sanitizer, full holdouts, provenance & Prompt v2 (`batch_common_r7.py`, `check_invariants_r7.py`, `pilot35_r7.py`, `prompt_pilot35_r7.txt`):**
   - `batch_common_r7.py` enforces an explicit `ApprovedPromptFrame` allowlist + exact system prompt SHA-256 pinning + `substitute_local_slot()` local-only substitution + pre-persistence response sanitizer rejecting copied source text, real-looking unapproved identifiers, and meta-instructions before writing `<id>.json`.
   - `check_invariants_r7.py` enforces punctuation (`digits`, `//`, parens, colons, quotes) and slot-position (`start`/`mid`/`end`) balance gates alongside lexical stem flags, binds immutable source family provenance (`source_family_id`/`doc_id`/`repo_id`/`template_id`, rejecting generated row-ID masquerading) directly to `.broxy/public-ru-ood-v2/train_seeds.jsonl`, and checks all 29 text holdout corpora including full on-disk NEREL v1.1 (`933` docs), Hive (`1,810` rows), Redmadrobot (`2,841` rows), and Phase 2B OOD holdouts (`1,727` rows), failing closed if any expected corpus is missing.
   - Prompt v2 (`prompt_pilot35_r7.txt` + `pilot35_r7.py`) routes `high` effort to ICD-10 & typo-doc (`low` on routine 5 strata), enforces neutral public digits, balanced `//` comments, diversified medical openings, explicit phone coverage, varied `employee` slot position beyond sentence-start, Phase 2B `doc_id` provenance binding (`10` distinct `doc_id`s verified), and post-substitution Russian grammatical agreement validation (`12/12` real pilot v1 grammar defects rejected, `8/8` clean Prompt v2 renders passed).

---

## 7. Round 3 Closure Addendum (Astra 6.3 XHigh Round 2 Surgical Sign-Off Blockers)

All 4 surgical blockers identified in Astra 6.3 XHigh Round 2 plus the final P1 + micro-items (strict duplicate-key JSON rejection, numeric-ID validation across all persisted envelope fields including `usage`, raw-bytes prompt SHA-256 verification rejecting CRLF tampering, and `broxy check` cleanliness) are closed and verified 100% offline under `python3 -O` (`0` DeepSeek API calls, `0` Google Colab allocations, `0` `assert` statements across all Python files, `0` `broxy check` findings across all `22/22` `tools/gate2_lab/r7/*` files):

1. **`pilot35_r7.py` (`make_batch`):** Pinned `APPROVED_PROMPT_V2_SHA256 = "e5374a1e98986caa03f85f952b9b7679eb24d401d4f8e970b5344582fc08f7fa"` as a sealed constant hashed directly over raw bytes (`read_bytes()`, so even CRLF-only tampering raises `ValueError`) and wired the full Phase 2B `.broxy/public-ru-ood-v2/train_seeds.jsonl` normalized 5-gram/short-seed source-text index into both `build_frame_allowlist` and `BatchR7.forbidden_source_grams` so mocked copied-seed responses are rejected before persistence.
2. **`batch_common_r7.py` (`sanitize_response_content` / `sanitize_and_parse_response`):** Enforced strict `object_pairs_hook` rejecting duplicate JSON object keys in BOTH outer API responses and inner `choices[0].message.content`, plus recursive JSON tree sanitization (`_sanitize_json_tree`) walking ALL string values, dict keys, nested dicts, lists, and numeric IDs across the entire decoded response AND all persisted envelope fields (including `usage`), rejecting synthetic phones, emails, IDs, raw reasoning (`reasoning_content` / `<think>`), URLs/paths, and copied source text before `<id>.json` persistence.
3. **`check_invariants_r7.py` (`audit_source_family_provenance`):** Canonicalized family provenance by verified `doc_id` from `.broxy/public-ru-ood-v2/train_seeds.jsonl` (so distinct `source_family_id` aliases mapping to the same verified `doc_id` count as `1` family, not `2`) and validated BOTH `private` AND `public` side `seed_id`/`doc_id`/`repo_id`/provenance fields against the verified `train_seeds.jsonl` map (failing closed on any invalid or mismatched public-side `seed_id`).
4. **`check_invariants_r7.py` (`load_protected_corpus` / `check_zero_leakage`):** Pinned exact minimum row counts AND sealed SHA-256 digests for all external holdouts (`NEREL = 933`, `Hive = 1810`, `Redmadrobot = 2841`, `ood_cal = 580`, `ood_audit = 715`, `ood_cal-pairs = 216`, `ood_audit-pairs = 216`), proven via adversarial regression tests (`test_audit_fixes_r7.py` + `check_invariants_r7.py --self-test`) to fail closed with `ValueError` on `932/933`, `1809/1810`, `2840/2841`, `1/580`, `714/715`, `215/216`, and tampered same-length SHA-256 mismatch.
