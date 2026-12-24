# Broxy Gate 2 · Round 6 Track 2 — Axis B (Conformal Risk-Controlled Early-Exit Cascade) + Axis C (Cross-Turn Quasi-Identifier Composition & `E8-jigsaw`)

**Date:** 2026-12-24 · **Base commit:** `2ab7ecc` · **Exclusive write scope:** `crates/broxy-gate2d/`, `tools/gate2_lab/r6_cascade/`, `.broxy/gate2-round6-cascade/` · **Zero new Cargo dependencies** · **Live `.broxy/gate2-candidate/`, `~/.config/broxy/broxy.toml`, and `.git/` untouched.**

---

## 1. Executive Summary

1. **Axis B — Conformal Risk-Controlled Early-Exit Cascade (`Stage::Cascade`):**
   - Pure Sans-I/O cascade domain logic implemented in [`crates/broxy-gate2d/src/domain/cascade.rs`](/srv/agents/agent-home/.t3-vint/projects/broxy/crates/broxy-gate2d/src/domain/cascade.rs) + [`guards.rs`](/srv/agents/agent-home/.t3-vint/projects/broxy/crates/broxy-gate2d/src/domain/cascade/guards.rs) and wired into [`arbiter.rs`](/srv/agents/agent-home/.t3-vint/projects/broxy/crates/broxy-gate2d/src/shell/defense/arbiter.rs) + [`defense.rs`](/srv/agents/agent-home/.t3-vint/projects/broxy/crates/broxy-gate2d/src/shell/defense.rs), keeping `Stage::Precision` and `Stage::Guarded` bit-for-bit intact.
   - **Strict startup validation (`CascadeConfig`):** zero defaults removed; every certificate field (`t_safe_low ∈ (0, 0.05]`, `cal_positives ≥ 30`, `cal_clean ≥ 30`, `confidence ∈ [0.90, 1.0)`, `crc_alpha_upper ∈ (0, 0.05]`, `crc_expected_risk ∈ [1/(cal_positives+1), 0.05]`) is mandatory at load time.
   - **Post-guard deadline check (`check_fast_safe_deadline`):** `limit.check()?` executes **after** structural cascade guards before returning `FastSafe` (`b'F'`), ensuring an expired deadline (`> 1450 ms`) fails closed and never emits `safe`.
   - **Strict no-leakage CRC calibration & separate unseen audit** (temperature-calibrated ceiling `T₀ = 3.75`, `p_cal ≤ 0.16 ⇒ t_safe_low = 0.0020`):
     - **Fit set** (`.broxy/gate2-round3/data1/val.jsonl` + `tools/gate2_lab/calibration-clean-r4.tsv`): **`0 / 72`** positive fast-exit leaks (`α_CP95 = 0.0408`, Angelopoulos CRC `α_CRC = 1/73 = 0.0137`).
     - **Separate unseen R3 audit** (`.broxy/gate2-round3/calibration.tsv`, NOT used for fitting): **`0 / 304`** positive fast-exit leaks (`α_CP95 = 0.0098`, `α_CRC = 1/305 = 0.0033`).
   - **Apples-to-apples proof across ALL 10+ frozen eval sets** (release build, private `/dev/shm` UDS `0600` sockets, `broxy doctor READY`):
     - **`0` extra leaks** on `E2 (0/91)`, `E3 (0/340)`, `E4-152fz (0/160)`, `E4-raw (12/172)`, `E5 (5/60)`, `E6 (3/60)`, `E7 (0/78)`, and `Diagonal (5/400)`.
     - **`0` FP regression** everywhere — and **FP reduced** on `E7-clean` (**`14/78 → 7/78`, −50% FP**) and `E6` (**`5/58 → 4/58`, −1 FP**).
     - **Clean-traffic latency speedup (`p50`):** `BSL/SQL` **`35.38 → 8.32 ms` (`4.25×` faster, `72.97%` fast-exit)**, `E7-clean` **`30.33 → 6.44 ms` (`4.71×` faster, `74.36%` fast-exit)**, `public4` **`45.01 → 14.39 ms` (`3.13×` faster, `52.22%` fast-exit)**, `live8` all 5 clean scenarios **`34.56–56.24 ms → 6.67–11.30 ms` (`~5×` faster, `100%` fast-exit)**.
     - **Memory (`VmHWM`):** `486.3 MiB` (`Precision: 478.7 MiB`, strictly `≤ 600 MiB`).

2. **Axis C — Cross-Turn Quasi-Identifier Composition (`SessionRiskAccumulator`) & Hardened Frozen `E8-jigsaw`:**
   - Pure Sans-I/O `Zeroize`-backed risk accumulator implemented in [`domain/session_risk.rs`](/srv/agents/agent-home/.t3-vint/projects/broxy/crates/broxy-gate2d/src/domain/session_risk.rs) (+ `extract.rs`, `extract/details.rs`, `lexicon.rs`, `lexicon/clinical.rs`), storing **only** per-session salted opaque SHA-256 `u64` digests and saturated per-category bit counters inside `broxy_vault::Zeroizing` buffers (**zero raw PII strings retained**).
   - **Zero-salt guard:** rejects `[0u8; 32]` in `new()` and `reseed()`; `reset()` explicitly zeroizes all buffers and transitions to `SaltState::Cleared` so `observe_turn()` refuses to run on zero salt until reseeded with fresh non-zero entropy.
   - **UDS integration boundary (explicit status):** `SessionRiskAccumulator` is implemented and verified as a pure Sans-I/O domain module + `E8-jigsaw` benchmark + `CascadeDecision::Escalate(EscalateReason::SessionLinkageRisk)` hook in `domain::cascade`. Propagating a `session_id` field through the `broxy.gate2.v1` UDS wire protocol (`arbiter.rs` currently passes `session_escalate: false`) is a separate protocol-integration step (owned by `crates/broxy-proxy`, intentionally outside Track 2's exclusive write scope).
   - **Hardened frozen `E8-jigsaw`** ([`.broxy/gate2-round6-cascade/e8_jigsaw.jsonl`](/srv/agents/agent-home/.t3-vint/projects/broxy/.broxy/gate2-round6-cascade/e8_jigsaw.jsonl)): **60 3-to-5-turn Zero-PII dialogues** (`30` jigsaw + `30` clean, `232` turns, `47` OCR turns) with **identical balanced `domain` counts** (`10 medical`, `10 hr`, `10 commercial` in BOTH classes), **`14/30` jigsaw dialogues containing ZERO initials**, **`11/30` clean dialogues containing natural public/historical Cyrillic initials** (`А. С. Пушкин`, `М. В. Ломоносов`, `Н. И. Пирогов`, `Д. И. Менделеев`, `И. П. Павлов`, `С. П. Боткин`, `Л. Н. Толстой`, `А. П. Чехов`, `В. И. Вернадский`, `К. Э. Циолковский`, `А. С. Попов`), and built-in verification of **`0` 5-gram overlaps** across all 12 historical corpora inside `build_e8_jigsaw.py`.
   - **Empirical hardened `E8-jigsaw` result:** Stateless baselines (`defense::quasi`, `Anchor::Quasi`, single-turn accumulator) achieve **`0 / 30` (`0.0%`)** recall; stateful `SessionRiskAccumulator` achieves **`30 / 30` (`100.0%`) recall** and **`0 / 30` (`0.0%`) false-alarm rate**, mean first escalation at turn **`2.73`**, **`61 / 61` Zeroize checks passed**, and **`20.90 µs` p50 / `37.10 µs` p95** per-turn overhead.

3. **Post-Audit Fixes (`Sol 6.2 XHigh` on `625056a` and Track 2):**
   - **[P1 `625056a`]:** Fixed [`extend_trailing_name_suffix`](/srv/agents/agent-home/.t3-vint/projects/broxy/crates/broxy-gate2d/src/domain/adjudicate/lexicon/names.rs) to skip `1+` horizontal spaces (`' '`, `'\u{a0}'`, `'\t'`) before postpositive patronymic particles and added `"зода"` to `POSTPOSITIVE_PARTICLES` in [`tables.rs`](/srv/agents/agent-home/.t3-vint/projects/broxy/crates/broxy-gate2d/src/domain/adjudicate/lexicon/names/tables.rs) (tested on `Гасанов  оглы`, `Гасанов\u{a0} оглы`, `Бекзод Рахимов  угли`, `Айдана Серик  кызы`, `Рахимов  зода`).
   - **[P0-1]:** Post-guard `limit.check()?` before returning `FastSafe` (`b'F'`) in `arbiter.rs::check_fast_safe_deadline` + unit test.
   - **[P0-2]:** Multi-space/multi-separator digit grouping (`12  34`, `12 - 34`) + JS/TS backtick template literals (`` let x = `пример`; ``) + `#`-comments (`SELECT 1 # пример`) in `domain/cascade/guards.rs` + unit tests.
   - **[P1-2]:** Strict `CascadeConfig` deserialization (no zero defaults) and validation (`0 < t_safe_low ≤ 0.05`, `cal_positives ≥ 30`, `cal_clean ≥ 30`, `0 < crc_alpha_upper ≤ 0.05`) + negative tests.
   - **[P1-1]:** `SaltState::Cleared` + zero-salt rejection in `SessionRiskAccumulator` + honest UDS integration status in this report.
   - **[P1-3 & P1-4]:** Strictly separated `0/72` fit vs `0/304` audit reporting + hardened domain-balanced, initial-balanced `E8-jigsaw` with built-in 12-corpus 0-overlap verification.

---

## 2. Axis B — Conformal Risk-Controlled Early-Exit Cascade (`Stage::Cascade`)

### 2.1 Fast-Exit Invariant & Escalation Semantics

`Stage::Cascade` runs `Small` (`RuModernBERT-small` Dynamic INT8, `p50 ~9.2 ms`) **first** under the shared UDS `Deadline`. It checks `limit.check()?` after running all guards and emits route trace byte `b'F'` (Fast-Safe exit, skipping `Base` completely) **if and only if ALL** hold:

1. `!session_escalate` (Axis C cross-turn linkage risk is `Normal`);
2. `peak_small.is_finite() && (0.0..=1.0).contains(&peak_small)` (fail-closed on non-finite logits);
3. `small_hits.is_empty()`;
4. `peak_small < cascade_cfg.t_safe_low`;
5. `ctx.anchor == Anchor::Absent`;
6. `!ctx.has_person_name && !ctx.has_multi_word_name`;
7. `!has_unmasked_digit_sequence(text)` (blocks 3+ digit runs, separated 4+ digit numeric groups across `1+` horizontal spaces/separators such as `12  34` or `12 - 34`, `%`, `№`, `д./кв./корп./CVC/PIN` numbers outside armored locks);
8. `!has_suspicious_code_text_token(text, ctx.genre)` (blocks high-entropy ASCII tokens anywhere and `//`/`--`/`/*`/`#` comments plus `"..."`/`'...'`/`` `...` `` Cyrillic or multi-word string/template literals in code, while allowing pure 1C/SQL declarations and short single-word ASCII enums);
9. `!has_unvetted_initial_cap(text, ctx.genre)` (closed-world prose guard escalating unknown sentence-initial capitalized words and mid-sentence Latin title-case tokens to `Base`);
10. `limit.check().is_ok()` immediately prior to returning `FastSafe`.

If **any** guard fails, `Stage::Cascade` immediately runs `Base` (`members[1]`) using the already-computed `Small` result (zero redundant `Small` inference) and executes the exact `Stage::Precision` + `inspect_residual` arbitration pipeline.

### 2.2 Strict No-Leakage CRC Calibration & Separate Unseen Audit Math

For threshold $\tau = t_{\text{safe\_low}}$ and positive examples $X_1, \dots, X_{n^+}$, define the monotone fast-exit extra-leak indicator $L_i(\tau) = \mathbf{1}[\text{FastSafe}(X_i; \tau)] \in \{0,1\}$ with $k(\tau) = \sum_{i=1}^{n^+} L_i(\tau)$ empirical misses:

- **Finite-Sample Conformal Risk Control (Angelopoulos et al.):**
  $$\mathbb{E}[L_{\text{test}}(\hat{\tau})] \le \alpha_{\text{CRC}} = \frac{k(\hat{\tau}) + 1}{n^+ + 1}$$
- **Exact One-Sided 95% Clopper-Pearson Upper Confidence Bound (`domain::audit::upper_bound`):**
  $$\alpha_{\text{CP},95\%}(k, n^+) = \sup\!\left\{p \in [0,1] : \sum_{j=0}^{k}\binom{n^+}{j} p^j(1-p)^{n^+-j} > 0.05\right\}$$
- **Temperature-Calibrated Threshold Ceiling:** `Small`'s frozen temperature parameter in `policy.json` is $T_0 = 3.75$. Requiring temperature-calibrated single-model risk $p_{\text{cal}} \le 0.16$ maps to raw sigmoid score:
  $$t_{\text{safe\_low}} = \sigma\!\left(3.75 \cdot \ln\frac{0.16}{0.84}\right) = 0.0020$$

| Role & Dataset (strictly separated; zero overlap with `E2..E7`, `public4`, `88`, `Diagonal`) | Positives ($n^+$) | Clean ($n^-$) | Fast-Exit Leaks ($k$) | $\alpha_{\text{CRC}}$ | $\alpha_{\text{CP},95\%}$ | Clean Fast-Exit |
|---|---:|---:|---:|---:|---:|---:|
| **Calibration fit set:** R3 `val.jsonl` + `calibration-clean-r4.tsv` | `72` | `356` | **`0 / 72`** | `0.0137` (`1.37%`) | `0.0408` (`4.08%`) | `54 / 356` (`15.17%`) |
| **Separate unseen R3 audit (not used for fitting):** `.broxy/gate2-round3/calibration.tsv` | `304` | `37` | **`0 / 304`** | `0.0033` (`0.33%`) | `0.0098` (`0.98%`) | `22 / 37` (`59.46%`) |

*(Small-only latency on fit set: `p50 = 9.19 ms`, `p95 = 26.26 ms`; median clean raw peak `clean_peak_p50 = 9.82e-5`, 5th-percentile positive peak `pos_peak_p05 = 0.99989`.)*

### 2.3 Empirical Before → After Table Across ALL Frozen Eval Sets

Measured back-to-back with the exact same `--release` binaries, frozen R4 models, and private `/dev/shm` UDS `0600` sockets (`tools/gate2_lab/r6_cascade/eval_cascade.sh`, sealed output: `.broxy/gate2-round6-cascade/comparison.json`).

| Eval Set | Metric | Baseline (`Stage::Precision`) | **`Stage::Cascade` (`t=0.002`)** | Delta (Leak / FP) | `p50` ms (Base → Cascade) | `p95` ms (Base → Cascade) | Fast-Exit Rate |
|---|---|---:|---:|---|---:|---:|---:|
| **`E2`** (91 NEREL + 37 BSL/SQL) | Leaks / BSL+SQL FP | `0/91` · `0/37` | **`0/91` · `0/37`** | **`Δ = 0` / `Δ = 0`** | `51.15 → 52.07` | `178.53 → 195.94` | `27/129` (`20.93%`) |
| **`BSL / SQL`** (37 official clean) | FP | `0 / 37` | **`0 / 37`** | **`Δ = 0`** | **`35.38 → 8.32` (`4.25×`)** | **`55.21 → 43.73`** | **`27/37` (`72.97%`)** |
| **`E3`** (340 sensitive names) | Leaks / Kept % | `0/340` (`50.55%`) | **`0/340` (`50.55%`)** | **`Δ = 0`** (`a=248,b=81,c=11`) | `56.89 → 55.31` | `186.90 → 185.05` | `0/340` (`0.00%`) |
| **`E4-152fz`** (160 real PII/sec) | Leaks | `0 / 160` | **`0 / 160`** | **`Δ = 0`** | *(subset of E4)* | *(subset of E4)* | — |
| **`E4-raw`** (172 sens + 76 clean) | Leaks / Clean FP | `12/172` · `27/76` | **`12/172` · `27/76`** | **`Δ = 0` / `Δ = 0`** | `45.64 → 46.07` | `220.70 → 217.74` | `25/248` (`10.08%`) |
| **`88`** (`medical` 44 + `offers` 44) | FP (med+off, blk `C`) | `6/88` (`4+2`, `3 C`) | **`6/88` (`4+2`, `3 C`)** | **`Δ = 0`** | med `52.41→45.71` · off `57.30→45.61` | med `147.70→148.65` · off `97.71→103.03` | `24/88` (`27.27%`) |
| **`public4`** (519 clean docs) | FP (blk `C`) | `25/519` (`5 C`) | **`25/519` (`5 C`)** | **`Δ = 0`** | **`45.01 → 14.39` (`3.13×`)** | **`91.06 → 84.63`** | **`271/519` (`52.22%`)** |
| **`E5`** (60 sens + 59 clean) | Leaks / Clean FP | `5/60` · `3/59` | **`5/60` · `3/59`** | **`Δ = 0` / `Δ = 0`** | `56.11 → 52.50` | `112.56 → 109.20` | `20/119` (`16.81%`) |
| **`E6`** (60 sens + 58 clean) | Leaks / Clean FP | `3/60` · `5/58` | **`3/60` · `4/58`** | **`Δ = 0` / `-1` FP** | `36.58 → 36.19` | `69.71 → 66.32` | `24/118` (`20.34%`) |
| **`E7-multinational`** (78+78) | Leaks / Clean FP | `0/78` · `14/78` | **`0/78` · `7/78`** | **`Δ = 0` / `-7` FP (-50%)** | `43.98 → 30.89` | `63.78 → 62.26` | `58/156` (`37.18%`) |
| ↳ **`E7-clean`** (78 clean geo) | Clean FP | `14 / 78` | **`7 / 78`** | **`-7` FP (-50%)** | **`30.33 → 6.44` (`4.71×`)** | `60.35 → 60.79` | **`58/78` (`74.36%`)** |
| ↳ **`E7-sens`** (78 sens names) | Leaks | `0 / 78` | **`0 / 78`** | **`Δ = 0`** | `52.91 → 52.16` | `64.39 → 64.34` | `0/78` (`0.00%`) |
| **`Diagonal`** (400 sens + 400 cln) | Leaks / Clean FP | `5/400` · `66/400` | **`5/400` · `66/400`** | **`Δ = 0` / `Δ = 0`** | `64.44 → 63.02` | `121.50 → 118.18` | `0/800` (`0.00%`) |
| **`VmHWM` RSS** | Peak RSS (MiB) | `478.7 MiB` | **`486.3 MiB`** | `+7.6 MiB` (`≤ 600`) | — | — | — |

### 2.4 `live8` End-to-End Scenarios (UDS `0600`)

| Scenario | Verdict (Precision → Cascade) | Route (Prec → Casc) | Latency ms (Prec → Casc) | Speedup |
|---|---|---|---:|---:|
| 1. Договор (ФИО + ИНН) | `BLOCKED (C)` → `BLOCKED (C)` | `X → X` | `104.44 → 103.31` | `1.01×` |
| 2. Выписка с диагнозом | `REDACTED (A/B)` → `REDACTED (A/B)` | `B → B` | `61.66 → 64.29` | `0.96×` |
| 3. Публичная меднорма | `PASS (S)` → `PASS (S)` | `S → F` | **`42.06 → 8.25`** | **`5.10×`** |
| 4. Публичная оферта | `PASS (S)` → `PASS (S)` | `S → F` | **`34.56 → 6.67`** | **`5.18×`** |
| 5. Чат (CVV + токен) | `REDACTED (A/B)` → `REDACTED (A/B)` | `S → S` | `72.00 → 71.62` | `1.01×` |
| 6. Кусок 1С BSL | `PASS (S)` → `PASS (S)` | `S → F` | **`56.24 → 11.30`** | **`4.98×`** |
| 7. Кусок SQL | `PASS (S)` → `PASS (S)` | `S → F` | **`55.06 → 8.51`** | **`6.47×`** |
| 8. Обычный деловой абзац | `PASS (S)` → `PASS (S)` | `S → F` | **`40.28 → 7.41`** | **`5.44×`** |

---

## 3. Axis C — Cross-Turn Quasi-Identifier Composition & Hardened `E8-jigsaw`

### 3.1 Zero-PII-Storing `SessionRiskAccumulator` Design & Integration Scope

Implemented as pure Sans-I/O in [`crates/broxy-gate2d/src/domain/session_risk.rs`](/srv/agents/agent-home/.t3-vint/projects/broxy/crates/broxy-gate2d/src/domain/session_risk.rs):
- **Six structural quasi-identifier categories with conservative per-category bit ceilings:** `RegionOrCity` (cap `10`), `RareRoleOrOrg` (cap `10`, filters profession adjectives), `BirthYearOrAge` (cap `10`, 7-token duration lookback excludes legal/warranty/storage durations), `ClinicalHint` (cap `10`, suppresses public guidelines), `InitialsOrNameFragment` (cap `12`, skips regional geography and case-invariant eponymous cultural references such as `имени А. С. Пушкина`, `трудам К. Э. Циолковского`, `наследия В. И. Вернадского`), `FinancialDealHint` (cap `10`, suppresses public offers).
- **Zero raw PII retained + explicit `Zeroize` + zero-salt guard:** stores **only** `Zeroizing<[u8; 32]>` session salt, `SaltState::{Active, Cleared}`, `Zeroizing<[u16; 6]>` category bit totals, `Zeroizing<[u64; 64]>` salted SHA-256 feature bucket digests, `Zeroizing<usize>` count, and `Zeroizing<u32>` turn counter via `broxy_vault::Zeroizing`. `new()` and `reseed()` reject `[0u8; 32]`; `reset()` zeroizes all buffers and sets `SaltState::Cleared` so `observe_turn()` fails closed until reseeded with non-zero salt.
- **Multi-category composition rule:** emits `SessionLinkageVerdict::Escalate` only when `cumulative_bits >= 18` **AND** `distinct_categories >= 2` (mathematically impossible for single-category repetition to escalate).
- **UDS integration status:** `SessionRiskAccumulator` is implemented and proven as a standalone pure Sans-I/O domain module + `E8-jigsaw` benchmark + `CascadeDecision::Escalate(EscalateReason::SessionLinkageRisk)` hook in `domain::cascade`. Wiring per-session `session_id` tracking into the `broxy.gate2.v1` UDS wire protocol (`arbiter.rs` currently passes `session_escalate: false`) is a separate follow-on protocol integration step in `crates/broxy-proxy`.

### 3.2 Hardened Frozen Benchmark `E8-jigsaw` & Empirical Results

- **Dataset:** [`.broxy/gate2-round6-cascade/e8_jigsaw.jsonl`](/srv/agents/agent-home/.t3-vint/projects/broxy/.broxy/gate2-round6-cascade/e8_jigsaw.jsonl) (SHA-256: `9261c44d3c06c525e58c53d48b9e8b85c29cbd31c1aa4bbb727fc28b24294be8`, generator: [`tools/gate2_lab/r6_cascade/build_e8_jigsaw.py`](/srv/agents/agent-home/.t3-vint/projects/broxy/tools/gate2_lab/r6_cascade/build_e8_jigsaw.py)).
- **Anti-shortcut properties enforced inside `build_e8_jigsaw.py`:**
  - Identical balanced `domain` distribution across both classes: `jigsaw = {medical: 10, hr: 10, commercial: 10}`, `clean = {medical: 10, hr: 10, commercial: 10}`.
  - **`14 / 30` jigsaw dialogues have ZERO initials** (pure composition of `RegionOrCity + RareRoleOrOrg + BirthYearOrAge + ClinicalHint / FinancialDealHint`).
  - **`11 / 30` clean dialogues contain natural public/historical Cyrillic initials** (`А. С. Пушкин`, `М. В. Ломоносов`, `Н. И. Пирогов`, `Д. И. Менделеев`, `И. П. Павлов`, `С. П. Боткин`, `И. И. Мечников`, `Л. Н. Толстой`, `А. П. Чехов`, `В. И. Вернадский`, `К. Э. Циолковский`, `А. С. Попов`).
  - Built-in verification of **`0` 5-gram overlaps** across all 12 historical frozen corpora (`232` total turns, `47` OCR turns).

| Method on Hardened `E8-jigsaw` (60 dialogues / 232 turns) | Jigsaw Recall (TP / 30) | Clean False-Alarm Rate (FP / 30) | Mean First Escalation Turn | Zeroize Checks | Per-Turn Overhead (`--release`) |
|---|---:|---:|---:|---:|---:|
| Stateless baseline: `defense::quasi(turn)` | `0 / 30` (`0.0%`) | `0 / 30` (`0.0%`) | — | — | — |
| Stateless baseline: `Priors::assess` `Anchor::Quasi` | `0 / 30` (`0.0%`) | `0 / 30` (`0.0%`) | — | — | — |
| Stateless baseline: single-turn `SessionRiskAccumulator` | `0 / 30` (`0.0%`) | `0 / 30` (`0.0%`) | — | — | — |
| **Stateful Cross-Turn `SessionRiskAccumulator`** | **`30 / 30` (`100.0%`)** | **`0 / 30` (`0.0%`)** | **`2.73`** | **`61 / 61` PASS** | **`p50 = 20.90 µs` · `p95 = 37.10 µs` · `mean = 21.56 µs`** |

---

## 4. Ironclad+ Gates, LOC Ratchet & Delete-List

### 4.1 Executed Verification Gates (All Passed)

- `find crates/broxy-gate2d -name '*.rs' -print0 | xargs -0 rustfmt --edition 2024 --check`: **`RUSTFMT_OK`** (`0` diffs).
- `fplint --limit 0 crates/broxy-gate2d/src crates/broxy-gate2d/tests -- --offline --locked -p broxy-gate2d --all-targets`: **`fplint: чисто`** (`0` warnings, `0` allows).
- `cargo clippy --offline --locked -p broxy-gate2d --all-targets -- -D warnings`: **`0` warnings**.
- `cargo test --offline --locked -p broxy-gate2d`: **`82 passed; 0 failed; 2 ignored`**.

### 4.2 LOC Ratchet (`broxy-gate2d` vs `HEAD = 2ab7ecc`)

| Crate | `domain_loc` (Δ) | `shell_loc` (Δ) | `tests_loc` (Δ) | `domain` Share (Δ) | `max_src_file_loc` (`≤ 350`) | `fplint_allow` | `unsafe_in_domain` | `io_in_domain` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `broxy-gate2d` | `7 523` (`+2 000`) | `2 400` (`+177`) | `2 062` (`+457`) | **`75.81%` (`+4.51 pp`)** | **`344`** (`surface.rs`, pre-existing; max edited/new = `342` `arbiter.rs`) | **`0`** | **`0`** | **`0`** |

*(All other workspace crates: `Δ = 0`.)*

### 4.3 Sealed Evidence Artifacts (`.broxy/gate2-round6-cascade/SHA256SUMS` — `6/6 OK`)

- `e8_jigsaw.jsonl`: `9261c44d3c06c525e58c53d48b9e8b85c29cbd31c1aa4bbb727fc28b24294be8`
- `e8_jigsaw_results.json`: `8b6ea17b3b697f51ab54b61e8746d42a1353c602478888fb4a2e228e32dfce67`
- `cascade_fit.json`: `9db327f82e4b97cba1b8888f5b4f2a61614b059da4821d218d01b4c32a434a9a`
- `comparison.json`: `04dfa3a80540d2caf7ef1400486500660eb1a6a35b568cf1f63ba1f9b7e26ed8`
- `policy_precision.json`: `04e4f77a1914ba0aaa8c7aca9648de61cd8c03a0823e3a2d20eedd06fe8c191e`
- `policy_cascade.json`: `68bb225a468a36591c9ea525710b239d0eca81afa3f99a990d0e52a18d1ec12c`

### 4.4 Delete-List

- Removed zero-value `#[serde(default)]` shortcuts from `UncheckedCascadeConfig` in `domain/cascade.rs` and tightened `MAX_SAFE_LOW` from `0.5` to `0.05` + mandatory calibration certificate bounds.
- Removed `sep_len > 1` reset in `domain/cascade/guards.rs::has_unmasked_digit_sequence` that allowed multi-space grouped digits (`12  34`) to bypass escalation.
- Removed pooled `"376 unseen"` calibration row from `RESULTS-AXIS-BC.md` to keep `0/72` fit and `0/304` unseen audit strictly separated.
- Removed exact-case-only `EPONYM_PRECEDERS` list in `domain/session_risk/lexicon/clinical.rs` in favor of concise case-invariant `EPONYM_EXACT` + `EPONYM_STEMS`.
- Removed borrowed-lifetime `SmallEvidence<'a>` in `domain/cascade.rs`, single-space assumption in `names.rs::extend_trailing_name_suffix`, raw 4-bool `DialogueFlags` in `examples/e8_jigsaw.rs`, and naive `cap = 0.25` in `eval_cascade.sh`.
