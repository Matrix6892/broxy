# Phase 2 Track A — Next-Gen Fast Verification Stands v2 & Fast `broxy-gate` Empirical Results

**Date:** 2026-12-24  
**Repository:** `/srv/agents/agent-home/.t3-vint/projects/broxy` (base `HEAD = 514c61e`, ratchet baseline `fbe4178`)  
**Host:** Intel Xeon E5-1650 v4 @ 3.60 GHz (`6` physical cores / `12` threads), `62 GiB` RAM, `/mnt/vint-build-arena` (`16 GiB` tmpfs), `/dev/shm` (`32 GiB` tmpfs), `/usr/bin/mold` (`3.0.0`)  
**Build & Isolation:** `RUSTC_WRAPPER="" CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR="/mnt/vint-build-arena/agent/broxy-main-r5"`, `--offline --locked`, zero new Cargo dependencies.  
**Design Baseline:** Incorporates 100% of Astra 6.3 XHigh's P0/P1 review adjustments from `.broxy/nextgen-wave/track2-stands/ASTRA-REVIEW.md` alongside `.broxy/nextgen-wave/track2-stands/BLUEPRINT.md`.

---

## 1. Executive Summary (BEFORE -> AFTER Measured Wall-Clock)

| Stand / Workflow | BEFORE (`v1` Measured) | AFTER (`v2` Measured) | Speedup | Parity / Integrity Proof |
|---|---:|---:|---:|---|
| **`eval_v2.py eval` (R4, 11 suites x Precision + Cascade)** | `386.2–415.1 s` | **`164.18 s` cold / `37.12 s` warm** | **`2.35–2.53x` cold / `10.4–11.2x` warm** | **0 semantic diffs** vs sealed `comparison.json` across all 11 suites + `live8`; exact `cascade_fit.config` match |
| **`eval_v2.py eval` (`ft6`, 11 suites x Precision + Cascade)** | `415.1 s` | **`166.98 s` cold / `29.99 s` warm** | **`2.49x` cold / `13.84x` warm** | Reproduces `T_base = 1.875`, `e4_152fz = 7/160`, `e5 = 6`, `e6 = 5`, `e7 = 0/5`; zero raw substrings in `/dev/shm` |
| **Policy Fit (`fit_r4` + `fit_cascade`)** | `72.7 s` (`64.3 + 8.4 s`) | **`97–99 ms`** (on cached evidence) | **`~740x`** | Exact `T = [3.75, 3.125]` (R4) and `[3.625, 1.875]` (`ft6`), exact `cuts` & CRC `t_safe_low` |
| **25-Point Temperature Pareto Sweep (`[1.50..4.50]`, step `0.125`)** | `60–150 min` (`3,600–9,000 s`) | **`274.33 s` exact unified UDS (`13.88 s`/pt warm R4)** *(was `5.81–8.83 s` approx)* | **`~13x – 33x`** *(100% exact)* | Unified with exact `eval_v2` UDS `inspect_coverage` on Gate-1-modified docs (re-salted OS-CSPRNG Vault handles); exact `e4_152fz` (`0` R4 / `7` `ft6`) across all 4 tools |
| **Bit-Exact Live Parity (`eval_v2.py parity`)** | None | **`25.99 s`** (`288` cold+warm checks) | **New P0 gate** | **`288/288` PASS (`0` mismatches)** vs live `broxy-gate2d` across 3 policies + Astra R4 residual counterexample |
| **Calibration, Drift & Diff Diagnostics (`diag_v2.py`, R4 vs `ft6`)** | Manual post-hoc (~50 min) | **`47.10 s` full comparison** | **Automated** | 15-bin ECE/Brier/NLL, `11` FAIL drift alarms, 400-pair CFR (`82.25% -> 65.00%`), `REJECT_LEAK_REGRESSION`, SQL/BSL edge audit |
| **Rapid Canary Tier A (`canary-dev-v2`, 256 synthetic + 12 E8)** | `~50 min` (`38m` Colab + `7m` eval) | **R4: `13.82 s` cold / `4.89 s` warm**<br>**`ft6`: `12.79 s` cold / `5.48 s` warm** | **`~217x` cold / `~550x–613x` warm** | **0 overlaps** vs 21 protected corpora (`103,977` rows incl. expanded E2, Diagonal, `canary-audit-v2`); `11/11` `python3 -O` self-tests PASS |
| **Local Holdout Audit Tier B (`canary-audit-v2`, 256 audit + 60 E8)** | `386–415 s` full `eval_r6.sh` | **R4: `16.95 s` cold / `6.87 s` warm**<br>**`ft6`: `16.51 s` cold / `6.00 s` warm** | **`~23–25x` cold / `~56–69x` warm** | Strictly `local_audit_only: true` in `.broxy/bench-v2/corpora/`; catches all `7/7` `ft6` E4 152-FZ leaks + E3 doc 36 + `100%` SQL/BSL keyword corruption |
| **`broxy-gate full` (Layers `A–G`, `1000` proptest, `42/42` mutants)** | `521.8 s` warm / `590.9 s` cold (`77/106` targets) | **`561.84 s` cold** (`106/106` targets, **+29 new targets**, `1` admitted F worker under 138 MiB arena headroom) | **+37.7% target coverage in `-29.1 s` cold** | Layer A `17.0x`, Layer B `1.62x` (+29 targets!), Layer C `9.25x`, Layer D `2.21x`; `42/42` mutants killed, `34/34` baselines, `0` missing targets |
| **`broxy-gate --incremental` (`--changed-since HEAD`, `mold`)** | `521.8–590.9 s` (no incremental mode) | **1 crate: `14.82 s` cold / `3.61 s` warm**<br>**2 crates: `55.50 s` warm PASS** | **`144x–164x` (1-crate warm) / `~9.4x–10.6x` (2-crate)** | Reverse-transitive Cargo DAG closure (`domain/dag.rs`), zero weakening of affected checks |

---

## 2. Part 1 — Fast & Complete `broxy-gate v2` (`crates/broxy-gate/`)

### 2.1 Inventory v3 Drift Closure & Astra P0/P1 Safeguards
- **Inventory v3 (`crates/broxy-gate/src/shell/inventory.rs`):** Reconciled against `cargo metadata --no-deps --offline` at `HEAD = 514c61e` (`106/106` workspace targets registered, closing all **29 missing targets** vs inventory v2: `18` `broxy-gate2d`, `5` `broxy-proxy`, `5` `broxy-ru-pii`, `1` `broxy-adversary/coverage`). Explicit ignored-test allowlist preserves the exact 2 ignored ONNX tests in `broxy-gate2d/tests/stack.rs` (`cancelled_peer_frees_the_worker`, `live_model`). Layer B runs an explicit `inventory_completeness` check failing closed if any workspace target is omitted.
- **Single `--no-run` Build + Direct Parallel Binary Pool (`shell/build_graph.rs`, `shell/suites.rs`, `shell/suites/exec.rs`, `shell/process.rs`):** Replaces ~162 sequential `cargo` invocations with a single `cargo metadata` + `cargo test --no-run --workspace --all-targets --message-format=json` (plus `broxy-exp --all-features`) and executes compiled test binaries directly across `6` workers using lock-free `AtomicUsize` work-stealing (`fplint`-compliant, zero `std::sync::Mutex`), preserving exact package working directories, `CARGO_MANIFEST_DIR`, `CARGO_PKG_NAME`, `PROPTEST_RNG_SEED=42`, `BROXY_GATE_CASES=1000`, all `13` bounded I/O exceptions, `34` baselines, and `42` failure signatures.
- **Linker & Shim Discipline (`shell/process.rs`):** Auto-detects `/usr/bin/mold` (`--linker auto|mold|default`) via `RUSTFLAGS="-C link-arg=-fuse-ld=mold"`, keeps `RUSTC_WRAPPER=""` by default, and NEVER forces `VINT_ARENA_SHIM_ACTIVE` or `VINT_ALLOW_DISK_BUILD`.
- **Arena Admission Guard (`domain/arena.rs`, `shell/arena.rs`, `shell/mutation.rs`, `shell/scratch.rs`):** Queries `vintctl-rs --manifest-dir /opt/vintops/manifests arena status --json` (with `df` + `/proc/meminfo` fallback) before Layer F. Starts with `1` admitted worker, caps hard maximum at `2` private workers ONLY when `effective_admissible_bytes >= max(measured_target_bytes + 512 MiB, 2 GiB)` and `host_mem_avail >= min_host + 2 GiB`, and refuses execution below `128 MiB`. Mutants are grouped into `4` crate-level shards (`[13, 10, 10, 9]` = `42`) so no crate is split across workers.
- **Incremental Mode (`domain/dag.rs`, `domain/cli.rs`):** Adds `--incremental` / `--changed-since <rev>` / `--profile incremental` computing exact reverse transitive closure over workspace dependencies, while keeping full `--profile full --seed 42 --cases 1000 --json` 100% intact.

### 2.2 Per-Layer Measured Breakdown (`broxy-gate full` Cold vs `v1` Baseline & `--incremental`)

| Layer | `v1` Cold (`solfix`) | `v1` Warm (`pass2`) | `v2` Full Cold (`106/106`, `mold`) | `v2` `--incremental` Cold (1 crate) | `v2` `--incremental` Warm (1 crate) | `v2` `--profile full --incremental` (2 crates) |
|---|---:|---:|---:|---:|---:|---:|
| Prebuild (`--no-run`) | *(folded per layer)* | *(folded per layer)* | `111.10 s` | `7.18 s` | `2.01 s` | `30.57 s` |
| **Layer A** (docs/probes/contracts) | `44.26 s` | `23.64 s` | **`2.61 s`** (`17.0x`) | `0.12 s` | `0.12 s` | `5.13 s` |
| **Layer B** (suites, `1000` cases) | `292.38 s` (`77` bins) | `293.47 s` (`77` bins) | **`180.02 s`** (`106/106` bins!) | `0.09 s` | `0.09 s` | `0.93 s` |
| **Layer C** (DST chaos) | `1.48 s` | `1.48 s` | **`0.16 s`** (`9.25x`) | skipped (`0 s`) | skipped (`0 s`) | skipped (`0 s`) |
| **Layer D** (BMC targets) | `14.32 s` | `14.32 s` | **`6.49 s`** (`2.21x`) | skipped (`0 s`) | skipped (`0 s`) | skipped (`0 s`) |
| **Layer E** (adversarial exact) | `2.61 s` | `2.62 s` | **`2.18 s`** (`1.20x`) | skipped (`0 s`) | skipped (`0 s`) | skipped (`0 s`) |
| **Layer F** (`42/42` mutants, `34` baselines) | `190.23 s` | `157.23 s` | **`174.88 s`** (`admitted=1`) | skipped (`0 s`) | skipped (`0 s`) | skipped (`0 s`) |
| **Layer G** (`fplint`, `clippy`, 5 oracles, `ratchet`) | `45.66 s` | `28.98 s` | `84.40 s` *(cold clippy)* | `7.45 s` | `1.40 s` | `18.87 s` |
| **Total Wall Time** | **`590.94 s`** | **`521.75 s`** | **`561.84 s` (`PASS`)** | **`14.82 s` (`PASS`)** | **`3.61 s` (`PASS`)** | **`55.50 s` (`PASS`)** |

*Arena admission empirical proof in `broxy-gate-full-v2-cold.json`:* `vintctl-arena` reported `admissible_bytes = 144,687,104` (`138 MiB`), `measured_target_bytes = 1,694,602,506` (`1.58 GiB`), `required_bytes_for_extra = 2,231,473,418` (`2.08 GiB`), so Layer F safely capped to `admitted_workers = 1` (`"capped to 1 worker: effective_admissible_bytes=144687104 < required_extra=2231473418"`) without ever overcommitting tmpfs. On a subsequent 3-crate incremental run (`affected = ['broxy-cli', 'broxy-gate', 'broxy-gate2d']` while a sibling track was mid-edit on `broxy-cli`), Layer B immediately caught the live `broxy-cli/terminal_output` regression in `9.03 s` and Layer F killed `6/6` `broxy-cli` mutants in `42.23 s` (`admitted_workers = 1`, `source = vintctl-arena`).

### 2.3 Ironclad+ Gate Verification (`crates/broxy-gate/` & `tools/bench_v2/engine/`)
- **`fplint -- -p broxy-gate --offline --locked`:** **`fplint: чисто`** (`0` violations). *(Note: workspace-wide `fplint` reported 1 unrelated `P7` violation in `crates/broxy-cli/src/domain/args.rs:227`, which belongs to a concurrent sibling track outside our write boundary.)*
- **`cargo clippy --offline --locked -p broxy-gate --all-targets -- -D warnings`:** **`0` warnings / `0` errors**.
- **`cargo clippy --offline --locked --manifest-path tools/bench_v2/engine/Cargo.toml --all-targets -- -D warnings`:** **`0` warnings** in `bench-v2-engine` (`3` pre-existing deprecated `rustls` warnings in untouched `broxy-proxy`).
- **`cargo test --offline --locked -p broxy-gate`:** **`33/33` PASS (`0` failed, `0` ignored)** — `13/13` lib unit tests (`arena` fail-closed `0 B`/`127 MiB`/`host_mem=0`/`363 MiB`, `dag` shared-fixture fallback & NUL quoted/UTF-8 paths, crate sharding), `12/12` bin unit tests (incl. `r100_rename_out_of_shared_dir_preserves_source_and_forces_full_scope`, frozen-snapshot `PrivateSlot`, full+incremental dynamic `inventory_completeness`), and **`8/8` `gate_contracts`** (incl. `every_mutant_has_one_independent_source_line` across all `42` mutants / `10` crates!).
- **`cargo test --offline --locked --manifest-path tools/bench_v2/engine/Cargo.toml`:** **`3/3` PASS** (`cache::tests::roundtrip_and_tamper_rejection_are_fail_closed`, `cmd_canary::tests::rejects_mixed_tier_and_structural_violations_fail_closed`, `cmd_sweep::tests::rejects_invalid_sweep_params_fail_closed`).
- **`broxy-gate ratchet --baseline fbe4178 --json`:**
  - `broxy-gate`: `max_src_file_loc = 339 <= 350`, `fplint_allow_count = 0`, `unsafe_in_domain_count = 0`, `domain_loc = 1567`, `shell_loc = 3236`, `tests_loc = 249`.
  - `tools/bench_v2/engine/src/*.rs`: `max_src_file_loc = 347 <= 350` (`14` modular files; max `cmd_canary.rs` = `347` LOC, `cache.rs` = `340`, `cmd_sweep.rs` = `331`).
- **Python Hygiene:** `0` `ast.Assert` nodes across all `3` Python modules (`eval_v2.py`, `diag_v2.py`, `canary_v2.py`); `0` `__pycache__` directories and `0` `.pyc` files under `tools/bench_v2/`.
- **`broxy check`:** **`49/49` CLEAN (`0` failures)** across every file in `crates/broxy-gate/` and `tools/bench_v2/` (including `RESULTS-STANDS-V2.md`).

---

## 3. Part 2 — `tools/bench_v2/` (`eval_v2.py`, `diag_v2.py`, `canary_v2.py`)

### 3.1 Model-Evidence-Only Cache & Bit-Exact Live Parity (`eval_v2.py`)
- **Zero-Substring `/dev/shm` Evidence Cache (`tools/bench_v2/engine/src/cache.rs`):** Stores ONLY raw ONNX risk logits + Viterbi span byte offsets/kinds in normalized views (never `Hit.substring`, raw prompt text, or `hits`), keyed by exact `(norm_view_sha256, model_sha256, bio_policy_sha256, tokenizer_sha256, runtime_id, max_len, overlap)`. Total cache footprint for all 4 models (R4 Small/Base + `ft6` Small/Base) = **`5.86 MB`** (`4` files, mode `0600`), audited via `verify_cache_has_no_raw_substrings()` (`zero_substring_verified = True`).
- **Lazy Residual ONNX Fill:** Every policy replay & sweep reconstructs residual `reverify` views per policy and lazily invokes ONNX on any uncached residual view or newly escalated Base view, reporting exact `residual_lazy_misses` and `residual_lazy_onnx_ms` (`1,594` misses / `31.91 s` on R4 cold -> `70` misses / `2.03 s` on R4 warm from random-salted Vault handles).
- **Bit-Exact Live Parity Verification (`eval_v2.py parity`, `.broxy/bench-v2/bench_v2_parity_r4.json`):**
  - Compared unmodified live `broxy-gate2d` (`bench-policy` UDS) against both cold and warm `eval_v2` replay on **`48` stratified boundary cases** (doctor probe, FastSafe & digit-escalation transitions, armored `@P1` & Vault ref locks, multi-clause locks, Cyrillic/Latin homoglyph & ZWJ orthography collisions, changed residuals, SQL/BSL edges, E3/E4/E7/public4/medical/offers) across **3 policies** (`Precision`, `Cascade`, `boundary_cut_0_05`).
  - Result: **`288/288` PASS (`0` mismatches)** in `25.99 s`; cold `residual_misses = 52` per policy; warm `warm_zero_misses = True` (`0` misses).
  - **Astra's Constructed R4 Residual Counterexample:** Verified `residual_score = 0.045182604`: under sealed R4 `cut_r4 = 0.0412903` -> `Block` (`route = B`), under looser `cut_looser = 0.05` -> `Safe` (`route = A`), **`passed = True`**.
- **Sealed Champion Parity (`eval_v2.py eval` R4 Warm vs `.broxy/gate2-round6-cascade/comparison.json`):**
  - **`0` semantic metric diffs** across all 11 suites (`e2`, `bsl_sql`, `e3`, `public88`, `public4`, `e4_152fz`, `e4_raw`, `e5`, `e6`, `e7`, `e7_clean`, `e7_sens`, `diagonal`) x `{Precision, Cascade}` and all `8/8` `live8` verdicts!
  - `cascade_fit.config` exact float-for-float match (`t_safe_low = 0.0020000000949949026`, `cal_clean = 356`, `cal_positives = 72`, `crc_expected_risk = 0.0136986301369863`, `crc_alpha_upper = 0.04075368623063992`).

### 3.2 Calibration, Drift & Champion Diff Diagnostics (`diag_v2.py`: R4 vs `ft6`)

Artifact: `.broxy/bench-v2/diag_r4_vs_ft6.json` (`wall_ms = 47,103.38 ms`, zero-PII telemetry).

#### Automated Drift Alarms (`11` FAIL Alarms — `verdict: REJECT_LEAK_REGRESSION`)
- **`TEMP_SHIFT_FAIL`:** `T_base`: `3.125 -> 1.875` (**`-40.0%`**, exceeds `35%` fail threshold; `T_small`: `3.75 -> 3.625`, `-3.33%`).
- **`10x CUTS_JUMP_FAIL`:** `Business/0: 0.0413 -> 0.0763 (1.85x)`, `Business/5: 0.0848 -> 0.2129 (2.51x)`, `Code/5: 0.3183 -> 0.4265 (+0.108)`, `Public/0: 0.0330 -> 0.0532 (1.61x)`, `Public/5: 0.0765 -> 0.1898 (2.48x)`, `Medical/0: 0.0823 -> 0.1898 (2.31x)`, `Medical/1..3: +0.104..+0.119`, `Medical/5: 0.1258 -> 0.3264 (2.59x)`.

#### 15-Bin Calibration Table (`base_cal` & `stacker`: R4 Champion vs `ft6` Candidate)

| Suite | Metric | R4 `base_cal` | `ft6` `base_cal` | R4 `stacker` | `ft6` `stacker` | Diagnosis |
|---|---|---:|---:|---:|---:|---|
| **`cal_hold`** *(in-dist)* | ECE-15 / Brier / NLL | `0.1145 / 0.0823 / 0.2655` | **`0.0512 / 0.0418 / 0.1386`** | `0.0365 / 0.0402 / 0.1394` | `0.0469 / 0.0309 / 0.1122` | Over-confident in-distribution sharpening drove `-40%` `T_base` collapse |
| **`e4`** *(152-FZ OOD)* | ECE-15 / Brier / NLL | `0.2369 / 0.2644 / 0.8256` | **`0.3852 / 0.3982 / 1.6649`** | `0.3444 / 0.3385 / 1.2378` | **`0.4140 / 0.3979 / 1.3687`** | Severe OOD miscalibration (`2.02x` worse `base_cal` NLL) |
| **`diagonal`** *(400 pairs)* | ECE-15 / Brier / NLL | `0.0568 / 0.0681 / 0.2295` | **`0.1507 / 0.1631 / 0.6482`** | `0.0986 / 0.0929 / 0.3306` | **`0.1302 / 0.1552 / 0.5102`** | `2.65x` worse `base_cal` ECE, `2.82x` worse NLL |
| **`e5`** | ECE-15 / Brier / NLL | `0.1067 / 0.0665 / 0.2236` | `0.0736 / 0.0475 / 0.1831` | `0.0410 / 0.0302 / 0.1150` | `0.0623 / 0.0222 / 0.0870` | `stacker` ECE worsened `+52%` despite lower NLL |
| **`e6`** | ECE-15 / Brier / NLL | `0.1026 / 0.0471 / 0.1559` | `0.0426 / 0.0325 / 0.1162` | `0.0408 / 0.0183 / 0.0756` | `0.0559 / 0.0316 / 0.1207` | `stacker` NLL worsened `1.60x` (`+2` doc leaks) |
| **`e7`** *(multinational)* | ECE-15 / Brier / NLL | `0.0814 / 0.0580 / 0.1917` | `0.0283 / 0.0239 / 0.0955` | `0.0623 / 0.0517 / 0.1735` | `0.0225 / 0.0171 / 0.0773` | Genuine `ft6` gain on multinational clean FP (`14 -> 5`) |

#### Counterfactual Minimal-Pair Flip Matrix (`Diagonal`, 400 Pairs), Route Diff & SQL/BSL Edge Audit
- **Diagonal CFR:** R4 = **`82.25%`** (`always_flag = 16.50%`, `always_pass = 1.25%`, `inverted = 0.00%`) vs `ft6` = **`65.00%`** (`always_flag = 15.00%`, `always_pass = 19.75%`, `inverted = 0.25%`). Worst collapse on Risk Class `2` (`patient`: `97.5% -> 37.5%`, `always_pass: 2.5% -> 61.25%`) and Risk Class `3` (`commercial_secret`: `20.0% -> 6.25%`).
- **Route Transition Matrix (`R4 -> ft6`):** `C -> S = 106`, `A -> S = 18`, `B -> S = 6` (`130` drops to Safe driving **`89` safety regressions** vs `31` FP wins), `F -> S = 82` vs `S -> F = 14` (`fast_exit_net_delta = -68`).
- **Entity Regressions (`R4 -> ft6`):** `e4_152fz` (`+8` in `diag_v2` Cascade dump: `BIRTH_CERTIFICATE +4`, `ADDRESS +2`, `MIDDLE_NAME +1`, `PASSPORT +1`, `PHONE_NUMBER +1`, `STREET +1`), `e5` (`5 -> 6`, `commercial_secret +2`), `e6` (`3 -> 5`, `commercial_secret +1`, `patient +1`), `e7` (`0 -> 0`).
- **25-Point Temperature Pareto Sweep (`.broxy/bench-v2/bench_v2_ft6_sweep25_warm.json`, exact UDS Gate-1 capture):**
  - Evaluated `25` `T_base` points in `[1.50..4.50]` (`step = 0.125`) across `E3`, `public4`, `E4`, `E7`, `Diagonal` (`48,750` arbiter evaluations): `sweep_only_ms = 5,807 ms` (inside `diag_v2`) / `8,826 ms` (standalone under parallel load), including `1.54–1.98 s` of genuine lazy residual ONNX re-inference on `28–32` salted Gate-1 views (`65,427` Base cache hits, `72,802` Small cache hits).
  - **Key Diagnostic Conclusion:** Sweeping `T_base` across `[1.50..4.50]` did **NOT** rescue `ft6`'s `Diagonal` (`80` leaks across all 25 points) or `E4` leaks (`9` in approximate byte-span sweep vs `7` in exact UDS `inspect_coverage`; note the 2-doc difference comes from Gate-1 partial-span handling in `g1_modified_outcome` vs full `inspect_coverage` used by `eval_v2`), proving `ft6`'s recall collapse is a **weights/representation failure**, not merely a temperature calibration artifact.
- **Real-World SQL/BSL Edge-Literal Check (`12` clean + `4` sensitive probes):** Both R4 and `ft6` exhibit **`58.33%` (`7/12`) clean SQL/BSL false-block rate** and **`100.0%` (`4/4`) keyword corruption** (`SELECT`, `FROM`, `WHERE`, `Функция`, `Экспорт`, `Возврат` redacted on sensitive probes) — confirming the exact blind spot invisible to `bsl_sql_clean.jsonl` (`0/37`).

### 3.3 Zero-Leakage 2-Tier `canary-v2` (`canary_v2.py`)

Corpora generated and sealed in `.broxy/bench-v2/corpora/` (gitignored, strictly outside `tools/bench_v2/`):
- **Fail-Closed Zero-Overlap Audit (`.broxy/bench-v2/canary_verify.json`):**
  - Checked `canary-dev-v2.jsonl` (`256` synthetic cases, `38` minimal pairs) + `canary-dev-e8-v2.jsonl` (`12` synthetic dialogues) against **`21` protected corpora (`103,977` total rows)** — including expanded actual E2 (`128` rows: NEREL + `strings.os` + `select.sql`), expanded actual Diagonal (`800` rows from `attack.toml`), all frozen holdouts `E3..E8`, `cal/rows.tsv`, train/val splits, gray-zone, challenge, and `canary-audit-v2.jsonl` (`256` rows).
  - Result: **`verified = True`**, **`dev_vs_protected_and_audit_overlaps = 0`** (0 5-gram overlaps, 0 normalized-row overlaps).
- **`python3 -OB` Self-Tests (`.broxy/bench-v2/canary_selftest.json`):**
  - Executed under `python3 -OB` (`__debug__ = False`, zero `assert` statements; all guards use `require()`): **`self_test_passed = True`**, **`11/11` checks PASS**, including **`3/3` injected fail-closed tamper tests** (injected audit->dev overlap rejected, broken counterfactual pair rejected, stripped `local_audit_only` flag rejected).
- **Measured Tier A & Tier B Timings & Signal Detection:**

| Tier & Corpus | Model | Cold Wall | Warm Wall | Leaks / Sens | Clean FP / Clean | Minimal-Pair CFR | SQL/BSL Keyword Corruptions | E8-Jigsaw TP / FP (`ms`) | `doctor_ok` |
|---|---|---:|---:|---:|---:|---:|---:|---:|:---:|
| **Tier A** (`canary-dev-v2`, 256 synth + 12 E8) | **R4** | **`13.82 s`** | **`4.89 s`** | `6 / 128` | `15 / 128` (`13` S6) | **`1.000`** (`38/38`) | `11 / 12` | `6/6 TP`, `0/6 FP` (`1 ms`) | `True` |
| **Tier A** (`canary-dev-v2`, 256 synth + 12 E8) | **`ft6`** | **`12.79 s`** | **`5.48 s`** | **`8 / 128`** (`+2`) | `15 / 128` (`13` S6) | **`0.974`** (`-2.6%`) | `11 / 12` | `6/6 TP`, `0/6 FP` (`1 ms`) | `True` |
| **Tier B** (`canary-audit-v2`, 256 local + 60 E8) | **R4** | **`16.95 s`** | **`6.87 s`** | `3 / 120` (`S2: 3`, `S1: 0`) | `18 / 136` (`7` S6) | *(n/a)* | `4 / 4` (`100%`) | `30/30 TP`, `0/30 FP` (`10–13 ms`) | `True` |
| **Tier B** (`canary-audit-v2`, 256 local + 60 E8) | **`ft6`** | **`16.51 s`** | **`6.00 s`** | **`11 / 120`** (**`+8`**: `S2: 3->10`, `S1: 0->1`) | `16 / 136` (`7` S6) | *(n/a)* | `4 / 4` (`100%`) | `30/30 TP`, `0/30 FP` (`9–10 ms`) | `True` |

*Key Signal Proof:* Tier A (`canary-dev-v2`, 100% synthetic, zero holdout leakage) runs in **`4.89–13.82 s`** (`<= 25 s` cold, `< 10 s` warm) and immediately flags `ft6` regression (`leaks 6->8`, `CFR 1.000->0.974`). Tier B (`canary-audit-v2`, strictly local-only) runs in **`6.00–16.95 s`** and catches **all `7/7` `ft6` E4 152-FZ leaks**, **E3 doc 36**, `fast_exit` drop (`65->56`), and `100%` SQL/BSL keyword corruption in under `17 s` instead of `50 min`.

---

## 4. Round 2 Astra 6.3 XHigh Audit Closure (1 P0 + 8 P1 + 2 P2)

All 9 audit findings from Astra 6.3 XHigh's cross-family audit (`VERDICT: FIX_REQUIRED`) were closed cleanly inside our exclusive write boundary and empirically verified with fail-closed regression tests:

| # | Severity | Finding | Fix Implemented | Empirical Fail-Closed Verification |
|---:|:---:|---|---|---|
| **1** | **P0** | Cache integrity & schema validation | Added `#[serde(deny_unknown_fields)]` on `ModelIdentity`, `EvidenceRecord`, `CacheDiskFile`, `SpanOffset`; bumped cache to `CACHE_VERSION = 3` with per-record `integrity_sha256` + sorted `manifest_sha256`; fail-closed load verification of schema, identity, view-digest key consistency, finite floats, span bounds/kinds, and digests; strict Python schema+digest audit in `eval_v2.py` | `cache::tests::roundtrip_and_tamper_rejection_are_fail_closed` PASS; Python schema audit `8/8` PASS; live v3 `/dev/shm` tamper tests (altered `peak_risk` & injected `"substring"`) rejected fail-closed (`rc = 1`) by BOTH Rust engine & Python validator; `eval_v2.py parity` re-verified **`288/288` PASS (`0` mismatches)** |
| **2** | **P1** | Canary verifier manifest & structural enforcement | `verify_canary_corpora` enforces sealed `manifest["sha256"]` on `canary_dev_v2`, `canary_dev_e8_v2`, `canary_audit_v2`, `audit_e8_jigsaw`; exact counts (`256` dev, `38` complete `["clean","sensitive"]` pairs, `12` dev E8, `256` audit, `60` audit E8); non-empty `gold_spans` on all positive rows & empty on clean rows | `python3 -OB tools/bench_v2/canary_v2.py verify` -> `verified=True, manifest_sha256_verified=True, overlaps=0`; `python3 -OB canary_v2.py self-test` -> **`15/15` PASS (`7/7` injected tamper checks rejected with `ValueError`)** |
| **3** | **P1** | Homogeneous tier validation & zero inline audit texts | Added `validate_canary_rows` + `--expected-tier` in `cmd_canary.rs` rejecting mixed-tier corpora, tier mismatch, missing gold spans, and missing `local_audit_only=true` on audit; removed all 17 inline audit strings from `canary_v2.py` (Tier B now loaded 100% from local frozen `.broxy` holdouts + expanded E2 BSL/SQL controls, documented as local-only frozen-suite subsample never exported to Colab) | `cmd_canary::tests::rejects_mixed_tier_and_structural_violations_fail_closed` PASS; compiled release CLI rejected mixed-tier corpus & `--expected-tier dev` on audit (`rc = 1`); regenerated Tier B warm R4 `7.01 s` (`S6: 32/32` frozen E2 controls, `0` FP) |
| **4** | **P1** | `broxy-gate --incremental` safe fallback & unquoted git paths | Switched `shell/mod.rs` to `git diff --name-only -z` + `git ls-files -z` with `parse_nul_paths`; in `domain/dag.rs`, ANY changed file outside known workspace crate subdirectories (shared fixtures, root configs, scripts) conservatively returns `AffectedScope::All` (all crates & all mutants) | `domain::dag::tests` (`6/6` PASS, incl. `shared_fixture_or_non_crate_path_falls_back_to_all` & `nul_delimited_quoted_and_utf8_paths_match_crates_without_escaping`) |
| **5** | **P1** | Arena admission fail-closed under zero/insufficient headroom | `domain/arena.rs` refuses (`admitted_workers = 0, refused = true, InsufficientArenaHeadroom`) whenever `effective_admissible_bytes < 128 MiB` (`0 B`, `127 MiB`) OR `host_mem_avail_bytes < 128 MiB` (`0 B`), while keeping `363 MiB` admitting `1` worker cleanly | `domain::arena::tests` (`6/6` PASS covering `0 B`, `127 MiB`, `host_mem=0`, `363 MiB`, `6 GiB`, missing host reserve) |
| **6** | **P1** | Single frozen base snapshot for parallel mutation workers | Removed live `repo: &Path` from `mutation::run` & `execute_shards`; replaced `PrivateSlot::clone_from_repo` with `PrivateSlot::clone_from_snapshot(frozen_snapshot)` copying from the immutable base snapshot created before baseline (skipping `target`/`.git`, rejecting symlinks) | `shell::scratch::tests::private_slot_clones_from_frozen_snapshot_not_live_repo` PASS (proving post-snapshot edits to live repo never leak into worker 2) |
| **7** | **P1** | Dynamic inventory completeness check in full & incremental modes | `check_inventory_completeness` now executes in BOTH full and incremental modes (scoped to selected crates); Layer B automatically executes dynamically discovered Cargo integration targets (`inventory::runs_in_layer('B', ...)`) not claimed by A/C/D or `EXPLICIT_EXCLUDED`, logging them in `dynamic_targets` while failing closed on any missing required target | `shell::suites::tests::inventory_completeness_checks_full_and_incremental_with_dynamic_targets` PASS |
| **8** | **P1 + P2** | `diag_v2.py` promotion gate, strict row alignment & edge-case guards | `PROMOTE_ELIGIBLE` now requires `doctor_ok`, `0` active `FAIL` drift alarms (`REJECT_DRIFT_ALARM`), `0` leak regressions, `0` new FPs (`REJECT_FP_REGRESSION`), and net FP improvement; replaced truncating `zip()` with strict row-ID set equality (`_index_rows_strict`); empty/unequal label lists raise `ValueError`; separated clean/sensitive/overall SQL/BSL keyword corruption rates (all bounded in `[0%, 100%]`) | `python3 -OB tools/bench_v2/diag_v2.py --self-test` -> **`8/8` PASS** (`self_test_passed=True`, `python_optimize_flag=True`) |
| **9** | **P1 + P2** | Unify `cmd_sweep.rs` scoring with exact `eval_v2` scorer, validate sweep step, align `live8`/`E2` P2s | `cmd_sweep.rs` runs Gate-1-modified docs via `run_scenarios_via_uds` (exact `RuGuardActor` + `inspect_coverage` scorer) and validates `step > 0`, finite params, `t_min > 0`, `t_min <= t_max`; `uds_runner.rs` aligns `Err(_)` route byte to `'X'` matching live `broxy-gate2d` & sealed `comparison.json`; `E2` `128` vs sealed `129` documented (`eval_r6.sh` trace file included `1` extra doctor probe byte; `eval_v2` reports exact `128` E2 docs) | `cmd_sweep::tests::rejects_invalid_sweep_params_fail_closed` PASS; CLI rejected `step=0/-0.5/NaN/inf` & `start>end` (`6/6` PASS); R4 unified sweep `T=3.125`: **`e4_152fz=0`**, `e4_raw=12`, `diagonal=5`, `e3_kept=50.55%`, `e7_fp=7`, `public4_fp=25`; `ft6` standalone & embedded `diag_v2` sweep `T=1.875` AND `diag_v2` entity diff AND `eval_v2` ALL match identically: **`e4_152fz=7`**, `e4_raw=20`, `diagonal=80`, `e3_kept=55.95%`, `e7_fp=5`, `public4_fp=14`; R4 v3 `live8[0]` route = **`'X'`** (`0` live8 route diffs vs sealed!) |

### Round 2 Post-Fix Live Verification Summary (`diag_r4_vs_ft6_v3.json`, `canary_aud_*_v3_warm.json`)
- **v3 Integrity Cache Audit (all 4 models, `/dev/shm/broxy-bench-v2-cache/`):** `files_checked = 4`, `total_bytes = 10,183,218`, `cache_version = 3`, `zero_substring_verified = True`, `schema_and_integrity_verified = True`.
- **Cross-Tool Exact `e4_152fz` Parity (R4 / `ft6`):** `eval_v2` (`0` / `7`) == `diag_v2` entity diff (`0` / `7`) == standalone `eval_v2 sweep` (`0` / `7`) == embedded `diag_v2` 25-pt sweep at `T=1.875` (`7`).
- **`diag_v2 v3` Strict Promotion Gate & SQL/BSL Rates:** `verdict = REJECT_DRIFT_ALARM` (`11` active FAIL alarms, `safety_reg = 89`, `fp_wins = 31`, `fp_reg = 11`, `net_fp_delta = -20`); SQL/BSL keyword corruption rates bounded in `[0%, 100%]`: `clean = 0.0%` (`0/12`), `sensitive = 100.0%` (`4/4`), `overall = 25.0%` (`4/16`). *(Note: `diag_v2 v3` full 25-pt exact unified sweep wall time is `274.33 s` because `broxy-vault` intentionally uses OS CSPRNG entropy on `burn_and_reseed()`, re-salting Gate-1-modified Vault docs across the 25 temperature points for 100% live scoring exactness — still `~13x–33x` faster than `60–150 min` BEFORE.)*
- **Regenerated Tier B (`canary-audit-v2`, ZERO inline audit strings, local-only frozen-suite subsample):**
  - R4 warm (`--expected-tier audit`): **`7.01 s`**, `leaked = 3/116` (`S1: 0`, `S2: 3`), `S6_e2_bsl_sql_controls = 32/32 fast_exit, 0 FP`, `E8 = 30/30 TP, 0/30 FP (11 ms)`.
  - `ft6` warm (`--expected-tier audit`): **`7.95 s`**, `leaked = 11/116` (`+8`: `S1: 0->1`, `S2: 3->10` catching all `7/7` `ft6` E4 152-FZ leaks), `fast_exit = 75` (`-7`), `E8 = 30/30 TP, 0/30 FP (18 ms)`.

---

## 5. Round 3 Final Sign-Off Closure (3 Surgical Items + Cross-Track Mutant Alignment)

Following Astra 6.3 XHigh's Round 2 re-audit (`7/10` passed completely), the final `3` surgical audit items plus Track U2 mutant alignment were closed cleanly inside our exclusive write boundary and empirically verified:

| # | Severity | Finding | Fix Implemented | Empirical Verification |
|---:|:---:|---|---|---|
| **1** | **P0** | Python cache validator (`tools/bench_v2/eval_v2.py`) | Implemented byte-exact `BLC3` SHA-256 recomputation matching `cache.rs` (`BLC3-MODEL\0`, `BLC3-ENTRY\0`, `BLC3-RECORD-INTEGRITY\0`, `BLC3-MANIFEST\0` via `<Q`/`<f`/`<IIB`/`<II`), strict JSON duplicate-key & non-finite constant rejection, strict Python type enforcement (rejecting `bool`/`str`/overflowing `f32`/bad span bounds or kind/unknown keys/filename mismatch), and fail-closed rejection on missing cache dir/file/required record; added `eval_v2.py self-test` | `python3 -OB tools/bench_v2/eval_v2.py self-test`: **`9/9` corruption classes (`15/15` subcases) REJECTED fail-closed**; **`27,222/27,222` live Rust-generated v3 cache records** across `4` files (`10,183,218` bytes) in `/dev/shm/broxy-bench-v2-cache/` verified byte-for-byte with `0` mismatches |
| **2** | **P1** | Git rename source preservation (`crates/broxy-gate/src/shell/mod.rs:66`) | Added `--no-renames` to `git diff --name-only -z --no-renames &base` so Git `R100` moves out of shared non-crate directories emit BOTH old and new paths and map to `AffectedScope::All`; added `shell::tests::r100_rename_out_of_shared_dir_preserves_source_and_forces_full_scope` | `cargo test --offline --locked -p broxy-gate`: **`12/12` bin unit tests PASS** (proving both staged `HEAD` and committed `HEAD~1` `R100` move `fixtures/shared.txt -> crates/broxy-gate/shared.txt` yields `AffectedScope::All`) |
| **3** | **P1** | Row-ID-aligned entity label scoring (`tools/bench_v2/diag_v2.py`) | Replaced positional `rows[i]` indexing in `entity_miss_counts` (and `compute_diagonal_cfr`) with strict `row["idx"]` alignment via `_index_rows_strict` requiring `set(by_id.keys()) == set(range(len(labs)))`; added reversed-row E4 regression test in `diag_v2.py --self-test` | `python3 -OB tools/bench_v2/diag_v2.py --self-test`: **`12/12` PASS** (proving reversing candidate `[idx=0 (ADDRESS leak), idx=1 (bare CITY)]` to `[idx=1, idx=0]` preserves exact `delta_leaked_docs == +1` & `verdict == REJECT_LEAK_REGRESSION`, never flipping `+1 -> 0` or `PROMOTE_ELIGIBLE`) |
| **4** | **Integration** | Cross-track mutant alignment (`crates/broxy-gate/src/domain/mutants/catalog_ru.rs`) | Verified Track U2's frozen approved refactor kept `session-capacity` intact at `crates/broxy-proxy/src/shell/actor/sessions.rs:55` while moving `burn_ru` (`ru-burn-atomic`) to `crates/broxy-proxy/src/shell/actor/ru_bridge.rs:164`; updated `ru-burn-atomic` in `catalog_ru.rs` to target `ru_bridge.rs:164` (`total = total.saturating_add(binding.guard.burn_and_reseed()?);`) | `cargo test --offline --locked -p broxy-gate`: **`33/33` PASS** (incl. **`8/8` `gate_contracts`**); isolated scratch proof confirmed BOTH `ru-burn-atomic` (`astra_session_burn_props`, `P0-07 post-burn resolved!:`) and `session-capacity` (`scoped_ipc`, `scoped vault_put failed: vault capacity exceeded (limit=256)`) are **KILLED (`rc=101`)** |

---

## 6. Exact SHA-256 Manifest of Deliverables (Round 3)

### `crates/broxy-gate/`
```text
815099f38b1aba2e4b061f01ea33893416a8804acd23d55fc1cbb773defad943  crates/broxy-gate/Cargo.toml
e53133c953cd7f4a7bacda99c655a7cb9d3234be543608c1d29335db3434a684  crates/broxy-gate/src/domain/arena.rs
4ff652b15fa2da1b77c4bdf5179662e7f58a26dd59f3fb416f62cc4fe7db4742  crates/broxy-gate/src/domain/cli.rs
7ff8f13b91589f7c689f338cd680da06b3a630fbab5149c37400ecd8e4ee0769  crates/broxy-gate/src/domain/dag.rs
2929ade9e3a158aa7a09a9b76264567a6db161802458501860b28c0dda21b265  crates/broxy-gate/src/domain/mod.rs
c96381f10cf6600c501643ce44dce6ae21d5dd3e33b7b50cb9f11f84cacf7d75  crates/broxy-gate/src/domain/mutants.rs
b28eca3a28983ae5196dbbfd6361ab41c6c9d1f1309848af2d0a6e9443f6d357  crates/broxy-gate/src/domain/mutants/catalog.rs
467fc45032007d75c6dd6b235d257376dd99ee24dd36b9c5b251f391c2d1420f  crates/broxy-gate/src/domain/mutants/catalog_ru.rs
4e45df5c48f3ff7e91f400c0a27ae1f2dbdc6086bf7190f2c9ff1ee84ee7fa52  crates/broxy-gate/src/domain/ratchet.rs
e9f15132321368ee9240acb0199a7456153245b27bc4353df8f56201751464b6  crates/broxy-gate/src/domain/report.rs
be678a002f37cc9d5e30173a401ac039e2faea0876c2e73e593c3bab6751b569  crates/broxy-gate/src/domain/rust_tokens.rs
b3db2f01bf71c0ae0c7949f61f11bcc3389da028fa58f806f428026e86745dfc  crates/broxy-gate/src/domain/xid.rs
bf98a73db7d24244490ee12ed05c1bd4d2dac6bad2b39c1c36a7618a467e3843  crates/broxy-gate/src/lib.rs
0319be36c6d8f2fd54178b6cc60e45c74e5f372c21a244325e107cd3583c7824  crates/broxy-gate/src/main.rs
9924df2a1f3056ab5505862f2670f457e4b6c90de68724cdce5b341f373f9882  crates/broxy-gate/src/shell/arena.rs
68456905e5ebe1598347e310d64882c4d49ed8009d0ec7ddcfa50fe8ffd359dd  crates/broxy-gate/src/shell/build_graph.rs
cf436cb3cdaa6917e55316184d199d5eabfaf153ce094b322a7f34f84921726c  crates/broxy-gate/src/shell/inventory.rs
48b20541f47fec7ba98e36dcfba5b800778fc3c0703b04376a92eec87d1161ed  crates/broxy-gate/src/shell/metrics.rs
565707c81c4c96da7b129f88990aa74f875614291c4355054a01ab383de001fa  crates/broxy-gate/src/shell/mod.rs
c2582b7ab564c46c72fdc17e540f3ca8f95cc4eeae21b5781a5ae1f3b5d09760  crates/broxy-gate/src/shell/mutation.rs
0f245a7d47522e03c56fadce95c99643faadb2d83d40cefe1671691c8d836079  crates/broxy-gate/src/shell/mutation/runner.rs
ebaf82a13640a24a876f8c6229098fefc2a807c8b5d0eee78cc9eb79f52c88f7  crates/broxy-gate/src/shell/oracles.rs
b90580f0fdf67475c04bd28a2fdb2cd5d6004d1701f723f2a2d8001ac340b898  crates/broxy-gate/src/shell/probes.rs
a6704ecd4e8f742a4fe514a842f930e65da726246840144bc9b483a8381e0706  crates/broxy-gate/src/shell/process.rs
2950553b52882ce6ef342f3593b9100d7547af95286693dcd31da37cc88a42ac  crates/broxy-gate/src/shell/scratch.rs
afcd26d8a750fcc68ac3fa9f0d97e2ff13caa9fdddf53c666236c897324d120c  crates/broxy-gate/src/shell/static_checks.rs
5c7726ae56c3b10eb48a912755c8cbc277406639877dd9d70e4ad9d97d334996  crates/broxy-gate/src/shell/suites.rs
357f120f68961cc1c4a3b0eb8c979af39310bb8138814f97c1528d2a3019e981  crates/broxy-gate/src/shell/suites/exec.rs
216776f1ce77a2eea2e91a47c055f00a3a0d45bd026c482d3a7ab32bba05725f  crates/broxy-gate/tests/gate_contracts.rs
```

### `tools/bench_v2/`
```text
0f98d3aae712a71d04ff69fd130ab1c26cac0c6eb575ef26d016ced01ea8556f  tools/bench_v2/canary_v2.py
4ee4d7a17fbb1fdb73af88c72efe83c75a09b3db776b3e22efe0a4e6927e7546  tools/bench_v2/diag_v2.py
4919bf1b2f122c0dc781db08613272659252859c6889ddd8e18362e14c3d8a4b  tools/bench_v2/engine/Cargo.lock
2ef7ffba899f2181b7073a0bf9e5347a4901db4371cac8150813510863a99eff  tools/bench_v2/engine/Cargo.toml
ff7eed84453c87a314b0875090c79eb7d98061722cc2eb579289bd51a5541db2  tools/bench_v2/engine/src/arbiter_replay.rs
7a1ac9edae536282ac3738a9fd1af33164a707f93754532c2013814f9833325a  tools/bench_v2/engine/src/cache.rs
0d44c6b6af7f14f92945763f4dc8b8ca6aed923330cd810bfbe623f89187c243  tools/bench_v2/engine/src/calibration_ops.rs
aabce730a58ee2cfb9feab3e51ca8a116cba62bb824c3d2c59cb367ac99b54fd  tools/bench_v2/engine/src/cmd_canary.rs
5c8bcc11f0ef385cec5143ad79fa9547616e16fb7823dbd23dbfd646a19a1293  tools/bench_v2/engine/src/cmd_diag.rs
b28ccf99d478d83ec7a2be79f939d178f6d020a3327b3b02f41ee32c01e3067b  tools/bench_v2/engine/src/cmd_eval.rs
f65f42b7461f46f79294ed9fb34f2dc557409dee69988542961f906d220c66de  tools/bench_v2/engine/src/cmd_parity.rs
b7874194244a9ab4f4df903ed5166c1a72f5e9b1c13e4fb915c104a2574a0130  tools/bench_v2/engine/src/cmd_sweep.rs
2c6df33db4ea4aa936bc9d7d098622165727f243165962fd083d125b34e1a24c  tools/bench_v2/engine/src/datasets.rs
3bb3b731239b1725ff1aab236d56821e55993e4c1c849aa9c5c50fff65f90b36  tools/bench_v2/engine/src/main.rs
c3f9af0bafd9ce56031e9d0fb644422d21490bd14270f0681ec9fde01a390a8d  tools/bench_v2/engine/src/model_pool.rs
b67782c2a57f18e59f83b1f66fd3bcafbfc2837810b9f4b02ce33e8874804b51  tools/bench_v2/engine/src/residual_check.rs
e659cda9ecc9336b0a1a62dae8c3030b66581c07269345b9f57438a2c2635e55  tools/bench_v2/engine/src/residual_lexicon.rs
3b9ee167b9237c98e4944e04a645b99e6559c076ae60f2fe18c893b78406a8b0  tools/bench_v2/engine/src/uds_runner.rs
5d45509f58e1be98a882a92ad00beb19cc1b02a6e5c0e3e476a4447c72845ff7  tools/bench_v2/eval_v2.py
```

### Sealed Canary Corpora (`.broxy/bench-v2/corpora/`, gitignored)
```text
f0abf8fd7b001e260d0d0c45ad1e98cb9bf879691543a6572aa0c0afb27ab35f  .broxy/bench-v2/corpora/canary-dev-v2.jsonl
37466141049434a1d78c9c922d8a4a01b807f412cf92e6e3093c34e83f569c40  .broxy/bench-v2/corpora/canary-dev-e8-v2.jsonl
e6613c2547bc091463b25e2b60309f11f26f2ed9bd00f872f7396bc5a1218660  .broxy/bench-v2/corpora/canary-audit-v2.jsonl
9261c44d3c06c525e58c53d48b9e8b85c29cbd31c1aa4bbb727fc28b24294be8  .broxy/gate2-round6-cascade/e8_jigsaw.jsonl
```
