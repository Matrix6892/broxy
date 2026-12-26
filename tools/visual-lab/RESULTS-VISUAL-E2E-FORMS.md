# Broxy Visual-Lab Track U3 — Emitted-PDF Re-OCR, `[V<16hex>_n]` Pixel Legibility, Live Proxy E2E & Phase 2B 11-Form Russian PDF Report

## 2026-12-26 · Explicit input profiles & post-fix verified Phase 2B results (schema v3, `bench_phase2b_forms_v8.json`)

`visual-lab forms-bench` defaults to `--ocr-profile strict`. A rejected input stays
rejected and produces no output verification claim. Only `--ocr-profile dense-form`
runs a second, independent pass on **every** form. Unknown, missing and repeated
profile values fail with `Usage`. DenseForm is for high-density structured forms.
The daemon's policy is unchanged.

| Input profile | min_median_conf | min_line_conf | min_char_conf | max_low_conf_ratio | min_sharpness |
|---|---:|---:|---:|---:|---:|
| `strict` (default) | 0.78 | 0.55 | 0.35 | 0.25 | 35.0 |
| `dense_form` (opt-in) | 0.78 | 0.0 | 0.0 | 1.0 | 35.0 |

Both passes use the same input hashes and synthetic overlay indices. DenseForm
starts upright without the orientation classifier's fast path. Every emitted PDF
undergoes structural audit, re-rasterization, re-OCR, face/barcode checks and
mask verification. The residual search keeps its open OCR thresholds to catch
weak text. Its verdict remains fail-closed. Filled forms also require complete
pre-mask detection of visible canaries.

After hardening dense-form crop cleaning (`crop_clean.rs`: isolated horizontal
rule erasure using exact `run_len * 100 >= width * 70` rational rounding, strictly
constant neutral-grey `[v, v, v]` (`200 <= v < 250`, zero chroma/spread, existing
in-bounds pure-white `[255, 255, 255]` far-side row) 1 px anti-aliased rule-fringe
cleanup, and faint-ink-preserving recentering retaining 100% of `RGB < 250` +
adjacent `< 255` glyph halo pixels), lossless vertical box de-overlapping
(`deoverlap.rs`: exact `< 250` visible-ink predicate requiring `>= 2` consecutive
white rows for valley selection and `< 250` protection on excluded overhang strips
so faint glyphs down to `RGB 249` and 1 px Cyrillic `ё`/`й` diacritic gaps are
never split across independent crops), high-fidelity CDR JPEG (`q = 96` in
`builder.rs`; 16 clean A4 form pages fit well within the `12 MiB`
`MAX_VISUAL_OUTPUT_BYTES` ceiling), `rec_max_w = 2048`, and punctuation-preserving
Gate-1-guarded blocked-context verification (`spans.rs`), the fresh post-fix
benchmark achieves **11/11 blank** and **11/11 filled** `DenseForm` verification
with **0 leaks** and **0 failed mask boxes**:

| Profile and set | Input accepted / 11 | Final verified / 11 | Visible canaries detected / expected | Detected residual leaks | Verified mask boxes (failed) |
|---|---:|---:|---:|---:|---:|
| `strict` blank | 4 (36.36%) | 4 (36.36%) | n/a | 0 | n/a |
| `strict` filled | 5 (45.45%) | 5 (45.45%) | 20 / 44 | 0 | 42 (`0`) |
| `dense_form` blank | **11 (100%)** | **11 (100%)** | n/a | **0** | n/a |
| `dense_form` filled | **11 (100%)** | **11 (100%)** | **44 / 44 (100%)** | **0** | **142 (`0`)** |

- **Fresh post-fix raw benchmark artifact (untracked):**
  [`.broxy/visual-lab-w4/bench_phase2b_forms_v8.json`](../../.broxy/visual-lab-w4/bench_phase2b_forms_v8.json)
  (`SHA-256: 712c7c04292036c53cd01b149da5a0fba497dd784e8d626cb2224d7536e8d6a2`,
  `schema: visual-lab-phase2b-forms.v3`, `ocr_profile: dense_form`, `threads: 4`,
  `rf_detr_enabled: false`, private ephemeral `broxy-gate2d` UDS,
  `peak_rss_vmhwm_mib: 483.16 MiB` `<= 512 MiB`).
- **DenseForm blank (`11/11`):** `780` OCR lines, `40` redacted, `39` blocked,
  `0` emitted leaks, `0` unreadable pages (including `upd-p1.pdf`: `194` OCR
  lines, `17` redacted / `17` blocked, `0` leaks, `emitted_pdf_all_verified = true`,
  closing the earlier pre-fix `10/11` / `2`-residual snapshot).
- **DenseForm filled (`11/11`):** `682` OCR lines, `44/44` visible canaries
  detected pre-mask (`100%`), `82` redacted, `36` blocked, `46` reversible
  aliases, `55` narrow `OpaqueUnrecoverable` boxes, `0` emitted PDF text ops,
  `0` stream canary hits, `0` emitted leaks, `0` unreadable pages, `0` faces
  after, `0` barcodes after, `142/142` mask boxes verified (`0` failed, max
  unlabeled interior luma variance `0.253 <= 256.0`).
- **Verification gates (post-fix, via `vint-ramshift --pool 2`):**
  - `fplint --limit 0 -- --manifest-path tools/visual-lab/Cargo.toml --offline --locked`: **`fplint: чисто`** (exit 0)
  - `cargo clippy --manifest-path tools/visual-lab/Cargo.toml --all-targets --offline --locked -j 1 -- -D warnings`: **0 warnings in `visual-lab`** (exit 0)
  - `cargo test --manifest-path tools/visual-lab/Cargo.toml --offline --locked -j 1`: **`70` passed (`66` unit + `2` CLI + `2` `proxy_visual_e2e`), `0` failed**
  - Max `tools/visual-lab/src/**/*.rs`: **`346` LOC `<= 350`**, **`0`** `allow`/`unsafe`

In `visual-lab-phase2b-forms.v3`, read `summary.{strict,dense_form}.{blank_forms,filled_forms}`.
`input_acceptance_rate` is readable inputs divided by all entries,
`acceptance_rate` is verified outputs divided by all entries. Both are fractions
in `[0, 1]`. The matching root objects contain individual rows. The dense summary
and rows are `null` when disabled. Earlier pre-fix v3 snapshot:
[Local v3 results](../../.broxy/vint-rollout-20261225/forms-v3.json) (`10/11`
blank `DenseForm`, `443.88 MiB` RSS, 1 thread) and
[input digests](../../.broxy/vint-rollout-20261225/bench-inputs.sha256) are untracked.

## Historical v2 run with automatic diagnostics

The 11 verified filled PDFs below combine 3 strict passes and 8 diagnostic retries.
The following measurements and gate counts belong to that earlier revision.

- **Date:** 2026-12-24
- **Scope & Write Boundaries:** Strictly confined to `tools/visual-lab/` and `.broxy/visual-lab-w4/`; `.broxy/public-ru-ood-v2/forms/` consumed strictly read-only; zero changes to `crates/`, `Cargo.toml`, `Cargo.lock`, `.git/`, or live services.
- **Test Bench:** CPU `4` ONNX Runtime threads (`intra_op_spinning = false`, `--no-rf-detr`), live private `broxy-gate2d` (`policy.json` from `.broxy/gate2-candidate/`) bound to an ephemeral `0600` UDS inside a private `0700` `/dev/shm` directory (live `.broxy/gate2-candidate/gate2.sock` untouched).
- **Raw Benchmark Output (post-dates all source edits, schema `visual-lab-phase2b-forms.v2`):** [`.broxy/visual-lab-w4/bench_phase2b_forms.json`](../../.broxy/visual-lab-w4/bench_phase2b_forms.json) (`SHA-256: 5f7b22ec2bea7c15748def8b6269f06ab88583e0dc0f497e05705e24469009f7`, `mtime: 2026-12-24 23:36:16 UTC`)

---

## 1. Executive Summary

| Verification Track | Result | Key Empirical Evidence |
|---|---|---|
| **Emitted-PDF Post-Packaging Re-OCR, Unconditional Vision & Pixel Audit (Audit B5 §3)** | **PASS** | Actual emitted PDF bytes re-rasterized via `hayro` (`scale = 2.0`), re-OCR'd page-by-page (unreadable pages & missing page expectations counted separately and fail closed with `text_leaks = None`), short Gate-2 spans (`>= 3` alnum chars) checked boundary-safely, face (`YuNet`) and barcode (`rxing` + finder) verification run **unconditionally** on every emitted PNG/PDF page, and every redacted mask box verified for solid dark frame/fill & collapsed luma variance (`0/142` box failures; max unlabeled variance `1.420` vs `256.0` ceiling). `StreamingPdfCdrBuilder` preserves A4 landscape geometry (`842 × 595 pt`) instead of shrinking landscape forms to A5. |
| **Pixel-Width Check, Exact `[V<16hex>_n]` OCR Read-Back & Uniform Narrow Opaque Fill (Audit A5 §3 / B5 §1)** | **PASS** | Pre-draw width measurement (`measure_text_width` + `fit_label_px_size`) preserves the full 16-hex CSPRNG prefix. `Legible` boxes render a 2 px blue accent stripe + tight-fit centered light inner pill (`[244, 246, 250]`, `PILL_INSET_X = 6`, `PILL_TEXT_PAD_X = 18`) with dark `[15, 18, 28]` `LiberationMono-Regular` tracked glyphs (`LABEL_TRACKING_PX = 1.4`) inside the opaque `[18, 22, 32]` frame. `OpaqueUnrecoverable` narrow/unlabeled boxes omit the blue stripe and render 100% uniform `[18, 22, 32]` with zero clipped text and are pruned via `prune_unrecoverable_aliases`. Independent downstream verifier (`PP-OCRv5_det` + `PP-OCRv5_eslav_rec`) reads exact full `[V<16hex>_<digits>]` (zero fuzzy matching) from emitted PNG & PDF pixels. |
| **End-to-End `proxy_visual_e2e` (Audit B5 §1)** | **PASS (`4/4` × `3` consecutive runs)** | Non-ignored deterministic E2E (`proxy_visual_e2e_fast_deterministic_png_multipage_pdf_and_fail_closed`) + literal matcher unit test (`ocr_reads_exact_v16hex_tag_requires_literal_ascii_without_folding`) run on every `cargo test`, assert `0` surviving unmasked `"Ким"` pixels in the upstream PNG, and keep the mock upstream listener alive across Gate-2 outage requests (`received.len() == 2`). Full live ONNX OCR + `verify_emitted_pdf_bytes` (missing-expectation fail-closed + unconditional live QR detection) + live `visual-lab serve-visual` + `broxy-proxy` + private `broxy-gate2d` E2E passed **`3/3` consecutive runs** (`13.66 s`, `14.99 s`, `10.66 s`) across 3 random 64-bit CSPRNG epochs with literal ASCII `[V<16 lowercase hex>_<ASCII digits>]` assertion (zero character folding) and live upstream outage isolation (`received.len() == 4`). |
| **Phase 2B Clean Blank Russian Forms (`11/11`) — Strict vs Diagnostic** | **0 crashes / 0 OOM** | Exact SHA-256 verified `11/11`; exact pixel budget `2,002,770 px` (`2.00 MP` / page). **Strict `OcrGateConfig::default()`:** `4/11` readable (`233` OCR lines, `12` strict FP = `5.15%`, `10` blocked) and `7/11` fail-closed strictly on 5pt grid cells. **Diagnostic (`min_median_conf = 0.78`):** `11/11` readable (`778` total OCR lines, `median_conf = 0.954–0.999`, `44/778 = 5.66%` diagnostic FP, `37` blocked; `4/11` forms have `0` FP; avg `2741.9 ms`). |
| **Phase 2B Synthetic Filled Russian Forms (`11/11`) — Strict vs Diagnostic** | **`0/11` leaks (`11/11` verified)** | **Strict `OcrGateConfig::default()`:** `3/11` passed strict gate (`profit-p2`, `profit-p3`, `fns-p5`); **Diagnostic dense-form fallback (`min_median_conf = 0.78`):** `8/11` used fallback. **Pre-mask completeness (gated inside `emitted_pdf_all_verified`):** **`44/44` (`100.0%`)** visible synthetic PII items detected pre-mask -> **`11/11` verified**, **`0/11` leaks (`0/66` canaries)**, `0` PDF text ops, `0` unreadable emitted pages, `0` missing expectations, `0` faces/barcodes after unconditionally, **`142/142` redacted boxes passed (`0` failed)**, avg `3513.9 ms`. |
| **Peak RSS (`VmHWM`) across full 22-form run** | **`445.34 MiB`** | Exact `445.34375 MiB` (`< 512 MiB` CPU budget). |

---

## 2. Phase 2B Input Registry (Exact SHA-256 Verified Read-Only)

All 11 single-page blank Russian PDF forms from `.broxy/public-ru-ood-v2/forms/pages.json` passed strict SHA-256 verification (`sha256sum --strict -c SHA256SUMS`: `12/12 OK`, plus runtime SHA-256 enforcement inside `forms_bench.rs`):

| # | Form File | Family (`doc_id`) | Page | Split | Geometry (`pt`) | Rendered (`px @ 2.0x`) | Exact SHA-256 |
|---:|---|---|---:|---|---:|---:|---|
| 1 | `profit-p1.pdf` | Tax Return (Profit) | 1 | `train_seeds` | `595.28 × 841.89` | `1190 × 1683` (`2,002,770`) | `9f7b8b093b82b0c3844cad288d6e1bea12f67b8c3cbd010afdbe4034f53281a2` |
| 2 | `profit-p2.pdf` | Tax Return (Profit) | 2 | `train_seeds` | `595.28 × 841.89` | `1190 × 1683` (`2,002,770`) | `6ccb4d64399eebf9def7d8af56df7267a50b9eb5e139706fe7da37cd521b1912` |
| 3 | `profit-p3.pdf` | Tax Return (Profit) | 3 | `train_seeds` | `595.28 × 841.89` | `1190 × 1683` (`2,002,770`) | `c99b180211c2be6dbab0e0e6c0599771c2bd584d4d54c793f38983b7c24744f8` |
| 4 | `profit-p4.pdf` | Tax Return (Profit) | 4 | `train_seeds` | `595.28 × 841.89` | `1190 × 1683` (`2,002,770`) | `e92382f51f94e776429b963e0aa46214bf721bd369cb8693da221488e87a2239` |
| 5 | `profit-p5.pdf` | Tax Return (Profit) | 5 | `train_seeds` | `595.28 × 841.89` | `1190 × 1683` (`2,002,770`) | `374cfe1a0805e52bd2addfcbf260c5154abe9dbc8f79a91e2de6115a1c3db00b` |
| 6 | `fns-p1.pdf` | KND 1152017 (FNS) | 1 | `ood_cal` | `595.28 × 841.89` | `1190 × 1683` (`2,002,770`) | `0a7b65af89f1e25f2ffc20d99a3ec0c1a1486cdf351cd969e508a43c9a25f2f4` |
| 7 | `fns-p5.pdf` | KND 1152017 (FNS) | 5 | `ood_cal` | `595.28 × 841.89` | `1190 × 1683` (`2,002,770`) | `3a4d426b8984caf319903b697718fc2dc4b60a1ece7c63ce50caf89051631b43` |
| 8 | `fns-p10.pdf` | KND 1152017 (FNS) | 10 | `ood_cal` | `595.28 × 841.89` | `1190 × 1683` (`2,002,770`) | `3664f59764cc13ce06868780f0189d2f2f66b86b8373fe454a851eed15a17d7d` |
| 9 | `torg-p1.pdf` | TORG-12 | 1 | `ood_audit` | `841.92 × 595.32` | `1683 × 1190` (`2,002,770`) | `3d53da219a0e22abaea54da15f509f57e176a52dc968b243e70b1ac066adc00b` |
| 10 | `torg-p2.pdf` | TORG-12 | 2 | `ood_audit` | `841.92 × 595.32` | `1683 × 1190` (`2,002,770`) | `42f53c1624a3e4243563db42795e4391d13d0601a698631bc4ac149da7a6920b` |
| 11 | `upd-p1.pdf` | UPD | 1 | `ood_audit` | `841.92 × 595.32` | `1683 × 1190` (`2,002,770`) | `9702c636f6406cac36ff642e808374ef8fc28acb3d17f9a2e851d9194df0aaa4` |

---

## 3. Mode 1 — Clean Blank Forms (`11/11`): Strict vs Diagnostic Breakdown

Evaluated separately under:
- **Production strict `OcrGateConfig::default()`** (`min_median_conf = 0.78`, `min_line_conf = 0.55`, `min_char_conf = 0.35`, `min_sharpness = 35.0`): **`4/11` readable** (`233` OCR lines, **`12` strict FP redactions = `5.15%`**, `10` blocked), **`7/11` fail-closed**.
- **Diagnostic dense-form pass** (`min_median_conf = 0.78`, `min_line_conf = 0.0`, `min_char_conf = 0.0`): **`11/11` readable** (`778` total OCR lines, `median_conf = 0.954–0.999`, **`44/778 = 5.66%` diagnostic FP redactions**, `37` blocked, **`4/11` forms have `0` FP**).

| Form File | Strict Gate Status | OCR Lines | `median_conf` | `min_line` / `min_char` | Strict FP | Diag FP (Blocked) | Latency (`ms`) | Notable FP Prompt Samples |
|---|---|---:|---:|---:|---:|---:|---:|---|
| `profit-p1.pdf` | `readable` (`strict PASS`) | 48 | `0.998` | `0.580 / 0.440` | **5** | 5 (4 blk) | `2279.1` | `"Номер контактного телефона"`, `"ИН/П..."` |
| `profit-p2.pdf` | `fail_closed` (`strict`) | 34 | `0.990` | `0.540 / 0.425` | 0 | **0** (0 blk) | `1415.3` | — |
| `profit-p3.pdf` | `fail_closed` (`strict`) | 44 | `0.990` | `0.492 / 0.318` | 0 | **0** (0 blk) | `1728.8` | — |
| `profit-p4.pdf` | `fail_closed` (`strict`) | 67 | `0.999` | `0.451 / 0.314` | 0 | **0** (0 blk) | `1673.5` | — |
| `profit-p5.pdf` | `fail_closed` (`strict`) | 94 | `0.954` | `0.411 / 0.337` | 0 | 11 (9 blk) | `4124.9` | Tiny 5pt footnote fragments |
| `fns-p1.pdf` | `readable` (`strict PASS`) | 52 | `0.997` | `0.724 / 0.377` | **3** | 3 (3 blk) | `3329.1` | `"Номер контактного телефона"`, `"(фамилия, имя, отчество"` |
| `fns-p5.pdf` | `readable` (`strict PASS`) | 32 | `0.991` | `0.704 / 0.461` | **1** | 1 (0 blk) | `1888.2` | `"личного"` |
| `fns-p10.pdf` | `fail_closed` (`strict`) | 25 | `0.983` | `0.360 / 0.360` | 0 | **0** (0 blk) | `2590.2` | — |
| `torg-p1.pdf` | `fail_closed` (`strict`) | 89 | `0.996` | `0.526 / 0.477` | 0 | 2 (2 blk) | `3844.9` | `"Унифицированная форма №Торг-12"`, `"месте"` |
| `torg-p2.pdf` | `readable` (`strict PASS`) | 101 | `0.994` | `0.573 / 0.532` | **3** | 3 (3 blk) | `2389.8` | `"месте"`, `"кем,кому(организация, должность, фамилия, и,)"` |
| `upd-p1.pdf` | `fail_closed` (`strict`) | 192 | `0.974` | `0.138 / 0.073` | 0 | 19 (16 blk) | `4897.2` | `"Адрес"`, `"Грузоотправительи его адрес"` |
| **Strict Total** | **`4/11` readable, `7/11` fail-closed** | **233** (strict) | **`0.991–0.998`** | — | **12 (`5.15%`)** | — (10 blk) | — | Conservative strict guard on 5pt grids |
| **Diagnostic Total** | **`11/11` readable (`min_median=0.78`)** | **778** (all 11) | **`0.954–0.999`** | — | — | **44 (`5.66%`, 37 blk)** | **avg `2741.9`** | **`0` crashes, `0` OOM, `4/11` forms have `0` FP** |

---

## 4. Mode 2 — Synthetic Filled Forms (`11/11`) & Emitted-PDF Re-OCR Proof

Each of the 11 real blank forms was overlaid with a whitespace-snapped entry panel containing purely synthetic fictional Russian PII (unique fictional FIO + checksum-valid synthetic SNILS + synthetic passport + short 3–4 char Gate-2-only span) AND packaged as a genuine PDF carrying hidden `3 Tr` text operators + `/Info` canary metadata (`6` total canaries per form = `66` total canaries across 11 forms). Every page went through full streaming PDF CDR (`StreamingPdfCdrBuilder`), structural audit (`audit_cdr_pdf_pages`), and **post-packaging emitted-PDF byte re-OCR + unconditional face/barcode scan + mask-box pixel audit (`verify_emitted_pdf_bytes`)**. Pre-mask detection completeness (`pre_mask_visible_canaries_detected == pre_mask_visible_canaries_total`) is gated directly inside `emitted_pdf_all_verified`.

- **Strict vs Diagnostic OCR Gate on Filled Forms:** **`3/11`** passed strict `OcrGateConfig::default()` (`profit-p2.pdf`, `profit-p3.pdf`, `fns-p5.pdf`); **`8/11`** used the diagnostic dense-form fallback (`min_median_conf = 0.78`) because 5pt background boilerplate lines remained below strict `min_line_conf = 0.55` / `min_char_conf = 0.35`.

| Form File | OCR Gate Mode | Short Gate-2 Span | Pre-Mask Canaries | Redacted / Blocked | Reversible Aliases | Unrec. Narrow Boxes | Emitted Text Ops / Stream Hits | Emitted Leaks / Unr. / Miss. Exp. | Verified Mask Boxes (Failed) | Faces / Barcodes After | Max Unlabeled Luma Var | All Verified | Latency (`ms`) |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|:---:|---:|
| `profit-p1.pdf` | `diag_fallback` | `Олег` | **4 / 4** | 10 / 5 | 5 | 4 | `0 / 0` | **`0 / 0 / 0`** | `16` (`0`) | `0 / 0` | `0.109` | **true** | `3261.1` |
| `profit-p2.pdf` | `strict` | `Анна` | **4 / 4** | 4 / 0 | 4 | 3 | `0 / 0` | **`0 / 0 / 0`** | `9` (`0`) | `0 / 0` | `0.000` | **true** | `1553.5` |
| `profit-p3.pdf` | `strict` | `Яна` | **4 / 4** | 4 / 0 | 4 | 3 | `0 / 0` | **`0 / 0 / 0`** | `9` (`0`) | `0 / 0` | `0.000` | **true** | `1981.9` |
| `profit-p4.pdf` | `diag_fallback` | `Иван` | **4 / 4** | 4 / 0 | 4 | 3 | `0 / 0` | **`0 / 0 / 0`** | `9` (`0`) | `0 / 0` | `0.000` | **true** | `2461.6` |
| `profit-p5.pdf` | `diag_fallback` | `Илья` | **4 / 4** | 11 / 4 | 7 | 3 | `0 / 0` | **`0 / 0 / 0`** | `13` (`0`) | `0 / 0` | `0.000` | **true** | `6795.1` |
| `fns-p1.pdf` | `diag_fallback` | `Вера` | **4 / 4** | 7 / 3 | 4 | 3 | `0 / 0` | **`0 / 0 / 0`** | `10` (`0`) | `0 / 0` | `0.000` | **true** | `3057.5` |
| `fns-p5.pdf` | `strict` | `Нина` | **4 / 4** | 4 / 0 | 4 | 4 | `0 / 0` | **`0 / 0 / 0`** | `8` (`0`) | `0 / 0` | `0.000` | **true** | `2024.9` |
| `fns-p10.pdf` | `diag_fallback` | `Глеб` | **4 / 4** | 5 / 0 | 5 | 3 | `0 / 0` | **`0 / 0 / 0`** | `8` (`0`) | `0 / 0` | `0.000` | **true** | `2791.6` |
| `torg-p1.pdf` | `diag_fallback` | `Петр` | **4 / 4** | 7 / 3 | 4 | 1 | `0 / 0` | **`0 / 0 / 0`** | `9` (`0`) | `0 / 0` | `0.000` | **true** | `5446.4` |
| `torg-p2.pdf` | `diag_fallback` | `Юрий` | **4 / 4** | 6 / 2 | 4 | 0 | `0 / 0` | **`0 / 0 / 0`** | `6` (`0`) | `0 / 0` | `0.000` | **true** | `3406.8` |
| `upd-p1.pdf` | `diag_fallback` | `Дима` | **4 / 4** | 20 / 14 | 6 | 25 | `0 / 0` | **`0 / 0 / 0`** | `45` (`0`) | `0 / 0` | `1.420` | **true** | `5872.0` |
| **Total (`11/11`)** | **`3/11` strict, `8/11` diag** | **11 short spans** | **`44 / 44` (`100%`)** | **82 / 31** | **51** | **52** | **`0 / 0`** | **`0 / 0 / 0` (`0/11` leaks)** | **`142` (`0` failed)** | **`0 / 0`** | **`<= 1.420`** | **`11/11` PASS** | **avg `3513.9`** |

- **Boundary-safe short-span proof:** On `profit-p2.pdf`, the 4-char Gate-2 span `"Анна"` passed strict OCR (`4/4` detected pre-mask), was masked cleanly, and verified absent (`0` leaks) on the emitted PDF bytes without false-matching interior substrings in clean Russian tax form text (e.g., `"указанная"` / `"данная"`).
- **Collapsed variance & exact pill-box pixel audit proof:** Across all `142` redacted bounding boxes rendered into JPEG q=92 PDF XObjects and re-rasterized via `hayro` at `scale = 2.0` (including native A4 landscape `842 × 595 pt` on `torg-p1`, `torg-p2`, `upd-p1`), **`0 / 142`** boxes failed pixel verification, and maximum unlabeled-box interior luma variance was **`1.420`** (stddev `1.19` luma levels vs `256.0` variance limit).

---

## 5. End-to-End `proxy_visual_e2e` & Exact `[V<16hex>_n]` OCR Read-Back Proof

1. **Non-ignored fast E2E (`proxy_visual_e2e_fast_deterministic_png_multipage_pdf_and_fail_closed`):**
   - Runs automatically on every `cargo test --manifest-path tools/visual-lab/Cargo.toml --offline --locked`.
   - Exercises real `SessionDaemon` + `ProxyServer` (`broxy-proxy`) + local non-blocking mock upstream + local `0600` `broxy.gate2.v1` UDS + local `0600` `broxy.visual.v1` UDS:
     - Sensitive PNG with wide PII box, narrow `60 × 34 px` box covering 100% of `"Ким"` (`measure_text_width + 8.0 <= 60.0`), API secret (`sk-live-...`), and Gate-2-blocked line -> wide `[V<16hex>_1]` restores into response; narrow `[V<16hex>_2]`, `[SECRET_1]`, and `[BLOCKED_1]` remain non-reversible; pixel-by-pixel check over `y = 110..160, x = 0..900` proves `100%` uniform `[18, 22, 32]` inside `36..96 × 116..150` (no blue accent stripe, no clipped label) and `100%` `[255, 255, 255]` outside (**`0` surviving original `"Ким"` pixels**).
     - 2-page hostile Cyrillic PDF (hidden `3 Tr`, `/Info`, `/Metadata`, `/Annots`, `/EmbeddedFiles`, short Gate-2 span `"Ким"`) -> upstream receives 2-page image-only CDR PDF (`0` threats, `0` text ops, `0` canaries) and `[V<16hex>_3]` restores cleanly.
     - Mid-flight Gate-2 shutdown with the **mock upstream listener still live** -> `broxy-proxy` returns `HTTP/1.1 415 Unsupported Media Type` on both PNG and PDF, and upstream records `received.len() == 2` (`0` additional upstream connections).
2. **Actual ONNX OCR `[V<16hex>_n]` Pixel Read-Back & Direct `verify_emitted_pdf_bytes` Proof (`live_ocr_reads_back_v16hex_placeholder_from_emitted_png_and_pdf`):**
   - Uses independent cross-model downstream OCR (`PP-OCRv5_det` + `PP-OCRv5_eslav_rec`, distinct from daemon's `PP-OCRv6_small_cyr_rec`) directly on emitted PNG and re-rasterized CDR PDF pixels -> asserts raw unnormalized ASCII `[Vabcd0123456789ef_1]` on BOTH PNG and PDF, `0` failed mask boxes, and `2` narrow boxes pruned cleanly (`OpaqueUnrecoverable`).
   - Directly calls `verify_emitted_pdf_bytes` with missing page expectations (`pages: vec![]`) -> asserts `!all_pages_verified`, `missing_expectations == 1`, `text_leaks == None` (fail closed); and blits a live QR code onto an emitted PDF without any prior flag -> asserts unconditional `!all_pages_verified && barcodes_after >= 1`.
3. **Full Live Daemon E2E (`live_proxy_visuald_and_gate2d_e2e`):**
   - Real `broxy-proxy` + real `visual-lab serve-visual` (`LiberationMono-Regular` dark-on-light tight-fit centered pill inside `[18, 22, 32]`, `PP-LCNet_x1_0_doc_ori`) + live private `broxy-gate2d` + live non-blocking mock upstream.
   - **Strict literal `[V<16 lowercase hex>_<ASCII digits>]` assertion** (`ocr_reads_exact_v16hex_tag` — literal `[`, uppercase `V`, exact 16 lowercase hex chars `[0-9a-f]` in exact order, literal `_`, full non-empty ASCII digit suffix `[0-9]+`, literal closing `]`; zero character folding or normalization) passed **`3/3` consecutive runs** (`13.66 s`, `14.99 s`, `10.66 s`) across 3 independent 64-bit CSPRNG epochs, keeping the mock upstream listener alive across blurry/corrupt/disabled/dead-visual and live mid-flight Gate-2 outage requests (`received.len() == 4`, `0` leaked upstream hits).

---

## 6. Verification Gates

All mandatory gates passed cleanly on the final source tree (`CARGO_TARGET_DIR=/mnt/vint-build-arena/agent/broxy-w3-visual`, `CARGO_BUILD_JOBS=2`, `RUSTC_WRAPPER=""`):

- `fplint -- --manifest-path tools/visual-lab/Cargo.toml --offline --locked`: **`fplint: чисто`** (exit 0)
- `(cd tools/visual-lab && fplint --limit 0 src tests -- --offline --locked --all-targets)`: **`fplint: чисто`** (exit 0)
- `cargo clippy --manifest-path tools/visual-lab/Cargo.toml --offline --locked --all-targets -- -D warnings`: **0 warnings in `visual-lab`** (exit 0)
- `cargo test --manifest-path tools/visual-lab/Cargo.toml --offline --locked`: **47 unit + 2 CLI + 2 non-ignored `proxy_visual_e2e` PASS** (`0` failures)
- `cargo test --release --manifest-path tools/visual-lab/Cargo.toml --offline --locked --test proxy_visual_e2e -- --include-ignored`: **`4/4` PASS × 3 consecutive runs** (`13.66 s`, `14.99 s`, `10.66 s`)
- `tools/visual-lab/src/**/*.rs` physical line cap: **max `346` LOC `<= 350`**, **`0`** `fplint`/`clippy` allows, **`0`** `unsafe` code
- `broxy check` on all 30 touched/created files in `tools/visual-lab/`: **`CLEAN` (`0` findings)**
