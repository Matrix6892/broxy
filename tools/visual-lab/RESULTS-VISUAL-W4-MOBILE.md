# Broxy Wave 4 — Axis D (`tools/visual-lab`) Empirical Mobile-Photo, Fast Orientation & Multi-Page PDF Report

- **Дата:** 2026-12-24
- **Базовый коммит (`HEAD`):** `2ab7eccb4e0ff5bcfbf71d56c3927cce99c180c` (`2ab7ecc`)
- **Стенд:** локальный CPU (`4` потока ONNX Runtime, `intra_op_spinning = false`), живой приватный `broxy-gate2d` (политика `.broxy/gate2-candidate/policy.json`) на временном сокете `0600` в приватном `0700` каталоге `/dev/shm` (живой `.broxy/gate2-candidate/gate2.sock` и `~/.config/broxy/broxy.toml` не затрагивались).
- **Границы записи:** изменения строго ограничены `tools/visual-lab/` и `.broxy/visual-lab-w4/`; корневой `crates/`, `tools/gate2_lab/`, `Cargo.toml`/`Cargo.lock`, `.git/` и живой контур не изменялись.

---

## 1. Итоги BEFORE (W3.1) -> AFTER (Axis D, post-audit)

| Метрика (CPU, 4 потока, живой Gate 1 + Gate 2 UDS `0600`) | BEFORE (W3.1 без Axis D) | AFTER (Axis D) | Изменение |
|---|---:|---:|---|
| **Успешность читаемых мобильных фото (non-415, `--no-rf-detr`)** | **1 / 5 (`20.0%`)** | **5 / 5 (`100.0%`)** | **×5.0 (`+80 п.п.`)** |
| **Успешность читаемых мобильных фото (non-415, `--with-rf-detr`)** | **2 / 5 (`40.0%`)** | **5 / 5 (`100.0%`)** | **×2.5 (`+60 п.п.`)** |
| **Точность OCR под синей мокрой печатью (`--no-rf-detr` / `--with-rf-detr`)** | `87.3%` / `72.5%` | **`100.0%` / `100.0%`** | **+12.7 / +27.5 п.п.** |
| **Накладные расходы на поворот `90° CW` (`--no-rf-detr`, scan)** | `+1154.0 мс` (4 прохода, `1696.1 мс`) | **`7.4 мс` классификатор** (1 проход, `515.3 мс`) | **×156 быстрее ориентация** |
| **Накладные расходы на поворот `90° CW` (`--with-rf-detr`, scan)** | `+1863.7 мс` (4 прохода, `2576.4 мс`) | **`7.3 мс` классификатор** (1 проход, `977.6 мс`) | **×256 быстрее ориентация** |
| **Накладные расходы на поворот `180°` (`--no-rf-detr` / `--with-rf-detr`)** | `+795.5 мс` / `+1271.3 мс` (3 прохода) | **`7.3 мс` / `7.4 мс`** (1 проход) | **×109 / ×171 быстрее** |
| **Чистая наклонная оферта с тенью (`mobile_clean_tilted_shadow_offer`)** | `fail_closed` (`0%`) | **`readable`, `99.6%`, `0` FP** | **0 ложных срабатываний** |
| **Нечитаемый сильный блюр (`extreme_unreadable_blur_fail_closed`)** | `fail_closed` (`3.2 мс`) | **`fail_closed` (`5.0 мс`)** | **Fail-closed сохранён** |
| **5-страничный враждебный PDF CDR (стриминг по 1 стр.)** | — (без стриминга в `visual_pipeline`) | **5/5 стр., `0` text ops, `0` утечек, `0` FP на стр. 2/4** | **Потоковый CDR + аудит** |
| **Утечки канареек (wire / masked OCR / PDF streams / rebuilt PDF OCR)** | `0` | **`0 / 0 / 0 / 0`** | **Строгий 0 утечек** |
| **Пик RSS (`VmHWM`, `--no-rf-detr` / `--with-rf-detr`)** | `468.9 МиБ` / `883.3 МиБ` (W3.1) | **`485.4 МиБ` / `932.2 МиБ`** | **`+16.5 МиБ` под `PP-LCNet`** |
| **Регрессия на всех сценариях W3 & W3.1 + live `serve-visual` E2E** | 14/14 + E2E | **14/14 PASS + live E2E PASS (`7.54 с`)** | **0 регрессий** |

---

## 2. Сводная таблица `E8-mobile-photo` (BEFORE vs AFTER)

Источники:
- Профиль `--no-rf-detr` (переснято после закрытия всех 5 находок аудита Sol 6.2 XHigh): [`.broxy/visual-lab-w4/bench_w4_mobile_final.json`](../../.broxy/visual-lab-w4/bench_w4_mobile_final.json) (`VmHWM = 485.4 МиБ`).
- Профиль `--with-rf-detr`: [`.broxy/visual-lab-w4/bench_w4_mobile_rfdetr.json`](../../.broxy/visual-lab-w4/bench_w4_mobile_rfdetr.json) (`VmHWM = 932.2 МиБ`).

### 2.1. Лёгкий CPU-профиль (`--no-rf-detr`, `VmHWM = 485.4 МиБ`)

| Сценарий `E8-mobile-photo` | BEFORE (W3.1): статус / точн. / мс | AFTER (Axis D): статус / точн. / мс | Axis D диагностика (ориентация / освещ. / deskew) | Утечки (wire / masked OCR) | FP / Verif |
|---|---|---|---|---|---|
| 1. `mobile_tilted_9deg_invoice` (`+9°` + JPEG q=50) | `fail_closed` / `0.0%` / `1308.6` | **`readable` / `100.0%` / `1329.9`** | `ori=7.9 мс (0°, conf=0.924, 1 pass)`, `illum=false (0.7 мс)`, `deskew=+9.00° (89.4 мс)` | **0 / 0** | `0` / `true` |
| 2. `mobile_tilted_neg12deg_rotated90` (`90° CW` + `-12°`) | `fail_closed` / `0.0%` / `1207.2` | **`readable` / `100.0%` / `1281.7`** | `ori=7.3 мс (fix 270°, conf=0.924, 1 pass)`, `illum=false (1.4 мс)`, `deskew=-12.10° (92.3 мс)` | **0 / 0** | `0` / `true` |
| 3. `mobile_shadow_crease_medical` (тень + сгиб + 323-ФЗ + печать/подпись) | `fail_closed` / `0.0%` / `1529.0` | **`readable` / `99.5%` / `1041.5`** | `ori=7.3 мс (0°, conf=0.924, 1 pass)`, **`illum=true (38.9 мс)`**, `deskew=false (0.25°, 2.2 мс)`, `res=4` | **0 / 0** | `0` / `true` |
| 4. `mobile_stamp_over_digits_invoice` (синяя печать прямо по ИНН/р/с + QR) | `readable` / `87.3%` / `1371.5` | **`readable` / `100.0%` / `1378.5`** | `ori=7.1 мс (0°, conf=0.923, 1 pass)`, `illum=false (0.5 мс)`, `deskew=false (1.9 мс)`, `bc 1→0`, `res=3` | **0 / 0** | `0` / `true` |
| 5. `mobile_clean_tilted_shadow_offer` (`+8°` + тень, без ПДн) | `fail_closed` / `0.0%` / `1333.8` | **`readable` / `99.6%` / `768.4`** | `ori=6.6 мс (0°, conf=0.925, 1 pass)`, **`illum=true (36.3 мс)`**, `deskew=+8.00° (88.0 мс)`, `red=0`, `res=0` | **0 / 0** | **`0 FP`** / `true` |
| 7. `extreme_unreadable_blur_fail_closed` (`box_blur(5)` + JPEG q=35) | `fail_closed` (`low_sharpness`) / `3.2` | **`fail_closed` (`low_sharpness`) / `5.0`** | Остановлен на проверке резкости до предобработки | **0** (415) | — |

### 2.2. Полный нейронный профиль (`--with-rf-detr`, `VmHWM = 932.2 МиБ`)

| Сценарий `E8-mobile-photo` | BEFORE (W3.1 + RF-DETR) | AFTER (Axis D + RF-DETR) |
|---|---|---|
| `mobile_tilted_9deg_invoice` | `fail_closed` (`0.0%`, `2406.5 мс`) | **`readable`, `100.0%`, `0/0` leaks (`1527.1 мс`)** |
| `mobile_tilted_neg12deg_rotated90` | `fail_closed` (`0.0%`, `2388.4 мс`) | **`readable`, `100.0%`, `0/0` leaks (`1723.4 мс`)** |
| `mobile_shadow_crease_medical` | `readable` (`99.5%`, `stamps_nn=2`, `1134.3 мс`) | **`readable`, `99.5%`, `stamps_nn=2`, `0/0` leaks (`1415.6 мс`)** |
| `mobile_stamp_over_digits_invoice` | `readable` (`72.5%` — RF-DETR забелил цифры под печатью!, `1322.9 мс`) | **`readable`, `100.0%`, `stamps_nn=1`, `0/0` leaks (`1460.6 мс`)** |
| `mobile_clean_tilted_shadow_offer` | `fail_closed` (`0.0%`, `2361.0 мс`) | **`readable`, `99.6%`, `0` FP, `stamps_nn=0`, `res=0` (`1119.2 мс`)** |
| `extreme_unreadable_blur_fail_closed` | `fail_closed` (`3.2 мс`) | **`fail_closed` (`3.2 мс`)** |

---

## 3. Ускорение ориентации (`0° / 90° / 180° / 270°`, `PP-LCNet_x1_0_doc_ori`)

Чистый A4 счёт (`invoice_requisites`) в четырёх ориентациях; `PP-LCNet_x1_0_doc_ori` (Apache-2.0, `6.79 МБ`, `224×224` BGR) классифицирует страницу ДО DBNet и при уверенности `>= 0.85` выполняет ровно **1 проход** OCR, оставляя полный 4-угловой перебор (в порядке убывания вероятности) для низкой уверенности:

| Ориентация | BEFORE (`--no-rf-detr`): проходы / `scan_ms` / `total_ms` | AFTER (`--no-rf-detr`): `ori_ms` (conf) / проходы / `scan_ms` / `total_ms` | BEFORE (`--with-rf-detr`): `scan_ms` | AFTER (`--with-rf-detr`): `ori_ms` / `scan_ms` |
|---|---|---|---|---|
| `0°` | 1 / `542.1` / `1270.7` | `7.8 мс` (`0.923`) / **1** / `524.9` / `1240.0` | `712.7` | `7.4 мс` / `990.0` |
| `90° CW` (`fix 270°`) | **4** / **`1696.1`** / `2444.1` | **`7.4 мс` (`0.926`) / 1 / `515.3` / `1211.1`** | **`2576.4`** | **`7.3 мс` / `977.6`** |
| `180°` (`fix 180°`) | **3** / **`1337.6`** / `2074.2` | **`7.3 мс` (`0.925`) / 1 / `568.8` / `1280.5`** | **`1984.1`** | **`7.4 мс` / `965.3`** |
| `270° CW` (`fix 90°`) | **2** / **`848.1`** / `1572.1` | **`7.5 мс` (`0.927`) / 1 / `500.1` / `1211.0`** | **`1306.9`** | **`7.4 мс` / `1074.6`** |

- **Честное описание clean-path:** `assess_illumination` (`0.4–1.7 мс`) делает прореженную выборку напрямую по RGB-буферу без аллокации полнокадровой luma-карты, а `estimate_skew_deg` (`1.4–3.6 мс`) строит только уменьшенную нейтральную карту `<= 360 px`; при чистом скане (`illum_applied=false`, `deskew_applied=false`) пиксельная фильтрация и билинейный ресэмплинг не выполняются (возвращается байт-идентичная копия `RgbImageBuf::clone()`, сохраняющая побайтовую точность пикселей и обратимого vault без потерь качества).

---

## 4. Многостраничный потоковый PDF CDR (`multipage_5p_hostile_pdf`)

Синтетический 5-страничный кириллический договор (ПДн на стр. 1, 3, 5; чистые стр. 2 и 4; враждебные `/Info`, `/Metadata` XMP, `/EmbeddedFiles`, постраничные `/Annots` и невидимый слой `3 Tr`, всего 16 канареек — 8 скрытых + 8 видимых):

- **Потоковая обработка (`stream_pdf_pages` + `StreamingPdfCdrBuilder`):** в RAM одновременно держится только одна растеризованная страница (`hayro` scale `2.0` -> очистка + маска -> немедленная запись DCTDecode XObject страницы в `lopdf` -> освобождение RGB-буфера).
- **До CDR (`inspect_pdf`):** `page_count = 5` (по достижимому дереву `/Root -> /Pages -> /Kids`), обнаружены `Info`, `Metadata`, `Annots`, `EmbeddedFiles`, `HiddenTextTr3`, `text_operator_count >= 25`.
- **После CDR (`audit_cdr_pdf_pages`):**
  - `passed = true`, `page_count = 5`, `threats_empty = true` (0 `/Info`, 0 `/Metadata`, 0 `/Annots`, 0 `/EmbeddedFiles`, 0 `/Font`, 0 `/Subtype /Form`, 0 orphan-страниц, 0 циклов косвенных ссылок, `depth <= 16`, 0 ошибок декодирования потоков)
  - **`text_operator_count = 0`** (включая `BT`/`ET` и Form XObjects)
  - `startxref_count = 1`, `eof_count = 1`
  - **Утечки канареек:** `canary_hits = 0` (сырые + распакованные потоки PDF), `wire_canary_leaks = 0`, `rebuilt_ocr_canary_leaks = 0` (повторный `hayro` + OCR по всем 5 страницам выходного CDR PDF!)
  - **Ложные срабатывания на чистых стр. 2 и 4:** **`0` (`clean_pages_false_positives = 0`)**.
- **Постраничные тайминги (`--no-rf-detr`, `bench_w4_mobile_final.json`):**
  - Стр. 1 (ПДн: ИНН/КПП/ООО/ФИО): `red=3, blk=1, tok=3`, `645.7 мс`
  - Стр. 2 (чистая): `red=0, blk=0, tok=0`, `523.0 мс`
  - Стр. 3 (ПДн: ФИО/СНИЛС/ОМС): `red=3, blk=0, tok=3`, `597.8 мс`
  - Стр. 4 (чистая): `red=0, blk=0, tok=0`, `535.5 мс`
  - Стр. 5 (ПДн: БИК/р/с/к/с/ФИО): `red=3, blk=0, tok=5`, `608.8 мс`
  - **Итого (5 стр. + сборка CDR + аудит + повторный OCR 5 стр. верификации):** `4264.5 мс` (`852.9 мс / стр.`, сам потоковый проход 5 стр. `~582 мс / стр.`; в `--with-rf-detr`: `6551.5 мс`, `1310.3 мс / стр.`, `0` утечек, `0` FP).

---

## 5. Закрытые дефекты и аудит Sol 6.2 XHigh (все 2 P0 + 3 P1 закрыты и покрыты тестами)

### 5.1. Эмпирически найденные семейства дефектов в ходе разработки Axis D
1. **Ложный deskew по сгибу бумаги (`4.80°`) и синей подписи (`mobile_shadow_crease_medical`):** в `src/domain/deskew.rs` выделение опорных точек ограничено нейтральным тёмным текстом (`luma < 145`, локальный контраст `>= 35`, исключение хроматических чернил через единый предикат) + порог усиления дисперсии `MIN_VARIANCE_GAIN = 1.25`.
2. **След синей подписи на OCR-копии (`lifted = 232` -> DBNet `"МА"`):** хроматические чернила печатей/подписей на OCR-only копии забеливаются до `[255, 255, 255]`, а исходный нормализованный кадр для `RF-DETR` и `residual_guard` остаётся нетронутым.

### 5.2. Находки аудита `Sol 6.2 XHigh` (все закрыты в `tools/visual-lab/`)
1. **[P0 — ЗАКРЫТО] Запрет попадания `blocked_fail_closed` и `contains_secret` в обратимые `aliases`** (`src/shell/live_gate.rs`, `src/shell/visual_pipeline/aliases.rs`):
   - И строки с секретами (`{{ref:sec_*}}`/`pem_*`/`jwt_*`, `RefHandle::is_strictly_tainted()`), и строки, заблокированные Gate 2 fail-closed (`blocked_fail_closed`), маскируются непрозрачно (`[SECRET_<n>]` / `[BLOCKED_<n>]`) и **никогда не возвращаются в обратимые `aliases`**.
   - Регрессионные тесты: `p0_gate2_blocked_lines_never_enter_reversible_aliases`, `p0_secrets_never_enter_aliases_and_attachments_never_collide`.
2. **[P0 — ЗАКРЫТО] Устранена мёртвая зона между `chromatic stamp dropout` и `residual_guard`** (`src/domain/residual_guard.rs`, `src/domain/illumination.rs`, `src/domain/deskew.rs`):
   - Введён единый источник истины в `domain::residual_guard`: `is_residual_colored_ink(rgb)` и строгое подмножество `is_chromatic_stamp_dropout_pixel(rgb)` (`is_residual_colored_ink(rgb) && max_c >= 105 && max_c - min_c >= 45`).
   - Контрпример Sol `RGB(200, 200, 255)` больше не осветляется перед OCR (`suppressed == 0`, пиксели неизменны), а любые осветлённые цвета (напр. `RGB(170, 170, 255)`, синяя печать) гарантированно ловятся `residual_guard`.
   - Регрессионный тест: `p0_chromatic_dropout_strict_subset_of_residual_guard_no_dead_zone` (решётка RGB + строка `RGB(200, 200, 255)` + строка `RGB(170, 170, 255)`).
3. **[P1 — ЗАКРЫТО] Достижимое дерево страниц `/Root -> /Pages -> /Kids`, цикл/глубина косвенных ссылок и `StreamDecodeError`** (`src/domain/pdf_audit.rs`, `src/shell/pdf_cdr/inspect.rs`):
   - `inspect_pdf` считает только достижимые страницы через `/Root -> /Pages -> /Kids`, проверяет совпадение с `/Pages /Count` и `expected_pages`, и помечает `PageCountMismatch` при наличии orphan `/Type /Page`.
   - Обход косвенных ссылок ведётся с DFS-стеком предков и ограничением глубины `<= 16` (цикл -> `PdfThreat::CycleDetected`, глубина `> 16` -> `PdfThreat::DepthLimitExceeded`; штатный обратный указатель `/Page -> /Parent -> /Pages` корректно пропускается).
   - Для не-Image потоков используется `decompressed_content_with_limit(16 MiB)`; ошибки декомпрессии, молчаливый возврат пустого вывода `lopdf::Stream::decompress_zlib` на непустом битом `FlateDecode`, а также ошибки/пустой разбор `Content::decode` на непустом потоке помечаются как `PdfThreat::StreamDecodeError` (fail-closed).
   - Регрессионный тест: `p1_pdf_audit_rejects_orphan_page_indirect_cycle_and_corrupt_stream`.
4. **[P1 — ЗАКРЫТО] Fail-closed `Failure::CanvasOverflow` при выходе за `8192` + проверка corrupt QR до нормализации освещения** (`src/lib.rs`, `src/domain/deskew/warp.rs`, `src/shell/ocr_orient.rs`):
   - `rotate_cw_bilinear(..., expand = true)` возвращает явный `Err(Failure::CanvasOverflow)`, если требуемая ширина или высота превышает `MAX_DESKEW_CANVAS_DIM = 8192`, вместо тихого обрезания.
   - `scan_page_with_axis_d` при `illum_applied == true` дополнительно вызывает `has_pre_illumination_corrupt_qr` на исходном кадре до осветления (с обратным маппингом уже декодированных баркодов и лиц через `DeskewTransform::map_rect_to_original`), поэтому поднятие luma `90 -> 149` не скрывает битый QR.
   - Регрессионный тест: `p1_canvas_overflow_fails_closed_and_pre_illum_corrupt_qr_caught`.
5. **[P1 — ЗАКРЫТО] Уникальность визуальных алиасов переживает рестарт демона + жёсткий лимит кадра `limit + 1` в `Zeroizing`** (`src/shell/visual_pipeline/aliases.rs`, `src/shell/visual_daemon.rs`):
   - `VisualAliasCounters::from_os_random()` читает 2 байта OS CSPRNG (`/dev/urandom`) при старте `VisualDaemonState` и формирует формат **`[V<4hex>_<n>]`** (выводится в `ready` JSON как `"alias_epoch"`, не имеет `Default`, поэтому пропуск эпохи невозможен на этапе компиляции).
   - Формат `[V<4hex>_<n>]` не пересекается с текстовыми `@P1`/`@O1`/`@M1`, не перезаписывает предыдущие вложения/сеансы и напрямую восстанавливается немодифицированным `broxy_proxy::restore_visual_aliases`.
   - `read_bounded_frame` читает `limit + 1` байт в `Zeroizing<Vec<u8>>` и отклоняет превышение (`request_frame_too_large`).
   - Регрессионные тесты: `p1_visual_alias_epoch_survives_daemon_restarts`, `p1_bounded_frame_reader_rejects_limit_plus_one_in_zeroizing_buf`, живой `proxy_visual_e2e`.

---

## 6. Проверка отсутствия регрессий (W3 / W3.1 / `serve-visual` E2E)

- **W3 + W3.1 регрессионный прогон** ([`.broxy/visual-lab-w4/bench_w3_regression.json`](../../.broxy/visual-lab-w4/bench_w3_regression.json), `VmHWM = 475.6 МиБ`): **14/14 сценариев PASS**, 0 утечек (`invoice_requisites` `100.0%`, `payment_qr_datamatrix` `100.0%`, `medical_323fz_stamp_sig` `99.5%`, `passport_face_synthetic` `100.0%`, `clean_public_offer` `99.6%` / `0` FP, `exif_xmp_raster_strip` `clean=true`, `hostile_pdf_cdr` `passed=true`, 3/3 fail-closed, 3/3 `autorotate` + `dinov2`).
- **Живой сквозной тест `proxy_visual_e2e`** (`broxy-proxy` + `visual-lab serve-visual --doc-ori-model ... --dinov2-model ...` + приватный `broxy-gate2d`): **PASS (`7.54 с`)**, проверено чтение случайной 4-hex `alias_epoch`, восстановление `[V<epoch>_1]` (вложение 1, `0°`), одновременное восстановление `[V<epoch>_1]` и `[V<epoch>_6]` (вложение 2, `90° CW` без перезаписи и при исключённом из алиасов Gate-2-blocked заголовке!), `[V<epoch>_11]` (вложение 3, `180°`), враждебный PDF CDR и 4× `415 Unsupported Media Type`.

---

## 7. Реестр SHA-256 и аудит лицензий сторонних компонентов (`MIT / Apache-2.0 / BSD / ISC` только)

- **Новые сторонние Rust-крейты:** **0** (`tools/visual-lab/Cargo.toml` и `Cargo.lock` не изменялись; `Zeroizing` и `iter_handles` уже экспортируются из существующего `broxy-vault`).
- **Новая ONNX-модель (проверено `sha256sum --strict -c .broxy/visual-lab-w4/SHA256SUMS`: 2/2 OK; и `.broxy/visual-lab-w3/SHA256SUMS`: 14/14 OK):**

| Компонент | Источник / Commit SHA | Лицензия | Размер | SHA-256 (проверяется в ORT до загрузки) |
|---|---|---|---:|---|
| Doc Orientation Classifier (`inference.onnx`) | `PaddlePaddle/PP-LCNet_x1_0_doc_ori_onnx` (`7330ab7039123e46af2dc03154b9969aa412c61d`) | **Apache-2.0** | 6 788 069 B | `af9a0a4f317ff0709ce752067807f819cb15d883f8ecad89f28df1c6ee2d9c92` |
| Doc Orientation Config (`inference.yml`) | `PaddlePaddle/PP-LCNet_x1_0_doc_ori_onnx` (`7330ab7039123e46af2dc03154b9969aa412c61d`) | **Apache-2.0** | 766 B | `9e195eb729a8173588cd0e8a852c8b373aa606e79e77b4ac7d8346f5426caf26` |

---

## 8. LOC Ratchet и Delete-List (Ironclad+)

### LOC Ratchet (`tools/visual-lab`)

| Метрика | Значение | Лимит / гейт |
|---|---:|---|
| `src/domain/**/*.rs` (25 файлов) | `4625` строк | чистый Sans-I/O (`0` IO / `Mutex` / `RefCell` / `unsafe`) |
| `src/shell/**/*.rs` (28 файлов) | `5890` строк | — |
| `src/lib.rs` + `src/main.rs` | `54` строки | — |
| Доля `domain` (`domain / (domain + shell)`) | `43.98%` | — |
| Максимум физических строк файла в `src/` | **`342`** (`src/domain/illumination.rs`) | **`<= 350` PASS** |
| `tests/**/*.rs` (11 файлов) | `2525` строк | 37 unit + 2 CLI + live E2E |
| `#[allow(...)]` в `src/` | **`0`** | **`0` PASS** |
| `unsafe` в `src/` | **`0`** (`unsafe_code = "forbid"`) | **`0` PASS** |

### Delete-List

- **`crates/` (корневой workspace):** пуст (зона не затрагивалась).
- **`tools/visual-lab/` (устранённые дубли и уязвимые паттерны):**
  - Удалён раздельный порог цветных пикселей в `illumination.rs` / `deskew.rs` / `residual_guard.rs` — заменён единым предикатом (`is_residual_colored_ink` + строгое подмножество `is_chromatic_stamp_dropout_pixel`).
  - Удалена генерация обратимых алиасов для `contains_secret` и `blocked_fail_closed` строк, а также сброс счётчика `AliasCounters::default()` и коллидирующие теги `@O1`/`@P1`/`@M1` в `serve-visual` — заменены на CSPRNG-эпоху `[V<4hex>_<n>]` без `Default`.
  - Удалено наивное сканирование всех `/Type /Page` словарей, игнорирование `Object::Reference` в глубине и проглатывание ошибок декодирования потоков в `pdf_cdr.rs` — заменены на `src/shell/pdf_cdr/inspect.rs`.
  - Удалено тихое обрезание `f32_ceil_clamped(..., 8192)` в `warp.rs` — заменено на `Err(Failure::CanvasOverflow)`.
  - Удалено молчаливое усечение `Read::take(MAX_REQUEST_WIRE_BYTES)` в `visual_daemon.rs` — заменено на `read_bounded_frame(..., limit + 1)` с `Zeroizing<Vec<u8>>`.
  - Удалено дублирование сборки PDF-страниц (`build_image_only_pdf` / `rasterize_pdf` / `build_hostile_cyrillic_pdf` делегируют потоковым/многостраничным примитивам).

---

## 9. Итог гейтов проверки

- `sha256sum --strict -c .broxy/visual-lab-w4/SHA256SUMS` — **PASS (2/2 OK)**
- `rustfmt --edition 2024 --check` — **PASS (0 diff)**
- `fplint --limit 0 src tests -- --offline --locked --all-targets` — **PASS (`fplint: чисто`, 0 нарушений, 0 `allow`)**
- `cargo clippy --offline --locked --all-targets -- -D warnings` — **PASS (`0` warnings в `visual-lab`)**
- `cargo test --offline --locked` — **PASS (37 unit + 2 CLI = 39/39)**
- `cargo test --release --offline --locked --test proxy_visual_e2e -- --ignored` — **PASS (`7.54 с`, live `broxy-proxy` + `serve-visual` + `broxy-gate2d`)**
- `visual-lab w4-mobile-bench` (post-audit, live private `broxy-gate2d`) — **PASS (`5/5` mobile `100%`, `0` leaks, `0` FP, `5/5` PDF)**
