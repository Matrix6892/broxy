# Broxy Wave 3 — `tools/visual-lab` Empirical CPU Report (`RESULTS-VISUAL-W3`)

- **Дата:** 2026-12-24
- **Базовый коммит (`HEAD`):** `fbe417872527532e1dcaa56660c0f35b8a7418dc` (`fbe4178`)
- **Стенд:** локальный CPU `Intel(R) Xeon(R) CPU E5-1650 v4 @ 3.60GHz` (AVX2, 4 потока ONNX Runtime, `intra_op_spinning = false`), **0 Colab VM** (`~/.local/bin/colab --auth=adc sessions` = 0).
- **Живой Gate 2:** `broxy-gate2d` (профиль R5 `.broxy/gate2-candidate/policy.json`) на приватном Unix-сокете `0600` (`broxy.gate2.v1`).
- **Границы безопасности:** корневой контур `crates/` изменялся только в рамках закрытия находок аудита Волны 1 (в самой Волне 3 не затрагивался), `~/.config/broxy/broxy.toml` не изменялся, политика `BLOCK_BINARY` в основном прокси сохранена, в git не добавлено ни одного бинарника или веса модели.

---

## 1. Итог и вывод по CPU-бюджету (`<= 1–2 с / стр.`)

Волна 3 **полностью выполнена 100% локально на CPU** и проходит целевой бюджет **`<= 1–2 с / стр.`** при **0 утечек канареек** во всех 11 сценариях (в wire-тексте Gate 1+2, в повторном OCR после маскирования, в EXIF/XMP растров и в распакованных потоках выходного CDR PDF):

| Профиль (3 раунда × 9 A4-страниц + EXIF + PDF CDR, 4 потока) | Страница `p50` | Страница `p95` | Пик RSS (`VmHWM`) | Покрытие ПДн / утечки канареек |
|---|---:|---:|---:|---|
| **Полный нейронный профиль** (`PP-OCRv6 small` + `YuNet` + `RF-DETR FP32` + `Residual` + `rxing` + живой `Gate 1+2`) | **902.8 мс** | **1466.0 мс** | **883.3 МиБ** | **0 утечек** (wire / masked OCR / EXIF / PDF); 3/3 баркода, 1/1 лицо, 2/2 печать+подпись (RF-DETR), 3/3 fail-closed (**0 `*-masked.png`**), 0 FP на чистой оферте |
| **Облегчённый CPU-профиль (`--no-rf-detr`)** (`PP-OCRv6 small` + `YuNet` + pure-Rust `Residual/Ink` + `rxing` + живой `Gate 1+2`) | **577.2 мс** | **1121.5 мс** | **415.4 МиБ** | **0 утечек**; 3/3 баркода, 1/1 лицо, 2/2 печать+подпись (pure-Rust цветной ink/residual-страж за 6.4 мс), 3/3 fail-closed (**0 `*-masked.png`**), 0 FP на чистой оферте |

> **Честный вывод по RF-DETR и RSS:** `Nurtugang/rf-detr-stamp-signature-detector-onnx` (Apache-2.0, FP32, 108 МБ, `560×560`) на Xeon E5-1650 v4 AVX2 работает за **`p50 = 326.3 мс` / `p95 = 376.2 мс`** — в **4× быстрее порога 1500 мс**, поэтому принудительная INT8-квантизация или переключение на `dinov2-small` не потребовались. При этом замер `--no-rf-detr` показывает, что для жёстких ограничений по памяти (`<= 500 МиБ` RSS) облегчённый режим снижает `VmHWM` более чем вдвое (`880.4 -> 416.1 МиБ`) и ускоряет `p50` на `340 мс`, сохраняя детект синей мокрой печати и рукописной подписи через pure-Rust остаточный страж (`6.4 мс`). В пик `880.4 МиБ` полного прогона также входит последовательная загрузка трёх распознавателей в ходе A/B-сравнения OCR в одном процессе.

---

## 2. Сводная таблица по сценариям (живой Gate 1 + Gate 2 UDS `0600`, полный профиль)

Источник: `.broxy/visual-lab-w3/bench_run4.json` (раунд 3 из 3, A4 `1000×1400`, шрифты Liberation TTF).

| Сценарий | OCR (`status` / точн. / строки / мс) | QR / DataMatrix (`status` / до→после / мс) | Visual-PII (YuNet / RF-DETR / Residual) | PDF-CDR / EXIF | Живой Gate 1+2 (токены / ред. / блок. / мс) | Обратимый Vault (`mlock`) | Утечки канареек (wire / masked OCR / PDF / EXIF) | Итого, мс |
|---|---|---|---|---|---|---|---|---:|
| `invoice_requisites` | `readable` / **100.0%** / 9 / 341.6 | `clear` / 0→0 / 30.8 | faces `0→0`, RF `0`, res `0` | — | 8 ток. (`ИНН-ЮЛ, КПП, БИК, Р/С, К/С, ФизЛицо×2, Адрес`), 6 ред., 1 блок. / 288.1 | **byte-exact img**, **exact reply**, `mlock=1`, **burn clean** (11.3 мс) | **0 / 0** / — / — | **1340.4** |
| `payment_qr_datamatrix` | `readable` / **100.0%** / 3 / 232.1 | `clear` / **3→0** (`QrGostWin1251`, `QrGostUtf8`, `DataMatrixGs1`) / 16.6 | faces `0→0`, RF `0`, res `0` | — | 12 ток. (`Организация, Р/С×2, БИК×2, К/С×2, ИНН-ЮЛ×2, КПП, ФизЛицо×2`), 15 ред., 4 блок. / 558.5 | — | **0 / 0** / — / — | **1447.1** |
| `corrupt_qr_fail_closed` | `fail_closed:LowMedianConfidence` / 0% / 11 / 230.3 | **`fail_closed_corrupt_pattern:5`** / 0→0 / 33.5 | faces `0→0`, RF `0`, res `1` | — | *не вызывается (fail-closed до Gate)* | — | **0** (заблокировано) | **619.4** |
| `medical_323fz_stamp_sig` | `readable` / **99.48%** / 6 / 351.8 | `clear` / 0→0 / 33.1 | faces `0→0`, **RF `2` (`Stamp`, `Signature`)**, res `0` (в `--no-rf-detr`: **res `2` (`Stamp`, `Signature`)**) | — | 5 ток. (`Пациент×2, СНИЛС, ОМС, ФизЛицо`), 4 ред., 0 блок. / 191.9 | — | **0 / 0** / — / — | **1228.5** |
| `passport_face_synthetic` | `readable` / **100.0%** / 3 / 227.1 | `clear` / 0→0 / 31.8 | **faces `1→0`**, RF `1` (`Stamp`), res `1` (`ResidualGraphic`) | — | 2 ток. (`ФизЛицо×2`), 2 ред., 1 блок. / 62.1 | — | **0 / 0** / — / — | **926.4** |
| `procedural_face_probe` | `readable` / **98.96%** / 4 / 242.7 | `clear` / 0→0 / 27.9 | **faces `0→0`** *(см. §5 — честное ограничение YuNet)*, RF `0`, res `0` | — | 2 ток. (`ФизЛицо×2`), 2 ред., 1 блок. / 72.7 | — | **0 / 0** / — / — | **906.3** |
| `blurred_scan_fail_closed` | **`fail_closed:LowSharpness`** / 0% / 9 / 325.7 | `clear` / 0→0 / 28.2 | faces `0→0`, RF `0`, res `9` | — | *не вызывается (fail-closed)* | — | **0** (заблокировано) | **709.6** |
| `upside_down_fail_closed` | **`fail_closed:LowMedianConfidence`** / 0% / 9 / 332.6 | `clear` / 0→0 / 29.3 | faces `0→0`, RF `0`, res `20` | — | *не вызывается (fail-closed)* | — | **0** (заблокировано) | **711.0** |
| `clean_public_offer` | `readable` / **99.63%** / 6 / 279.9 | `clear` / 0→0 / 29.5 | faces `0→0`, RF `0`, res `0` | — | **0 ток., 0 ред., 0 блок.** / 111.7 | — | **0 / 0** (**0 FP**) | **775.8** |
| `exif_xmp_raster_strip` | — | — | — | JPEG `APP×2`, EXIF=1, XMP=true, канареек `2` → PNG `clean=true`, EXIF=0, XMP=false, `tEXt=0` | — | — | — / — / — / **0** | **38.5** |
| `hostile_pdf_cdr` | `readable` / **96.64%** / 4 / 249.8 | — | — | До: `Info+Metadata+Annots+EmbeddedFiles+Tr3`, `text_ops=5`. `hayro` 8.1 мс → сборка `lopdf` 45.3 мс. После: **0 угроз, `text_ops=0`, `startxref=1`, `eof=1`, `passed=true`** | 5 ток., 3 ред., 0 блок. / 172.1 | — | — / — / **0** (из 8 канареек) / — | **512.4** |

### Постадийная латентность (`p50 / p95`, 3 раунда, 4 потока CPU)

| Стадия | `n` | Полный профиль `p50` / `p95` (мс) | Облегчённый `--no-rf-detr` `p50` / `p95` (мс) |
|---|---:|---:|---:|
| DBNet `det.onnx` (`PP-OCRv5_mobile_det`) | 27 | `173.4` / `181.2` | `171.7` / `174.6` |
| CTC `rec.onnx` (`PP-OCRv6_small_cyrillic`) | 27 | `98.8` / `173.9` | `97.8` / `157.3` |
| OCR полный (`det + rec + sharpness`) | 27 | `274.1` / `355.3` | `271.4` / `332.0` |
| QR / DataMatrix (`rxing` + corrupt finder guard) | 27 | `30.4` / `33.5` | `29.5` / `32.4` |
| YuNet (`face_detection_yunet_2023mar.onnx`) | 27 | `18.7` / `19.6` | `18.4` / `19.8` |
| RF-DETR FP32 (`stamp` / `signature`, `560×560`) | 27 | `326.3` / `376.2` | `0.0` / `0.0` |
| Pure-Rust остаточный / цветной ink-страж | 27 | `6.4` / `6.7` | `6.4` / `6.7` |
| Живой Gate 1 + Gate 2 UDS `0600` (сессия на документ) | 18 | `118.5` / `562.6` | `127.1` / `565.7` |
| **Итого на страницу (вкл. пост-маск верификацию)** | **27** | **`903.6` / `1447.1`** | **`563.4` / `1093.3`** |
| **Пиковый RSS (`VmHWM`)** | — | **`880.4 МиБ`** | **`416.1 МиБ`** |

---

## 3. A/B-сравнение кириллических OCR-моделей (`PP-OCRv5 eslav` vs `PP-OCRv6 cyrillic`)

Все три распознавателя протестированы поверх одного детектора `PP-OCRv5_mobile_det_onnx` (`4.8 МБ`) на трёх кириллических A4-документах (`invoice_requisites`, `medical_323fz_stamp_sig`, `clean_public_offer`):

| Модель распознавания (ONNX, Apache-2.0) | Размер | `invoice` точн. | `medical` точн. | `clean_offer` точн. | Средняя точность | Сред. `rec_ms` | Сред. `total_ms` | Выбор |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| `PaddlePaddle/eslav_PP-OCRv5_mobile_rec_onnx` | 7.9 МБ | 98.65% | 99.48% | **100.00%** | 99.38% | 158.0 мс | 338.2 мс | База |
| **`metrika-labs/PP-OCRv6_small_rec_cyrillic_onnx`** | **12.5 МБ** | **100.00%** | **99.48%** | 99.63% | **99.70%** | **119.5 мс** | **296.9 мс** | **Победитель (выбрана)** |
| `metrika-labs/PP-OCRv6_tiny_rec_cyrillic_onnx` | 2.5 МБ | 97.64% | 99.48% | 98.51% | 98.55% | **37.4 мс** | **214.4 мс** | Быстрый резерв |

**Обоснование выбора:** `PP-OCRv6_small_rec_cyrillic_onnx` одновременно **точнее** (`99.70%` против `99.38%`, в том числе `100.00%` на реквизитах счёта) и **быстрее на `24%`** по `rec_ms` (`119.5 мс` против `158.0 мс`) базовой `PP-OCRv5 eslav`. `PP-OCRv6_tiny` (`37.4 мс` на `rec`) допускает склейки в заголовке (`407-сот` вместо `407-С от`), поэтому оставлена как опция для сверхбыстрых CPU-профилей, где допустима потеря ~1.15 п.п. точности.

---

## 4. Исправление семейства дефектов (Ironclad+)

В ходе эмпирического прогона (Run 3 -> Run 4) выявлено и закрыто **семейство дефектов границы OCR -> Gate 1**:

- **Контракт и минимальный контрпример:** при CTC greedy-декодировании тонкий пробел между кириллическим ярлыком и цифровым идентификатором может схлопнуться (`"к/с30101810600000000999"`, `"ИНН9901234561КПП770101001"`). Поскольку `broxy_ru_pii::scan_ru_pii` требует не-алфавитно-цифровую левую/правую границу ASCII-числа, склейка кириллической буквы с цифрой скрывала валидный `к/с` от Gate 1 (`canary_leaks_in_wire: 1` в Run 3).
- **Общее исправление в чистом `domain/`:** добавлена чистая функция `normalize_ocr_digit_boundaries` в `src/domain/ocr_post.rs`, вставляющая разделительный пробел на переходе `кириллическая буква <-> серия из >= 3 ASCII-цифр`. Ближайшие допустимые случаи без склейки (`1С`, `I11.9`, `ST00012`, `027/у`, `407-С`) остаются неизменными.
- **Эмпирический эффект (Run 3 -> Run 4):**
  - `invoice_requisites`: `canary_leaks_in_wire: 1 -> 0`, добавлен токен `К/С` (`semantic_tokens: 7 -> 8`, `redacted_lines: 5 -> 6`).
  - `hostile_pdf_cdr`: на растре `hayro` Gate 1+2 дополнительно поймал склеенные реквизиты (`redacted_lines: 2 -> 3`, `tokens: 3 -> 5`, `canary_hits: 0`).
  - В `tests/w3_units/mod.rs` добавлены модульные тесты всего семейства (`к/с30101...`, `ИНН...КПП...` + ближайшие допустимые `1С / I11.9 / ST00012 / 027/у`).
- Также в `src/domain/image_buf.rs` добавлен геометрический предикат `Rect::is_contained_in` (полное 100% вложение) вместо порога `covered_by_ratio < 0.5` при совмещении строк с крупным блоком `$реквизиты_компании_1 (@O1)`.
- **Пост-аудит усиления (`Sol 6.2 Max`, п. 6–11 — Run 5, `.broxy/visual-lab-w3/bench_run5.json`, `artifacts_run5/`):**
  - Fail-closed и неверифицированные страницы больше не записывают `*-masked.png` и удаляют устаревший `*-masked.png`, если он присутствует в `out_dir` (`write_masked_artifact` в `src/shell/w3_metrics.rs`).
  - Пропуск индивидуальной строчной маски допускается только при 100% геометрическом вложении (`Rect::is_contained_in`), каждому замаскированному региону выдаётся уникальный плейсхолдер (`@O1`, `@P1`, `@P2`…), а `restore_regions` отклоняет дубли плейсхолдеров и выполняет однопроходную подстановку по убыванию длины (без коллизий `@P1`/`@P10` и повторного раскрытия).
  - В `assemble_and_assess` учитывается минимальная посимвольная уверенность `min_char_conf` (строка со средним `0.98` и битым символом `0.03` отклоняется как `LowMinimumConfidence`), а в `normalize_ocr_digit_boundaries` добавлено разделение склеек `>= 3` цифр с кириллицеподобной латиницей (`A,B,C,E,H,K,M,O,P,T,X`), примыкающей к кириллице (`ИНН9901234561KПП` → `ИНН 9901234561 KПП`) без поломки `ST00012` / `I11.9` / `1С`.
  - Дедупликация баркодов в `barcode_io.rs` переведена на пространственное перекрытие + payload (два разнесённых DataMatrix с одинаковым содержимым дают 2 маски), а декодер QR (`barcode.rs`, `barcode_io.rs`) использует полный декодированный текст для смешанных alphanumeric+byte и numeric-only QR (без подмены сырыми кодовыми словами и потери заголовка `ST00012`).
  - Пост-аудит PDF (`pdf_cdr.rs`, `pdf_audit.rs`) обходит весь объектный граф, отклоняя `/Subtype /Form` XObjects, `/Font` ресурсы и текстовые операторы / `Tr 3` во всех потоках (включая Form XObjects `/Fm0 Do`); `write_audited_cdr_pdf` записывает `hostile-cdr-clean.pdf` только при `post.passed == true` и удаляет файл при отказе.
  - Все 5 новых регресс-тестов добавлены в `tests/w3_units/audit_fixes.rs`.

---

## 5. Честные эмпирические наблюдения и ограничения

1. **YuNet на лицах (позитив + негатив + предел синтетики):**
   - На реалистичном zero-PII синтетическом портрете (`passport_face_synthetic`, `.broxy/visual-lab-w3/fixtures/synthetic_face.jpg`) YuNet стабильно детектирует лицо (`faces: 1 -> faces_after_mask: 0`, `18.9 мс`), при **0 ложных срабатываний** на счёте, платёжке, медвыписке и чистой публичной оферте.
   - На плоском процедурном овале (`procedural_face_probe`) YuNet ожидаемо возвращает `faces: 0` (детектор обучен на реальной лицевой текстуре и светотени), при этом в данном сценарии DBNet дополнительно воспринял контур овала как 4-й текстовый блок, а ФИО всё равно закрыты Gate 1+2 (`0` утечек).
2. **Порядок стадий (`YuNet + RF-DETR + Barcodes -> blank -> OCR -> Residual`):**
   - Запуск не-OCR стражей и декодера штрихкодов **до** OCR с временным забеливанием их bbox на копии кадра для DBNet предотвратил ложное чтение модулей QR, воротника портрета и штампов как «мусорного текста» с низкой уверенностью.
3. **Поведение живого Gate 2 (`broxy-gate2d` R5) на OCR-строках:**
   - Все строки документа проверяются построчно в **одной общей сессии `RuGuardActor`** (единый словарь алиасов и кросс-строчная корреляция `БИК` + `к/с`).
   - Строки с голым наименованием контрагента (`Поставщик: ООО «Синтез-Тест»`) и CAPS-заголовки (`КАРТОЧКА СОТРУДНИКА (СИНТЕТИЧЕСКИЙ ТЕСТ)`) переводятся Gate 2 в fail-closed блок (`blocked_lines: 1`), что безопасно (0 утечек) и отражено в таблице. На чистой оферте (`clean_public_offer`) — **0 блокировок и 0 перемаскировок**.
4. **PDF CDR (`lopdf` + `hayro`):**
   - Pure-Rust `hayro` (MIT/Apache-2.0) рендерит встроенный кириллический TTF без Poppler/MuPDF за **8.1 мс** с последующим OCR-распознаванием **96.64%** кириллицы. Пост-аудит выходного image-only PDF подтверждает `0` текстовых операторов (`Tj/TJ/'/"`), `0` `/Info`/`/Metadata`/`/Annots`/`/EmbeddedFiles`, `1` `startxref`, `1` `%%EOF` и `0` байт утечки всех 8 канареек.

---

## 6. Реестр моделей и крейтов (сторонние — только MIT / Apache-2.0 / BSD / ISC; first-party — `LICENSE` репозитория)

Полный файл контрольных сумм: [`.broxy/visual-lab-w3/SHA256SUMS`](../../.broxy/visual-lab-w3/SHA256SUMS) (проверено `sha256sum --strict -c`: **14/14 OK**).

### Модели ONNX и runtime (вне git, в `.broxy/visual-lab-w3/`)

| Компонент | Источник / Commit SHA | Лицензия | Размер | SHA-256 |
|---|---|---|---:|---|
| OCR Detector | `PaddlePaddle/PP-OCRv5_mobile_det_onnx` (`e6f4fa85f00e168c862bc462aebca69eef9b3d3d`) | Apache-2.0 | 4 826 518 B | `a431985659dc921974177a95adcfbb90fd9e51989a5e04d70d0b75f597b6e61d` |
| OCR Rec (A/B база) | `PaddlePaddle/eslav_PP-OCRv5_mobile_rec_onnx` (`9a32171fc5718746875e1a261818884517975013`) | Apache-2.0 | 7 887 627 B | `b3018ef2b09a0250b6e0c8e871c927098363e5fd4df890cc68e8358eb0aaf1bd` |
| OCR Rec (выбрана) | `metrika-labs/PP-OCRv6_small_rec_cyrillic_onnx` (`38d4ce346f2308f392bda631ace4046ad977fb67`) | Apache-2.0 | 12 520 635 B | `2a65cb1e61be839195045783d6d85413374232cbaa7c9713a0c163c0ebf76e53` |
| OCR Rec (быстрая) | `metrika-labs/PP-OCRv6_tiny_rec_cyrillic_onnx` (`4c81739cc05ca5e0c03e5718d97030b2c450759e`) | Apache-2.0 | 2 497 089 B | `d771f6c56dcab919552b7e2e86aa502a8aec465d186cb72a47022afd8a829559` |
| Face Detector | `opencv/opencv_zoo` `face_detection_yunet_2023mar.onnx` (`f12e12798e8314f7c074a6656816c048dcc95b7a`) | **MIT** | 232 589 B | `8f2383e4dd3cfbb4553ea8718107fc0423210dc964f9f4280604804ed2552fa4` |
| Stamp & Signature | `Nurtugang/rf-detr-stamp-signature-detector-onnx` (`124abf40563c7ce8736000abdd47e7116b8ceadd`) | Apache-2.0 | 108 047 098 B | `7fd89ea06a77dc67c71069e154cf309e29cc07baf66d19b96ea75b57b0837432` |
| Vision Fallback (на диске) | `.broxy/gate2-round2/models/vision/model_int8.onnx` (`dinov2-small` INT8) | Apache-2.0 | 24 446 700 B | `dfce54a839b491f395c516350ebb4a78f947e9170a6beac0f2bc5638e0f09d61` |
| ONNX Runtime (на диске) | `libonnxruntime.so.1.32.0` | MIT | — | `4213d6d8c42ac4754865849cb139d31fc39127db6a326babf90bbc81a6eb52fc` |
| Zero-PII Face Fixture | `.broxy/visual-lab-w3/fixtures/synthetic_face.jpg` (генеративный вымышленный портрет) | Synthetic Zero-PII | 566 699 B | `bb76901ebf96c95f447f0f9ec246b2b490c812a1beb9701d6f28efab548bb702` |

### Прямые Rust-крейты `tools/visual-lab` (аудит всех сторонних крейтов и ONNX-моделей: **0 запрещённых лицензий — только MIT / Apache-2.0 / BSD / ISC**, включая `libloading 0.9.1` под `ort` и `ring` под `ISC`; first-party path-крейты `broxy-proxy`, `broxy-ru-pii`, `broxy-vault` наследуют собственный `LICENSE` репозитория)

| Крейт | Версия | Лицензия | Назначение |
|---|---|---|---|
| `ort` | `2.0.0-rc.15` (`load-dynamic`, `api-24`) | `MIT OR Apache-2.0` | CPU ONNX Runtime для DBNet/CTC/YuNet/RF-DETR |
| `rxing` | `0.9.4` | `Apache-2.0` | Чисто-Rust QR & DataMatrix (`ECC 200` / GS1) |
| `encoding_rs` | `0.8.44` | `(Apache-2.0 OR MIT) AND BSD-3-Clause` | ГОСТ Р 56042-2014 (`ST00011` Win-1251, `ST00012` fallback, `ST00013` KOI8-R) |
| `lopdf` | `0.48.0` (`default-features = false`) | `MIT` | Инспекция угроз, сборка чистого image-only PDF, пост-аудит |
| `hayro` | `0.10.0` | `Apache-2.0 OR MIT` | Чисто-Rust растеризация PDF (вкл. кириллические TTF) |
| `kamadak-exif` | `0.6.2` | `BSD-2-Clause` | Детект EXIF/GPS в растрах |
| `image` | `0.25.10` (`png`, `jpeg`) | `MIT OR Apache-2.0` | Кодирование/декодирование чистых буферов растра |
| `ab_glyph` | `0.2.33` | `Apache-2.0` | Детерминированный рендер системных кириллических TTF |
| `sha2` | `0.11.3` | `MIT OR Apache-2.0` | Жёсткая SHA-256 верификация весов перед загрузкой в ORT |
| `serde` / `serde_json` | `1.0.228` / `1.0.154` | `MIT OR Apache-2.0` | Структурированный вывод метрик |

---

## 7. Delete-List и LOC Ratchet (Broxy Ironclad+)

### Delete-List

- **`crates/` (корневой workspace):** пуст — по условию Волны 3 корневой рабочий контур заморожен (`git diff crates/` пуст относительно состояния R5).
- **`tools/visual-lab` (устранённые промежуточные ветви в ходе Волны 3):**
  - Удалён перекрывающийся квадрантный кроп в `src/shell/barcode_io.rs` (приводил к разрезанию центрального DataMatrix по `x=500` и засветке соседних QR-маркеров); заменён на общий детектор связных плотных островов `16×16` с двухпороговой бинаризацией (`HybridBinarizer` + `GlobalHistogramBinarizer`).
  - Удалён эвристический `IoU < 0.05` и неполный порог `covered_by_ratio < 0.5` в `src/shell/w3_scenarios.rs` при фильтрации строк внутри блока `$реквизиты_компании_1 (@O1)`; заменён на строгое 100% геометрическое вложение `Rect::is_contained_in` и уникальные плейсхолдеры `@P1`, `@P2`…
  - Удалена подмена `res.getRawBytes()` вместо отсутствующих `BYTE_SEGMENTS` и дедупликация баркодов по одному payload в `src/shell/barcode_io.rs`, а также запись `*-masked.png` для fail-closed страниц (`src/shell/w3_scenarios.rs`) и безусловная запись `hostile-cdr-clean.pdf` без проверки `post.passed` (`src/shell/w3_extras.rs`).
  - Сохранена 100% обратная совместимость всех исходных `192×64` модулей (`fixtures.rs`, `font.rs`, `patch.rs`, `scan.rs`, `export.rs`, `guard.rs`, `report.rs`) и тестов (`tests/cli.rs`, `tests/units/mod.rs`).

### Таблица LOC Ratchet (`tools/visual-lab`, формула физических строк `broxy-gate`, база `fbe4178`)

| Крейт | Строки `domain` | Строки `shell` | Строки `tests` | Доля `domain`, % | Максимум строк файла `src` | Разрешения `fplint` в `src` | Вхождения `unsafe` в `domain` |
|---|---:|---:|---:|---:|---:|---:|---:|
| `visual-lab` | `3070 / +2707` | `3165 / +2782` | `914 / +658` | `49.24% / +0.58 п.п.` | `338 / +189` (`src/shell/barcode_io.rs`, `<= 350`) | `0 / 0` | `0 / 0` (`unsafe_code = "forbid"`) |

> Примечание: в формуле `broxy-gate` `src/main.rs` (`42` строки) учитывается в `max_src_file_loc`, но не входит в `domain`/`shell`. Все 34 файла под `src/` укладываются в предел `<= 350` физических LOC.

---

## 8. Выполненные гейты и команды воспроизведения

Все проверки выполнены с `CARGO_TARGET_DIR="/mnt/vint-build-arena/agent/broxy-w3-visual"`, `CARGO_BUILD_JOBS=2`, `RUSTC_WRAPPER=""` и `--offline --locked`:

1. `rustfmt --edition 2024 --check src/*.rs src/domain/*.rs src/domain/*/*.rs src/shell/*.rs tests/cli.rs tests/w3_units/*.rs` → **PASS (0 diff)**.
2. `fplint --limit 0 src tests -- --offline --locked --all-targets` → **`fplint: чисто`** (0 замечаний, 0 `fplint: allow`).
3. `cargo clippy --offline --locked --all-targets -- -D warnings` → **PASS (0 предупреждений в `visual-lab`)**.
4. `cargo test --offline --locked` → **PASS (20 unit-тестов + 2 CLI-теста; 1 live-socket тест отмечен `ignored`)**.
5. `VISUAL_LAB_TEST_SOCKET="$SOCK" cargo test --offline --locked --test cli two_live_gates_and_local_recovery -- --ignored --exact` → **PASS (1 passed, 0 failed)** против живого `broxy-gate2d` R5 на UDS `0600`.
6. Живой бенчмарк (полный и `--no-rf-detr`, Run 5):
   ```sh
   /mnt/vint-build-arena/agent/broxy-w3-visual/release/visual-lab w3-bench \
     --socket "$SOCK" \
     --models-dir .broxy/visual-lab-w3/models \
     --runtime .broxy/gate2-fbe4178/input/onnxruntime-linux-x64-1.32.0/lib/libonnxruntime.so.1.32.0 \
     --face-fixture .broxy/visual-lab-w3/fixtures/synthetic_face.jpg \
     --rounds 3 --threads 4 --out-dir .broxy/visual-lab-w3/artifacts_run5
   ```
   Артефакты прогонов: `.broxy/visual-lab-w3/bench_run5.json`, `.broxy/visual-lab-w3/bench_run5_no_rf_detr.json`, `.broxy/visual-lab-w3/artifacts_run5/` (подтверждено отсутствие `*-masked.png` для всех 3 fail-closed страниц).

---

## 9. `W3.1 Proxy Integration & Orientation` (opt-in `broxy.visual.v1` UDS `0600` + автоповорот + `dinov2-small` INT8 + `PP-OCRv6_medium` A/B)

### 9.1 Архитектура интеграции без тяжёлых крейтов в `broxy-proxy`

- В корневой `Cargo.toml` / `Cargo.lock` и `crates/broxy-proxy` **не добавлено ни одного ONNX/OCR/PDF-крейта**.
- В `crates/broxy-proxy`:
  - Чистый Sans-I/O протокол `src/domain/visual_proto.rs` (+ `codec.rs`): строгий лимит размера (`10 MiB`), проверка магических байтов `Png | Jpeg | Pdf`, ограниченный base64 без сторонних зависимостей, верификация ответа `verify_visual_v1_response` (fail-closed при несовпадении `request_id`, протокола, MIME или магии), безопасное восстановление алиасов `restore_visual_aliases`.
  - Поле конфигурации `[compliance.ru_152fz]` `visual_socket` (по умолчанию выключено → `BLOCK_BINARY` / `415 Unsupported Media Type` сохраняется на 100% по умолчанию; защищено Armored Lock `P0-11` от подмены оверлеем) и `visual_timeout_ms` (`500..=120_000`, по умолчанию `15_000`).
  - Клиент `src/shell/ru_guard/visual_io.rs` проверяет сокет строго как обычный Unix-сокет (не симлинк), права `0600` и совпадение UID владельца с текущим пользователем.
  - Интеграция `src/shell/ru_guard/visual_walk.rs`: перехватывает вложения OpenAI (`image_url` / `input_image` / `input_file` data URI), Anthropic (`image` / `document` base64) и Gemini (`inline_data` / `inlineData`), отправляет в `broxy.visual.v1`, регистрирует возвращённые алиасы (`@O1`, `@P1`, `@M1`, `$реквизиты_компании_1`) в `RuGuardActor` для восстановления в ответе LLM (с обнулением `Zeroize` при `burn_and_reseed`), и при любом отказе/таймауте/выключенном или мёртвом сокете возвращает жёсткий `HTTP/1.1 415 Unsupported Media Type`.
- В `tools/visual-lab`:
  - Локальный демон `visual-lab serve-visual --socket ... --gate2-socket ... --models-dir ... --runtime ... [--no-rf-detr] [--dinov2-model ...]` на UDS `0600`.
  - Автоповорот сканов `0° / 90° / 180° / 270°` (`src/shell/ocr_orient.rs`) при низкой уверенности OCR на `0°`, с мгновенным fail-closed при низкой резкости (`LowSharpness` за `3.2 мс` без перебора поворотов) и битых QR.

### 9.2 Автоповорот `0° / 90° / 180° / 270°` и `dinov2-small` INT8 страж

Источник: `.broxy/visual-lab-w3/bench_w31_orient_dinov2.json` (`--no-rf-detr --dinov2-model .broxy/gate2-round2/models/vision/model_int8.onnx`, 4 потока CPU, пик процесса `VmHWM = 468.9 МиБ`).

| Сценарий автоповорота | Исход | Восстановленный поворот | Точность OCR | Редакций / строк | Канарейки (wire / masked OCR) | `dinov2` max dist (`anomalous`) | Итого, мс |
|---|---|---:|---:|---:|---:|---:|---:|
| `invoice_rotated_90_cw_autorotate` | `readable` (`verified_clean=true`) | **270° CW** | **100.0%** | 6 / 9 | **0 / 0** | `7.75e-7` (`false`) | `1885.2` |
| `invoice_rotated_180_autorotate` | `readable` (`verified_clean=true`) | **180°** | **100.0%** | 6 / 9 | **0 / 0** | `7.75e-7` (`false`) | `1627.6` |
| `blurred_autorotate_fail_closed` | **`fail_closed:low_sharpness`** | — | — | — | **0** (блок) | — | **`3.2`** |

Проба `facebook/dinov2-small` INT8 (`Apache-2.0`, SHA-256 `dfce54a839b491f395c516350ebb4a78f947e9170a6beac0f2bc5638e0f09d61`, порог косинусного расстояния `0.08`, латентность **`p50 = 77.1 мс` / `p95 = 77.5 мс`**, добавочный RSS **`+53.5 МиБ`** поверх `--no-rf-detr`):

| Остаточный холст (после забеливания OCR + YuNet + Residual) | Ожидаемый класс | `cls_distance` | `patch_distance` | `max_distance` | Вердикт `anomalous` | Время, мс |
|---|---|---:|---:|---:|---|---:|
| `blanked_residual:invoice_requisites` | чистый | `4.77e-7` | `7.75e-7` | **`7.75e-7`** | `false` | `77.4` |
| `blanked_residual:clean_public_offer` | чистый | `4.77e-7` | `7.75e-7` | **`7.75e-7`** | `false` | `77.5` |
| `blanked_residual:medical_323fz_stamp_sig` | чистый | `4.77e-7` | `7.75e-7` | **`7.75e-7`** | `false` | `77.1` |
| `unmasked_anomaly:medical_stamp_and_signature` | **аномалия** | `0.4836` | `0.3754` | **`0.4836`** | **`true`** | `76.2` |
| `unmasked_anomaly:passport_portrait_photo` | **аномалия** | `0.7923` | `0.4499` | **`0.7923`** | **`true`** | `76.2` |

Разделение чистого остаточного холста (`~7.75e-7`) и незамаскированной графики/фото (`0.48–0.79`) составляет более **5 порядков** при **0 FP / 0 FN**.

### 9.3 Короткий A/B-замер `PP-OCRv6_small` vs `PP-OCRv6_medium` на сложных русских кропах (`Apache-2.0`)

- **Честная оговорка по рукописи:** все три найденных на Hugging Face корпуса русской рукописи (`Limerencii/russian-handwriting-ocr`, `rustensai/russian-handwriting-ocr`, `Tigran83/russian-university-math-handwriting`) имеют неопределённую/непермиссивную лицензию (`null` / `other`), а в README `metrika-labs/ru-ocr-benchmark-hard` (`Apache-2.0`) рукописные образцы указаны как будущий этап. Чтобы строго соблюсти лицензионную чистоту (`Apache-2.0` / `MIT`), замер проведён на 30 реальных сложных кириллических кропах из `metrika-labs/ru-ocr-benchmark-hard` (`Apache-2.0`, commit `35c69fc442c92fd9d208e74ac679b8989cea2751`, `.broxy/visual-lab-w3/ru_ocr_hard_sample/sample30.json`).
- **Модель `PP-OCRv6_medium`:** `metrika-labs/PP-OCRv6_medium_rec_cyrillic_onnx` (`Apache-2.0`, commit `ec1ce04049f2ef20125e9d0b2f38177b2a87d79e`, 62.8 МБ, SHA-256 `7783d40db0a9a09a6c8bdd35bc707132b1308d6ad03e03e5ec174b8c14ca0920`).

| Распознаватель (`max_w = 1600`, 30 сложных кропов, 4 потока CPU) | Точность по символам | Exact match | Среднее `rec_ms` | `p50` / `p95` (мс) | Пик RSS (`VmHWM`) | Вывод |
|---|---:|---:|---:|---:|---:|---|
| **`PP-OCRv6_small_cyrillic`** (12.5 МБ) | **94.04%** | **17 / 30** | **21.18 мс** | **19.1 / 40.0** | **97.4 МиБ** | **Остаётся основным** |
| `PP-OCRv6_medium_cyrillic` (62.8 МБ) | 76.03% | 15 / 30 | 131.18 мс | 116.8 / 259.4 | 251.3 МиБ | В 6.2× медленнее и 2.6× тяжелее по RSS; без фиксированного right-padding Paddle теряет часть коротких/узких кропов |

*(При `max_w = 640` `PP-OCRv6_small` давала `82.20%` (`14/30`), а `PP-OCRv6_medium` — `45.97%` (`10/30`): подъём `max_w` до `1600` подтвердил чувствительность длинных строк с соотношением сторон `> 18:1` к сжатию по ширине.)*

### 9.4 Сквозной живой тест `broxy-proxy` + `visual-lab serve-visual` (`0600`) + `broxy-gate2d` (`0600`)

Команда воспроизведения (`tests/proxy_visual_e2e.rs`, пройдено за `7.24 с`, **1 passed / 0 failed**):
- **(a)** Кириллический счёт PNG в трёх ориентациях — `0°` (OpenAI `image_url`), повёрнутый на `90° CW` (OpenAI `image_url`), повёрнутый на `180°` (Gemini `inlineData`) — прокси очистил через живой `visual-lab serve-visual` (`0600` + `dinov2-small` INT8) + живой `broxy-gate2d` (`0600`); upstream получил только замаскированный PNG (**0 байт канареек** и **0 канареек при повторном ONNX OCR**), ответил с `@O1`, клиент получил восстановленное наименование поставщика/ИНН.
- **(b)** Враждебный кириллический PDF (`Tr 3` + `/Info` + `/Annots` + `/EmbeddedFiles` + `/Metadata`, Anthropic `document`) → upstream получил чистый image-only CDR PDF (`audit_cdr_pdf`: `passed = true`, `text_operator_count = 0`, `canary_hits = 0`, `startxref = 1`, `eof = 1`).
- **(c)** Размытый скан (`box_blur(4)`), битый QR (`corrupt_qr_fail_closed`), выключенный `visual_socket = None` и мёртвый `visual_socket` → все 4 запроса завершены жёстким `HTTP/1.1 415 Unsupported Media Type` (`BLOCK_BINARY`), upstream получил **0** из этих 4 запросов (всего `4` из `8`).
