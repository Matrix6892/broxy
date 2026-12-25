# Broxy Wave 4 — `tools/bitwarden-lab` Empirical CPU Report (`RESULTS-BITWARDEN-W4`)

- **Дата:** 2026-12-24
- **Базовый коммит (`HEAD`):** `fbe417872527532e1dcaa56660c0f35b8a7418dc` (`fbe4178`)
- **Стенд:** 100% локальный CPU `Intel(R) Xeon(R) CPU E5-1650 v4 @ 3.60GHz` (12 vCPU, `RLIMIT_MEMLOCK = 8192 KiB`), **100% офлайн на синтетических слепках**, **0 Colab VM** (`colab --auth=adc sessions` = 0).
- **Границы безопасности и гигиена:**
  - Ни одного обращения к реальному хранилищу Bitwarden пользователя, профилям браузера, `~/.config/Bitwarden` или реальному API `pwnedpasswords.com` (в зависимостях нет HTTP-клиента).
  - Корневой контур `crates/` не изменялся: `git diff crates/ | sha256sum` = `d305850da099af29ab2c4d204f0b92aabc08ada14881d0f12c3bf210d0a0576d` (идентично базе R5).
  - Боевой `~/.config/broxy/broxy.toml` не изменялся: `sha256sum` = `6767f7476e752335496288326e452df951281ff3b556b2797b55d609ec5837f8`.
  - Весь код изолирован в самостоятельном Rust 2024 workspace [`tools/bitwarden-lab/`](Cargo.toml), переиспользующем `broxy-vault`, `broxy-ru-pii` и `broxy-gate2d` по относительным путям.

---

## 1. Часть A · Zero-Secret-Exposure импорт Bitwarden `passwordProtected` JSON v2

Реализованы генератор и строгий импортёр внутри границы `broxy_vault::Vault` (`MlockPolicy::Strict`) в [`src/domain/crypto.rs`](src/domain/crypto.rs), [`src/domain/bitwarden.rs`](src/domain/bitwarden.rs) и [`src/shell/importer.rs`](src/shell/importer.rs):

- Подлинный формат EncString типа `2` (`2.<b64_iv>|<b64_ciphertext>|<b64_mac>`), AES-256-CBC PKCS#7 + Encrypt-then-MAC `HMAC-SHA256(mac_key, iv || ciphertext)` в constant-time (`subtle::ConstantTimeEq`).
- `stretch_key`: RFC 5869 **HKDF-Expand строго БЕЗ Extract** (`ring::hkdf::Prk::new_less_safe`) с `info = b"enc"` и `b"mac"` по 32 байта (сверено побайтно с `HMAC-SHA256(master_key, info || 0x01)`).
- Оба KDF: `kdfType = 0` (PBKDF2-HMAC-SHA256, `600 000` итераций) и `kdfType = 1` (Argon2id `V0x13`, `SHA-256(salt)`, `64 МиБ`, `t=3`, `p=4`).
- Расшифровка в `Zeroizing<Vec<u8>>` → немедленное закрепление в странично-изолированном `MlockedBuffer` (`MlockPolicy::Strict`), разбор JSON в `InnerVaultPayload` (`ZeroizeOnDrop`; зануляются все контролируемые `Zeroizing`/`ZeroizeOnDrop` буферы, а долгоживущие секреты хранятся в `MlockedBuffer` под обязательным `StrictVault` с `MlockPolicy::Strict`, тогда как внутренние временные scratch-буферы `serde_json` находятся вне кастомного zeroize), запись сырых паролей и TOTP-сидов в `Vault::put(RefKind::Secret, ...)`, оценка стойкости `zxcvbn` **строго внутри границы Vault** (экспортируется только грубый `StrengthBucket`), присвоение непрозрачного локального `LocalItemId` (`item-0001`… без копирования внешнего `item.id`), поддержка `login.uris[].uri = null`, зануление контролируемых буферов до возврата allowlist-структуры `VaultItemMeta` (`#[serde(deny_unknown_fields)]`).

| Проверка Части A | Вход / условие | Ожидаемый контракт | Эмпирический результат |
|---|---|---|---|
| HKDF-Expand без Extract | `master_key = [0x42; 32]`, `b"enc"` / `b"mac"` | Побайтное совпадение с `HMAC-SHA256(PRK, info \|\| 0x01)` | **PASS** (`hkdf_expand_strictly_without_extract_matches_rfc5869_hmac`) |
| Импорт PBKDF2 (`kdfType=0`) | 50 синтетических записей, `600 000` итераций, `MlockPolicy::Strict` | 50 `VaultItemMeta`, `mlocked_vault_entries = 96`, кластеры `reuse_group` | **PASS** (медиана **`261.49 мс`**) |
| Импорт Argon2id (`kdfType=1`) | 50 синтетических записей, `64 МиБ / t=3 / p=4`, `MlockPolicy::Strict` | 50 `VaultItemMeta`, `mlocked_vault_entries = 96` | **PASS** (медиана **`143.05 мс`**) |
| Неверный пароль до касания `data` | Неверный пароль + намеренно испорченное поле `data` | Constant-time отказ на `encKeyValidation_DO_NOT_EDIT` (`InvalidPasswordOrMac`) без разбора `data` | **PASS** (`wrong_password_fails_on_enc_key_validation_before_touching_data`) |
| `passwordProtected: false` | Account-restricted JSON | Жёсткий отказ `ExportError::AccountRestricted` | **PASS** |
| Plaintext JSON (`encrypted: false`) | Без явного opt-in (`PlaintextPolicy::Reject`) | Отказ `ExportError::PlaintextRejected` (с opt-in допускается) | **PASS** |
| Anti-DoS границы KDF | `kdfMemory = 4096 MiB` (`> 2048`), `kdfIterations = 50M` / `99`, `parallelism = 0` | Отказ `KdfParamOutOfBounds` до выделения памяти / запуска KDF | **PASS** |
| Подмена бита / EncString тип `0.` | Флип бита шифртекста или неаутентифицированный `0.` | `CryptoError::MacMismatch` / `MalformedEncString` | **PASS** |
| Проверяемый `Deserialize` | Лишнее поле `"password"` в `VaultItemMeta`, `env` вместо `sec`, `sec` вместо `pii`, невалидный `Sha1Prefix` | Жёсткий отказ десериализации (`deny_unknown_fields` + `TryFrom`) | **PASS** (`verified_deserialize_rejects_unknown_fields_and_wrong_handle_kinds`) |
| **Zero-Leak аудит (все 50 записей)** | Проверка всех 50 паролей, 50 логинов, TOTP-сидов, заметок, `?token=CANARY_Q...`, 40-hex SHA-1 и 35-hex суффиксов | **0 байт** в `VaultItemMeta` JSON, `Debug`, плане органайзера и отчёте CLI | **PASS: `0 / 0 / 0` утечек** |

---

## 2. Часть B · Офлайн-верифицируемая матрица HIBP k-Anonymity

Реализована в [`src/domain/hibp.rs`](src/domain/hibp.rs) и [`src/shell/hibp_mock.rs`](src/shell/hibp_mock.rs) (100% офлайн `MockHibpClient`, **0 сетевых вызовов**):

| Проверка Части B | Сценарий | Результат |
|---|---|---|
| Валидация `Sha1Prefix` и эталон SHA-1 | `SHA-1("password") == 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8` → `5BAA6`; отказ на `"5baa6"`, `"5BAA"`, `"5BAA61"`, `"5BAAG"`, `""` | **PASS** |
| Обязательный заголовок `Add-Padding: true` | `HibpRangeRequest::new(prefix)` формирует `https://api.pwnedpasswords.com/range/{prefix}` и `("Add-Padding", "true")` без cookies/PII | **PASS** |
| Отбрасывание `:0` padding | Точное совпадение 35-hex суффикса со счётчиком `:0` → **`Clean`** (никогда не `Breached`) | **PASS** |
| Бакеты `CountBucket` | `:1`, `:100` → `Breached { count_bucket: Low }`; `:101`, `:42500` → `Breached { count_bucket: High }` | **PASS** |
| Fail-closed `Unavailable` (13 негативных входов) | Пустой ответ, только `\r\n`, не-UTF-8, без `:`, суффикс 34/36 симв., lowercase hex, не-hex `G`, нечисловой/отрицательный счётчик, лишний `:`, пустая строка в середине, ответ `> 512 KiB`, ошибка клиента `Timeout` | **PASS: 13/13 → `HibpStatus::Unavailable` (ни разу не `Clean`!)** |
| Дедупликация по 5-hex префиксу | 4 записи: 2 одинаковых пароля + 1 **различный** пароль с тем же 5-hex префиксом SHA-1 (20-битная коллизия) + 1 отдельный пароль → **ровно 2 запроса** `fetch_range`; на 50-записном корпусе → **38 уникальных префиксов** вместо 50 | **PASS** (`deduplicates_queries_for_duplicate_passwords_and_prefix_collisions`) |

---

## 3. Часть C · Детерминированный органайзер и связка с `broxy-gate2d::domain::vault`

Проекция allowlist `VaultItemMeta` в 5-польный JSON для `broxy_gate2d::domain::vault::plan()` реализована в [`src/domain/organizer.rs`](src/domain/organizer.rs) и проверена в [`tests/organizer_gate2d.rs`](tests/organizer_gate2d.rs):

### Результаты на 50-записном синтетическом корпусе

| Метрика органайзера / безопасности | Значение |
|---|---:|
| Всего обработано записей (`VaultItemMeta`) | **50** |
| `Action::Keep` | **1** |
| `Action::CheckSite` (Redirect / Dead / Unknown) | **12** |
| `Action::HumanReview` (Банки / Госуслуги / 2FA / дубли / поддомены `related > 0`) | **25** |
| `Action::PreparePending` (Standard + Live + Breached / Weak / Old) | **12** |
| Папки (`Банки` / `Госуслуги` / `Двухфакторная защита` / `Сервисы`) | **`2 / 1 / 5 / 42`** |
| Записи с повтором пароля (`duplicates > 0`) | **16** |
| Уникальных `eTLD+1` `service_groups` / записей с `related > 0` | **`19` / `33`** |
| HIBP офлайн-разметка (50 записей → 38 уникальных префиксов): `Breached` / `Clean` | **`8` / `42`** |
| Поддомены `mail/id/billing.synth-corp.test`: `etld_plus_one` и `related` | `"synth-corp.test"`, **`related = 2`** (`Action::HumanReview`) |
| `Pending::bind` + `authorize` на другом поддомене (`mail` → `id`/`billing`/`synth-corp.test`/`http`/`:443`) | **Жёсткий отказ (exact-origin сохранён!)** |
| `TypedScopedCap<LocalBrowserAutofill>::mint` на всех 50 `RefKind::Secret` (`Tainted`) | **Жёсткий отказ (50/50)** |
| `url` + `psl` на многоуровневом суффиксе (`bank.service.co.uk`) и URL с userinfo/`?token=` | `etld_plus_one = "service.co.uk"`, query/userinfo отрезаны |

### Замеры производительности и памяти (release, 5 прогонов CPU, 50 записей)

| Стадия (50-записный синтетический корпус) | Прогон 1 | Прогон 2 | Прогон 3 | Прогон 4 | Прогон 5 | **Медиана** |
|---|---:|---:|---:|---:|---:|---:|
| Импорт Bitwarden v2 PBKDF2 (`600 000` iters) + `Strict mlock` + `zxcvbn` | 261.49 мс | 266.18 мс | 259.40 мс | 259.32 мс | 262.15 мс | **261.49 мс** |
| Импорт Bitwarden v2 Argon2id (`64 МиБ`, `t=3`, `p=4`) + `Strict mlock` + `zxcvbn` | 142.06 мс | 143.36 мс | 143.30 мс | 143.05 мс | 141.65 мс | **143.05 мс** |
| Офлайн HIBP k-Anonymity анализ (SHA-1 + 38 префиксов + CT-сверка) | 0.094 мс | 0.066 мс | 0.060 мс | 0.061 мс | 0.068 мс | **0.066 мс** |
| Органайзер `VaultItemMeta` → `broxy_gate2d::domain::vault::plan()` | 0.089 мс | 0.071 мс | 0.086 мс | 0.070 мс | 0.070 мс | **0.071 мс** |
| **Пиковый RSS (`VmHWM`, вкл. 64 МиБ буфер Argon2id)** | 76.22 МиБ | 76.04 МиБ | 76.37 МиБ | 76.24 МиБ | 76.27 МиБ | **76.24 МиБ (`78 068 КиБ`)** |

> **Перепрогон после пост-аудита (`Sol 6.2 Max`, п. 12–17, с 820-строчными padded HIBP-ответами):** PBKDF2 `270.69 мс`, Argon2id `149.23 мс`, HIBP (38×820 строк) `13.34 мс`, органайзер `0.088 мс`, `VmHWM = 76.12 МиБ` (`77 948 КиБ`), `0/0/0` утечек, `14/14` WAL-сценариев, `6/6` новых регресс-тестов (`tests/audit_fixes_w4.rs`): атомарное `hard_link` создание `Prepared` + 64-бит CSPRNG `.tmp`; `LoginProbe::{Accepted, AuthRejected, TransportError}` (не стирает `new` при `TransportError`); `commit()` на разошедшейся ревизии → `Err(Stop::RecoveryRequired)`; непрозрачный `LocalItemId` (0 утечек канарейки из `item.id`); запрет trailing-dot origin (`https://mail.example.test.`); `login.uris[].uri = null` + `StrictVault` (`MlockPolicy::Strict`); минимум `800` строк для padded HIBP (обрыв на границе строки → `Unavailable`).

---

## 4. Часть D · Crash-Safe 6-State WAL `LocalRotation` и матрица 14 сценариев инъекции сбоев

Реализация:
- Чистый Sans-I/O домен 6 состояний (`Prepared`, `SubmitIntent`, `Verified`, `Committed`, `AbortedBeforeSubmit`, `NeedsReconciliation`) и AEAD AES-256-GCM с привязкой AAD `broxy-wal-v1|op_id|item_id|base_rev|role`: [`src/domain/wal.rs`](src/domain/wal.rs).
- Файловое хранилище `FsJournalStore` (`0700` каталог, `0600` файл, атомарная запись `tmp -> fsync(file) -> rename -> fsync(dir)`, отказ на ослабленных правах `0644`): [`src/shell/wal_store.rs`](src/shell/wal_store.rs).
- Реализация `broxy_gate2d::shell::rotation::LocalRotation` с линейным не-`Clone` токеном `RotationTicket` (подтверждено 2 `compile_fail` doctest) и двухбарьерным коммитом (`Barrier A: CAS + read-back -> fsync(Committed, read_back=true)` → `Barrier B: fsync(cleanup)`): [`src/shell/rotation.rs`](src/shell/rotation.rs), [`src/shell/wal_recover.rs`](src/shell/wal_recover.rs).

### Полная таблица 14 сценариев инъекции сбоев (реальная ФС `0700`/`0600`, `14/14 PASS`)

| # | Сценарий | Финальное состояние WAL | Вызовов `submit` | (а) 0 потерь пароля | (б) 0 повторных `submit` | (в) `enc_prev` цел до `Committed`+read-back | (г) 0 Б открытых паролей на диске | Итог |
|---:|---|---|---:|:---:|:---:|:---:|:---:|:---:|
| 1 | `happy_path_commit_readback_cleanup` | `committed` | 1 | **PASS** | **PASS** | **PASS** | **PASS** | **PASS** |
| 2 | `origin_subdomain_mismatch_before_prepared` | *(нет WAL)* | 0 | **PASS** | **PASS** | **PASS** | **PASS** | **PASS** |
| 3 | `owner_cancel_confirm` | *(нет WAL)* | 0 | **PASS** | **PASS** | **PASS** | **PASS** | **PASS** |
| 4 | `io_fail_before_prepared_fsync` | *(нет WAL)* | 0 | **PASS** | **PASS** | **PASS** | **PASS** | **PASS** |
| 5 | `crash_after_prepared_recover_abort` | `aborted_before_submit` | 0 | **PASS** | **PASS** | **PASS** | **PASS** | **PASS** |
| 6 | `redirect_between_prepared_and_submit_intent` | `aborted_before_submit` | 0 | **PASS** | **PASS** | **PASS** | **PASS** | **PASS** |
| 7 | `io_fail_before_submit_intent_fsync` | `aborted_before_submit` | 0 | **PASS** | **PASS** | **PASS** | **PASS** | **PASS** |
| 8 | `lost_response_after_submit_intent_recover` | `needs_reconciliation` | 1 | **PASS** | **PASS** | **PASS** | **PASS** | **PASS** |
| 9 | `reconcile_login_new_ok_commit` | `committed` | 1 | **PASS** | **PASS** | **PASS** | **PASS** | **PASS** |
| 10 | `reconcile_login_prev_ok_confirmed_abort` | `aborted_before_submit` | 1 | **PASS** | **PASS** | **PASS** | **PASS** | **PASS** |
| 11 | `reconcile_neither_ok_keeps_both_secrets` | `needs_reconciliation` | 1 | **PASS** | **PASS** | **PASS** | **PASS** | **PASS** |
| 12 | `crash_after_verified_recover_cas_commit` | `committed` | 1 | **PASS** | **PASS** | **PASS** | **PASS** | **PASS** |
| 13 | `lost_commit_and_diverged_base_rev` (13a `LostCommit` → `committed`; 13b diverged rev → `needs_reconciliation`) | `needs_reconciliation` (13b) / `committed` (13a) | 1 | **PASS** | **PASS** | **PASS** | **PASS** | **PASS** |
| 14 | `duplicate_op_id_and_aead_aad_tamper_reject` (дубль `op_id`, обмен `prev↔new`, флип байта шифртекста, подмена `base_rev` в AAD) | `prepared` | 0 | **PASS** | **PASS** | **PASS** | **PASS** | **PASS** |

Дополнительно в [`tests/wal_fault_matrix.rs`](tests/wal_fault_matrix.rs) подтверждены:
- Права `0700` на каталог и `0600` на файл WAL, а также fail-closed отказ `WalError::PermissionDenied` при ослаблении прав до `0644`.
- Восстановление после падения между Barrier A (`Committed, read_back_verified=true` с сохранёнными секретами) и Barrier B (финальная очистка секретов).

---

## 5. Реестр крейтов и аудит всех транзитивных Linux-лицензий

Проверено командой `cargo metadata --offline --locked --filter-platform x86_64-unknown-linux-gnu --format-version 1` по графу зависимостей (`199` Linux-крейтов): **0 запрещённых лицензий среди всех сторонних крейтов** (0 GPL / LGPL / AGPL / MPL / non-commercial / proprietary; только MIT / Apache-2.0 / BSD / ISC), а first-party path-крейты Broxy (`broxy-vault`, `broxy-ru-pii`, `broxy-gate2d`) наследуют собственный `LICENSE` репозитория.

| Прямой крейт | Версия | Лицензия | Назначение |
|---|---|---|---|
| `aes` | `0.9.4` | `MIT OR Apache-2.0` | Блочный шифр AES-256 для Bitwarden EncString v2 |
| `cbc` | `0.2.1` (`block-padding`, `zeroize`) | `MIT OR Apache-2.0` | Режим CBC + PKCS#7 с автозанулением состояния |
| `argon2` | `0.5.3` | `MIT OR Apache-2.0` | Bitwarden KDF `kdfType = 1` (Argon2id `V0x13`) |
| `ring` | `0.17.14` | `Apache-2.0 AND ISC` | PBKDF2-HMAC-SHA256, HKDF-Expand без Extract, HMAC-SHA256, SHA-1, AES-256-GCM AEAD, CSPRNG |
| `subtle` | `2.6.1` | `BSD-3-Clause` | Constant-time сравнение HMAC, HIBP-суффиксов и read-back секретов |
| `zeroize` | `1.9.2` (`derive`) | `Apache-2.0 OR MIT` | Гарантированное зануление ключей, паролей, SHA-1 буферов и payload |
| `base64` | `0.22.1` | `MIT OR Apache-2.0` | Кодирование/декодирование EncString и AEAD-конвертов WAL |
| `url` | `2.5.9` | `MIT OR Apache-2.0` | Канонический разбор URI и отсечение path/query/userinfo/fragment |
| `psl` | `2.1.280` | `MIT/Apache-2.0` | Извлечение `eTLD+1` строго для группировки органайзера |
| `zxcvbn` | `3.1.2` | `MIT` | Оценка стойкости пароля строго внутри границы Vault |
| `serde` / `serde_json` | `1.0.230` / `1.0.157` | `MIT OR Apache-2.0` | Строгая сериализация/десериализация (`deny_unknown_fields`) |
| `broxy-vault` / `broxy-ru-pii` / `broxy-gate2d` | `0.2.7` (path) | `../../LICENSE` | Переиспользуемое ядро Vault (`mlock`), `TypedScopedCap`, `Pending`, `plan()`, `LocalRotation` |

---

## 6. Delete-List и таблица LOC Ratchet (Broxy Ironclad+)

### Delete-List

- **`crates/` (корневой workspace):** пуст — по условию Волны 4 корневой рабочий контур заморожен (`git diff crates/` не изменился относительно R5).
- **`tools/bitwarden-lab` (устранённые промежуточные обходы и дефекты формы в ходе Волны 4):**
  - Удалено вычитание двух PBKDF2-таймингов для оценки латентности HIBP в `src/shell/bench.rs`; заменено на прямое измерение фазы SHA-1 + дедуплицированного HIBP-анализа (`ImportReport::hibp_scan_ms`) внутри `src/shell/importer.rs`.
  - Удалён вызов устаревшего `ring::constant_time::verify_slices_are_equal` в `src/domain/crypto.rs`; заменён на `subtle::ConstantTimeEq`.
  - Удалена связка из 5 сырых булевых флагов в `ScenarioOutcome` (`src/shell/wal_matrix.rs`); заменена на типизированный enum `CheckStatus::{Pass, Fail}` (P3).
  - Удалены заглушки `let _ = ...` при очистке временных файлов WAL и проверках откатов (`src/shell/wal_store.rs`, `src/shell/wal_matrix_tail.rs`, `tests/wal_fault_matrix.rs`); ошибки явно проверяются и пробрасываются (P2).
  - Удалён громоздкий функциональный билдер `core_specs()` (`P7 too_many_lines`); заменён на статическую константную таблицу `CORE_SPECS` в `src/domain/corpus_specs.rs`.
  - *(Пост-аудит Sol 6.2 Max)*: удалены неиспользуемые enum `ReconcileProbeOutcome` / `StoreInspectOutcome` (`src/domain/wal.rs`), счётчик `tmp_seq` и TOCTOU-проверка `final_path.exists()` при `create_prepared` (`src/shell/wal_store.rs`), молчаливое обрезание завершающей точки `.trim_end_matches('.')` (`src/domain/origin.rs`) и прямое копирование внешнего `item.id` в `VaultItemMeta` (`src/shell/importer.rs`).

### Таблица LOC Ratchet (`tools/bitwarden-lab`, формула физических строк `broxy-gate`, база `fbe4178`)

| Крейт | Строки `domain` | Строки `shell` | Строки `tests` | Доля `domain`, % | Максимум строк файла `src` | Разрешения `fplint` в `src` | Вхождения `unsafe` в `domain` |
|---|---:|---:|---:|---:|---:|---:|---:|
| `bitwarden-lab` | `2445 / +2445` | `2635 / +2635` | `1222 / +1222` | `48.13% / +48.13 п.п.` | `349 / +349` (`src/domain/crypto.rs`, `<= 350`) | `0 / 0` | `0 / 0` (`unsafe_code = "forbid"`) |

> Примечание: в подсчёт `max_src_file_loc` включены все 26 файлов под `src/` (включая `src/lib.rs` — 4 строки и `src/main.rs` — 17 строк). Все файлы под `src/` и `tests/` укладываются в предел `<= 350` физических LOC.

---

## 7. Выполненные гейты и команды воспроизведения

Все проверки выполнены с `CARGO_TARGET_DIR="/mnt/vint-build-arena/agent/broxy-w4-bitwarden"`, `CARGO_BUILD_JOBS=2`, `RUSTC_WRAPPER=""` и `--offline --locked` из каталога `tools/bitwarden-lab`:

1. `rustfmt --edition 2024 --check src/*.rs src/domain/*.rs src/domain/*/*.rs src/shell/*.rs src/shell/*/*.rs tests/*.rs` → **PASS (0 diff)**.
2. `fplint --limit 0 src tests -- --offline --locked --all-targets` → **`fplint: чисто`** (`0` замечаний, `0` `fplint: allow`).
3. `cargo clippy --offline --locked --all-targets -- -D warnings` → **PASS (0 предупреждений в `bitwarden-lab`)**.
4. `cargo test --offline --locked` → **PASS (20/20 интеграционных тестов + 2/2 `compile_fail` doctest, 0 failed)**:
   - `tests/audit_fixes_w4.rs`: 6 passed (п. 12–17 аудита `Sol 6.2 Max`)
   - `tests/import_zero_leak.rs`: 5 passed
   - `tests/hibp_offline.rs`: 4 passed
   - `tests/organizer_gate2d.rs`: 2 passed
   - `tests/wal_fault_matrix.rs`: 3 passed (вкл. все 14 сценариев инъекции сбоев)
   - doctest `RotationTicket`: 2 `compile_fail` passed
5. Release CLI прогон на 50-записном синтетическом корпусе (с 820-строчными padded HIBP-ответами):
   ```sh
   cargo build --release --offline --locked
   /mnt/vint-build-arena/agent/broxy-w4-bitwarden/release/bitwarden-lab bench --wal-dir /tmp/broxy-w4-wal
   ```
   Итог CLI: `corpus_items = 50`, `mlocked_vault_entries = 96`, `unique_hibp_prefixes = 38`, `hibp_mock_scan_ms = 13.34 мс`, `vm_hwm_mib = 76.12 МиБ`, `zero_leak_meta/debug/plan = 0/0/0`, `exact_origin_cross_subdomain_rejected = true`, `secret_handle_autofill_rejected = true`, `wal_scenarios_passed = 14/14`.
