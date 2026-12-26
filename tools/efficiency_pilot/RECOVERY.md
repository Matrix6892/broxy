# Независимая проверка восстановления выдачи и однократности эффекта

Этот контур закрывает класс повторных побочных эффектов при потере вывода `broxy run`
и строго разделяет пять разных фактов, которые нельзя смешивать в одну метрику:

1. **Готовность безопасного артефакта (`prepared`)**: Broxy подготовил закрытую сводку
   `broxy.triage.v2` (`safe_summary`), получил подтверждённую владельцем хранилища
   ссылку (`log_ref`), выдал только часть потока `--raw` (`partial_stream`) либо честно
   отказал без сводки (`none`).
2. **Фактический исход записи в `stderr` после попытки (`written` / `reader_closed` /
   `write_fault` / `suppressed_non_agent`)**: `ShellIo::finish` сначала завершает
   `write_all` + `flush` (с повтором `EINTR`) уведомления восстановления на `stderr`,
   и **только после этого** фиксирует событие `Event::Finished` в телеметрии.
3. **Прочтение клиентом (`client_receipt`)**: физическая граница процесса CLI.
   Успешный `write(2)` в `stderr` означает только, что буфер ОС принял байты.
   CLI не видит, прочитал ли их клиент, не отбросил ли он `stderr` и не упал ли
   раньше чтения.
4. **Однократность побочного эффекта (`effect_oracle`)**: проверяется независимым
   внешним свидетелем, созданным эксклюзивно (`O_CREAT | O_EXCL`) на конкретный
   `step_seq` до запуска дочернего процесса и проверяемым по токену шага
   (`effect:<step_seq>`). Свидетель не переиспользуется между шагами. Повторный
   запуск мутирующей команды (`duplicate_effect`) всегда даёт
   `duplicate_effect_violation` с кодом выхода `3`, даже если ответ совпал с эталоном.
5. **Независимая проверка ответа (`answer_oracle`)**: слепой клиент (`blind_client_answer`)
   видит только выдачу CLI и формирует `ClientAnswer` без доступа к эталону.
   Отдельный проверяющий (`evaluate_answer_oracle`) сверяет ответ с эталоном
   (`AnswerOracleSpec`): точный первичный кадр диагностики для `verified_recovered`
   и точную причину отказа (`protection=refused`, `output=refused_none`, точный
   `reason`) для `expected_refusal_honored`.

## Какие классы потерь закрыты в `broxy-cli`

- **Потеря `stdout` без `log_ref` (офлайн `manual` и `logzoom = false`)**:
  если `terminal.out(...)` завершился ошибкой (`BrokenPipe` или `ENOSPC`), Broxy
  из уже очищенного в памяти транскрипта (или из уже проверенного ответа
  `--triage` того же живого демона, без деградации в офлайн и без повторного
  сканирования) строит закрытую сводку `broxy.triage.v2` с проверкой верхней
  границы строк и обязательного `drill_needed` при усечении или пропусках
  и передаёт её на `stderr` с отметкой `safe_summary=triage_fallback`.
  Повторного запуска дочерней команды нет. Если обработка прервалась,
  `triage_prefix` подтверждает непрерывное начало вывода. Сводка из начала
  и конца с пропуском посередине получает отметку `triage_fallback`
  без `safe_prefix_lines`.
- **Переполнение буфера журналов живого демона (`LogCapacity`)**:
  исходный отказ с честным `safe_summary=none` без повторной передачи сырых
  данных на второе сканирование и без несовместимых изменений IPC-протокола.
- **Честная однократная запись уведомления и телеметрия после попытки (`ShellIo::finish`)**:
  единичный `.write()` заменён на полный `write_all` + `flush` с повтором `EINTR`,
  у каждого уведомления один владелец и одна попытка (без дублей между `main.rs`
  и `ShellIo::finish` в `--raw`, без повторной записи в уже упавший `stderr`),
  вторичная ошибка `ENOSPC` уведомления по `stderr` после закрытого `stdout` не
  подменяет код завершения команды (`0`/`47` не превращаются в `2`), а
  `observe(Event::Finished(...))` вызывается **после** попытки записи.

## Совместимость схем, согласие на сбор и откат

Счётчики восстановления пишутся в отдельный ограниченный файл-спутник:

- основной: `0.2.7-efficiency1-recovery.json` (`<= 4 КиБ`) и
  `0.2.7-efficiency1-recovery.archive.json` (`<= 64 КиБ`);
- резервный при занятой блокировке: `0.2.7-efficiency1-recovery-overflow.*`.

Файлы `0.2.7-efficiency1.json`, `0.2.7-efficiency1-reasons.json`,
`0.2.7-storage1.json`, `0.2.7-losses1.json` и `0.2.7-impact1.json` **не меняют
схему байтов**. Основной счётчик `0.2.7-efficiency1` всегда пишется **до**
спутника `0.2.7-efficiency1-recovery`, и спутник обновляется только при успешной
записи основного счётчика. Десериализация `RecoveryDay` проверяет строгие
инварианты сохранения (`sum(by_trigger) == events`, `sum(by_artifact_write) == events`,
`sum(child_zero_by_artifact_write) == child_zero_events`, `child_zero <= all` по
каждой ячейке), отклоняя `events=1` с пустыми матрицами. Сверка покрытия
выполняется пошардно и посуточно (равенство сумм за окно не скрывает расхождение
по дням или шардам). Откат на `40d33fcb1d21` или `f64a194` работает без ошибок чтения.
При смешанной истории старой и новой версий отчёт `broxy feedback efficiency` в
разделе `last_7_days.recovery` / `last_30_days.recovery` честно выставляет
`status = "partial"` или `"unavailable"` и точное число `unattributed_events`.
Поле `scope_limit` всегда равно
`"cli_write_only_client_read_and_answer_unobserved"`.

### Контракт согласия и `expire_step`

Как в `pilot.py` и `step_ledger.py`:

- `init`, `begin_step` и `finish_step` требуют явного двойного согласия
  (`BROXY_FEEDBACK=1` и `BROXY_EFFICIENCY=1`), проверяемого перед каждой записью.
  При отзыве согласия новые наблюдения не записываются (`flags_off`).
- Чтение (`status`, `reconcile`) и закрытие просроченного шага `expire_step`
  строго после окончания 30-дневного окна (`day >= start + 30`) допустимы при
  выключенном сборе, так как `expire_step` не принимает новых наблюдений и
  отклоняется внутри окна (`window_open`).

Сырые аргументы, команды, пути, ссылки `{{ref:...}}` и текст `stderr` на диск
не записываются ни в Rust, ни в Python (`pilot-recovery-v1.json`). Проверка
утечек синтетических маркеров в стенде охватывает исходный вызов, `log triage`,
негативный повтор и файлы состояния на диске.

## Сверка неизвестности и границы Мански

- Наблюдения контроллера (`cli_trigger`, `cli_artifact`, `cli_write`) выводятся
  только из реально наблюдаемого канала. Если `stderr` был `/dev/full`, закрыт
  или подавлен в не-агентском режиме, контроллер честно пишет `cli_artifact = "unknown"`.
- Парсер квитанций (`parse_stderr_receipt`) fail-closed: дубли квитанции, дубли
  или повреждённый JSON `broxy: safe_summary=`, дубли полей в квитанции, сиротская
  сводка или конфликт тегов с `log_ref`/`safe_summary` вызывают явный `Refusal`.
- Журнал `pilot-recovery-v1.json` использует единый строгий формат (без поддержки
  промежуточного черновика без `cli_constraints` и `finished_uncollected`, которого
  не было в `40d33fc`). Ограничения `(artifact, write)` фиксируются до агрегации
  в `cli_constraints`, а `expected_cli_events` равен `finished - finished_uncollected`
  (незавершённые и просроченные шаги `collected=False` не уменьшают ожидание для
  уже завершённых собранных шагов).
- При сверке с `broxy feedback efficiency` проверяется каждая эффективная ячейка
  `(artifact, write)` и каждый известный `trigger`, плюс точная разрешимость
  остатка (`Max-Flow Min-Cut` на 4×5 матрице): неизвестное наблюдение в одном
  шаге никогда не отключает обнаружение противоречия в известных шагах.
- В управляемом прогоне (`recovery_runner.py`) независимый пошаговый план
  (`StepPlan`) проверяет для каждого шага матрицы (`s1..s11`) и каждого контроля
  стены (`w1..w4`) точную комбинацию локального наблюдения, получения клиентом,
  эффекта, ответа и вердикта (в том числе `w3`: `verified_recovered` при
  `effect_count == 2`), а также точный состав 4×5 ячеек CLI (`by_trigger`,
  `by_artifact_write`, `child_zero_by_artifact_write`) даже там, где локальный
  канал наблюдает `unknown` (`s9`: `safe_summary/write_fault`, `s10`:
  `log_ref/reader_closed`, `s11`: `log_ref/suppressed_non_agent`).
- Для каждого шага до агрегирования вычисляется множество `possible_verdicts`,
  поэтому шаг с неизвестным `effect_oracle` и подтверждённым ответом даёт
  интервал `[0, 1]`, а не заниженный `[0, 0]`.
- В `verdict` разделены `single_effect_proven`, `task_answers_verified` и
  `recovered_answers_count`. Нулевое число восстановленных ответов не может
  получить статус `verified_single_effect_recovery` (возвращается
  `single_effect_safe_no_recovered_answers` и код `3`).

## API для интеграции

### JSON отчёта `broxy feedback efficiency`

В окнах `last_7_days` и `last_30_days` добавлен раздел `recovery`:

- `status`: `"complete" | "partial" | "unavailable"`
- `counts`: `events`, `child_zero_events`, `by_trigger`, `by_artifact_write`,
  `child_zero_by_artifact_write`
- `metrics`: `unattributed_events`, `child_zero_unattributed_events`,
  `safe_summary_prepared`, `safe_summary_written`, `safe_summary_write_lost`,
  `log_ref_prepared`, `log_ref_written`, `log_ref_write_lost`,
  `log_ref_suppressed_non_agent`, `no_artifact_prepared`, `no_artifact_written`,
  `partial_stream_prepared`, `notice_written_total`, `notice_write_lost_total`,
  `notice_reader_closed_total`, `notice_write_fault_total`,
  `notice_suppressed_non_agent_total`, плюс срез `child_zero_*`
- `scope_limit`: `"cli_write_only_client_read_and_answer_unobserved"`

### Python-модули (`tools/efficiency_pilot/`)

- `recovery_schema.py`: чистые Sans-I/O инварианты, `classify_step_verdict`,
  `possible_step_verdicts`, `summarize_recovery_local`,
  `validate_cli_recovery_block`, `reconcile_recovery_with_cli`.
- `recovery_ledger.py`: приватный агрегатный журнал `RecoveryLedger`
  (`init`, `begin_step`, `finish_step`, `expire_step`, `status`, `reconcile`).
- `recovery_runner.py`: управляемый синтетический прогон
  `ControlledRecoveryRunner`, `parse_stderr_receipt`, `observe_cli_signals`,
  `blind_client_answer`, `evaluate_answer_oracle`, `AnswerOracleSpec`,
  `run_controlled_matrix`, `run_epistemic_wall_suite`.
  Коды возврата `main()`: `0` только при прохождении выбранного стенда без утечек
  и с ожидаемыми вердиктами (`matrix`: `verified_single_effect_recovery`,
  `wall`: `expected_wall_detections_passed == True`), `2` при неверном окружении
  или аргументах, `3` при нарушении или несогласованности.

## Запуск проверок на Vint (RAMshift + `uv run`)

Юнит-тесты без бинарника Rust:

```bash
"$HOME/.local/bin/vint-ramshift" --disposable --reserve-bytes 16777216 -- \
    bash -ceu '
        export UV_CACHE_DIR="$TMPDIR/uv-cache" UV_PYTHON_DOWNLOADS=never
        export PYTHONPYCACHEPREFIX="$TMPDIR/pycache"
        exec uv run --offline --no-project python3 -I -B -m unittest discover -s tools/efficiency_pilot -p "test_recovery*.py" -v
    '
```

Контролируемый прогон против локального собранного бинарника `broxy`
(внутри `$TMPDIR`, только синтетика):

```bash
"$HOME/.local/bin/vint-ramshift" --disposable --reserve-bytes 16777216 -- \
    bash -ceu '
        export UV_CACHE_DIR="$TMPDIR/uv-cache" UV_PYTHON_DOWNLOADS=never
        export PYTHONPYCACHEPREFIX="$TMPDIR/pycache"
        uv run --offline --no-project python3 -I -B tools/efficiency_pilot/recovery_runner.py --broxy-cli /abs/path/to/broxy
    '
```

## Честные пределы

- CLI-процесс физически не может наблюдать, прочитал ли родительский процесс байты
  из буфера канала `stderr` после возврата `write(2)` и `flush()`, и не может знать,
  перезапустил ли агент команду повторно.
- Однократность эффекта и правильность ответа подтверждаются только внешним
  контроллером и независимым эталоном в контролируемом шаге.
- В режиме `--raw` (потоковая выдача без удержания полного транскрипта) или при
  одновременной недоступности обоих каналов (`stdout` и `stderr`) полная сводка
  на `stderr` физически недоступна; при отказе записи счётчики честно показывают
  разрыв `prepared > written`, а при обрыве клиента — `written > client_read`.
