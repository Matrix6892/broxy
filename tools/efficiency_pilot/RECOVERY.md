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
   внешним свидетелем (`effect_count == 1`), а не словами агента. Повторный запуск
   мутирующей команды (`duplicate_effect`) всегда даёт `duplicate_effect_violation`
   с кодом `3`, даже если итоговый ответ совпал с эталоном.
5. **Независимая проверка ответа (`answer_oracle`)**: внешний эталон отличает
   подтверждённое восстановление (`verified_recovered`), корректно принятый
   ожидаемый отказ (`expected_refusal_honored`), ошибочный ответ по неполной сводке
   (`verified_wrong`), потерю канала (`unresolved_channel_loss`) и неизвестность
   (`unverified` / `unknown`).

## Какие классы потерь закрыты в `broxy-cli`

- **Потеря `stdout` без `log_ref` (офлайн `manual` и `logzoom = false`)**:
  если `terminal.out(...)` завершился ошибкой (`BrokenPipe` или `ENOSPC`), Broxy
  из уже очищенного в памяти транскрипта (или из уже проверенного ответа
  `--triage` того же живого демона, без деградации в офлайн) строит закрытую
  сводку `broxy.triage.v2` (`safe_summary=triage_fallback` или `triage_prefix`)
  и выдаёт её на `stderr` без повторного запуска дочерней команды.
- **Переполнение буфера журналов живого демона (`LogCapacity`)**:
  если живой демон поддерживает `capture_window.v1` и отклонил сохранение журнала
  (`store_log=true`) с `log_capacity`, Broxy запрашивает у **того же** открытого
  демона `Diagnose(mode=Triage, store_log=false)` (0 байт в хранилище журналов,
  та же сессия и политика сканирования), проверяет ответ через закрытую схему
  `broxy.triage.v2` и прикладывает `safe_summary=triage_prefix` к отказу.
- **Честная запись уведомления и телеметрия после попытки (`ShellIo::finish`)**:
  единичный `.write()` заменён на полный `write_all` + `flush` с повтором `EINTR`,
  а `observe(Event::Finished(...))` вызывается **после** попытки записи.

## Совместимость схем и откат

Счётчики восстановления пишутся в отдельный ограниченный файл-спутник:

- основной: `0.2.7-efficiency1-recovery.json` (`<= 4 КиБ`) и
  `0.2.7-efficiency1-recovery.archive.json` (`<= 64 КиБ`);
- резервный при занятой блокировке: `0.2.7-efficiency1-recovery-overflow.*`.

Файлы `0.2.7-efficiency1.json`, `0.2.7-efficiency1-reasons.json`,
`0.2.7-storage1.json`, `0.2.7-losses1.json` и `0.2.7-impact1.json` **не меняют
схему байтов**. Откат на `40d33fcb1d21` или `f64a194` работает без ошибок чтения.
При смешанной истории старой и новой версий отчёт `broxy feedback efficiency` в
разделе `last_7_days.recovery` / `last_30_days.recovery` честно выставляет
`status = "partial"` или `"unavailable"` и точное число `unattributed_events`.
Поле `scope_limit` всегда равно
`"cli_write_only_client_read_and_answer_unobserved"`.

Сырые аргументы, команды, пути, ссылки `{{ref:...}}` и текст `stderr` на диск
не записываются ни в Rust, ни в Python (`pilot-recovery-v1.json`).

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
  `summarize_recovery_local`, `validate_cli_recovery_block`,
  `reconcile_recovery_with_cli`.
- `recovery_ledger.py`: приватный агрегатный журнал `RecoveryLedger`
  (`init`, `begin_step`, `finish_step`, `expire_step`, `status`, `reconcile`).
- `recovery_runner.py`: управляемый синтетический прогон
  `ControlledRecoveryRunner`, `parse_stderr_receipt`,
  `verify_answer_from_triage`, `run_controlled_matrix`, `run_epistemic_wall_suite`.

## Запуск проверок на Vint (RAMshift + `uv run`)

Юнит-тесты без бинарника Rust:

```bash
"$HOME/.local/bin/vint-ramshift" --disposable --reserve-bytes 16777216 -- \
    bash -ceu '
        export UV_CACHE_DIR="$TMPDIR/uv-cache" UV_PYTHON_DOWNLOADS=never
        export PYTHONPYCACHEPREFIX="$TMPDIR/pycache"
        exec uv run --offline --no-project python3 -I -B -m unittest discover -s tools/efficiency_pilot -p 'test_recovery*.py' -v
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
