# Пилот 100 чтений Broxy

Один владелец берёт подряд следующие 100 нужных обращений к журналам,
включая ошибки. Выбор единицы работы предшествует измерению. Например,
найти причину сбоя и проверить исправление может потребовать нескольких
чтений или ни одного. Это один шаг с одним исходом. Учитывайте и шаги без
чтений, иначе доля успеха с первой попытки будет смещена.

Журнал хранит только суммы по закрытым категориям, фазу, тип выборки,
версию и границы окна в целых днях UTC. Команды и ссылки остаются у
оператора. Пилот вызывает только чтение `feedback efficiency` доверенного
CLI при создании и сверке. Никаких повторов, фоновых процессов, сброса,
объединения или импорта отчётов. Обычные команды выполняет сам владелец.

Если после `child status 0` Broxy скрыл вывод целиком, отметьте `after failed`.
Сама команда уже завершена. Проверьте сохранённый локальный результат,
не повторяя внешнее действие. Для отдельной безопасной попытки после
отказа фильтра укажите `retry` и `filter_failure`. Обычную проверку файла
помечайте `verify` и `planned`. При `incomplete_measurements` проверьте
`counts.child_zero_and_output_failed` и `counts.stage` в
[`feedback efficiency`](../../docs/TELEMETRY.md). Байты неполных пар
не входят в знаменатель доли дочитываний.

## Что фиксируется первым

| Состояние | Действие владельца | Сохранённое изменение |
|---|---|---|
| Пустой приватный каталог, пустой отчёт | `init` | Новая выборка в состоянии `idle` |
| `idle`, осталось место | `open` | Открыт шаг, `open` |
| `open`, осталось место | `before logs` или другая группа | Сразу растут число попыток и счётчики меток. Фаза равна группе |
| Группа | `after complete\|partial\|failed\|unknown` | Сумма исходов выдачи растёт, возврат в `open` |
| `open` | `step ИСХОД` | Итог шага учтён один раз, ожидание `feedback` |
| `open`, окно истекло | `expire` | Просроченный шаг закрыт без отправки в Broxy, возврат в `idle`, `expired_steps` увеличен, `outside_window` закреплён |
| `feedback` | `ack confirmed\|failed\|lost` | Учтён результат отправки шага, возврат в `idle` |
| Любое созданное | `status` или `compare` | Только чтение |

Другой переход отклоняется. Сотая попытка закрывает приём любых новых
команд. Завершите только уже открытый шаг. Пока 30-дневное окно открыто
(`day < start + 30`), `expire` отклоняется (`window_open`): закрывайте шаг
обычной парой `step` и `ack`. Если окно истекло (наступил день `start + 30`
или позже), `step` запрещён (`outside_window`): сначала завершите активную
команду через `after`, затем явно закройте просроченный шаг командой `expire`
без отправки `feedback step` и без повторов. Не добирайте пропуски и не
выполняйте команды ради заполнения выборки.

## Запуск на Vint

Нужна проверенная сборка [Broxy с efficiency1](../../docs/TELEMETRY.md)
версии `0.2.7-efficiency1`, с командами `feedback efficiency` и
`feedback step`. Одного номера версии Broxy недостаточно. Используйте один
и тот же одобренный исполняемый файл для отчёта, команд и шагов. Если
проверка пустого отчёта не проходит, остановитесь до первой команды.
Смена общего демона, системных настроек и профиля не требуется.

Пример для Bash из корня проекта. Задайте `pilot_cli` абсолютным путём
к своей проверенной сборке. Каталог принадлежит только одному пилоту,
лежит вне Git на постоянном томе и имеет режим 0700. Первое создание
делается один раз. После перезапуска восстановите те же переменные и функцию,
затем вызовите `pilot_note status`. Не повторяйте создание или `init`.

```bash
pilot_script="$PWD/tools/efficiency_pilot/pilot.py"
pilot_dir="$HOME/.local/state/broxy-pilot-live"
pilot_sample=live
pilot_note() {
    XDG_STATE_HOME="$pilot_dir" PILOT_BROXY="${pilot_cli:?}" \
    BROXY_FEEDBACK=1 BROXY_EFFICIENCY=1 \
    "$HOME/.local/bin/vint-ramshift" --disposable --reserve-bytes 16777216 -- \
        bash -ceu '
            test -O "$TMPDIR" && test "$(stat -f -c %T "$TMPDIR")" = tmpfs || exit 70
            export UV_CACHE_DIR="$TMPDIR/uv-cache" UV_PYTHON_DOWNLOADS=never
            export PYTHONPYCACHEPREFIX="$TMPDIR/pycache"
            exec uv run --offline --no-project python3 -I -B "$@"
        ' pilot "$pilot_script" "$pilot_sample" "$@"
}
mkdir -m 700 -- "$pilot_dir" && pilot_note init
```

Единственный параметр режима задаётся явно на каждом вызове. Для контрольных
примеров используйте `lab` с другим новым каталогом в RAM. В уже выделенном
слоте запускайте `uv run --offline --no-project python3 -I -B "$pilot_script" lab`
с нужным действием напрямую. Не вкладывайте запуски RAMshift.
Один каталог нельзя переоткрыть под другим режимом. Все результаты содержат
`sample`. Пилот не принимает отчёты на stdin. Внешняя проверка всегда читает
счётчики из того же `XDG_STATE_HOME` с выключенными флагами сбора.
Сам Broxy не знает происхождения команд. Никогда не направляйте лабораторные
команды или другие сессии в каталог живой выборки.

### Один шаг от замысла до сверки

В новой версии CLI одно и то же событие передают при резервировании
и при выполнении. Например, задайте `BROXY_EFFICIENCY_ACTION=check`
сначала для `pilot_note before logs`, затем для запланированной проверки
через Broxy. Допустимы также `start`, `read` и `repeat` по
[контракту событий](../../docs/TELEMETRY.md#события-владельца-шага).
Без отдельного `BROXY_EFFICIENCY_SWITCH` переключение считается неизвестным.
При наличии любой из прежних меток цели или причины пилот по-прежнему
требует все три прежние метки. Неверное событие останавливает резервирование.
Пилот ничего не запускает вместо владельца. Если адаптер сам отправляет
исход шага, повторно вызывать `feedback step` нельзя.

Ниже отдельные действия владельца. Выполняйте каждое только после проверки
результата предыдущего. Переменные разметки действуют в пределах скобок.
Не передавайте саму команду, текст или ссылку в `pilot_note`.

1. Откройте шаг. В примере уже нужна исходная команда чтения файла
   `$source`. Назначение, причина и переход заданы один раз для журнала и CLI.

```bash
pilot_note open
(
    export XDG_STATE_HOME="$pilot_dir" BROXY_AGENT=1 BROXY_FEEDBACK=1 BROXY_EFFICIENCY=1
    export BROXY_EFFICIENCY_PURPOSE=initial BROXY_EFFICIENCY_REASON=planned
    export BROXY_EFFICIENCY_SWITCH=unchanged
    pilot_note before pairs || exit "$?"
    "$pilot_cli" run -- cat "$source"
)
```

2. Подтвердите фактическую выдачу. Если уже достаточно данных, переходите к
   итогу шага. Если нужна деталь и есть действующая ссылка `$handle` в той
   же сессии, сначала зарезервируйте одно чтение.

```bash
pilot_note after complete
(
    export XDG_STATE_HOME="$pilot_dir" BROXY_AGENT=1 BROXY_FEEDBACK=1 BROXY_EFFICIENCY=1
    export BROXY_EFFICIENCY_PURPOSE=drill BROXY_EFFICIENCY_REASON=missing_detail
    export BROXY_EFFICIENCY_SWITCH=unchanged
    pilot_note before logs || exit "$?"
    "$pilot_cli" log slice "$handle" 3..6
)
```

3. Подтвердите исход чтения по факту. Каждое дальнейшее нужное чтение
   проходит ту же пару `before logs` и `after`. Пример показывает успешное
   завершение после исправления. Сначала сохраните итог локально, затем
   ровно один раз отправьте его в Broxy.

```bash
pilot_note after complete
outcome=recovered
pilot_note step "$outcome" &&
    XDG_STATE_HOME="$pilot_dir" BROXY_FEEDBACK=1 BROXY_EFFICIENCY=1 \
    "$pilot_cli" feedback step --case "$outcome"
```

4. Только при подтверждённой записи выполните `ack confirmed`. Для
   однозначного отказа есть `ack failed`, для потерянного подтверждения
   `ack lost`. После шага проверьте остаток. Повторяйте протокол только по
   ходу работы. После сотой попытки закройте шаг и выполните сверку.

```bash
pilot_note ack confirmed
pilot_note status
pilot_note compare
```

Если на текущем рабочем маршруте нет своей активной сессии, агент вне Git
может работать офлайн. У временных ссылок нет гарантии сохранности между
процессами. Не подключайтесь к чужой сессии и не создавайте чтения для
проверки доступности. Реально предпринятую попытку с недоступной ссылкой
учтите как неудачу. Не путайте отсутствие строки в ограниченном фрагменте
с неполной записью в терминал. У обычных дочерних команд может меняться
поведение из-за `XDG_STATE_HOME`. До старта выберите рабочий сценарий,
в котором разрешён этот отдельный каталог и нет посторонней записи в него.

## Справочник меток

| Поле | Значения |
|---|---|
| `before` | `logs` для всех вариантов log grep, slice и triage. `pairs` для обычного run, run с триажем и обычного scan. `raw` для потоковых run. `local` для handoff, project, reconcile |
| `BROXY_EFFICIENCY_PURPOSE` | `initial`, `verify`, `drill`, `retry`, `unknown` |
| `BROXY_EFFICIENCY_REASON` | `planned`, `missing_detail`, `capture_gap`, `reference_unavailable`, `filter_failure`, `child_failure`, `wrong_request`, `changed_input`, `other`, `unknown` |
| `BROXY_EFFICIENCY_SWITCH` | `unchanged`, `to_raw`, `to_summary`, `to_triage`, `other`, `unknown` |
| `after` | `complete` при полной выдаче, `partial` при прерывании, `failed` при отказе, `unknown` при неясном исходе |
| `step` | `first_pass` с учётом плановой проверки, `recovered` после исправления, `unresolved` для нерешённого шага, `abandoned` для прекращённого, `unknown` для неизвестного |

Обязательны оба флага сбора со значением 1. При неизвестной метке явно
выбирайте `unknown`. Плановая проверка относится к `verify`. Дочитывание
из-за недостатка данных относится к `drill`, исправление неверного запроса
к `retry`. Ненулевой код дочерней команды совместим с полной выдачей.
Итог шага устанавливает владелец по результату работы. Не учитывайте
команды самого пилота, отчёты, `rehydrate`, обращения к модели и прямые
чтения файлов без Broxy.

## Как интерпретировать сравнение

JSON предназначен только для локального владельца. Состояние и разности
снимков могут раскрывать объём одного обращения. Не передавайте их другим
участникам, модели, в Git или на сайт. Закрытый каталог не изолирует
процессы общего системного пользователя.

- `counts` показывает независимые суммы. `log_reason` и `log_mode_switch`
  относятся только к чтениям. Формат `pilot-v1.json` сохранён, и старый читатель
  продолжает его открывать. При первом повторе, дочитывании, закрытии
  просроченного шага (`expire`) или подтверждении шага после окончания окна
  (поздний `ack`) рядом появляется `pilot-rework-v1.json`. В нём хранятся
  только суммарные счётчики `retry_reason`, `drill_reason`, `log_retry_reason`,
  `log_drill_reason`, `followups`, `expired_steps`, `window_close` и
  `close_steps` без отдельных событий и идентификаторов. При переносе сохраняйте
  оба файла. После прерывания записи или работы со старой версией проверьте
  `status`. Фаза и число попыток берутся из основного журнала. Если число
  повторов и дочитываний расходится, детализация помечается как `unavailable`.
  Закрытие просроченного шага учитывается после записи фазы `idle`. Если старая
  версия закрыла выборку после окна без `pilot-rework-v1.json` при нуле
  записанных шагов, это однозначно доказывает 1 просроченный шаг (`expired: 1`,
  границы `[0, 1]`). Если записанные шаги уже есть, старый `pilot-v1.json` не
  различает прежний `expire` и поздний `ack`: `status` и `compare` показывают
  честную неопределённость (`expired: null`, `total: null`,
  `expired_uncertain: 1`, предупреждение `uncertain_expired_step`) и расширяют
  `first_pass_bounds` на оба исхода без ложного утверждения. Новый поздний `ack`
  записывает подтверждение `window_close: "ack"` в `pilot-rework-v1.json` и
  оставляет `expired: 0`, `expired_uncertain: 0`.
  Во внешнем отчёте причины и переходы сверяются по всем группам вместе.
  При полной атрибуции в `efficiency1` дополнительно сверяются таблицы причин
  `retry` и `drill`. При частичной атрибуции сверяются только доказуемые
  превышения в двух непересекающихся слоях (`log_*` и `non_log_*`, то есть
  `all` минус `logs`), чтобы не маскировать переполнение не-логов, не считать
  один разрыв дважды и не додумывать неизвестные метки.
  Если в старом журнале есть только общие причины, пилот проверяет,
  что известные `retry` и `drill` вместе укладываются в число вызовов
  с этой причиной. Для чтений журнала предел задаёт `log_reason`, для
  остальных вызовов берётся разность `reason` и `log_reason`.
  Отрицательный остаток в `log_reason` или `non_log_reason` показывает
  минимальное доказанное расхождение. Его нельзя складывать с разностью
  по всем вызовам. В
  `local_minus_efficiency1` остаются только ненулевые разности. Положительное
  число означает недостачу снаружи, отрицательное указывает на лишние записи.
  Сравните вызовы и полные выдачи отдельно для каждой группы, затем метки и
  шаги. При конкуренции Broxy может пропустить даже успешно выполненный вызов.
  Совпадение сумм не исключает взаимно компенсирующие ошибки.
- `attribution`, `*_bounds` и `step_metrics` в `status` и `compare` разделяют
  вынужденные переделки (`missing_detail`, `capture_gap`,
  `reference_unavailable`, `filter_failure`), плановые проверки (`verify` и
  `planned`), исправления команды или задачи (`child_failure`, `wrong_request`,
  `changed_input`), неизвестные причины и старые неатрибутированные записи
  (`unattributed`), а также прерванные (`abandoned`), неизвестные (`unknown`),
  открытые незакрытые (`pending_open`) и просроченные (`expired`) шаги.
  Для новых отчётов `efficiency1` сверка проверяет согласованность
  `retry_reasons`, `drill_reasons` и всех новых границ `metrics` и отклоняет
  внутренне несогласованный отчёт кодом 2 (`inconsistent_report`). Старые
  отчёты `efficiency1` без этих полей принимаются штатно со статусом атрибуции
  `unavailable` (если в них есть `retry` или `drill`).
- `reconciliation` в `compare` сводит независимый журнал и `efficiency1` по
  исходам вызовов (`calls`: `missing_calls`, `extra_calls`, `missing_incomplete`,
  `extra_incomplete`, `complete_rate_bounds`), исходам шагов (`steps`:
  `missing_steps`, `extra_steps`, `unconfirmed_acks`, `local_pending_open`,
  `local_expired`, `local_expired_uncertain`, `outcome_diffs`,
  `first_pass_bounds`) и переделкам (`rework`:
  консервативные `retry_bounds`, `forced_retry_bounds`, `forced_drill_bounds`,
  `forced_rework_bounds`, `planned_check_bounds`, `task_fix_bounds`,
  `log_forced_rework_bounds`). При расхождении счётчиков в
  `local_minus_efficiency1` ставится `gaps_detected: true`, а в `warnings`
  появляется `counter_difference`. Например, при равном числе вызовов
  причины повтора и дочитывания могут оказаться перепутаны. Другие предупреждения
  отмечают неполную разметку, неподтверждённые шаги и старые частичные данные.
  Счётчики пропусков показывают минимум по различимым группам вызовов и
  исходам шагов. Неизвестная или незавершённая выдача может оказаться полной.
  Поэтому её учитывают отдельно. Отказ подтверждения и пропущенный исход
  могут относиться к одному шагу. Из этих двух чисел берётся большее.
  Сверка агрегатов не восстанавливает связь между отдельными событиями.
- Если Broxy возвращает `storage`, в `efficiency1.storage` видны резервные
  записи и выявленные потери. Статус `degraded` добавляет `storage_drops`
  в `issues` и `reconciliation.warnings` даже при одинаковых счётчиках.
  Статус `best_effort` не гарантирует, что удалось записать все обращения.
  Старые версии без раздела `storage` по-прежнему поддерживаются.
- `solved_steps` суммирует первые успехи и успехи после исправления.
  `known_steps` дополнительно включает нерешённые шаги. `first_pass_rate`
  делит первые успехи на `known_steps`. `planned_share` делит число
  `verify` на число чтений. Внешние доли пересчитываются и сверяются с CLI.
  До публикации долей сверка проверяет согласованность отчёта `efficiency1`
  и по числу вызовов, и по полным байтам между вложенными таблицами
  (`log_purpose`, `purpose`, `log_drill`, `reason`, `mode_switch`, группами
  и числом полных измерений). Невозможный отчёт отклоняется кодом 2
  (`inconsistent_report`) без вывода долей.
  Когда меньшая из двух несовпадающих сумм содержит счётчик на пределе
  2⁶⁴ − 1, код 2 с сообщением `saturated_report` означает, что для сверки
  не хватает точности. CLI рассчитывает доли по исходным суточным суммам,
  а пилот видит только итоговые счётчики. Для такой проверки нужна выборка
  меньшего объёма. Само по себе достижение предела при согласованных
  суммах не вызывает отказа.
  Например, один байт в трёх чтениях означает, что только одно из них
  вернуло непустой результат. Частичная выдача не добавляет ни одного
  байта в эти суммы. Такие ограничения сверяются между таблицами, но
  соответствие отдельных событий по суммам доказать нельзя.
- `I` измеряет байты входа полных пар. `D` суммирует полные выходные байты
  `drill` с причинами `missing_detail`, `capture_gap`, `reference_unavailable`.
  В `U` входят неизвестные назначения и `drill` с `other` или `unknown`.
  `log_call_coverage` и `log_byte_coverage` показывают долю определённых
  чтений по вызовам и полным байтам. `forced_lower` равно D/I,
  `forced_upper` равно (D+U)/I. Значения могут быть больше единицы. При
  нуле в знаменателе получается `null`. Границы описывают измеренные байты,
  пропуски и частичные выдачи в них не восстановлены. Если на границах
  решения различаются, сначала уточните разметку.
- Код 0 при сверке означает закрытую сотню с совпавшими счётчиками.
  Даже тогда проверьте `sample` и `limits` для неполных измерений и
  отсутствующих знаменателей. Код 3 сохраняет сравнение с оговорками
  в `issues`. Так отмечены незавершённая работа, несогласованные числа,
  пропавшие подтверждения и выход за окно. Срок отсчитывается от дня
  создания включительно. Окно не продлевается при перезапуске.

## Восстановление и остановка

Каждое изменение держит отдельную неблокирующую блокировку каталога,
пишет новый приватный файл, синхронизирует его, заменяет `pilot-v1.json`
и синхронизирует каталог. Код 75 означает занятый ресурс, код 130 прерывание.
Код 2 означает отказ или ошибку чтения либо записи. После сбоя или пропавшего ответа
остановите новые действия и проверьте `status`. Никогда не повторяйте
внешнюю команду или отправку шага автоматически.

Если в `phase` осталась группа, слот уже занят. При неясном исходе
выполните `after unknown`, даже если запуск мог не состояться. Если после
этого или в фазе `open` окно 30 дней UTC уже истекло, выполните `expire`
вместо `step`: шаг закроется в `idle` без фиктивной отправки в Broxy, а
`outside_window` останется в сверке постоянно (код 3). Если осталась
`feedback`, при сомнении выполните `ack lost` (после истечения окна не
отправляйте `feedback step` заново, а зафиксируйте фактический исход через
`ack`). Сотня с такими пропусками не доказывает сто реальных обращений.
Утилита ограничивает собственные регистрации. Исполнение ровно одной команды
между отметками и последовательность без отбора остаются ответственностью
владельца.

Для остановки перестаньте использовать переменные пилота. Состояние
сохранится. Не удаляйте незакрытую выборку. После снятия флагов `status`
и `compare` доступны напрямую. При повреждении файла остановите запись
и проверьте согласованную независимую копию. Смешивание с другой историей,
восстановление после отказа диска и перенос между установками не проверяются.

## Лабораторная проверка

Из корня проекта на Vint. Используются только stdlib, вымышленные счётчики
и локальная имитация команды чтения отчёта. Сборка Rust и демон не нужны.

```bash
BROXY_FEEDBACK=0 "$HOME/.local/bin/broxy-vint" -- \
    "$HOME/.local/bin/vint-ramshift" --disposable --reserve-bytes 16777216 -- \
    bash -ceu '
        test -O "$TMPDIR" && test "$(stat -f -c %T "$TMPDIR")" = tmpfs || exit 70
        export UV_CACHE_DIR="$TMPDIR/uv-cache" UV_PYTHON_DOWNLOADS=never
        export PYTHONPYCACHEPREFIX="$TMPDIR/pycache"
        exec uv run --offline --no-project python3 -I -B -m unittest discover -s tools/efficiency_pilot -v
    '
```

## Независимый учёт целых шагов (`trial`, контроль против варианта)

Прежние команды (`init`, `open`, `before`, `after`, `step`, `expire`, `ack`,
`status`, `compare`) и файлы `pilot-v1.json` / `pilot-rework-v1.json` работают
без изменений. Для сравнения веток `control` и `variant` на целых шагах
добавлено явное пространство команд `trial` (включается только явно, локально).

Каталог испытания (`0700`, вне Git) содержит `trial-v1.json` (`0600`) и два
изолированных каталога `control/` и `variant/` (`0700`), каждый со своим
`XDG_STATE_HOME` для `efficiency1` и своим `pilot-steps-v1.json` (`0600`,
до 32 КиБ). Хранятся только закрытые категории, целые счётчики, суммы байтов,
суммы миллисекунд, грубые корзины длительности (`lt_100ms`..`ge_120s`,
`unmeasured`) и целые сутки UTC (`start`, `last`). Никаких ID, текста,
аргументов, путей или точных меток времени.

### Что закрывает слепую зону (и где предел измеримости)

- **Начатые шаги до первого вызова и нулевые чтения:** `trial begin` или
  `ArmLedger.begin_step()` фиксирует `started` и `in_flight` до первого запуска
  Broxy. Учитываются `zero_broxy_call`, `zero_read`, `in_flight`, `expired`,
  `abandoned`, `unresolved` и `unknown`.
- **Проверенная правильность:** независимая проверка (`verified_correct`,
  `verified_wrong`, `unverified`, `verification_error`) образует матрицу
  `outcome_by_verification`, выявляя `false_pass` и `zero_read_verified_wrong`.
- **Причины `recovered`:** разделяются `broxy_forced`, `task_fix`, `mixed` и
  `unknown_cause` (в том числе по исходу проверки).
- **Вся выдача, вызовы и время:** суммируются `pairs + logs + raw + local +
  other_broxy` (и `rework_observed` для `retry`/`drill`), число обращений и
  время до проверенного результата (`wall_ms_per_verified_correct_step` и
  границы p50/p95 из грубых корзин). Незахваченный или прерванный вывод
  увеличивает `unmeasured_output_calls` и снимает верхнюю границу выигрыша.
- **Анти-ложный-выигрыш (`verdict`):** при сравнении `control` и `variant`
  если наивная метрика (`pairs` / `log_read_share` / число чтений / claimed
  `first_pass`) выглядит лучше, но ухудшились проверенная точность, ложные
  успехи, нулевые чтения с ошибкой, суммарная выдача, уход в `raw`, число
  вызовов, время, `broxy_forced` или доля незавершённых/потерянных шагов,
  вердикт равен `regression_hidden_as_log_win` с кодом выхода `3`.
- **Предел без внешней истины:** по умолчанию `bypass_observability =
  unobserved` и `token_truth = unmeasured`; значения обходов и токенов равны
  `null`, запись обходов/токенов отклоняется (`bypass_unobserved` /
  `tokens_unmeasured`), а максимальный вердикт ограничен `broxy_scoped_win` с
  явным списком `blind_spots`. Полный `full_observed_win` достижим только при
  явном наблюдении обходов контроллером (`--bypass controller_observed`) и
  внешней истине токенов (`--tokens api_usage|pinned_tokenizer`).

### Подключение к контроллеру Python

```python
from agent_actions import BroxyActions, VerificationVerdict
from efficiency_pilot.step_ledger import TrialStore

store = TrialStore(trial_root, sample="lab")
arm = store.arm("variant")
actions = BroxyActions(cli, env=arm_env)

lease = arm.begin_step(auto_finish=False)  # фикс до 1-го вызова Broxy
with actions.step(observer=lease) as step:
    step.call(["run", "--", "task"])
    step.confirm_solved()
verdict = VerificationVerdict.VERIFIED_CORRECT if oracle_ok else VerificationVerdict.VERIFIED_WRONG
lease.finish(verification=verdict)
```

### Исполнимый сценарий и ручная CLI-сверка

```bash
# 13 контрольно-вариантных сценариев (F1–F9 ложные выигрыши, F10 стена, полный контроль)
BROXY_FEEDBACK=0 "$HOME/.local/bin/vint-ramshift" --quick --disposable --reserve-bytes 33554432 -- \
    bash -ceu '
        test -O "$TMPDIR" && test "$(stat -f -c %T "$TMPDIR")" = tmpfs || exit 70
        export UV_CACHE_DIR="$TMPDIR/uv-cache" UV_PYTHON_DOWNLOADS=never
        export PYTHONPYCACHEPREFIX="$TMPDIR/pycache"
        uv run --offline --no-project --no-env-file python3 -I -B tools/efficiency_pilot/scenario.py
    '

# Ручной цикл CLI для испытания:
# pilot.py lab trial init [--bypass unobserved|controller_observed] [--tokens unmeasured|api_usage|pinned_tokenizer]
# pilot.py lab trial begin control|variant
# pilot.py lab trial call-before control|variant pairs|logs|raw|local|other
# pilot.py lab trial call-after control|variant pairs|logs|raw|local|other complete|partial|failed|unknown [--purpose P] [--bytes N|unmeasured] [--ms N|unmeasured]
# pilot.py lab trial finish control|variant OUTCOME VERIFICATION ACK [--cause C] [--zero-read] [--zero-broxy-call] [--raw-fallback] [--ms N|unmeasured]
# pilot.py lab trial expire control|variant
# pilot.py lab trial status [control|variant]
# pilot.py lab trial compare
```
