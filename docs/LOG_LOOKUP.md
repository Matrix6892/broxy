# Выбор стратегии чтения журналов Broxy и отдельный учёт `log facts`

Этот документ задаёт рабочие правила выбора операции чтения сохранённого журнала (`log facts`, `log grep`, `log slice`), ограниченный запасной ход без знания номеров строк заранее, раздельный учёт `log facts` и `grep_view` в `efficiency1`, а также честные границы выигрыша.

## 1. Правила выбора стратегии (`tools/log_lookup.py`)

Универсального инструмента для всех вопросов нет. Неверный первый запрос добавляет лишние чтения и байты. Маршрутизатор `tools/log_lookup.py` выбирает первый вызов по закрытому типу вопроса `QueryKind`:

| Тип вопроса (`QueryKind`) | Первый вызов Broxy | Когда выигрывает | Когда проигрывает |
|---|---|---|---|
| `key_fields` (известный ключ сущности + 1..32 структурированных поля) | `broxy log facts --field F1 --field F2 ... -C 4 --max-bytes B --limit N -- "$ref" "$key"` | Длинные строки KV/JSONL, вложенные пути `a.b`, многострочный JSON, продолжения с отступом, далёкие связанные строки (`d >= 8`). Отбрасывает лишние колонки и соседние ключи (`k01` не путается с `k010`). | Короткие чистые строки при `d = 0` (физический предел ~1.1x-1.5x); неоднозначные/обрезанные строки требуют дочитывания. |
| `exact_text` (буквальная фраза, подстрока или regex без структуры `ключ + поля`) | `broxy log grep -C 0 --max-bytes B --limit N -- "$ref" "$pattern"` | Regex-альтернации, текст в кавычках внутри записи с чужим ID, имена ключей JSON, подстроки URL/путей, одиночная строка без продолжений. Решительно бьёт `log facts`. | Если нужные поля разнесены по длинным строкам или строкам продолжения (`-C 0` теряет продолжения). |
| `context_window` (диагностика компилятора, traceback, diff вокруг якоря) | `broxy log grep -C N --max-bytes B --limit N -- "$ref" "$pattern"` | Нужны строки до и после совпадения за один запрос (`N >= 1`). Бьёт и `facts` (не захватывает предшествующий контекст обычного текста), и `grep -C 0` (требует второй `slice`). | Если нужен только набор полей по ключу на широких строках (тянет лишние соседние строки). |
| `addressed_slice` (известный диапазон строк, например из `[SECTIONS]` или подсказки `stderr`) | `broxy log slice --max-bytes B -- "$ref" A..B` (или `--raw` для одной строки) | Точный диапазон строк уже известен; сворачивает подряд идущие повторы (`8..32: repeat`) и не цепляет одноимённые совпадения в других частях журнала. | Если номера строк неизвестны заранее (последовательное чтение чанками кратно дороже). |

## 2. Где `grep` лучше `facts` (контрпримеры)

Слепое применение `log facts` вместо `log grep` приводит к промахам (`no matches`), лишним вызовам или раздуванию ответа:

1. **Регулярные выражения и альтернации** (`error\[E0(308|425)\]`): `log facts` намеренно экранирует ключ как буквальный токен и возвращает `no matches`. `log grep -C 0` находит обе строки за 1 вызов.
2. **Текст в кавычках внутри записи с другим первичным ID** (`id=999 message="timeout connecting to db-primary"`): для защиты от ложных подтверждений `log facts` не связывает фразу в кавычках с чужим владельцем записи (`no matches`). `log grep -C 0` находит строку сразу.
3. **Имена ключей JSON** (`"retry_budget":`): `log facts` сознательно игнорирует совпадения в именах ключей JSON. `log grep -C 0` находит строку за 1 вызов.
4. **Подстроки составных путей/идентификаторов** (`/api/v2/checkout` внутри полного URL): строгие границы токена в `log facts` отвергают подстроку (`no matches`), тогда как `log grep -C 0` находит совпадение за 1 вызов.
5. **Одиночная строка в плотном блоке с отступами без `--field`**: `log facts` без `--field` использует `-C 4` и приклеивает последующие строки-продолжения, кратно раздувая ответ по сравнению с `log grep -C 0`.
6. **Контекст до и после совпадения** (ошибка компилятора, traceback, hunk diff): `log facts` в обычном тексте не привязывает предшествующие строки и останавливается на префиксах уровня/времени; `log grep -C N` забирает нужное окно за 1 вызов.

## 3. Ограниченный запасной ход без оракула

`tools/log_lookup.py` работает без скрытых номеров строк и без бесконечных циклов:

- Жёсткий бюджет `LookupBudget(max_calls, max_total_bytes, max_slice_span)` ограничивает число запросов и суммарный объём `stdout + stderr`.
- Все переходы строятся только по фактическим уведомлениям Broxy в `stderr`:
  - `long value truncated at line N` / `clipped line at N` -> один адресный `broxy log slice --raw -- "$ref" N..N`;
  - `incomplete block at line N` -> один повтор `log facts --from max(1, N-16) -C 32`, при повторной неполноте один ограниченный `slice`;
  - `ambiguous: conflicting field ... at lines L1, L2` -> один ограниченный `slice` по указанному диапазону для сверки владельца и контекста;
  - `match limit` / `byte limit` с `--from M` -> продолжение со смещения `M` в пределах `max_calls`;
  - `no matches` / `missing fields` для `key_fields` -> один ограниченный `log grep -C 0` по экранированному ключу.
- Ошибки валидации и JSON-сводка `LookupResult.to_summary_dict()` не выводят ключи, шаблоны, имена полей, ссылки и строки журнала (только закрытые коды и счётчики байтов/вызовов).

## 4. Раздельный учёт `log facts` и `grep_view` в `broxy-cli`

### Совместимость старых счётчиков и откат без ложного приписывания

- Основная схема `0.2.7-efficiency1.json` (`.archive.json`, `-overflow.json`, `-overflow.archive.json`) остаётся строго байт-совместимой со старой сборкой (`deny_unknown_fields`, закрытый набор из 16 `Operation`). В `counts.operations` вызов `Command::LogFacts` по-прежнему входит в `grep_view`, чтобы:
  - откат на предыдущую сборку (`old -> new -> old -> new` в одном каталоге состояния) не ломал разбор файлов;
  - существующие потребители (`tools/efficiency_pilot/pilot.py`, тесты `LegacyDay`) оставались совместимы.
- `0.2.7-efficiency1-reasons*`, `0.2.7-storage1*` и `0.2.7-losses1.json` не меняют свои закрытые схемы и перечисления.
- Новая дополнительная пара суточных сумм `0.2.7-efficiency1-facts.json` (дневной предел 4 КиБ, архив 96 КиБ на 30 насыщенных суток, права `0600`) и резервный шард `0.2.7-efficiency1-facts-overflow.json` (те же лимиты) записываются **только** при двойном opt-in (`BROXY_FEEDBACK=1` и `BROXY_EFFICIENCY=1`) и **только** для операций группы `Operation::GrepView`, после успешной записи `0.2.7-efficiency1`.
- В дополнительном файле хранятся только закрытые категории и суммы `u64` без ключей, имён полей, шаблонов, путей и ссылок:
  - `LogViewKind`: `grep_view` (нумерованный `log grep -C`/`--from`/`--max-bytes`), `log_facts_projected` (`log facts` с `--field`), `log_facts_key_only` (`log facts` без `--field`);
  - `views[kind]`: `{calls, complete, output_bytes}`;
  - `retry_reasons[kind][reason]` и `drill_reasons[kind][reason]`.
- Снимок чтения `read_efficiency_snapshot` читает `efficiency1`, `reasons` и `facts` (основной и overflow шарды) под одной согласованной блокировкой без разорванных снимков.

### Посуточное замыкание и честные статусы (`metrics.log_views`)

Отчёт `broxy feedback efficiency` добавляет в оба окна (`last_7_days`, `last_30_days`) секцию `log_views` (сырые суммы компаньона) и `metrics.log_views` (точные суммы в `u128` до насыщения `u64` и консервативные интервалы Мански `[lower, upper]`):

- `status = "complete"`: в каждом дне окна сумма компаньона (`grep_view + log_facts_projected + log_facts_key_only`) точно совпадает с `counts.operations.grep_view` по вызовам, полным выдачам, байтам и таблицам причин (`unattributed = 0`, границы схлопываются в точку).
- `status = "unavailable"`: в окне есть старые записи `grep_view`, но нет данных компаньона (чистая история старой сборки). Весь объём показан в `unattributed`, доля `log_facts` и `grep_view` честно дана интервалом `[0.0, 1.0]` без домысливания истории.
- `status = "partial"`: смешанные данные старой и новой сборки (например, при откате и повторном обновлении) или пропуск записи компаньона. Известные вызовы новой сборки разнесены точно, старые записи остаются в `unattributed`, а границы `share_of_views`, `byte_share_of_views`, `share_of_logs`, `byte_share_of_logs` гарантированно накрывают истинную долю.
- `status = "inconsistent"`: обнаружено противоречие хотя бы в одном дне (например, компаньон превышает `counts.operations.grep_view` или нарушены внутренние инварианты, включая взаимно гасящиеся ошибки `+k / -k` в разных днях). Производные доли и `unattributed` выводятся как `null`.

### JSON-пути для проверки пар `старый -> новый -> старый -> новый`

В каждом окне `last_7_days` и `last_30_days` отчёта `broxy feedback efficiency` (четыре корневых ключа `build`, `utc_day`, `last_7_days`, `last_30_days` и `storage.{status,efficiency,reasons}` сохраняются без изменений):

| JSON-путь (внутри `last_7_days` / `last_30_days`) | Значение и инвариант при чередовании версий |
|---|---|
| `counts.operations.grep_view.{calls,complete,output_bytes}` | Прежний суммарный счётчик `Operation::GrepView` (включая `log facts`), строго совместим со старой сборкой и `tools/efficiency_pilot/pilot.py`. |
| `counts.retry_reasons.grep_view`, `counts.drill_reasons.grep_view` | Прежние матрицы причин для `Operation::GrepView` (только 16 закрытых операций v1). |
| `log_views.views.{grep_view,log_facts_projected,log_facts_key_only}` | Сырые суммы компаньона `0.2.7-efficiency1-facts*` по вызовам, записанным новой сборкой. |
| `log_views.{retry_reasons,drill_reasons}.<kind>.<reason>` | Сырые матрицы причин компаньона по трём закрытым видам `LogViewKind`. |
| `metrics.log_views.status` | `complete` (только новая сборка или 0 вызовов), `unavailable` (только старая история), `partial` (чередование старый/новый или пропуск записи компаньона), `inconsistent` (противоречие хотя бы в одном дне). |
| `metrics.log_views.total_views.{calls,complete,output_bytes}` | Точная (`u128`) сумма `counts.operations.grep_view` по окну (`null` при переполнении `u64`). |
| `metrics.log_views.unattributed.{calls,complete,output_bytes}` | Точная разность `total_views - (grep_view + log_facts)` — старые вызовы без домысливания метода (`0` при `complete`, весь объём при `unavailable`, `null` при `inconsistent`). |
| `metrics.log_views.{grep_view,log_facts,log_facts_projected,log_facts_key_only}` | Наблюдённые `calls`, `complete`, `output_bytes`, классы переделок (`forced_rework_calls`, `planned_check_calls`, `task_fix_calls`, `unknown_rework_calls`) и интервалы Мански `share_of_views`, `byte_share_of_views`, `share_of_logs`, `byte_share_of_logs` (`{lower, upper}`, где `upper` прибавляет `unattributed`). |

## 5. Воспроизводимые команды проверки и замера

```sh
# 1. Автономные юнит-тесты маршрутизатора (без живых данных, в RAMshift)
~/.local/bin/vint-ramshift --quick -- uv run --offline --no-project python3 -I -B tools/log_lookup_tests.py -v

# 2. Реальный CLI-стенд: все 5 классов задач (включая все неудачные поиски и запасные ходы) + сверка efficiency1
~/.local/bin/vint-ramshift --pool 2 -- bash -euo pipefail -c '
  CLI="$CARGO_TARGET_DIR/debug/broxy"
  BROXY_TEST_CLI="$CLI" uv run --offline --no-project python3 -I -B tools/log_lookup_tests.py -v
  uv run --offline --no-project python3 -I -B tools/log_lookup_matrix.py "$CLI" --facts
'

# 3. Пример прямого запуска маршрутизатора на сохранённой ссылке журнала
uv run --offline --no-project python3 -I -B tools/log_lookup.py \
  --cli "$CLI" --ref "$log_ref" --json facts --key ord01 --field status --field amount
```

## 6. Измерения и честные пределы

*(Раздел обновляется строго по результатам реального прогона `tools/log_lookup_matrix.py --facts` на собранном из этого коммита `broxy`.)*

### Известные пределы (где 10x математически или структурно невозможен)

1. **Короткие чистые строки при `d = 0` (`short_d0_floor`)**: когда вся полезная запись уже занимает ~40-70 байт на одной строке, минимальный проверенный ответ не может быть в 10 раз короче (физический предел информационного объёма, выигрыш ~1.1x-1.5x).
2. **Конфликт значений одного поля (`ambiguous_conflicting_field`)**: при двух разных значениях `status` для одного ключа проверенный ответ обязан дочитать исходные строки через ограниченный `slice`, что добавляет второй вызов и его байты.
3. **Обрезанная строка (`[line clipped]`) или длинное значение (`> 256` байт)**: проекция честно сообщает о потере хвоста и платит за один адресный `slice --raw N..N`.
4. **Высокий многострочный JSON выше окна `-C 4`**: первый вызов `facts` возвращает `incomplete block at line N`, затем запасной ход расширяет контекст (`-C 32`) со смещения `max(1, N-16)`; в общую цену входят оба вызова.
5. **Оценка байтов CLI != биллинговые токены модели**: бенчмарк измеряет фактические байты `stdout + stderr` всех вызовов CLI до проверенного ответа, а не расход токенов или латентность LLM.
