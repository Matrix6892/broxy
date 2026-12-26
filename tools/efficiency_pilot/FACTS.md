# Локализация разрывов цепочки фактов (`pilot-facts-v1.json`)

Прежний учёт `efficiency1` и `trial` видел только метку `missing_detail` и
относил все такие дочитывания к `broxy_forced`. Это смешивало реальную потерю
факта в фильтре Broxy с пятью другими причинами: новым вопросом после первого
вызова, отсутствием факта в исходнике, обрезкой на клиенте, пропуском уже
доставленного факта в итоговом ответе и лишним повторным чтением.

Новый модуль `tools/efficiency_pilot/fact_*.py` закрывает этот класс ложных
обвинений фильтра без повторного запуска команд, без правки существующего
`trial` и без записи текстов, идентификаторов, ключей или их хешей на диск и в
ошибки.

## Модель 4 стадий и 7 замкнутых исходов

Контроллер задаёт проверяемое условие (`FactCondition`) **строго до первого
вызова Broxy** и до наблюдения любых байтов стадий. Как только начинается
первый вызов Broxy (`on_call_before`) или передаётся первая стадия (`observe_*`),
список предвызовных условий запечатывается (`pre_call_sealed`). После этого
`declare_condition` отклоняется (`Refusal("pre_call_sealed")`), а новые вопросы
фиксируются отдельно через `record_new_question`.

Одно и то же монотонное условие проверяется локально в памяти на стадиях
`source -> broxy_first -> client_visible`, и (при необходимости с отдельным
заранее заданным предикатом ответа) на `final_answer`. Сразу после проверки
сырые байты отбрасываются; в `pilot-facts-v1.json` попадают только закрытые
совместные целые суммы.

| Исход (`CHAIN_OUTCOMES`) | Условие доказательства | Вина фильтра Broxy |
|---|---|---|
| `new_question` | Вопрос появился после запечатывания предвызовного списка | Исключена (ложное обвинение) |
| `absent_in_source` | `source = absent`, и нет противоречия `broxy_first/client = present` | Исключена (ложное обвинение) |
| `lost_in_filter` | `source = present`, `broxy_first = absent`, и `client != present` | Доказана |
| `lost_in_client` | `source != absent`, `broxy_first = present`, `client = absent` | Исключена (ложное обвинение) |
| `delivered_not_used` | `source != absent`, `broxy_first = present`, `client = present`, `answer = absent` | Исключена (ложное обвинение) |
| `success` | `source != absent`, `broxy_first = present`, `client = present`, `answer = present` | Исключена (при `missing_detail` это лишнее чтение) |
| `unknown` | Нет достаточных доказательств (9 закрытых причин в `UNKNOWN_REASONS`) | Зависит от причины `unknown` |

### Честная неизвестность (`UNKNOWN_REASONS`) и границы вины фильтра

Каждая запись `unknown` получает ровно одну закрытую причину:

- **Не исключают вину фильтра (`FILTER_POSSIBLE_UNKNOWN_REASONS`):**
  `unverifiable_question`, `source_unobserved` (исходник недоступен без повтора
  команды, а в первой выдаче Broxy факта нет), `broxy_first_unobserved`,
  `incomplete_capture`, `evaluator_error`, `stage_inversion` (нарушение
  монотонности, например `source = absent` при `broxy_first = present`),
  `step_incomplete`. Все они расширяют верхнюю границу `filter_loss_rate_bounds`.
- **Исключают вину фильтра (`FILTER_EXONERATED_UNKNOWN_REASONS`):**
  `client_visible_unobserved` и `final_answer_unobserved`. В обоих случаях
  первая выдача Broxy уже чисто подтвердила `broxy_first = present` без
  противоречий с исходником, поэтому фильтр точно не потерял факт, даже если
  видимую клиенту выдачу или итоговый ответ не удалось пронаблюдать.

Если шаг получил жалобу `missing_detail` (через `read:missing_detail`,
`repeat:missing_detail` или `note_missing_detail`), но контроллер не задал ни
одного условия и ни одного `new_question`, при завершении шага автоматически
записывается `unknown (unverifiable_question)` (`checks.undeclared_unknown`),
чтобы такие шаги нельзя было незаметно пропустить.

## Приватность и контракты хранения

- Файл `pilot-facts-v1.json` лежит рядом с `pilot-steps-v1.json` в приватном
  каталоге ветки (`0700`, вне `.git`), имеет права `0600`, предел 32 КиБ,
  читается через `O_NOFOLLOW` с проверкой `st_nlink == 1` и `uid`, пишется
  атомарно под неблокирующим `flock` (`Busy` при занятости).
- Схема содержит только закрытые перечисления, целые счётчики `0 <= n < 2^64`
  и целые сутки UTC (`start`, `last`). Никаких текстов, аргументов, ссылок,
  ключей, паттернов, путей, имён полей, точных меток времени или хешей на диске,
  в `repr()`/`str()` и в исключениях `Refusal`.
- Ошибки пользовательского предиката перехватываются и переводятся в
  `unknown (evaluator_error)` без сохранения текста исключения.
- В ядре (`fact_schema.py`, `fact_predicates.py`, `fact_ledger.py`,
  `fact_compare.py`) нет импортов хеширования и нет запуска подпроцессов:
  команды никогда не выполняются повторно.
- Запись выполняется только при явном двойном согласии (`BROXY_FEEDBACK=1` и
  `BROXY_EFFICIENCY=1`), согласованном с `BroxyActions`/`Step` и `StepLease`.
  Чтение (`load`, `status`, `compare`) и `expire` после 30-дневного окна
  работают с выключенными флагами сбора.

## Импортируемый интерфейс для контроллера и интеграции с `trial`

Модули поддерживают оба способа импорта (`from efficiency_pilot import fact_*`
и прямой `import fact_*` из каталога `tools/efficiency_pilot`).

### Наблюдение реального шага контроллером

```python
from agent_actions import BroxyActions, Reason, VerificationVerdict
from efficiency_pilot.fact_ledger import DetailClaim, FactTrialAdapter
from efficiency_pilot.fact_predicates import FactCondition
from efficiency_pilot.step_ledger import TrialStore

store = TrialStore(trial_root, sample="lab", env=pilot_env)
facts = FactTrialAdapter(store)
arm = facts.arm("variant")
actions = BroxyActions(cli, env={**pilot_env, "XDG_STATE_HOME": str(arm.root)})

cond = FactCondition.for_stages(
    evidence=FactCondition.key_value("value", "cobalt"),
    answer=FactCondition.literal("cobalt", whole_word=True),
)

with arm.step(actions, conditions=[cond]) as session:
    # Необязательно: если исходник уже есть локально без повтора команды.
    session.observe_source(raw_source_bytes)

    # Первый вызов запечатывает предвызовные условия и сам передаёт
    # CompletedProcess в observe_broxy_first без повтора команды.
    first = session.call(["run", "--", "task"])
    session.observe_client_visible(client_render(first.stdout))

    # Поздний новый вопрос фиксируется отдельно и не обвиняет фильтр:
    # nq = session.record_new_question(claim=DetailClaim.MISSING_DETAIL)
    session.confirm_solved()

session.observe_final_answer(final_answer_text)
session.lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT)
```

Поддерживаются также три альтернативных способа подключения:
- `lease = arm.begin_step(conditions=[...], auto_finish=False)` +
  `with actions.step(observer=lease) as step:` + явный `lease.observe_broxy_first(res)`;
- `arm.observe_step(existing_trial_lease, conditions=[...])` для уже открытого
  `StepLease` до первого вызова;
- `FactArmLedger.init(private_dir, sample="lab", env=env)` в автономном режиме
  без `TrialStore`, а также `arm.observer_factory(conditions_factory=...)`.

### Интеграция с `step_compare.py` и `trial_cli.py`

Для склейки в `step_compare` / `trial_cli` без лишней связности доступны чистые
Sans-I/O функции в `fact_compare.py` и обёртка в `FactTrialAdapter`:

- `fact_compare.summarize_fact_arm(fact_state, day=day)` принимает `dict | None`
  (отсутствующий `pilot-facts-v1.json` даёт `status: "missing"`).
- `fact_compare.reconcile_fact_arm_with_trial(fact_state, trial_arm_state, day=day)`
  сверяет `pilot-facts-v1.json` с `pilot-steps-v1.json`, выявляет
  ненаблюдаемые шаги (`unobserved_trial_steps`) и неучтённые `missing_detail`
  (`unobserved_missing_detail_calls`) и честно расширяет
  `trial_wide_missing_detail_filter_loss_bounds`.
- `fact_compare.compare_fact_arms(control_summary, variant_summary)` и
  `fact_compare.compare_trial_facts(ctrl_fact, ctrl_trial, var_fact, var_trial, day=day)`
  выдают интервальные дельты `deltas_variant_minus_control` и вердикт
  `filter_blame_verdict` (`false_filter_accusation_exposed`,
  `filter_loss_improvement`, `filter_loss_regression`,
  `silent_filter_loss_regression`, `non_filter_regression`, `inconclusive`,
  `missing_fact_observation`).
- `FactTrialAdapter(store).status(arm_name=None, day=day)` и
  `FactTrialAdapter(store).compare(day=day)` выполняют чтение и сравнение при
  выключенных флагах сбора.

## Измеренный синтетический результат (`fact_benchmark.py`)

Проверка на синтетической матрице в RAM (`vint-ramshift --quick --disposable`,
`uv run --offline --no-project --no-env-file python3 -B`, 0 живых данных, 0
повторов команд):

- **Минимальные пары (смена ровно 1 переменной):** 7 из 7 пар прошли
  (`absent_in_source` vs `lost_in_filter`, `lost_in_filter` vs `lost_in_client`,
  `lost_in_client` vs `delivered_not_used`, `delivered_not_used` vs `success`,
  `pre_call` vs `new_question`, `source=present` vs `source=unknown`,
  согласованная цепочка vs `stage_inversion`).
- **Сравнение на 10 синтетических шагах с `read:missing_detail`:**
  - Запуски CLI: ожидалось 20, выполнено 20 (`zero_reruns_proven: true`).
  - Прежний `efficiency1`: все 10 из 10 `missing_detail` отнесены к вынужденным
    переделкам (5 из 5 проверяемых не-фильтровых случаев ложно обвинили фильтр).
  - `FactTrialAdapter`:
    - доказанная потеря в фильтре: `2` (`1` сжатие на полной выдаче с
      восстановлением в ответе, `1` отказ выдачи без восстановления);
    - доказанные ложные обвинения фильтра: `5` (`new_question: 1`,
      `absent_in_source: 1`, `lost_in_client: 1`, `delivered_not_used: 1`,
      избыточный `missing_detail` при `success: 1`), число ложных обвинений на
      проверяемых не-фильтровых случаях снижено с `5/5` до `0/5`;
    - `unknown` с оправданием фильтра: `1` (`client_visible_unobserved`, где
      первая выдача Broxy уже содержала факт);
    - `unknown` без оправдания фильтра: `2` (`source_unobserved: 1`,
      `unverifiable_question: 1`);
    - итоговые границы доли вины фильтра среди `missing_detail`: `[0.2, 0.4]`
      вместо `1.0`, границы доли ложных обвинений: `[0.6, 0.8]` (точная сумма
      границ равна `1.0`).

## Честные ограничения

1. **Стена отсутствующего исходника без повтора команды:** если контроллер
   оборачивает `broxy run -- <cmd>` без локальной копии сырого вывода и не
   может (и не должен) перезапускать команду, то при `broxy_first = absent`
   невозможно различить `absent_in_source` и `lost_in_filter`. Система честно
   пишет `unknown (source_unobserved)`. При этом если `broxy_first = present`,
   разрывы `lost_in_client`, `delivered_not_used` и `success` доказываются и
   без исходника.
2. **Непроверяемые вопросы:** субъективные или открытые вопросы без локального
   детерминированного предиката не локализуются и фиксируются как
   `unknown (unverifiable_question)`.
3. **Специфичность предиката:** локальный предикат проверяет то условие,
   которое задал контроллер, а не произвольную смысловую эквивалентность
   свободного текста. Если `source` не наблюдается, слишком широкий предикат
   может сработать на служебную строку; при наблюдаемом `source` такое
   расхождение ловится как `stage_inversion`, а опция `broxy_stream="stdout"`
   отделяет вывод команды от диагностических строк stderr.
4. **Плата за приватность:** `pilot-facts-v1.json` хранит только агрегированные
   суммы без привязки к отдельным событиям, поэтому по одному сохранённому
   файлу нельзя восстановить конкретную задачу или строку.
5. **Область измерений:** результаты `fact_benchmark.py` получены на
   синтетических прогонах с локальным имитатором CLI и не оценивают качество
   модели или долю `missing_detail` на реальных рабочих задачах.

## Воспроизведение проверки в RAM на Vint

```bash
"$HOME/.local/bin/vint-ramshift" --quick --disposable --reserve-bytes 16777216 -- \
  bash -ceu '
    test -O "$TMPDIR" && test "$(stat -f -c %T "$TMPDIR")" = tmpfs || exit 70
    export PYTHONPYCACHEPREFIX="$TMPDIR/pycache"
    uv run --offline --no-project --no-env-file python3 -B -m unittest \
      tools/efficiency_pilot/test_fact_chain.py \
      tools/efficiency_pilot/test_fact_privacy.py \
      tools/efficiency_pilot/test_fact_trial_integration.py -v
    uv run --offline --no-project --no-env-file python3 -B tools/efficiency_pilot/fact_benchmark.py
  '
```
