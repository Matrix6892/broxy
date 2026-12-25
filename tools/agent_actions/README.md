# Автоматическая разметка действий агентов Broxy (`tools/agent_actions`)

Компактный встраиваемый адаптер владельца шага на стандартной библиотеке Python 3.10+ (без внешних зависимостей, без записи файлов и без shell). Адаптер живёт в памяти процесса агента, автоматически передаёт в доверенный CLI Broxy метки `efficiency1` из явного жизненного цикла шага и при закрытии шага ровно один раз отправляет исход через `feedback step --case <...>`.

## Гарантии и границы

- **Без угадывания.** Адаптер никогда не выводит цель, причину, смену режима или исход шага из кода возврата, аргументов `argv`, порядка соседних вызовов или времени.
- **Только конкретный доверенный CLI без shell.** Путь к CLI обязан быть абсолютным и указывать на исполняемый файл; запуск идёт через `subprocess.run([cli, *args], shell=False)`.
- **Без записи данных и без мутации `os.environ`.** В памяти хранятся только закрытые категории и счётчики (`StepReceipt`); команды, аргументы, ссылки, ID, пути и выводы не сохраняются. Для каждого вызова создаётся новая копия словаря `env`.
- **Уважение двойного opt-in и запретов.** Сбор считается включённым только когда в окружении одновременно заданы `BROXY_FEEDBACK=1` и `BROXY_EFFICIENCY=1`. Адаптер никогда не включает сбор за пользователя и не перезаписывает запрет (`0` или отсутствие флага).
  - При использовании обёрток вроде `broxy-vint`, которые выставляют флаги внутри себя, явно передавайте `BROXY_FEEDBACK=1` и `BROXY_EFFICIENCY=1` в окружение процесса-агента (или `env` адаптера), когда сбор разрешён, и `0` при отключении.
- **Изоляция отказов телеметрии.** Ошибка, ненулевой код, потеря подтверждения или таймаут `feedback step` никогда не перекрывают результат или исключение владельца, а адаптер никогда не повторяет ни команду владельца, ни `feedback step`.

## Быстрый старт и интеграция

```python
from agent_actions import BroxyActions, LabelProtocol, Reason, Switch

# Для нового CLI с BROXY_EFFICIENCY_ACTION (по умолчанию):
actions = BroxyActions("/abs/path/to/broxy")

# Для старых сборок CLI без BROXY_EFFICIENCY_ACTION:
# actions = BroxyActions("/abs/path/to/broxy", protocol=LabelProtocol.LEGACY_PAIR)

with actions.step() as step:
    # Обычные независимые вызовы остаются initial (не считаются повтором по порядку).
    run_res = step.call(["run", "--", "pytest", "-q"])
    # Плановая проверка: verify + planned.
    check_res = step.check(["run", "--", "git", "status", "-s"])

    if run_res.returncode == 0 and check_res.returncode == 0:
        step.confirm_solved()
    else:
        # Запрос подробностей: drill + явная причина.
        step.read(["log", "slice", handle, "1..40"], reason=Reason.MISSING_DETAIL)
        # Явно объявленная повторная попытка (одиночный повтор или блок из нескольких команд).
        with step.retry_attempt(reason=Reason.WRONG_REQUEST):
            retry_res = step.call(["run", "--raw", "--", "pytest", "-q"], switch=Switch.TO_RAW)
        if retry_res.returncode == 0:
            step.confirm_solved()
        else:
            step.mark_unresolved()

# После выхода из блока результат доставки доступен в памяти (без команд и логов):
# step.receipt -> StepReceipt(outcome=..., delivery=..., calls=..., ...)
```

Типовой способ встраивания в раннер агента:

1. Создайте один объект `BroxyActions(trusted_cli, protocol=...)` при инициализации инструментального раннера.
2. На каждый логический шаг агента открывайте `with actions.step() as step:` у единственного владельца шага.
3. Отобразите операции раннера на четыре метода:
   - обычное новое действие -> `step.call(args, switch=...)`;
   - плановая проверка -> `step.check(args, switch=...)`;
   - дочитывание подробностей -> `step.read(args, reason=..., switch=...)`;
   - повторная попытка -> `step.repeat(args, reason=..., switch=...)` или блок `with step.retry_attempt(reason=...):`.
4. По прямому решению владельца зафиксируйте исход: `confirm_solved()`, `mark_unresolved()`, `abandon()`, `mark_confirmation_lost()` или `mark_unknown()`. Если шаг прикреплён к задаче не с начала попыток, передайте `complete_lifecycle=False` либо вызовите `step.mark_lifecycle_incomplete()`.

## Протокол переменных окружения

Перед каждым запуском адаптер удаляет из копии окружения дочернего процесса любые унаследованные `BROXY_EFFICIENCY_ACTION`, `BROXY_EFFICIENCY_PURPOSE`, `BROXY_EFFICIENCY_REASON` и `BROXY_EFFICIENCY_SWITCH`. Это исключает утечку старых меток и перехват `BROXY_EFFICIENCY_ACTION` старой парой `PURPOSE`/`REASON`, которая в новом CLI имеет приоритет.

| Метод адаптера | `protocol="action"` (`BROXY_EFFICIENCY_ACTION`) | `protocol="legacy_pair"` (`PURPOSE`, `REASON`) |
|---|---|---|
| `step.call(...)` вне `retry_attempt` | `start` | `initial`, `unknown` |
| `step.check(...)` | `check` | `verify`, `planned` |
| `step.read(..., reason=unknown)` | `read` | `drill`, `unknown` |
| `step.read(..., reason=<R>)` | `read:<R>` | `drill`, `<R>` |
| `step.repeat(..., reason=unknown)` | `repeat` | `retry`, `unknown` |
| `step.repeat(..., reason=<R>)` | `repeat:<R>` | `retry`, `<R>` |
| `step.call(...)` внутри `retry_attempt(reason=<R>)` | `repeat` или `repeat:<R>` | `retry`, `<R>` |

Допустимые значения `Reason`: `planned`, `missing_detail`, `capture_gap`, `reference_unavailable`, `filter_failure`, `child_failure`, `wrong_request`, `changed_input`, `other`, `unknown`.

`BROXY_EFFICIENCY_SWITCH` задаётся только при явной передаче параметра `switch` (`unchanged`, `to_raw`, `to_summary`, `to_triage`, `other`, `unknown`); при `switch=None` переменная очищается.

## Конечный автомат шага (FSM)

Владелец состояния один (`StepMachine` в `model.py`, чистая модель Sans-I/O без I/O). Начальное состояние: `OPEN`, `calls=0`, `had_recovery=False`, `lifecycle_complete=complete_lifecycle`, `declared=None`.

| Состояние | Событие | Условие | Новое состояние | Эффект / исход |
|---|---|---|---|---|
| `OPEN` | `call` / `check` / `read` / `repeat` | Аргументы и метки валидны, CLI запущен | `OPEN` | `calls += 1`; `declared = None` (сброс устаревшего подтверждения); `had_recovery = True` для `repeat` или `read` с `reason != planned` |
| `OPEN` | `retry_attempt(reason)` | Нет активного `retry_attempt` | `IN_RETRY(reason)` | Внутренний `call()` кодируется как `retry` с `reason`; `check()` и `read()` сохраняют явный тип |
| `IN_RETRY` | выход из `retry_attempt` | Нормальный или через исключение | `OPEN` | Возврат к `initial` для следующих независимых `call()` |
| `IN_RETRY` | вложенный `retry_attempt` | Всегда | `IN_RETRY` | Отказ `StepStateError` |
| `OPEN` / `IN_RETRY` | `confirm_solved` / `mark_unresolved` / `abandon` / `mark_confirmation_lost` / `mark_unknown` | Шаг открыт | То же | Фиксация явного `declared` |
| `OPEN` / `IN_RETRY` | `mark_lifecycle_incomplete` | Шаг открыт | То же | Монотонное `lifecycle_complete = False` (запрещает `first_pass`/`recovered`) |
| `OPEN` / `IN_RETRY` | `close()` / `__exit__` | `calls == 0` (пустой шаг) | `CLOSED` | `feedback step` не вызывается; `outcome=None`, `delivery=skipped_empty` |
| `OPEN` / `IN_RETRY` | `close()` / `__exit__` | `calls > 0`, opt-in выключен или `collected_calls == 0` | `CLOSED` | `feedback step` не вызывается; `delivery=skipped_disabled` |
| `OPEN` / `IN_RETRY` | `close()` / `__exit__` | `calls > 0`, opt-in включён | `CLOSED` | Ровно один вызов `feedback step --case <outcome>`, ошибки изолированы; `delivery` in `{confirmed, failed, lost}` |
| `CLOSED` | `close()` | Повторное закрытие | `CLOSED` | Идемпотентный возврат сохранённого `StepReceipt` без повторного вызова CLI |
| `CLOSED` | любой вызов или мутация | Всегда | `CLOSED` | Отказ `StepClosedError` до запуска CLI |

Правило вычисления `<outcome>` при `calls > 0`:

- `confirm_solved()` и `lifecycle_complete == True` и `had_recovery == False` -> `first_pass` (включает независимые `call`, плановые `check` и `read(..., reason=planned)`).
- `confirm_solved()` и `lifecycle_complete == True` и `had_recovery == True` -> `recovered`.
- `confirm_solved()` при `lifecycle_complete == False` -> `unknown`.
- `mark_unresolved()` -> `unresolved`.
- `abandon()` -> `abandoned`.
- `mark_confirmation_lost()` или `mark_unknown()` -> `unknown`.
- Выход без события исхода при необработанном исключении -> `abandoned` (исходное исключение всегда пробрасывается дальше).
- Нормальный выход без события исхода (незавершённый шаг) -> `unknown`.

## Проверка в RAMshift

Из корня репозитория (только Python stdlib, fake-CLI в `$TMPDIR`, без Cargo):

```sh
~/.local/bin/vint-ramshift --quick --disposable -- bash -ceu '
    test -O "$TMPDIR" && test "$(stat -f -c %T "$TMPDIR")" = tmpfs || exit 70
    export PYTHONPYCACHEPREFIX="$TMPDIR/pycache"
    uv run --offline --no-project --no-env-file python3 -B -m unittest discover -s tools/agent_actions -v
    uv run --offline --no-project --no-env-file python3 -B tools/agent_actions/examples.py
'
```
