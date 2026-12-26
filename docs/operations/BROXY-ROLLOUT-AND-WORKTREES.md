# Операционный регламент Broxy: выкатка, мониторинг, бэкапы и Git-worktree

Практический регламент эксплуатации комплекта выкатки `deploy/vint-broxy-rollout-20261225/`,
мониторинга Zero-Trace, внешнего шифрованного резервного копирования конфигурации и
многопоточной работы с Git-worktree `broxy` на хосте Vint.

> Все команды установки и переключения на живой сессии выполняет оператор после проверки
> манифестов и согласованного окна. Автоматическая выкатка или повтор внешних действий не допускаются.

---

## 1. Комплект выкатки и сборка мусора (`deploy/vint-broxy-rollout-20261225/`)

Все операции `rollout.sh` выполняются под эксклюзивной блокировкой `flock` на `$HOME`
(код возврата `75` при занятости) и предварительно сверяют `SHA256SUMS` самого комплекта.

### 1.1 Основные команды

| Команда | Назначение |
|---|---|
| `(cd "$kit" && sha256sum --strict -c SHA256SUMS)` | Проверка целостности самого комплекта до любого запуска. |
| `~/.local/bin/vint-ramshift --pool 2 -- "$kit/drill-isolated.sh" "$src" "$bin" "$ort"` | Изолированный сквозной стенд в RAM (`TMPDIR`), без доступа к живому `HOME`, `XDG`, D-Bus и сети: проверяет упаковку (`pack.py`), `stage`, `verify`, `apply`, `rollback`, `gc --keep`, `broxy-healthcheck.sh` и `systemd-analyze --user verify`. |
| `"$kit/rollout.sh" stage <ver> "$src" "$bin" "$ort" "$SRC_SHA" "$BIN_SHA" "$ORT_SHA"` | Упаковка неизменяемого релиза через `pack.py` в `~/.local/share/broxy/releases/<ver>` с записью provenance-пина в `~/.local/share/broxy/seals/<ver>.json`. Все три SHA-256 берутся из независимо одобренного реестра сборки. |
| `"$kit/rollout.sh" verify <ver>` | Повторная проверка `SHA256SUMS` релиза, `seals/<ver>.json`, `broxy-gate2d check-policy` и изолированной пробы `broxy.gate2.v1`. |
| `"$kit/rollout.sh" status` | Проверка активной версии, целостности снимка отката, состояний `broxy-gate2d.service` и `broxy-proxy.service`, а также ответа живого PID. |
| `"$kit/rollout.sh" apply <ver> [profile]` | Снимок текущей конфигурации и юнитов в `backups/`, атомарная замена `current`, патч `broxy.toml`, перезапуск сервисов, проверка готовности; при сбое — автоматический откат. Допускает и сохраняет только приватные QoS-only drop-in в `broxy-gate2d.service.d/*.conf` (закрытый список 12 ресурсных ключей `[Service]`, без симлинков, `Exec*`/`Environment*` и inline `#`/`;`), любые прочие переопределения отклоняются fail-closed. |
| `"$kit/rollout.sh" rollback [--force-offline]` | Предварительная проверка снимка и предыдущего релиза, точное побайтовое восстановление конфигурации, юнитов, ссылки `current` и состояний сервисов, а также обязательная проверка готовности восстановленного `gate2_socket` (`broxy.gate2.v1`, когда `[compliance.ru_152fz] enabled = true`, по аналогии с рантаймом `broxy` где опущенный `enabled` трактуется как `false`) до и после запуска proxy до очистки `rollout.json` (при сбое после старта `broxy-proxy.service` останавливается fail-closed; `--force-offline` только при явном аварийном откате без живого Gate 2). |
| `"$kit/rollout.sh" gc [--keep N] [--dry-run]` | Безопасная очистка устаревших каталогов внутри `~/.local/share/broxy/releases/` (по умолчанию `--keep 2`). |

### 1.2 Правила безопасности `rollout.sh gc`

1. Сначала всегда прогонять сухой запуск, чтобы увидеть точный JSON-план сохранения и удаления:
   ```bash
   kit="$PWD/deploy/vint-broxy-rollout-20261225"
   "$kit/rollout.sh" gc --keep 2 --dry-run
   "$kit/rollout.sh" gc --keep 2
   ```
2. Аргумент `--keep` обязан быть целым положительным числом `>= 1` (`0`, отрицательные числа,
   нецелые значения, булевы строки, повторы и неизвестные флаги отклоняются fail-closed).
3. `gc` **никогда не удаляет**:
   - активный релиз, на который указывает симлинк `~/.local/share/broxy/current`;
   - любой релиз из `rollout.json`, цепочки отката и **любого снимка** в `~/.local/share/broxy/backups/` (включая отсоединённые снимки — перед очисткой проверяются целостность и `meta.json` каждого снимка);
   - `N` самых свежих валидных запечатанных релизов (ранжирование выполняется по убыванию `(mtime каталога релиза, mtime файла seal, лексикографическое имя релиза)`; скачки системных часов или ручной `touch` на каталогах релизов/`seals/` влияют на порядок свежести, поэтому всегда проверяйте план через `--dry-run`);
   - ничего за пределами `releases/` (`seals/`, `backups/`, `rollout.json` не трогаются).
   - *Примечание по цепочке `apply` и снимкам `backups/`:* все релизы, упомянутые в `rollout.json`
     или в любом сохранённом снимке `backups/*/meta.json`, остаются закреплёнными для безопасного
     отката; `gc` освобождает только незакреплённые релизы (например, загруженные через `stage`,
     но не попадавшие в `backups/` или откатанные без последующего снимка поверх них).
4. Перед выбором релизов для удержания/удаления `gc` проверяет **полную целостность**
   запечатанного содержимого каждого каталога в `releases/` (всех файлов `SHA256SUMS`,
   `provenance/`, бинарника, ONNX Runtime и моделей — как в `verify`) и целостность всех
   снимков в `backups/`. При незавершённом переходе (`phase` = `applying`/`restoring`),
   повреждённом релизе или снимке (даже отсоединённом), рассогласовании `current` с
   `rollout.json`, наличии симлинка или неподписанного каталога команда завершается с ошибкой
   и **ничего не удаляет** (повреждённый новый релиз не может вытеснить валидный старый).

### 1.3 Установка Zero-Trace таймера мониторинга

Шаблоны `broxy-healthcheck.sh`, `broxy-healthcheck.service` и `broxy-healthcheck.timer`
лежат внутри комплекта и **не устанавливаются автоматически**.

Что проверяет `broxy-healthcheck.sh`:
- запускает `broxy doctor --json` (с поддержкой переменных `BROXY_BIN`, `BROXY_CONFIG` и
  совместимым откатом на `broxy doctor` для сборок 0.2.7 без `--json`) и требует не только
  код возврата `0`, но и **явного непротиворечивого положительного подтверждения** обоих рубежей:
  `gate2_socket` = `READY` (`"ready"`) **и** `egress_route` = `ALLOWED` (`"allowed"`).
  Пустой JSON `{}`, дублирующиеся ключи, противоречивые значения (`gate2_socket="DEGRADED"` +
  `gate2="ready"`), вложенные нездоровые проверки в объектах и массивах `checks` (включая
  `[{"database":"FAIL"}]`, `[["FAIL"]]`, `false`, `null`), а в текстовом режиме —
  составные/повреждённые токены (`READY/DEGRADED`, `READY-FAIL`), противоречивые итоговые
  и статусные строки (`Overall: OK / FAIL`, `Overall: OK | FAIL code=1`,
  `Status: OK (ERROR)`, `Gate 2 local verifier: READY (DEGRADED)`) и любые маркеры сбоя
  (`DEGRADED`, `UNREACHABLE`, `DENIED`, `BLOCKED`, `FAIL`, `ERROR`, `DISABLED`, `DOWN`,
  `CRITICAL`, `BROKEN`, `FALSE`) в вердиктах отклоняются fail-closed (`exit 1`, `doctor_unhealthy`);
- снимает `ActiveState`, `SubState`, `NRestarts`, `MemoryCurrent`, `MemoryMax` у
  `broxy-gate2d.service` и `broxy-proxy.service` через `systemctl --user show` и пропускает
  `ActiveState`/`SubState` строго через закрытый allowlist стандартных состояний systemd
  (любая неизвестная строка преобразуется в `"unknown"` и переводит проверку в сбой);
- требует `ActiveState=active` для обоих юнитов и строго `MemoryCurrent < 85%` от `MemoryMax`
  (когда предел конечен; при `MemoryMax=infinity` проверка предела памяти пропускается);
- при ручном запуске печатает **ровно одну** компактную JSON-строку (`0` — здоров,
  ненулевой код — деградация/сбой); при запуске с флагом `--quiet-ok` (используется в
  `broxy-healthcheck.service`) успешные 5-минутные проверки проходят тихо, а любой сбой
  всегда пишет структурированную Zero-Trace JSON-строку в journald. Скрипт **никогда**
  не выводит текст запросов, токены, секреты, сырые ответы или содержимое `broxy.toml`.

Установка вручную после согласования:

```bash
kit="$PWD/deploy/vint-broxy-rollout-20261225"
systemd_user="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
mkdir -p "$HOME/.local/bin" "$systemd_user"
install -m 0700 "$kit/broxy-healthcheck.sh" "$HOME/.local/bin/broxy-healthcheck.sh"
install -m 0600 "$kit/broxy-healthcheck.service" "$kit/broxy-healthcheck.timer" "$systemd_user/"
systemd-analyze --user verify --man=no \
    "$systemd_user/broxy-gate2d.service" \
    "$systemd_user/broxy-healthcheck.service" \
    "$systemd_user/broxy-healthcheck.timer"
systemctl --user daemon-reload
systemctl --user enable --now broxy-healthcheck.timer
systemctl --user start broxy-healthcheck.service
systemctl --user list-timers broxy-healthcheck.timer --no-pager
journalctl --user -u broxy-healthcheck.service -n 10 --no-pager
```

Для ручной изолированной проверки можно переопределять `BROXY_BIN`, `BROXY_CONFIG` и
`BROXY_MAX_MEM_PCT` (по умолчанию `85`).

---

## 2. Внешнее шифрованное резервное копирование `~/.config/broxy/` и пинов выкатки

### 2.1 Почему локальный `/srv/archive` недостаточен

На Vint оба каталога `/srv/agents` и `/srv/archive` смонтированы с **одного и того же XFS-тома**
(`/dev/md125`; `/srv/agents` зависит от `/srv/archive`), а корень `/` и `/tmp` находятся на
Btrfs (`/dev/md127`). Локальная копия в `/srv/archive` разделяет с рабочими проектами и
конфигурациями риск отказа одного тома/массива. Поэтому критичное состояние Broxy нужно
хранить во **внешней зашифрованной копии вне хоста** и регулярно проверять её восстановление.

### 2.2 Обязательный чеклист содержимого бэкапа

- [ ] `~/.config/broxy/broxy.toml` — действующая политика, upstream, маршруты, параметры RU-152FZ (режим `0600`).
- [ ] `~/.local/share/broxy/rollout.json` — активная запись транзакции выкатки и ссылка на снимок отката.
- [ ] `~/.local/share/broxy/seals/*.json` — SHA-256 пины релизов (`source`, `binary`, `runtime`, `release`).
- [ ] `~/.local/share/broxy/backups/<active-backup-id>/` — проверенный снимок до последнего `apply` (нужен для `rollback`).
- [ ] Пользовательские юниты `~/.config/systemd/user/broxy-gate2d.service`, `broxy-gate2d.service.d/` (QoS drop-in, например `60-vint-cpu-qos.conf`), `broxy-proxy.service.d/20-gate2d.conf`, `broxy-healthcheck.service`, `broxy-healthcheck.timer`.
- [ ] Контрольный файл комплекта `deploy/vint-broxy-rollout-20261225/SHA256SUMS` и SHA коммита репозитория.
- [ ] **Не включать в общий незашифрованный архив:** приватные ключи локального MITM CA (`root-key.pem`) и одноразовые сокеты из `$XDG_RUNTIME_DIR` (ключ CA хранится по отдельному регламенту либо перевыпускается заново).

### 2.3 Пример создания и проверки внешней шифрованной копии

```bash
set -euo pipefail
umask 077
REPO_DIR="${REPO_DIR:-/srv/agents/agent-home/.t3-vint/projects/broxy}"
KIT_DIR="${KIT_DIR:-${REPO_DIR}/deploy/vint-broxy-rollout-20261225}"
BACKUP_DEST_DIR="${BACKUP_DEST_DIR:?set persistent destination dir outside /tmp staging}"
mkdir -p "$BACKUP_DEST_DIR"
dest_real=$(cd -- "$BACKUP_DEST_DIR" && pwd -P)
stamp=$(date -u +%Y%m%dT%H%M%SZ)
tmp=$(mktemp -d /tmp/broxy-backup.XXXXXXXX)
tmp_real=$(cd -- "$tmp" && pwd -P)
part_out=""
part_sha=""
cleanup() {
    rm -rf -- "$tmp"
    rm -f -- "${part_out:-}" "${part_sha:-}"
}
trap cleanup EXIT
if [[ $dest_real == "$tmp_real" || $dest_real == "$tmp_real"/* ]]; then
    echo "BACKUP_DEST_DIR must be outside temporary staging dir" >&2
    exit 1
fi

# Считаем конфиг относительно XDG_CONFIG_HOME (или ~/.config), данные из ~/.local/share/broxy
# и манифест комплекта + SHA коммита репозитория
cfg_root="${XDG_CONFIG_HOME:-$HOME/.config}"
stage="$tmp/bundle"
mkdir -p "$stage/config" "$stage/share" "$stage/kit"
cp -a "$cfg_root/broxy" "$stage/config/"
cp -a "$cfg_root/systemd/user/broxy-gate2d.service" \
      "$cfg_root/systemd/user/broxy-proxy.service.d" \
      "$stage/config/"
if [[ -d "$cfg_root/systemd/user/broxy-gate2d.service.d" ]]; then
    cp -a "$cfg_root/systemd/user/broxy-gate2d.service.d" "$stage/config/"
fi
for unit in broxy-healthcheck.service broxy-healthcheck.timer; do
    if [[ -f "$cfg_root/systemd/user/$unit" ]]; then
        cp -a "$cfg_root/systemd/user/$unit" "$stage/config/"
    fi
done
cp -a "$HOME/.local/share/broxy/rollout.json" \
      "$HOME/.local/share/broxy/seals" \
      "$HOME/.local/share/broxy/backups" \
      "$stage/share/"
cp -a "$KIT_DIR/SHA256SUMS" "$stage/kit/SHA256SUMS"
git -C "$REPO_DIR" rev-parse HEAD > "$stage/kit/git-commit.txt"

archive="broxy-state-$stamp.tar.zst"
out="$archive.gpg"

# 1. Упаковать только конфигурацию, пины, состояние выкатки, манифест комплекта и юниты,
#    явно исключив приватные ключи (*.pem, *key*), сокеты и тяжёлые модели
tar --zstd --exclude='*.pem' --exclude='*key*' -cf "$tmp/$archive" -C "$stage" .

# 2. Зашифровать (gpg есть на Vint; при наличии age можно использовать age -r "${AGE_PUBKEY}")
gpg --symmetric --cipher-algo AES256 --output "$tmp/$out" "$tmp/$archive"
(cd -- "$tmp" && sha256sum "$out" > "$out.sha256")

# 3. Атомарно перенести зашифрованный архив и .sha256 в постоянный каталог BACKUP_DEST_DIR
#    (через временные файлы на той же ФС + rename) и проверить сумму ДО срабатывания EXIT-ловушки
part_out=$(mktemp "$dest_real/.${out}.tmp.XXXXXXXX")
part_sha=$(mktemp "$dest_real/.${out}.sha256.tmp.XXXXXXXX")
install -m 0600 "$tmp/$out" "$part_out"
install -m 0600 "$tmp/$out.sha256" "$part_sha"
mv -f -- "$part_out" "$dest_real/$out"
part_out=""
mv -f -- "$part_sha" "$dest_real/$out.sha256"
part_sha=""
(cd -- "$dest_real" && sha256sum --strict -c "$out.sha256")
printf 'backup ready: %s/%s\n' "$dest_real" "$out"

# 4. Перенести "$dest_real/$out" и "$dest_real/$out.sha256" на внешний защищённый носитель / удалённое хранилище
# 5. Проверка восстановления в чистый временный каталог (на стороне оператора):
#    (cd -- "$dest_real" && sha256sum --strict -c "$out.sha256")
#    gpg --decrypt "$dest_real/$out" | tar --zstd -tf -
```

После каждой плановой выкатки обновляйте внешнюю копию, сверяйте SHA-256 архива и
раз в цикл проверяйте тестовую распаковку в изолированный каталог (права `broxy.toml` = `0600`,
валидность JSON в `rollout.json` и `seals/*.json`).

---

## 3. Дисциплина Git-worktree для многопоточной работы с `broxy`

В проекте одновременно работают несколько агентов и веток. Нарушение изоляции worktree
приводит к гонкам `git index`, перезаписи чужих правок и перегрузке диска XFS.

### 3.1 Жёсткие правила

1. **Корневой клон `/srv/agents/agent-home/.t3-vint/projects/broxy` — только эталон `main`.**
   **НИКОГДА** не выполняйте `git commit`, `git reset`, `git checkout`, `git stash` или
   прямые правки файлов внутри `/srv/agents/agent-home/.t3-vint/projects/broxy`.
2. **Под каждую задачу — отдельный worktree от `origin/main`** (или явно указанного базового коммита):
   ```bash
   REPO_DIR=/srv/agents/agent-home/.t3-vint/projects/broxy
   TASK_SLUG="${TASK_SLUG:?set task slug}"
   BRANCH_NAME="${BRANCH_NAME:?set branch name}"
   WORKTREE_DIR="/srv/agents/agent-home/.t3-vint/worktrees/broxy/${TASK_SLUG}"
   git -C "${REPO_DIR}" fetch origin
   git -C "${REPO_DIR}" worktree add -b "${BRANCH_NAME}" "${WORKTREE_DIR}" origin/main
   ```
3. **Сборки, `broxy-gate` и тесты — только через управляемый RAM-пул `vint-ramshift --pool 2`.**
   `vint-ramshift` сам назначает `CARGO_TARGET_DIR` и `TMPDIR` внутри управляемого слота
   RAM-арены — не переопределяйте `CARGO_TARGET_DIR`, не создавайте неуправляемых каталогов
   в `/mnt/vint-build-arena/` и не копите `target/` внутри worktree на XFS:
   ```bash
   WORKTREE_DIR="${WORKTREE_DIR:?set worktree path}"

   # Быстрые проверки / clippy / fplint в управляемом тёплом пуле:
   ~/.local/bin/vint-ramshift --quick --pool 2 -- \
       bash -lc 'cd "$1" && cargo clippy --workspace --all-targets --offline --locked -- -D warnings' _ "${WORKTREE_DIR}"

   # Прогон broxy-gate через управляемый пул (использует $TMPDIR и $CARGO_TARGET_DIR пула):
   ~/.local/bin/vint-ramshift --pool 2 -- \
       bash -lc 'cd "$1" && cargo run --offline --locked -p broxy-gate -- run --profile quick --json' _ "${WORKTREE_DIR}"

   # Релизная сборка в управляемом пуле с копированием бинарников в каталог выдачи оператора:
   RELEASE_OUT_DIR="${RELEASE_OUT_DIR:?set operator staging dir outside /mnt/vint-build-arena}"
   mkdir -p "${RELEASE_OUT_DIR}"
   ~/.local/bin/vint-ramshift --pool 2 -- \
       bash -lc 'cd "$1" && cargo build --release --offline --locked -p broxy-cli -p broxy-gate2d && cp -a "$CARGO_TARGET_DIR/release/broxy" "$CARGO_TARGET_DIR/release/broxy-gate2d" "$2/"' _ "${WORKTREE_DIR}" "${RELEASE_OUT_DIR}"
   ```
   При получении кода `75` от `vint-ramshift` не запускайте параллельный обход напрямую на диске —
   дождитесь освобождения слота или проверьте `~/.local/bin/vint-ramshift --stats`.
4. **Уборка завершённых worktree после слияния обязательна.**
   Заброшенные worktree засоряют `.git/worktrees/` и замедляют операции Git:
   ```bash
   REPO_DIR=/srv/agents/agent-home/.t3-vint/projects/broxy
   TASK_SLUG="${TASK_SLUG:?set task slug}"
   BRANCH_NAME="${BRANCH_NAME:?set branch name}"
   WORKTREE_DIR="/srv/agents/agent-home/.t3-vint/worktrees/broxy/${TASK_SLUG}"

   # Убедиться, что нет незакоммиченных правок и ветка влита в origin/main:
   git -C "${WORKTREE_DIR}" status --short
   git -C "${REPO_DIR}" branch --merged origin/main

   # Удалить worktree, почистить метаданные и удалить влитую локальную ветку:
   git -C "${REPO_DIR}" worktree remove "${WORKTREE_DIR}"
   git -C "${REPO_DIR}" worktree prune
   git -C "${REPO_DIR}" branch -d "${BRANCH_NAME}"
   ```
   Перед удалением ветки, которая не влита в `origin/main`, сначала проверьте статус PR и
   при необходимости сохраните патч или получите подтверждение владельца.
