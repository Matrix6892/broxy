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
| `~/.local/bin/vint-ramshift -- "$kit/drill-isolated.sh" "$src" "$bin" "$ort"` | Изолированный сквозной стенд в RAM (`TMPDIR`), без доступа к живому `HOME`, `XDG`, D-Bus и сети: проверяет упаковку (`pack.py`), `stage`, `verify`, `apply`, `rollback`, `gc --keep`, `broxy-healthcheck.sh` и `systemd-analyze --user verify`. |
| `"$kit/rollout.sh" stage <ver> "$src" "$bin" "$ort" "$SRC_SHA" "$BIN_SHA" "$ORT_SHA"` | Упаковка неизменяемого релиза через `pack.py` в `~/.local/share/broxy/releases/<ver>` с записью provenance-пина в `~/.local/share/broxy/seals/<ver>.json`. Все три SHA-256 берутся из независимо одобренного реестра сборки. |
| `"$kit/rollout.sh" verify <ver>` | Повторная проверка `SHA256SUMS` релиза, `seals/<ver>.json`, `broxy-gate2d check-policy` и изолированной пробы `broxy.gate2.v1`. |
| `"$kit/rollout.sh" status` | Проверка активной версии, целостности снимка отката, состояний `broxy-gate2d.service` и `broxy-proxy.service`, а также ответа живого PID. |
| `"$kit/rollout.sh" apply <ver> [profile]` | Снимок текущей конфигурации и юнитов в `backups/`, атомарная замена `current`, патч `broxy.toml`, перезапуск сервисов, проверка готовности; при сбое — автоматический откат. |
| `"$kit/rollout.sh" rollback` | Предварительная проверка снимка и предыдущего релиза, затем точное побайтовое восстановление конфигурации, юнитов, ссылки `current` и состояний сервисов. |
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
   - любой релиз из `rollout.json` и всей цепочки отката (`active`, `previous_release` и более глубокие ссылки `backups/*/meta.json`);
   - `N` самых свежих валидных запечатанных релизов;
   - ничего за пределами `releases/` (`seals/`, `backups/`, `rollout.json` не трогаются).
   - *Примечание по цепочке `apply`:* при последовательных переходах `v1 -> v2 -> ... -> vN`
     без отката все исторические релизы в цепочке `backups/*/meta.json` остаются защищёнными
     для многошагового `rollback`; `gc` в этом случае освобождает только загруженные (`stage`),
     но не применявшиеся или уже откаченные релизы.
4. При незавершённом переходе (`phase` = `applying`/`restoring`), повреждённом снимке отката,
   рассогласовании `current` с `rollout.json`, наличии симлинка или неподписанного каталога
   внутри `releases/` команда завершается с ошибкой и ничего не удаляет.

### 1.3 Установка Zero-Trace таймера мониторинга

Шаблоны `broxy-healthcheck.sh`, `broxy-healthcheck.service` и `broxy-healthcheck.timer`
лежат внутри комплекта и **не устанавливаются автоматически**.

Что проверяет `broxy-healthcheck.sh`:
- запускает `broxy doctor --json` (с поддержкой переменных `BROXY_BIN`, `BROXY_CONFIG` и
  совместимым откатом на `broxy doctor` для сборок 0.2.7 без `--json`);
- снимает `ActiveState`, `SubState`, `NRestarts`, `MemoryCurrent`, `MemoryMax` у
  `broxy-gate2d.service` и `broxy-proxy.service` через `systemctl --user show`;
- требует `ActiveState=active` для обоих юнитов и строго `MemoryCurrent < 85%` от `MemoryMax`
  (когда предел конечен; при `MemoryMax=infinity` проверка предела памяти пропускается);
- печатает **ровно одну** компактную JSON-строку со строго разрешёнными кодами статуса
  (`0` — здоров, ненулевой код — деградация/сбой) и **никогда** не выводит текст запросов,
  токены, секреты или содержимое `broxy.toml`.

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
- [ ] Пользовательские юниты `~/.config/systemd/user/broxy-gate2d.service`, `broxy-proxy.service.d/20-gate2d.conf`, `broxy-healthcheck.service`, `broxy-healthcheck.timer`.
- [ ] Контрольный файл комплекта `deploy/vint-broxy-rollout-20261225/SHA256SUMS` и SHA коммита репозитория.
- [ ] **Не включать в общий незашифрованный архив:** приватные ключи локального MITM CA (`root-key.pem`) и одноразовые сокеты из `$XDG_RUNTIME_DIR` (ключ CA хранится по отдельному регламенту либо перевыпускается заново).

### 2.3 Пример создания и проверки внешней шифрованной копии

```bash
set -euo pipefail
umask 077
stamp=$(date -u +%Y%m%dT%H%M%SZ)
tmp=$(mktemp -d /tmp/broxy-backup.XXXXXXXX)
trap 'rm -rf -- "$tmp"' EXIT

# Считаем конфиг относительно XDG_CONFIG_HOME (или ~/.config) и данные из ~/.local/share/broxy
cfg_root="${XDG_CONFIG_HOME:-$HOME/.config}"
stage="$tmp/bundle"
mkdir -p "$stage/config" "$stage/share"
cp -a "$cfg_root/broxy" "$stage/config/"
cp -a "$cfg_root/systemd/user/broxy-gate2d.service" \
      "$cfg_root/systemd/user/broxy-proxy.service.d" \
      "$stage/config/"
for unit in broxy-healthcheck.service broxy-healthcheck.timer; do
    [[ -f "$cfg_root/systemd/user/$unit" ]] && cp -a "$cfg_root/systemd/user/$unit" "$stage/config/"
done
cp -a "$HOME/.local/share/broxy/rollout.json" \
      "$HOME/.local/share/broxy/seals" \
      "$HOME/.local/share/broxy/backups" \
      "$stage/share/"

archive="broxy-state-$stamp.tar.zst"
out="$archive.gpg"

# 1. Упаковать только конфигурацию, пины, состояние выкатки и юниты (без сокетов и тяжёлых моделей)
tar --zstd -cf "$tmp/$archive" -C "$stage" .

# 2. Зашифровать (gpg есть на Vint; при наличии age можно использовать age -r <PUBKEY>)
gpg --symmetric --cipher-algo AES256 --output "$tmp/$out" "$tmp/$archive"
(cd "$tmp" && sha256sum "$out" > "$out.sha256")

# 3. Перенести "$tmp/$out" и "$tmp/$out.sha256" на внешний защищённый носитель / удалённое хранилище
# 4. Проверка восстановления в чистый временный каталог (на стороне оператора):
#    sha256sum --strict -c "$out.sha256"
#    gpg --decrypt "$out" | tar --zstd -tf -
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
   repo=/srv/agents/agent-home/.t3-vint/projects/broxy
   wt=/srv/agents/agent-home/.t3-vint/worktrees/broxy/<task-slug>
   git -C "$repo" fetch origin
   git -C "$repo" worktree add -b <branch-name> "$wt" origin/main
   ```
3. **Сборки, `broxy-gate` и тесты — только через управляемый RAM-пул `vint-ramshift`.**
   `vint-ramshift` сам назначает `CARGO_TARGET_DIR=<slot>/cargo` и `TMPDIR=<slot>/tmp` в
   RAM-арене `/mnt/vint-build-arena/agent/` — не переопределяйте `CARGO_TARGET_DIR` для
   `--pool=2` и не копите `target/` внутри worktree на XFS:
   ```bash
   export wt=/srv/agents/agent-home/.t3-vint/worktrees/broxy/<task-slug>

   # Быстрые проверки / clippy / fplint в тёплом пуле:
   ~/.local/bin/vint-ramshift --quick --pool=2 -- \
       bash -lc 'cd "$1" && cargo clippy --workspace --all-targets --offline --locked -- -D warnings' _ "$wt"

   # Быстрый прогон broxy-gate (использует $TMPDIR и $CARGO_TARGET_DIR пула):
   ~/.local/bin/vint-ramshift --pool=2 -- \
       bash -lc 'cd "$1" && cargo run --offline --locked -p broxy-gate -- run --profile quick --json' _ "$wt"

   # Релизная сборка в одноразовом слоте: скопировать артефакты ДО выхода (слот удаляется при завершении):
   out_dir=/mnt/vint-build-arena/agent/broxy-release-<tag>
   mkdir -p "$out_dir"
   ~/.local/bin/vint-ramshift --disposable --reserve-bytes 2147483648 -- \
       bash -lc 'cd "$1" && cargo build --release --offline --locked -p broxy-cli -p broxy-gate2d && cp -a "$CARGO_TARGET_DIR/release/broxy" "$CARGO_TARGET_DIR/release/broxy-gate2d" "$2/"' _ "$wt" "$out_dir"
   ```
   При получении кода `75` от `vint-ramshift` не запускайте параллельный обход напрямую на диске —
   дождитесь освобождения слота или проверьте `~/.local/bin/vint-ramshift --stats`.
4. **Уборка завершённых worktree после слияния обязательна.**
   Заброшенные worktree засоряют `.git/worktrees/` и замедляют операции Git:
   ```bash
   repo=/srv/agents/agent-home/.t3-vint/projects/broxy
   wt=/srv/agents/agent-home/.t3-vint/worktrees/broxy/<task-slug>

   # Убедиться, что нет незакоммиченных правок и ветка влита в origin/main:
   git -C "$wt" status --short
   git -C "$repo" branch --merged origin/main

   # Удалить worktree, почистить метаданные и удалить влитую локальную ветку:
   git -C "$repo" worktree remove "$wt"
   git -C "$repo" worktree prune
   git -C "$repo" branch -d <branch-name>
   ```
   Перед удалением ветки, которая не влита в `origin/main`, сначала проверьте статус PR и
   при необходимости сохраните патч или получите подтверждение владельца.
