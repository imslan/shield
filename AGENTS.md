# AGENTS.md — руководство для ИИ-агентов и разработчиков

Этот файл — главный источник контекста о проекте для любого агента (Claude Code, Codex, Cursor и т. п.).
Читать **перед** любыми изменениями. Историю работ вести в [AGENTS-HISTORY.md](AGENTS-HISTORY.md).

---

## 1. Что это за проект

**shield** — личный фаервол-«щит» для VPN-сервера (3x-ui / Xray / VLESS Reality, SOCKS5, WireGuard,
AmneziaWG), который ставится рядом с VPN на хост с Ubuntu 22.04/24.04 или Debian 12.

Задача — фильтровать соединения сервера по спискам сетей: вход — по списку блокировки, выход — по выбранным категориям:

| Направление | Что делает | Где в коде |
|---|---|---|
| **Вход** | Новые соединения из сетей списка `gov` и своих добавок молча отбрасываются (`drop`) — порты «не видны». SSH открыт всегда. | `render_rules()` → цепочка `pre` |
| **Выход** | Сервер (Xray/3x-ui) и VPN-клиенты (WG/AWG/Docker) не открывают **новые** соединения к выбранным категориям сетей (режимы: только VK / базовый / усиленный / вся РФ / свой набор) → трафик к этим сервисам через сервер не идёт. | `render_rules()` → `out_local`, `out_fwd`; `PROFILES` |
| **Списки** | Собираются **на сервере** дважды в сутки по `categories.json` из RIPEstat, базы RIPE, статистики RIPE NCC, DNS и готовых списков (C24Be, mrixs); кэш, проверки, откат. | `update_lists()`, `build_lists()`, `Sources` |
| **Статистика** | Логи nft (`shield-in:` / `shield-out:`) → journald → SQLite, графики в TUI. | `collect()`, `stats_rows()` |
| **Самовосстановление** | Каждые 3 мин проверяет, что таблица на месте и порты SSH не изменились. | `collect()` |

Важно: это **не** маскировка трафика (это задача протокола) —
только фильтрация по известным адресам. Конфиг 3x-ui/Xray shield **не трогает** (решение владельца):
только nftables; маршрутизация «РФ напрямую» настраивается на клиентах (Happ/Incy).

Как устроены списки — [docs/lists.md](docs/lists.md).

Язык проекта: **русский** — интерфейс, сообщения, комментарии, README, коммиты допустимы на русском/англ.

---

## 2. Структура репозитория

```
shield.py     ~2850 строк, весь продукт: CLI + curses-TUI + nftables + сборка списков + статистика. Только stdlib.
categories.json  описание списков (компании → asn/org/domains/url/country); сервер подтягивает свежее при update.
install.sh    установщик/обновлятор: пакеты, /opt/shield, systemd-юниты, rsyslog-фильтр, первичная настройка.
tests/        unittest без зависимостей и без сети; `nft -c` — если от root.
.github/workflows/check.yml  CI: синтаксис shield.py, install.sh, categories.json; раздел версии в CHANGELOG.md.
.github/workflows/release.yml  тег vX.Y.Z → релиз на GitHub с описанием из CHANGELOG.md.
CHANGELOG.md  что нового по версиям («## X.Y.Z — дата», пункты «- …»); раздел новой версии shield показывает в меню.
README.md     пользовательская документация (рус.).
LICENSE       BSD-2-Clause.
AGENTS.md     этот файл.
AGENTS-HISTORY.md  журнал сессий агентов и изменений.
CLAUDE.md     указатель для Claude Code → импортирует AGENTS.md.
docs/         lists.md (как устроены списки); PLAN-*.md (планы) — только локально.
```

**Только локально (в `.gitignore`):** `AGENTS-HISTORY.md`, `tests/` и `docs/PLAN-*.md` — их нет в git (нет бэкапа и истории),
не удалять. CI на GitHub (`.github/workflows/check.yml`) проверяет только синтаксис; тесты — локально.

**Ветки.** `main` = канал обновлений: серверы 1.1 тянут `categories.json` из своей ветки при каждом
`shield update`, установка и `shield upgrade` — тоже. Ветка сервера хранится в `/opt/shield/branch`
(`current_branch()`/`self_mirrors()`). Разработка — в `dev`, тест на сервере `shield upgrade dev`, после
проверки — слияние в `main`, тег `vX.Y.Z` (по тегу `release.yml` сам создаёт релиз). В `main` напрямую не коммитить.
Новая версия = `VERSION` в `shield.py` + раздел в `CHANGELOG.md`: серверы узнают о ней по `VERSION` в своей ветке.

Python-зависимости запрещено добавлять
без обсуждения: программа должна работать на «голом» сервере с системным `python3` (3.10 на Ubuntu 22.04).

---

## 3. Развёртывание на сервере (что делает install.sh)

| Путь | Назначение |
|---|---|
| `/opt/shield/shield.py` | программа |
| `/opt/shield/categories.json` | описание списков, установленное с программой |
| `/usr/local/bin/shield` | симлинк → `/opt/shield/shield.py` (константа `SELF`) |
| `/etc/shield/config.json` | настройки (`DEFAULTS` в коде) |
| `/etc/shield/exceptions.txt` | исключения (allow) — никогда не блокируются ни на вход, ни на выход |
| `/etc/shield/custom.txt` | свои добавки — блок входа |
| `/var/lib/shield/lists/<имя>.txt` (+ `.prev.txt`) | собранные списки (`LISTS`) и предыдущая версия для отката |
| `/var/lib/shield/categories.json` | свежее описание списков из репозитория (берётся то, у которого больше `updated`) |
| `/var/lib/shield/cache/` | кэш источников: `asn-*`, `org-*`, `country-*`, `url-*` (TTL/срок годности — `CACHE_TTL`/`CACHE_STALE`) |
| `/var/lib/shield/meta.json` | состояние: даты, ошибки, `warnings`, `applied_ssh`, `applied_dns`, `auto_rollback`, `healed_at`… |
| `/var/lib/shield/ruleset.nft` | последний сгенерированный ruleset |
| `/var/lib/shield/stats.db` | SQLite (WAL): таблицы `hits`, `ips` |
| `/var/lib/shield/journal.cursor` | курсор journald для `collect` |
| `/run/shield.lock` | flock — сериализация всех операций |
| `/etc/rsyslog.d/30-shield.conf` | не дублировать логи блокировок в syslog |

systemd-юниты (тексты — внутри `install.sh`):

- `shield.service` — oneshot `shield apply` при загрузке.
- `shield-update.timer/.service` — `shield update --timer`, 07:40 и 19:40 UTC (±20 мин), лимит 45 мин.
- `shield-stats.timer/.service` — `shield collect` раз в 3 мин.
- `shield-rollback` — **транзиентный** (`systemd-run --on-active=120`) — `shield off --auto`,
  если пользователь не подтвердил доступ по SSH после включения защиты.

---

## 4. Архитектура shield.py (по разделам файла)

1. **Константы**: `VERSION`, пути, `REPO`/`SELF_MIRRORS` (обновление и categories.json), адреса RIPE,
   `CACHE_TTL`/`CACHE_STALE`, каталог `LISTS`/`OUT_LISTS`/`TITLES`/`SHORT`/`DESC`, `PROFILES`, `DEFAULTS`.
2. **Файлы/настройки**: `write_atomic`, `load_config` (= `DEFAULTS` ∪ `config.json` + **миграция**
   `vk_block` → `out`), `save_config` (пишет и `vk_block` — для отката на 1.0). `Lock` — flock, до 120 с.
3. **Сети**: `parse_networks`, `usable` (не служебные, IPv4 ≥ /8, IPv6 ≥ /16), `collapse`/`collapse_all`,
   `subtract`, `NetIndex` (бинарный поиск по большим наборам), `mirrors_for` (GitHub → jsDelivr), `check_ip`.
4. **Сборка списков**: `load_catalog` (categories.json: свежий из репо или установленный, по `updated`),
   источники `fetch_asn`/`fetch_org`/`fetch_url`/`fetch_country`/`resolve`, класс `Sources` (кэш + последняя
   удачная копия при сбое), `build_lists` (компании → домены по правилу `domain_nets` → exclude/include/never),
   `update_lists` (проверки `min` и `min_keep_ratio`, `.prev`, применение, откат при ошибке nft),
   `rollback_lists`.
5. **SSH**: `ssh_ports` — `sshd -T`, `sshd_config(.d)`, `ss -tlnp`, `ssh.socket`, `ssh_ports_extra`; иначе `{22}`.
6. **nftables**: `render_rules` генерирует **всю** таблицу `inet shield`; `apply_rules` → `ruleset.nft`,
   `nft -c -f`, `nft -f` (атомарно). Нет ни входа, ни выхода — таблица удаляется. `set_flag`/`set_out` —
   меняют конфиг и применяют, при ошибке откатывают. Предохранители: `dns_servers` (DNS сервера — в allow
   автоматически), `own_ips` + `out_conflicts` (IP сервера в закрываемой категории → подтверждение/`--force`).
7. **Статистика**: `collect` (self-heal: нет таблицы / сменились SSH-порты / сменился DNS → apply; разбор
   журнала ядра `LOG_RE`), `buckets`/`stats_rows`/`summary`/`top_scanners`.
8. **TUI** (`TUI`, curses, мин. 80×24): главный экран, «Выход: что закрыть» (`out_screen`),
   «Свой набор» (`custom_screen`, a — все, n — ничего), списки, исключения, статистика, топ, настройки.
   Мутации — через `run_op` (под `Lock`).
9. **CLI**: `status, on, off, out, vk, update, rollback, check, allow, block, stats, top, upgrade,
   apply, collect, uninstall`. `upgrade` качает `install.sh` и запускает с `SHIELD_UPGRADE=1`.
10. **Новая версия**: `check_latest` (номер из `shield.py` ветки сервера + пункты из `CHANGELOG.md`) вызывается
    при каждом `update_lists`, в фоне при открытии меню и по `shield upgrade --check`; ответ — в meta
    (`latest`, `latest_notes`, `latest_at`). Фоновый поток meta не пишет (`remember_latest(save=False)`).
    Экран `upgrade_screen` (клавиша U на главном, меню 8 → 6) → `TUIExit("upgrade")` → `cmd_upgrade` → `execv` меню.

### Сгенерированная таблица `inet shield`

```
sets:   allow_v4/6 (+DNS сервера), gov_v4/6, out_v4/6 (объединение выбранных категорий), custom_v4/6

[enabled]  chain pre   hook prerouting prio -150 (до DNAT → закрывает и проброшенные в Docker порты)
             lo → return; ct established,related → return; saddr ∈ allow → return;
             tcp dport {ssh-порты} → return; saddr ∈ gov|custom → jump block_in
           chain block_in: [limit+log "shield-in: "] counter drop

[out]      chain out_local hook output  prio 0     (сам сервер, Xray/3x-ui); oif lo → return
           chain out_fwd   hook forward prio -150  (WireGuard/AmneziaWG/Docker)
             ct established,related → return  ← ОБЯЗАТЕЛЬНО: иначе ответы клиентам из закрытых сетей режутся
             daddr ∈ allow → return; daddr ∈ out → jump block_out
           chain block_out: [limit+log "shield-out: "] tcp reset / reject
```

`fwd` — ключевое слово nftables, поэтому цепочки `out_local`/`out_fwd`.
Проверено в netns: со строкой `ct established` клиент из закрытой сети подключается, без неё — таймаут.

---

## 5. Инварианты и правила безопасности (НЕ НАРУШАТЬ)

1. **Никогда не терять SSH-доступ.** TCP-порты SSH всегда `return` до блокировок; включение защиты
   интерактивно — с авто-откатом через 2 минуты (`arm_rollback`). Подтверждает доступ только явный ответ, не EOF.
2. **Выход не трогает входящие подключения**: в `out_local`/`out_fwd` первым делом `ct established,related return`.
3. **Сервер не закрывает сам себя**: DNS сервера — в allow автоматически; IP сервера в закрываемой
   категории — только с подтверждением (TUI) или `--force` (CLI).
4. **Не трогать чужие правила и конфиг 3x-ui/Xray.** Только своя таблица `inet shield`.
5. **Атомарность.** Правила — одним `nft -f` после `nft -c`. Файлы — через `write_atomic`. Ошибка → откат.
6. **Битые списки не применяются**: `min` из categories.json, `min_keep_ratio`, `usable()`, `never`,
   `MAX_ORG_IPS`. Не ослаблять без причины.
7. **Все мутации под `Lock`** (реентерабельный в процессе). `upgrade` — без Lock (установщик сам вызывает shield).
   Скачивание списков — **не** под `Lock`, а под `UpdateLock` (`/run/shield-update.lock`): RIPE бывает
   отвечает по 20–40 с на запрос, первая сборка — до 20 мин; `Lock` берётся только в `commit_lists`.
   Поэтому `update_lists` под `Lock` не вызывать: `set_out` сам ничего не качает, списки собирает вызывающий заранее.
8. **Только stdlib**, Python 3.10, **nftables 1.0.2** (Ubuntu 22.04) — новые конструкции nft проверять там.
9. Обновление (`install.sh`/`shield upgrade`) **сохраняет** `/etc/shield` и `/var/lib/shield`; старый
   конфиг 1.0 мигрирует автоматически.
10. Тексты — по-русски, коротко. Атрибуция RIPE NCC, C24Be (BSD-2), mrixs — в README и HELP.

---

## 6. Как проверять изменения

На машине разработки **не применять** правила к живому фаерволу (на ней может стоять настоящий shield!).

```bash
python3 -m py_compile shield.py && bash -n install.sh
python3 -m unittest discover -s tests -v        # от root дополнительно проверяет правила через nft -c
```

Тесты подменяют все пути на временный каталог и источники — на подставные (без сети).
Реальную сборку списков можно прогнать так же — подменив `LISTS_DIR` и передав `Sources(cache_dir=tmp)`
в `build_lists`. Поведение правил на ядре — в отдельных network namespace (`ip netns`), не на хосте.
Полная проверка — только на тестовой VM/VPS с веб-консолью хостинга.

---

## 7. Известные проблемы и бэклог

- [ ] Самовосстановление не замечает частично изменённую таблицу (удалённую цепочку/flush set).
- [ ] Исключаются только **TCP**-порты SSH; UDP/ICMP из сетей списка `gov` отбрасываются — задумано, стоит упомянуть.
- [ ] Статистика «всё время» на деле — последние 12 месяцев.
- [ ] `exceptions.txt` при ручном редактировании не валидируется.
- [ ] Адреса доменов за CDN меняются: в базовом режиме часть сервисов за CDN (НСПК, Rostic's) может
      проскочить — их закрывает усиленный режим (`ru-shield`).
- [ ] Нагрузка на RIPE при большом числе серверов: кэш ASN 20 ч, организаций 7 дней; при росте — подумать
      о публикации готовых списков.
- [ ] Яндекс: узлы CDN и офисы в сетях других операторов заданы в `categories.json` списком `cidr` (по базе RIPE
      на 2026-12-22) — сам не обновляется, пересматривать при ревизии списков. Узлы без записи в RIPE не закрыты.
- [ ] Статистика выхода не разбита по категориям (видно только адрес; категория — через `shield check`).

---

## 8. Порядок работы агента

1. Прочитать этот файл и последние записи в `AGENTS-HISTORY.md`.
2. Перед изменениями — `git status`, понять затронутые инварианты (раздел 5).
3. Менять минимально, в стиле кода (без новых зависимостей, без рефакторинга «заодно»).
4. Проверить по разделу 6.
5. Обновить README (если меняется поведение для пользователя), раздел 7 этого файла и
   **добавить запись в `AGENTS-HISTORY.md`**.
6. Коммитить/пушить только по просьбе пользователя.
