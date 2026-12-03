#!/usr/bin/env bash
# shield — установщик личной защиты сервера от сканеров.
# Запуск:  bash <(curl -fsSL https://raw.githubusercontent.com/imslan/shield/main/install.sh)
# Повторный запуск (или shield upgrade) обновляет программу, настройки и статистика сохраняются.
set -euo pipefail

REPO="${SHIELD_REPO:-imslan/shield}"
# ветка: явно (SHIELD_BRANCH=dev) или та, с которой shield уже установлен; по умолчанию main
BRANCH="${SHIELD_BRANCH:-$(cat /opt/shield/branch 2>/dev/null || true)}"
BRANCH="${BRANCH:-main}"
RAW="https://raw.githubusercontent.com/${REPO}/${BRANCH}"
JSD="https://cdn.jsdelivr.net/gh/${REPO}@${BRANCH}"
UPGRADE="${SHIELD_UPGRADE:-}"             # shield upgrade: без вопросов и без меню в конце
OUT_PRESET="${SHIELD_OUT:-}"              # режим выхода без вопроса: off|vk|basic|strong|max|auto
APP_DIR=/opt/shield
BIN=/usr/local/bin/shield
UNIT_DIR=/etc/systemd/system

B=$'\e[1;34m'; G=$'\e[32m'; C=$'\e[36m'; Y=$'\e[33m'; R=$'\e[31m'; D=$'\e[2m'; N=$'\e[0m'
info() { printf '  %sℹ%s %s\n' "$C" "$N" "$*"; }
ok()   { printf '  %s✓%s %s\n' "$G" "$N" "$*"; }
warn() { printf '  %s!%s %s\n' "$Y" "$N" "$*"; }
die()  { printf '  %s✗%s %s\n' "$R" "$N" "$*" >&2; exit 1; }

TTY=""
if [ -z "$UPGRADE" ] && [ -r /dev/tty ] && [ -w /dev/tty ]; then TTY=/dev/tty; fi

choose() {   # вопрос «1 Да / 2 Нет», по умолчанию Да
  local a=""
  printf '\n  %s\n  %s1)%s Да %s— по умолчанию%s\n  %s2)%s Нет\n' "$1" "$C" "$N" "$D" "$N" "$C" "$N"
  if [ -n "$TTY" ]; then read -r -p "  ▸ " a <"$TTY" || true; fi
  [ "${a:-1}" != "2" ]
}

fetch() {        # fetch ФАЙЛ КУДА: рядом с установщиком, иначе GitHub, иначе jsDelivr
  local name="$1" dest="$2"
  if [ -n "$HERE" ] && [ -f "$HERE/$name" ]; then cp "$HERE/$name" "$dest"; return 0; fi
  curl -fsSL "$RAW/$name" -o "$dest" 2>/dev/null || curl -fsSL "$JSD/$name" -o "$dest"
}

# ── проверки ─────────────────────────────────────────────────────────────────
[ "$(id -u)" -eq 0 ] || die "Запустите от root: sudo -i, затем команду установки ещё раз."
[ -r /etc/os-release ] || die "Не удалось определить систему."
. /etc/os-release
case "${ID:-}:${VERSION_ID:-}" in
  ubuntu:22.04|ubuntu:24.04|debian:12) ok "Система: ${PRETTY_NAME}" ;;
  *) warn "Система «${PRETTY_NAME:-неизвестна}» не проверялась (поддерживаются Ubuntu 22.04, 24.04 и Debian 12)."
     choose "Всё равно продолжить?" || exit 1 ;;
esac
command -v systemctl >/dev/null || die "Нужен systemd."

# ── пакеты ───────────────────────────────────────────────────────────────────
info "Ставлю пакеты: nftables, python3, curl…"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null || warn "apt-get update завершился с ошибкой, продолжаю"
apt-get install -y -qq nftables python3 curl ca-certificates >/dev/null || die "Не удалось поставить пакеты."
ok "Пакеты на месте: $(nft --version 2>/dev/null | head -n1), $(python3 --version 2>&1)"

# ── программа ────────────────────────────────────────────────────────────────
mkdir -p "$APP_DIR"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || true)"
OLD_VERSION="$("$BIN" --version 2>/dev/null || true)"
[ -n "$HERE" ] && [ -f "$HERE/shield.py" ] || info "Скачиваю shield из ${REPO}…"
fetch shield.py "$APP_DIR/shield.py.new" || die "Не скачал shield.py из ${REPO} (GitHub и jsDelivr недоступны)."
fetch categories.json "$APP_DIR/categories.json.new" || die "Не скачал categories.json из ${REPO}."
python3 - "$APP_DIR/shield.py.new" "$APP_DIR/categories.json.new" <<'PY' || die "Скачанные файлы повреждены."
import ast, json, sys
ast.parse(open(sys.argv[1], encoding="utf-8").read())
c = json.load(open(sys.argv[2], encoding="utf-8"))
assert isinstance(c.get("lists"), dict) and "gov" in c["lists"]
PY
mv -f "$APP_DIR/categories.json.new" "$APP_DIR/categories.json"
echo "$BRANCH" >"$APP_DIR/branch"
[ "$BRANCH" = "main" ] || warn "Установка из ветки «$BRANCH» (тестовая). Вернуться на main: shield upgrade main"
mv -f "$APP_DIR/shield.py.new" "$APP_DIR/shield.py"
chmod 755 "$APP_DIR/shield.py"
ln -sf "$APP_DIR/shield.py" "$BIN"
if [ -n "$OLD_VERSION" ] && [ "$OLD_VERSION" != "$("$BIN" --version)" ]; then
  ok "shield обновлён: $OLD_VERSION → $("$BIN" --version)"
else
  ok "Команда shield установлена: версия $("$BIN" --version)"
fi

# ── службы systemd ───────────────────────────────────────────────────────────
cat >"$UNIT_DIR/shield.service" <<'EOF'
[Unit]
Description=shield: правила защиты от сканеров (загрузка при старте)
After=network-pre.target nftables.service
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/bin/shield apply

[Install]
WantedBy=multi-user.target
EOF

cat >"$UNIT_DIR/shield-update.service" <<'EOF'
[Unit]
Description=shield: обновление списков сетей
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/shield update --timer
TimeoutStartSec=45min
EOF

cat >"$UNIT_DIR/shield-update.timer" <<'EOF'
[Unit]
Description=shield: обновление списков дважды в сутки

[Timer]
OnCalendar=*-*-* 07:40:00 UTC
OnCalendar=*-*-* 19:40:00 UTC
RandomizedDelaySec=20min
Persistent=true

[Install]
WantedBy=timers.target
EOF

cat >"$UNIT_DIR/shield-stats.service" <<'EOF'
[Unit]
Description=shield: сбор статистики и самопроверка правил

[Service]
Type=oneshot
ExecStart=/usr/local/bin/shield collect
Nice=10
EOF

cat >"$UNIT_DIR/shield-stats.timer" <<'EOF'
[Unit]
Description=shield: сбор статистики раз в 3 минуты

[Timer]
OnBootSec=2min
OnUnitActiveSec=3min
AccuracySec=20s

[Install]
WantedBy=timers.target
EOF

# не дублировать записи о блокировках в /var/log/syslog и kern.log (если стоит rsyslog)
if [ -d /etc/rsyslog.d ]; then
  cat >/etc/rsyslog.d/30-shield.conf <<'EOF'
# shield: записи о заблокированных попытках хранятся в журнале systemd, сюда не дублируем
:msg, contains, "shield-in: " stop
:msg, contains, "shield-out: " stop
EOF
  systemctl restart rsyslog 2>/dev/null || true
fi

systemctl daemon-reload
systemctl enable shield.service >/dev/null 2>&1
systemctl enable --now shield-update.timer shield-stats.timer >/dev/null 2>&1

# ── настройка ────────────────────────────────────────────────────────────────
if [ -z "$UPGRADE" ]; then
  printf '\n  %sЗащита от сканеров и утечек IP%s\n  %s──────────────────────────────────────────────%s\n' "$B" "$N" "$D" "$N"
  info "Сети госорганов и сканеров не увидят ваших портов: новые соединения из них отбрасываются. SSH открыт всегда."
  info "На выход можно закрыть VK, сервисы РФ или всю РФ — чтобы они не узнали IP сервера через VPN-клиентов."
  info "Списки собираются на сервере из RIPE NCC и AS_Network_List дважды в сутки."
  echo
fi

info "Собираю списки сетей (обычно 1–3 минуты; если RIPE отвечает медленно — дольше, ход будет виден)…"
"$BIN" update || warn "Не все списки собрались — повторю по расписанию (или вручную: shield update)."

if [ -f /etc/shield/config.json ]; then
  ok "Найдены прежние настройки — оставляю их как есть."
  "$BIN" apply || warn "Правила не применились — подробности: shield status"
else
  # Ошибка или автооткат защиты входа не должны обрывать установку: дальше ещё вопрос про выход
  if choose "Включить защиту от сканеров?"; then
    if [ -n "$TTY" ]; then "$BIN" on <"$TTY" || warn "Защита входа не включена — включить позже: shield on"
    else "$BIN" on --yes || warn "Защита входа не включена — включить позже: shield on"; fi
  else
    "$BIN" off --quiet || true
  fi
  # режим выхода: задан заранее (SHIELD_OUT=max …) или подбирается вопросами «да/нет»; без терминала — «Только VK»
  printf '\n  %sЧто закрыть на выход%s %s— сменить можно в любой момент: shield → 2%s\n' "$B" "$N" "$D" "$N"
  if [ -n "$OUT_PRESET" ] && [ "$OUT_PRESET" != "auto" ]; then
    "$BIN" out "$OUT_PRESET" || warn "Режим выхода не включён — меню: shield → 2"
  elif [ -n "$TTY" ]; then
    "$BIN" out auto <"$TTY" || warn "Режим выхода не включён — меню: shield → 2"
  else
    "$BIN" out vk || warn "Режим выхода не включён — меню: shield → 2"
  fi
fi
systemctl start shield.service >/dev/null 2>&1 || true

echo
ok "Готово. Меню: shield    Состояние: shield status    Справка: shield --help    Обновить: shield upgrade"
if [ -n "$TTY" ]; then
  printf '  Нажмите Enter, чтобы открыть меню '
  read -r _ <"$TTY" || true
  exec "$BIN" <"$TTY" >"$TTY" 2>&1
fi