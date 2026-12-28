#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
shield — личная защита сервера от сканеров госсетей и утечек IP через сервисы VK.

  Вход:   новые соединения из сетей госорганов и VK отбрасываются — порты «не видны».
          SSH открыт всегда, чтобы не потерять доступ к серверу.
  Выход:  сервер и VPN-клиенты не могут подключаться к сетям VK — или шире: к госсервисам,
          банкам, магазинам, Яндексу, медиа, вплоть до всей РФ (режимы, см. shield out).
  Списки: собираются на сервере дважды в сутки из RIPE NCC, AS_Network_List и DNS
          по описанию categories.json, проверяются, при сбое остаются прежние.

Списки сетей: https://github.com/C24Be/AS_Network_List (BSD-2-Clause), автор C24Be.
"""

import bisect
import concurrent.futures as cf
import curses
import datetime as dt
import hashlib
import fcntl
import glob
import ipaddress
import json
import locale
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import urllib.request
from collections import Counter, defaultdict
from contextlib import closing

VERSION = "1.2.1"

# ─── пути ────────────────────────────────────────────────────────────────────
SELF = "/usr/local/bin/shield"
APP_DIR = "/opt/shield"
ETC = "/etc/shield"
VAR = "/var/lib/shield"
LISTS_DIR = VAR + "/lists"
CACHE_DIR = VAR + "/cache"
CATALOG_LOCAL = APP_DIR + "/categories.json"
CATALOG_CACHE = VAR + "/categories.json"
CONFIG = ETC + "/config.json"
ALLOW_FILE = ETC + "/exceptions.txt"
CUSTOM_FILE = ETC + "/custom.txt"
META = VAR + "/meta.json"
DB_PATH = VAR + "/stats.db"
CURSOR_FILE = VAR + "/journal.cursor"
RULES_FILE = VAR + "/ruleset.nft"
LOCK_FILE = "/run/shield.lock"
UPDATE_LOCK_FILE = "/run/shield-update.lock"
UNITS = ["shield.service", "shield-update.service", "shield-update.timer",
         "shield-stats.service", "shield-stats.timer"]

TABLE = "shield"
LOG_IN, LOG_OUT = "shield-in: ", "shield-out: "

# ─── репозиторий shield: обновление программы и описание списков ─────────────
REPO = "imslan/shield"
BRANCH_FILE = APP_DIR + "/branch"         # ветка, с которой установлен shield (main или тестовая)
BRANCH_RE = re.compile(r"^[A-Za-z0-9._-][A-Za-z0-9._/-]{0,63}$")
CHANGELOG_FILE = "CHANGELOG.md"           # «что нового» по версиям — показывается перед обновлением

# ─── источники данных для сборки списков ─────────────────────────────────────
RIPESTAT_ASN = "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS%d&sourceapp=shield"
RIPEDB_ORG = ("https://rest.db.ripe.net/search.json?inverse-attribute=org&type-filter=inetnum"
              "&type-filter=inet6num&query-string=%s&flags=no-referenced&flags=no-irt")
DELEGATED = ["https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-latest",
             "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest"]
MAX_ORG_IPS = 1 << 19            # организация крупнее — только с "big": true (не зацепить оператора связи)
CACHE_TTL = {"asn": 20 * 3600, "org": 7 * 86400, "country": 20 * 3600, "url": 0}
CACHE_STALE = {"asn": 7 * 86400, "org": 30 * 86400, "country": 30 * 86400, "url": 7 * 86400}

# ─── списки и режимы выхода ──────────────────────────────────────────────────
LISTS = ["gov", "vk", "ru-gov", "ru-banks", "ru-market", "ru-food", "ru-tech", "ru-media", "ru-shield", "ru-all"]
OUT_LISTS = LISTS[1:]            # gov — только на вход, остальные — на выход
TITLES = {"gov": "госсети и сканеры", "vk": "сети VK", "ru-gov": "госсервисы РФ", "ru-banks": "банки",
          "ru-market": "маркетплейсы и магазины", "ru-food": "общепит и доставка",
          "ru-tech": "Яндекс и IT-сервисы", "ru-media": "медиа и онлайн-кино",
          "ru-shield": "антиDDoS и CDN РФ", "ru-all": "вся РФ"}
SHORT = {"gov": "госсети", "vk": "VK", "ru-gov": "госсервисы", "ru-banks": "банки", "ru-market": "магазины",
         "ru-food": "общепит", "ru-tech": "Яндекс и IT", "ru-media": "медиа", "ru-shield": "антиDDoS/CDN",
         "ru-all": "вся РФ"}
DESC = {"gov": "Сети госорганов, РКН, ГРЧЦ и сканеров (C24Be) — блокируется вход",
        "vk": "ВКонтакте, OK, Mail.ru, Max, Дзен, RuStore, VK Play, VK Cloud",
        "ru-gov": "Госуслуги, ФНС, mos.ru, СФР, РЖД, Почта, ЦБ, НСПК/СБП",
        "ru-banks": "Сбер, Т-Банк, Альфа, ВТБ, Газпромбанк, ПСБ, Совкомбанк, Райффайзен, ЮMoney",
        "ru-market": "Ozon, Wildberries, Авито, X5, Магнит, Лента, ВкусВилл, DNS, М.Видео, аптеки, АЗС",
        "ru-food": "Rostic's, Burger King, Вкусно — и точка, Додо, Теремок, Тануки",
        "ru-tech": "Яндекс (все сервисы, Облако, Метрика), Cloud.ru, Касперский, 2ГИС, BI.ZONE, HH",
        "ru-media": "Rutube, Кинопоиск, ivi, Okko, Wink, Кион, Start, телеканалы, новостные издания",
        "ru-shield": "Qrator, Servicepipe, DDoS-Guard, StormWall, NGENIX, CDNvideo",
        "ru-all": "Все сети, зарегистрированные в России"}
MIN_DEFAULT = {"gov": 100, "vk": 10, "ru-all": 3000}
BASIC = ["vk", "ru-gov", "ru-banks", "ru-market", "ru-food", "ru-tech", "ru-media"]
PROFILES = [("off", "Не закрывать", []), ("vk", "Только VK", ["vk"]), ("basic", "Базовый", BASIC),
            ("strong", "Усиленный", BASIC + ["ru-shield"]), ("max", "Вся РФ", list(OUT_LISTS))]
PROFILE_WHEN = {   # когда выбирать режим — главное, что видит человек в меню
    "max": "У клиентов в Happ/Incy настроено «РФ — напрямую». Рекомендуется: пользователи ничего "
           "не заметят, а сервер не засветится, даже если приложение проскочит мимо маршрутизации.",
    "basic": "Маршрутизации у клиентов нет, весь трафик идёт через VPN. Через VPN перестанут открываться "
             "VK, Госуслуги, банки, Ozon/WB, Яндекс, онлайн-кино — для них VPN придётся выключать.",
    "vk": "Нужен минимум: через VPN не откроется только VK. Банки, Яндекс и маркетплейсы "
          "по-прежнему видят IP сервера.",
    "off": "Сервер сам стоит в России (например, мост в двухзвенной схеме) — закрывать выход не нужно.",
    "strong": "Как базовый, но надёжнее закрывает магазины, общепит и СМИ за антиDDoS-сервисами. "
              "Может задеть и зарубежные сайты за теми же сервисами.",
    "custom": "Свой набор категорий — для тех, кто точно знает, что закрыть."}
OUT_MENU = [("2", "max"), ("3", "basic"), ("4", "vk"), ("5", "off"), ("6", "strong")]   # порядок в меню


DEFAULTS = {"enabled": False, "out": [], "log_enabled": True, "log_rate": 20,
            "retention_days": 90, "min_keep_ratio": 0.5, "ssh_ports_extra": []}

WD = ["пн", "вт", "ср", "чт", "пт", "сб", "вс"]
MONTHS = ["янв", "фев", "мар", "апр", "май", "июн", "июл", "авг", "сен", "окт", "ноя", "дек"]
PORT_NAMES = {22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 443: "https",
              3389: "rdp", 8080: "http", 8443: "https", 1194: "ovpn", 51820: "wg"}

# ─── вывод в консоль ─────────────────────────────────────────────────────────
TTY = sys.stdout.isatty()


def _c(code, s):
    return "\033[%sm%s\033[0m" % (code, s) if TTY else s


def ok(m):
    print("  " + _c("32", "✓") + " " + m)


def info(m):
    print("  " + _c("36", "ℹ") + " " + m)


def warn(m):
    print("  " + _c("33", "!") + " " + m)


def err(m):
    print("  " + _c("31", "✗") + " " + m, file=sys.stderr)


# ─── файлы и настройки ───────────────────────────────────────────────────────
def now():
    return int(time.time())


def hour_floor():
    t = now()
    return t - t % 3600


def fmt_ts(ts, with_time=True):
    if not ts:
        return "—"
    return time.strftime("%d.%m %H:%M" if with_time else "%d.%m", time.localtime(ts))


def read_text(path, default=""):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return default


def write_atomic(path, data):
    d = os.path.dirname(path)
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".tmp-")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def current_branch():
    b = read_text(BRANCH_FILE).strip()
    return b if BRANCH_RE.match(b) else "main"


def self_mirrors(branch=None):
    """Откуда брать install.sh и categories.json: ветка, с которой установлен shield."""
    b = branch or current_branch()
    return ["https://raw.githubusercontent.com/%s/%s/" % (REPO, b), "https://cdn.jsdelivr.net/gh/%s@%s/" % (REPO, b)]


def read_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def write_json(path, obj):
    write_atomic(path, json.dumps(obj, ensure_ascii=False, indent=2) + "\n")


def norm_out(names):
    """Категории выхода в порядке каталога, без дублей и неизвестных имён."""
    names = set(names or [])
    return [n for n in OUT_LISTS if n in names]


def load_config():
    raw = read_json(CONFIG, {})
    if not isinstance(raw, dict):
        raw = {}
    cfg = dict(DEFAULTS)
    cfg.update(raw)
    if "out" not in raw:                      # настройки версии 1.0: был только флаг «не выпускать в VK»
        cfg["out"] = ["vk"] if raw.get("vk_block") else []
    cfg["out"] = norm_out(cfg.get("out"))
    cfg.pop("vk_block", None)
    cfg.pop("mirrors", None)
    return cfg


def save_config(cfg):
    data = dict(cfg)
    data["out"] = norm_out(data.get("out"))
    data["vk_block"] = "vk" in data["out"]    # чтобы откат на 1.0 не открыл сети VK молча
    data.pop("mirrors", None)
    write_json(CONFIG, data)


def load_meta():
    return read_json(META, {})


def save_meta(m):
    write_json(META, m)


def ensure_files():
    os.makedirs(ETC, exist_ok=True)
    os.makedirs(LISTS_DIR, exist_ok=True)
    os.makedirs(CACHE_DIR, exist_ok=True)
    templates = (
        (ALLOW_FILE, "# shield: исключения — эти адреса и сети никогда не блокируются (ни вход, ни выход).\n"
                     "# Один адрес или сеть в строке, например: 203.0.113.7 или 198.51.100.0/24\n"),
        (CUSTOM_FILE, "# shield: свои добавки — блокировать вход с этих адресов и сетей.\n"
                      "# Один адрес или сеть в строке.\n"))
    for path, text in templates:
        if not os.path.exists(path):
            write_atomic(path, text)


class Lock:
    """Не даёт двум операциям shield (таймер, меню, команда) менять правила одновременно.
    Повторный вход в том же процессе не ждёт (update_lists берёт Lock и внутри других операций)."""
    depth, fd = 0, None

    def __enter__(self):
        if Lock.depth:
            Lock.depth += 1
            return self
        fd = os.open(LOCK_FILE, os.O_CREAT | os.O_RDWR, 0o600)
        deadline = time.time() + 120
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                Lock.depth, Lock.fd = 1, fd
                return self
            except BlockingIOError:
                if time.time() > deadline:
                    os.close(fd)
                    raise RuntimeError("другая операция shield ещё выполняется, попробуйте позже")
                time.sleep(0.5)

    def __exit__(self, *exc):
        Lock.depth -= 1
        if not Lock.depth:
            fcntl.flock(Lock.fd, fcntl.LOCK_UN)
            os.close(Lock.fd)
            Lock.fd = None


class UpdateLock:
    """Одна сборка списков за раз. Сеть качается без общего Lock — меню, применение правил
    и самовосстановление не ждут медленный RIPE; Lock берётся только на запись и применение."""

    def __init__(self, say=lambda s: None):
        self.say = say

    def __enter__(self):
        self.fd = os.open(UPDATE_LOCK_FILE, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            self.say("Списки уже собираются (по расписанию) — жду, когда закончится…")
            fcntl.flock(self.fd, fcntl.LOCK_EX)
        return self

    def __exit__(self, *exc):
        os.close(self.fd)


def run(cmd, timeout=60):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, errors="replace")
    except (OSError, subprocess.SubprocessError) as e:
        return subprocess.CompletedProcess(cmd, 127, "", str(e))


# ─── сети ────────────────────────────────────────────────────────────────────
SPLIT_RE = re.compile(r"[\s,;{}()\[\]\"'=]+")


def usable(n):
    """Сеть годится для блокировки: не служебная и не слишком широкая."""
    if n.prefixlen < (8 if n.version == 4 else 16):
        return False
    return not (n.is_private or n.is_loopback or n.is_multicast or n.is_reserved
                or n.is_unspecified or n.is_link_local)


def parse_networks(text):
    """Достаёт сети из текстового или nft-файла. Всё, что не похоже на сеть, отбрасывается."""
    nets = []
    for line in text.splitlines():
        line = line.split("#", 1)[0]
        for tok in SPLIT_RE.split(line):
            if not tok or ("." not in tok and ":" not in tok):
                continue
            try:
                n = ipaddress.ip_network(tok, strict=False)
            except ValueError:
                continue
            if usable(n):
                nets.append(n)
    return nets


def collapse(nets):
    nets = list(nets)                          # может прийти генератор — проходим дважды
    v4 = list(ipaddress.collapse_addresses(n for n in nets if n.version == 4))
    v6 = list(ipaddress.collapse_addresses(n for n in nets if n.version == 6))
    return v4, v6


def collapse_all(nets):
    v4, v6 = collapse(nets)
    return v4 + v6


def subtract(nets, excl):
    """Сети nets без сетей excl (вырезает куски из крупных сетей)."""
    v4, v6 = collapse(excl)
    out = []
    for n in nets:
        parts = [n]
        for e in (v4 if n.version == 4 else v6):
            if not n.overlaps(e):
                continue
            nxt = []
            for p in parts:
                if p.subnet_of(e):
                    continue
                if e.subnet_of(p):
                    nxt.extend(p.address_exclude(e))
                else:
                    nxt.append(p)
            parts = nxt
            if not parts:
                break
        out.extend(parts)
    return out


class NetIndex:
    """Быстрая проверка «адрес входит в одну из сетей» для больших наборов (бинарный поиск)."""

    def __init__(self, nets):
        self.r = {4: [], 6: []}
        for n in collapse_all(nets):
            self.r[n.version].append((int(n.network_address), int(n.broadcast_address)))
        self.starts = {v: [s for s, _ in self.r[v]] for v in (4, 6)}

    def __contains__(self, ip):
        rs = self.r[ip.version]
        i = bisect.bisect_right(self.starts[ip.version], int(ip)) - 1
        return i >= 0 and rs[i][0] <= int(ip) <= rs[i][1]


def mirrors_for(url):
    """Для файла с raw.githubusercontent.com добавляет запасной адрес на jsDelivr."""
    m = re.match(r"https://raw\.githubusercontent\.com/([^/]+)/([^/]+)/([^/]+)/(.+)$", url)
    return [url] + (["https://cdn.jsdelivr.net/gh/%s/%s@%s/%s" % m.groups()] if m else [])


def list_path(name, prev=False):
    return os.path.join(LISTS_DIR, name + (".prev" if prev else "") + ".txt")


def read_cached(name, prev=False):
    nets = []
    for line in read_text(list_path(name, prev)).splitlines():
        s = line.strip()
        if s and not s.startswith("#"):
            try:
                nets.append(ipaddress.ip_network(s, strict=False))
            except ValueError:
                pass
    return nets


def write_cached(name, nets, source):
    head = "# shield: %s\n# источник: %s\n# обновлено: %s\n# сетей: %d\n" % (
        TITLES[name], source, time.strftime("%Y-%m-%d %H:%M:%S"), len(nets))
    write_atomic(list_path(name), head + "\n".join(str(n) for n in nets) + "\n")


def read_user_entries(path):
    out = []
    for line in read_text(path).splitlines():
        s = line.split("#", 1)[0].strip()
        if s:
            out.append(s)
    return out


def user_nets(path):
    nets = []
    for s in read_user_entries(path):
        try:
            nets.append(ipaddress.ip_network(s, strict=False))
        except ValueError:
            pass
    return nets


def norm_net(value):
    try:
        return ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        raise ValueError("это не IP-адрес и не сеть: %s" % value.strip())


def add_user_entry(path, value, kind):
    n = norm_net(value)
    if n.prefixlen < (8 if n.version == 4 else 16):
        raise ValueError("слишком широкая сеть: %s" % n)
    if kind == "custom" and not usable(n):
        raise ValueError("это служебная или локальная сеть, её блокировать нельзя: %s" % n)
    existing = set()
    for e in read_user_entries(path):
        try:
            existing.add(str(norm_net(e)))
        except ValueError:
            pass
    if str(n) in existing:
        raise ValueError("уже в списке: %s" % n)
    text = read_text(path)
    if text and not text.endswith("\n"):
        text += "\n"
    write_atomic(path, text + str(n) + "\n")
    return str(n)


def del_user_entry(path, value):
    target = str(norm_net(value))
    keep, removed = [], False
    for line in read_text(path).splitlines(True):
        s = line.split("#", 1)[0].strip()
        try:
            same = bool(s) and str(norm_net(s)) == target
        except ValueError:
            same = False
        if same:
            removed = True
        else:
            keep.append(line)
    if removed:
        write_atomic(path, "".join(keep))
    return removed


_nets_cache = {}


def nets_for(name):
    path = {"allow": ALLOW_FILE, "custom": CUSTOM_FILE}.get(name) or list_path(name)
    try:
        mt = os.path.getmtime(path)
    except OSError:
        return []
    hit = _nets_cache.get(name)
    if hit and hit[0] == mt:
        return hit[1]
    nets = user_nets(path) if name in ("allow", "custom") else read_cached(name)
    _nets_cache[name] = (mt, nets)
    return nets


def check_ip(value):
    ip = ipaddress.ip_address(value.strip())
    found = []
    for name, title in [("allow", "исключения"), ("custom", "свои добавки")] + [(n, TITLES[n]) for n in LISTS]:
        for n in nets_for(name):
            if n.version == ip.version and ip in n:
                found.append((title, str(n)))
                break
    return found


def list_of(ip):
    try:
        f = check_ip(ip)
    except ValueError:
        return ""
    return f[0][0] if f else ""


# ─── скачивание и обновление списков ─────────────────────────────────────────
def short_url(url):
    host = url.split("//", 1)[-1].split("/", 1)[0]
    return host + "/…/" + url.rsplit("/", 1)[-1]


def http_get(url, timeout=25, accept=None, limit=20 * 1024 * 1024):
    headers = {"User-Agent": "shield/%s (+https://github.com/%s)" % (VERSION, REPO), "Cache-Control": "no-cache"}
    if accept:
        headers["Accept"] = accept
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=timeout) as r:
        return r.read(limit).decode("utf-8", "replace")


def http_get_any(urls, **kw):
    """Первый ответивший адрес из списка (основной адрес и зеркала)."""
    errors = []
    for u in urls:
        try:
            return http_get(u, **kw)
        except Exception as e:
            errors.append("%s — %s" % (short_url(u), e))
    raise RuntimeError("; ".join(errors))


# ── описание списков (categories.json) ──
def validate_catalog(c):
    if not isinstance(c, dict) or not isinstance(c.get("lists"), dict):
        raise ValueError("нет раздела lists")
    for name in ("gov", "vk"):
        if not isinstance(c["lists"].get(name, {}).get("items"), dict):
            raise ValueError("нет списка %s" % name)
    for name, cat in c["lists"].items():
        if not isinstance(cat.get("items", {}), dict):
            raise ValueError("%s: items не словарь" % name)
    return c


def load_catalog(refresh=False):
    """Описание списков: свежее из репозитория (если refresh), иначе сохранённое или установленное с программой."""
    if refresh:
        try:
            text = http_get_any([m + "categories.json" for m in self_mirrors()], timeout=20)
            validate_catalog(json.loads(text))
            write_atomic(CATALOG_CACHE, text)
        except Exception:
            pass                               # не страшно: возьмём сохранённое описание
    best = None
    for path in (CATALOG_CACHE, CATALOG_LOCAL):
        c = read_json(path, None)
        try:
            validate_catalog(c)
        except ValueError:
            continue
        if best is None or str(c.get("updated", "")) > str(best.get("updated", "")):
            best = c
    if best is None:
        raise RuntimeError("нет описания списков (%s) — переустановите shield" % CATALOG_LOCAL)
    return best


# ── источники сетей ──
def fetch_asn(asn):
    url = RIPESTAT_ASN % int(asn)
    try:
        text = http_get(url, timeout=90)
    except urllib.error.HTTPError as e:
        if e.code < 500:                       # RIPEstat под нагрузкой отвечает 502/503 — повторить один раз
            raise
        time.sleep(3)
        text = http_get(url, timeout=90)
    d = json.loads(text)
    return [ipaddress.ip_network(p["prefix"], strict=False) for p in d["data"]["prefixes"]]


def fetch_org(org):
    try:
        text = http_get(RIPEDB_ORG % org, timeout=120, accept="application/json")
    except urllib.error.HTTPError as e:
        if e.code == 404:                      # у организации нет сетей
            return []
        raise
    nets = []
    for ob in json.loads(text).get("objects", {}).get("object", []):
        for a in ob.get("attributes", {}).get("attribute", []):
            if a.get("name") == "inetnum":
                s, e = [x.strip() for x in a["value"].split("-")]
                nets.extend(ipaddress.summarize_address_range(ipaddress.ip_address(s), ipaddress.ip_address(e)))
            elif a.get("name") == "inet6num":
                nets.append(ipaddress.ip_network(a["value"].strip(), strict=False))
    return nets


def fetch_url(url):
    return parse_networks(http_get_any(mirrors_for(url), timeout=60))


def parse_delegated(text, cc):
    """Статистика RIPE NCC: строки вида ripencc|RU|ipv4|2.56.24.0|512|20190313|allocated."""
    nets = []
    for line in text.splitlines():
        p = line.split("|")
        if len(p) < 7 or p[1] != cc or p[6] not in ("allocated", "assigned"):
            continue
        try:
            if p[2] == "ipv4":
                start = ipaddress.IPv4Address(p[3])
                nets.extend(ipaddress.summarize_address_range(start, start + int(p[4]) - 1))
            elif p[2] == "ipv6":
                nets.append(ipaddress.IPv6Network("%s/%s" % (p[3], p[4])))
        except ValueError:
            continue
    return nets


def fetch_country(cc):
    nets = parse_delegated(http_get_any(DELEGATED, timeout=180, limit=64 * 1024 * 1024), cc)
    if len(nets) < 100:
        raise RuntimeError("в статистике RIPE для %s всего %d сетей" % (cc, len(nets)))
    return nets


def resolve(host):
    try:
        return {ipaddress.ip_address(i[4][0].split("%")[0])
                for i in socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)}
    except (OSError, ValueError, UnicodeError):
        return set()


FETCHERS = {"asn": fetch_asn, "org": fetch_org, "url": fetch_url, "country": fetch_country}


class Sources:
    """Загрузка сетей с кэшем на диске. При сбое источника берётся последняя удачная копия,
    если она не старше CACHE_STALE, — так один недоступный сервис не ломает обновление."""

    def __init__(self, fetchers=None, cache_dir=None):
        self.fetchers = fetchers or FETCHERS
        self.cache_dir = cache_dir or CACHE_DIR    # путь берётся при вызове, а не при загрузке модуля
        self.mem, self.warnings = {}, []

    def _path(self, kind, key):
        k = str(key)
        if kind == "url":
            k = hashlib.sha1(k.encode()).hexdigest()[:16]
        return os.path.join(self.cache_dir, "%s-%s.txt" % (kind, re.sub(r"[^A-Za-z0-9._-]", "_", k)))

    def get(self, kind, key):
        if (kind, key) in self.mem:
            hit = self.mem[(kind, key)]
            if isinstance(hit, Exception):
                raise hit
            return hit
        path = self._path(kind, key)
        try:
            age = max(0.0, time.time() - os.path.getmtime(path))
        except OSError:
            age = None
        try:
            if age is not None and CACHE_TTL[kind] > 0 and age < CACHE_TTL[kind]:
                nets = read_net_file(path)
            else:
                try:
                    nets = self.fetchers[kind](key)
                    write_atomic(path, "".join(str(n) + "\n" for n in nets))
                except Exception as e:
                    if age is None or age > CACHE_STALE[kind]:
                        raise RuntimeError("%s %s: %s" % (kind, key, e))
                    nets = read_net_file(path)
                    self.warnings.append("%s %s недоступен (%s) — взял копию от %s"
                                         % (kind, key, str(e)[:80], fmt_ts(now() - int(age))))
        except Exception as e:
            self.mem[(kind, key)] = e
            raise
        self.mem[(kind, key)] = nets
        return nets

    def prefetch(self, keys, workers=8, say=lambda s: None, every=15):
        """Качает источники параллельно; раз в `every` секунд сообщает, сколько готово.
        Не ответившие (RIPE под нагрузкой: таймауты, 502) пробует ещё раз в конце."""
        failed = []

        def one(k):
            try:
                self.get(*k)
            except Exception:
                failed.append(k)
        start = time.time()

        def run(batch, n):
            ex = cf.ThreadPoolExecutor(n)
            try:
                todo = {ex.submit(one, k) for k in batch}
                while todo:
                    _, todo = cf.wait(todo, timeout=every)
                    if todo:
                        took = int(time.time() - start)
                        say("  готово %d из %d, прошло %d:%02d%s" % (
                            len(batch) - len(todo), len(batch), took // 60, took % 60,
                            " — RIPE отвечает медленно, первая сборка может занять 10–20 минут"
                            if took >= 60 else ""))
            finally:
                ex.shutdown(wait=False, cancel_futures=True)
        run(keys, workers)
        if failed:
            again = list(failed)
            del failed[:]
            for k in again:
                self.mem.pop(k, None)
            say("Повторяю %d источников, не ответивших с первого раза…" % len(again))
            run(again, max(1, workers // 2))


def read_net_file(path):
    nets = []
    for line in read_text(path).splitlines():
        s = line.split("#", 1)[0].strip()
        if s:
            try:
                nets.append(ipaddress.ip_network(s, strict=False))
            except ValueError:
                pass
    return nets


def domain_nets(ip, own, known, ru):
    """Сеть для адреса домена: уже закрыт — ничего; известная сеть компании или зарубежный адрес —
    сам адрес; неизвестная российская сеть — /24 (IPv6 /64)."""
    if ip in own:
        return None
    if ip in known or ip not in ru:
        return ipaddress.ip_network(ip)
    return ipaddress.ip_network("%s/%d" % (ip, 24 if ip.version == 4 else 64), strict=False)


def build_lists(catalog, src, names=None, say=lambda s: None, resolver=None):
    """Собирает списки по описанию. Возвращает {имя: {"nets", "errors", "items"}}."""
    resolver = resolver or resolve
    lists = catalog["lists"]
    names = [n for n in LISTS if n in lists and (names is None or n in names)]
    never = [ipaddress.ip_network(x, strict=False) for x in catalog.get("never", [])]
    keys = []
    for name in names:
        for it in lists[name]["items"].values():
            keys += [("asn", a) for a in it.get("asn", [])] + [("org", o) for o in it.get("org", [])]
            keys += [("url", u) for u in it.get("url", [])]
            if it.get("country"):
                keys.append(("country", it["country"]))
            if it.get("domains"):
                keys.append(("country", "RU"))
    keys = list(dict.fromkeys(keys))
    say("Собираю сети из RIPE и списков (%d источников)…" % len(keys))
    src.prefetch(keys, say=say)

    # 1. сети компаний: ASN, организации, вручную, готовые списки, страна
    res, known = {}, []
    for name in names:
        r = res[name] = {"nets": [], "errors": [], "items": {}}
        for title, it in lists[name]["items"].items():
            nets, optional = [], bool(it.get("optional"))

            def take(kind, key):
                try:
                    return src.get(kind, key)
                except Exception as e:
                    (src.warnings if optional else r["errors"]).append("%s: %s" % (title, e))
                    return []
            for a in it.get("asn", []):
                got = take("asn", a)
                nets += got
                known += got
            for o in it.get("org", []):
                got = take("org", o)
                if sum(n.num_addresses for n in got if n.version == 4) > MAX_ORG_IPS and not it.get("big"):
                    r["errors"].append("%s: у %s слишком много адресов — нужен \"big\": true" % (title, o))
                    continue
                nets += got
                known += got
            for c in it.get("cidr", []):
                try:
                    nets.append(ipaddress.ip_network(c, strict=False))
                except ValueError:
                    r["errors"].append("%s: не сеть %s" % (title, c))
            for u in it.get("url", []):
                nets += take("url", u)
            if it.get("country"):
                nets += take("country", it["country"])
            r["items"][title] = nets

    # 2. домены — после сетей компаний, чтобы знать, какие адреса уже «известны»
    hosts = sorted({d for n in names for it in lists[n]["items"].values() for d in it.get("domains", [])})
    if hosts:
        say("Проверяю адреса %d доменов…" % len(hosts))
        with cf.ThreadPoolExecutor(16) as ex:
            addrs = dict(zip(hosts, ex.map(resolver, hosts)))
        try:
            ru = NetIndex(src.get("country", "RU"))
        except Exception:
            ru = NetIndex([])                  # нет статистики RIPE — все адреса доменов только точно
        kidx = NetIndex(known)
        for name in names:
            r = res[name]
            own = NetIndex([n for v in r["items"].values() for n in v])
            for title, it in lists[name]["items"].items():
                if not it.get("domains"):
                    continue
                for d in it["domains"]:
                    if not addrs.get(d):
                        src.warnings.append("%s: домен %s не резолвится" % (title, d))
                    for ip in sorted(addrs.get(d, ()), key=lambda a: (a.version, int(a))):
                        n = domain_nets(ip, own, kidx, ru)
                        if n is not None:
                            r["items"][title].append(n)

    # 3. исключения, объединение, «никогда не блокировать»
    for name in names:
        r, cat = res[name], lists[name]
        nets = [n for title, it in cat["items"].items()
                for n in subtract(r["items"][title], [ipaddress.ip_network(x, strict=False)
                                                       for x in it.get("exclude", [])])]
        for inc in cat.get("include", []):
            nets += res[inc]["nets"] if inc in res else read_cached(inc)
        r["nets"] = collapse_all(n for n in subtract(collapse_all(nets), never) if usable(n))
        r["items"] = {t: len(collapse_all(v)) for t, v in r["items"].items()}
    return res


def update_lists(force=False, say=lambda s: None, names=None):
    """Собирает, проверяет и применяет списки. Возвращает (что обновлено, ошибки).
    Скачивание — под UpdateLock, запись и применение — под общим Lock."""
    with UpdateLock(say):
        say("Обновляю описание списков…")
        catalog = load_catalog(refresh=True)
        src = Sources()
        built = build_lists(catalog, src, names, say)
        try:
            latest, notes = check_latest()
        except Exception:
            latest, notes = None, None
        with Lock():
            return commit_lists(catalog, src, built, force, say, latest, notes)


def commit_lists(catalog, src, built, force=False, say=lambda s: None, latest=None, notes=None):
    cfg = load_config()
    done, errors, changed = {}, [], []
    ratio = float(cfg.get("min_keep_ratio", 0.5))
    for name in LISTS:
        if name not in built:
            continue
        r = built[name]
        if r["errors"]:
            errors.append("«%s» не обновлён: %s" % (TITLES[name], "; ".join(r["errors"][:3])))
            continue
        v4, v6 = collapse(r["nets"])
        new, old = v4 + v6, read_cached(name)
        minimum = int(catalog["lists"][name].get("min", MIN_DEFAULT.get(name, 1)))
        if len(new) < minimum:
            errors.append("«%s»: всего %d сетей (нужно от %d) — похоже на сбой, оставил прежний"
                          % (TITLES[name], len(new), minimum))
            continue
        if old and not force and len(new) < len(old) * ratio:
            errors.append("«%s»: в новом списке %d сетей против %d — похоже на сбой, оставил прежний "
                          "(принудительно: shield update --force)" % (TITLES[name], len(new), len(old)))
            continue
        olds, news = set(map(str, old)), set(map(str, new))
        if olds != news or not os.path.exists(list_path(name)):
            changed.append(name)
            if os.path.exists(list_path(name)):
                shutil.copy2(list_path(name), list_path(name, True))
            write_cached(name, new, "RIPE NCC, C24Be, DNS — по categories.json от %s" % catalog.get("updated", "?"))
        done[name] = {"count": len(new), "v4": len(v4), "v6": len(v6),
                      "added": len(news - olds), "removed": len(olds - news),
                      "source": "сборка на сервере", "updated": now()}
    m = load_meta()
    m["warnings"] = src.warnings[:30]
    if latest:
        m["latest"], m["latest_notes"], m["latest_at"] = latest, notes or [], now()
    save_meta(m)
    if done:
        say("Применяю правила…")
        try:
            apply_rules()
        except Exception as e:
            for name in changed:
                if os.path.exists(list_path(name, True)):
                    shutil.copy2(list_path(name, True), list_path(name))
            try:
                apply_rules()
            except Exception:
                pass
            errors.append("новые правила не применились, вернул прежние списки: %s" % e)
            done = {}
    meta = load_meta()
    meta["last_check"] = now()
    lists = meta.setdefault("lists", {})
    for name, d in done.items():
        lists[name] = d
    if done:
        meta["updated"] = now()
    meta["last_error"] = "; ".join(errors) if errors else None
    if errors:
        meta["last_error_ts"] = now()
    save_meta(meta)
    return done, errors


def rollback_lists():
    swapped = []
    for name in LISTS:
        cur, prev = list_path(name), list_path(name, True)
        if not os.path.exists(prev):
            continue
        tmp = cur + ".swap"
        if os.path.exists(cur):
            os.replace(cur, tmp)
        os.replace(prev, cur)
        if os.path.exists(tmp):
            os.replace(tmp, prev)
        swapped.append(name)
    if not swapped:
        raise RuntimeError("предыдущей версии списков нет — откатывать нечего")
    meta = load_meta()
    for name in swapped:
        nets = read_cached(name)
        li = meta.setdefault("lists", {}).setdefault(name, {})
        li.update(count=len(nets), v4=sum(1 for n in nets if n.version == 4),
                  v6=sum(1 for n in nets if n.version == 6), added=0, removed=0, rolled_back=now())
    save_meta(meta)
    apply_rules()
    return swapped


# ─── SSH ─────────────────────────────────────────────────────────────────────
def ssh_ports(cfg=None):
    """Порты SSH, которые остаются открытыми всегда. Ищем всеми способами сразу."""
    cfg = cfg or load_config()
    ports = set()
    sshd = shutil.which("sshd") or "/usr/sbin/sshd"
    if os.path.exists(sshd):
        for line in run([sshd, "-T"], timeout=10).stdout.splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[0] == "port" and parts[1].isdigit():
                ports.add(int(parts[1]))
    for fn in ["/etc/ssh/sshd_config"] + sorted(glob.glob("/etc/ssh/sshd_config.d/*.conf")):
        for line in read_text(fn).splitlines():
            m = re.match(r"\s*Port\s+(\d+)", line, re.I)
            if m:
                ports.add(int(m.group(1)))
    for line in run(["ss", "-Htlnp"], timeout=10).stdout.splitlines():
        if '(("sshd"' in line:
            parts = line.split()
            if len(parts) >= 4 and parts[3].rsplit(":", 1)[-1].isdigit():
                ports.add(int(parts[3].rsplit(":", 1)[-1]))
    listen = run(["systemctl", "show", "ssh.socket", "-p", "Listen", "--value"], timeout=10).stdout
    for m in re.finditer(r":(\d+) \(Stream\)", listen):
        ports.add(int(m.group(1)))
    for p in cfg.get("ssh_ports_extra") or []:
        try:
            ports.add(int(p))
        except (TypeError, ValueError):
            pass
    ports = {p for p in ports if 0 < p < 65536}
    return ports or {22}


# ─── nftables ────────────────────────────────────────────────────────────────
def nft(args):
    if not shutil.which("nft"):
        raise RuntimeError("не найден nft — поставьте пакет: apt install nftables")
    return run(["nft"] + args, timeout=60)


def table_present():
    return any(l.strip() == "table inet " + TABLE for l in nft(["list", "tables"]).stdout.splitlines())


def render_rules(cfg, ports, auto_allow=()):
    def by_ver(nets):
        return [n for n in nets if n.version == 4], [n for n in nets if n.version == 6]

    g4, g6 = by_ver(read_cached("gov"))
    o4, o6 = collapse([n for name in cfg.get("out", []) for n in read_cached(name)])
    c4, c6 = collapse(user_nets(CUSTOM_FILE))
    a4, a6 = collapse(user_nets(ALLOW_FILE) + list(auto_allow))
    rate = max(1, int(cfg.get("log_rate", 20)))
    log = bool(cfg.get("log_enabled", True))
    lim = "limit rate %d/second burst %d packets" % (rate, rate * 2)
    L = ["# shield %s · %s · файл создаётся автоматически, не правьте вручную" % (VERSION, fmt_ts(now())),
         "add table inet " + TABLE, "delete table inet " + TABLE, "", "table inet %s {" % TABLE]

    def nset(name, typ, nets):
        L.extend(["\tset %s {" % name, "\t\ttype " + typ, "\t\tflags interval", "\t\tauto-merge"])
        if nets:
            items = [str(n) for n in nets]
            L.append("\t\telements = {")
            for i in range(0, len(items), 8):
                L.append("\t\t\t" + ", ".join(items[i:i + 8]) + ("," if i + 8 < len(items) else ""))
            L.append("\t\t}")
        L.append("\t}")

    for name, typ, nets in (("allow_v4", "ipv4_addr", a4), ("allow_v6", "ipv6_addr", a6),
                            ("gov_v4", "ipv4_addr", g4), ("gov_v6", "ipv6_addr", g6),
                            ("out_v4", "ipv4_addr", o4), ("out_v6", "ipv6_addr", o6),
                            ("custom_v4", "ipv4_addr", c4), ("custom_v6", "ipv6_addr", c6)):
        nset(name, typ, nets)

    if cfg.get("enabled"):
        L += ["", "\tchain block_in {"]
        if log:
            L.append('\t\t%s log prefix "%s" level info' % (lim, LOG_IN))
        L += ["\t\tcounter drop", "\t}", "",
              "\tchain pre {",
              # prerouting до NAT: ловит и сам сервер, и проброшенные в Docker порты
              "\t\ttype filter hook prerouting priority -150; policy accept;",
              '\t\tiifname "lo" return',
              "\t\tct state established,related return",
              "\t\tip saddr @allow_v4 return",
              "\t\tip6 saddr @allow_v6 return",
              "\t\ttcp dport { %s } return" % ", ".join(str(p) for p in sorted(ports)),
              "\t\tip saddr @gov_v4 jump block_in",
              "\t\tip6 saddr @gov_v6 jump block_in",
              "\t\tip saddr @custom_v4 jump block_in",
              "\t\tip6 saddr @custom_v6 jump block_in",
              "\t}"]
    if cfg.get("out"):
        L += ["", "\tchain block_out {"]
        if log:
            L.append('\t\t%s log prefix "%s" level info' % (lim, LOG_OUT))
        L += ["\t\tmeta l4proto tcp counter reject with tcp reset", "\t\tcounter reject", "\t}"]
        # output — сам сервер и Xray/3x-ui; forward — WireGuard/AmneziaWG и Docker.
        # Закрываются только НОВЫЕ соединения: ответы клиентам, подключённым из РФ, проходят.
        # Имя «fwd» занято в nftables, поэтому out_local / out_fwd.
        for chain, hook, prio in (("out_local", "output", 0), ("out_fwd", "forward", -150)):
            L += ["", "\tchain %s {" % chain,
                  "\t\ttype filter hook %s priority %d; policy accept;" % (hook, prio)]
            if chain == "out_local":
                L.append('\t\toifname "lo" return')
            L += ["\t\tct state established,related return",
                  "\t\tip daddr @allow_v4 return", "\t\tip6 daddr @allow_v6 return",
                  "\t\tip daddr @out_v4 jump block_out", "\t\tip6 daddr @out_v6 jump block_out", "\t}"]
    L.append("}")
    return "\n".join(L) + "\n"


def remove_rules():
    if table_present():
        nft(["delete", "table", "inet", TABLE])


def dns_servers():
    """DNS-серверы самого сервера: их нельзя закрывать, иначе сервер перестанет находить имена."""
    found = []
    for fn in ("/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"):
        for line in read_text(fn).splitlines():
            p = line.split()
            if len(p) >= 2 and p[0] == "nameserver":
                try:
                    ip = ipaddress.ip_address(p[1].split("%")[0])
                except ValueError:
                    continue
                if ip.is_global and ip not in found:
                    found.append(ip)
    return found


def own_ips():
    """Публичные адреса этого сервера."""
    out = []
    try:
        data = json.loads(run(["ip", "-j", "addr", "show", "scope", "global"], timeout=10).stdout or "[]")
    except ValueError:
        data = []
    for dev in data:
        for a in dev.get("addr_info", []):
            try:
                ip = ipaddress.ip_address(a.get("local", ""))
            except ValueError:
                continue
            if ip.is_global and ip not in out:
                out.append(ip)
    return out


def out_conflicts(names, ips=None):
    """Какие публичные адреса сервера попадают в закрываемые категории: [(ip, категория)]."""
    hits = []
    allow = NetIndex(user_nets(ALLOW_FILE))
    for ip in (own_ips() if ips is None else ips):
        if ip in allow:
            continue
        for name in norm_out(names):
            if ip in NetIndex(nets_for(name)):
                hits.append((ip, name))
                break
    return hits


def pick_profile(ask, say=lambda s: None):
    """Подбирает режим выхода: сервер в РФ — не закрывать; иначе один-два вопроса «да/нет»."""
    hits = out_conflicts(["ru-all"]) if read_cached("ru-all") else []
    if hits:
        say("IP сервера %s — российский: сервер стоит в РФ, выход закрывать не нужно." % hits[0][0])
        return "off"
    if ask("У клиентов в Happ/Incy настроена маршрутизация «РФ — напрямую»?"):
        return "max"
    if ask("Закрыть VK, Госуслуги, банки, Ozon/WB, Яндекс? Через VPN они перестанут открываться"):
        return "basic"
    return "vk"


def version_tuple(v):
    return tuple(int(x) for x in re.findall(r"\d+", v or "")[:3])


def latest_version():
    """Версия shield.py в ветке, с которой установлен сервер (читаем только начало файла)."""
    text = http_get_any([m + "shield.py" for m in self_mirrors()], timeout=20, limit=8192)
    m = re.search(r'^VERSION = "([^"]+)"', text, re.M)
    return m.group(1) if m else None


def release_notes(text, version):
    """Пункты раздела «## X.Y.Z» из CHANGELOG.md — что нового в версии."""
    out, inside = [], False
    for line in text.splitlines():
        if line.startswith("## "):
            if inside:
                break
            inside = version_tuple((line.split() + [""])[1]) == version_tuple(version)
        elif inside and line.lstrip().startswith(("- ", "* ")):
            out.append(line.lstrip()[2:].strip())
        elif inside and out and line.startswith("  ") and line.strip():
            out[-1] += " " + line.strip()          # продолжение пункта на следующей строке
    return out[:12]


def check_latest():
    """Спрашивает репозиторий: какая версия в ветке сервера и что в ней нового. Только сеть, без Lock."""
    v = latest_version()
    if not v:
        raise RuntimeError("в репозитории не нашёлся номер версии shield")
    notes = []
    if version_tuple(v) > version_tuple(VERSION):
        try:
            text = http_get_any([m + CHANGELOG_FILE for m in self_mirrors()], timeout=20, limit=65536)
            notes = release_notes(text, v)
        except Exception:
            pass                               # без описания обойдёмся: главное — номер версии
    return v, notes


_fresh = {}                      # ответ проверки версии в этом процессе (меню проверяет в фоне)


def remember_latest(v, notes, save=True):
    """Запоминает ответ check_latest. Из фонового потока — save=False: meta пишет только основной поток."""
    if not v:
        return
    _fresh["latest"] = (v, notes or [], now())
    if save:
        with Lock():
            m = load_meta()
            m["latest"], m["latest_notes"], m["latest_at"] = _fresh["latest"]
            save_meta(m)


def known_latest(meta=None):
    """Последняя известная версия в репозитории: (версия, что нового, когда проверено)."""
    if meta is None:
        meta = load_meta()
        if "latest" in _fresh:
            return _fresh["latest"]
    return meta.get("latest"), meta.get("latest_notes") or [], meta.get("latest_at")


def newer_version(meta=None):
    v = known_latest(meta)[0]
    return v if v and version_tuple(v) > version_tuple(VERSION) else None


def profile_of(out):
    out = set(out or [])
    for key, label, names in PROFILES:
        if set(names) == out:
            return key, label
    return "custom", "Свой набор"


def apply_rules():
    cfg = load_config()
    if not (cfg.get("enabled") or cfg.get("out")):
        remove_rules()
        m = load_meta()
        m["applied_ssh"], m["applied_dns"] = [], []
        save_meta(m)
        return
    ports = ssh_ports(cfg)
    dns = dns_servers() if cfg.get("out") else []
    write_atomic(RULES_FILE, render_rules(cfg, ports, [ipaddress.ip_network(ip) for ip in dns]))
    for args in (["-c", "-f", RULES_FILE], ["-f", RULES_FILE]):
        p = nft(args)
        if p.returncode != 0:
            msg = " ".join((p.stderr or p.stdout).strip().splitlines()[:3]) or "неизвестная ошибка"
            raise RuntimeError("nftables отклонил правила: " + msg[:400])
    m = load_meta()
    m["applied_ssh"] = sorted(ports)
    m["applied_dns"] = [str(ip) for ip in dns]
    m["applied_at"] = now()
    save_meta(m)


def set_flag(key, value):
    cfg = load_config()
    old = cfg.get(key)
    cfg[key] = value
    save_config(cfg)
    try:
        apply_rules()
    except Exception:
        cfg[key] = old
        save_config(cfg)
        try:
            apply_rules()
        except Exception:
            pass
        raise
    return True


def missing_lists(names):
    return [n for n in names if not read_cached(n)]


def set_out(names):
    """Включает набор категорий выхода. Вызывается под Lock, поэтому сеть не трогает:
    недостающие списки заранее собирает вызывающий (update_lists — вне Lock)."""
    names = norm_out(names)
    still = missing_lists(names)
    if still:
        raise RuntimeError("не удалось собрать списки: %s — проверьте shield update"
                           % ", ".join(SHORT[n] for n in still))
    return set_flag("out", names)


def arm_rollback(seconds=120):
    """Таймер systemd выключит защиту, если доступ не подтвердят. Переживает обрыв SSH."""
    if not shutil.which("systemd-run"):
        return False
    run(["systemctl", "stop", "shield-rollback.timer", "shield-rollback.service"])
    run(["systemctl", "reset-failed", "shield-rollback.timer", "shield-rollback.service"])
    p = run(["systemd-run", "--quiet", "--unit=shield-rollback", "--on-active=%d" % seconds,
             SELF, "off", "--auto"])
    return p.returncode == 0


def disarm_rollback():
    run(["systemctl", "stop", "shield-rollback.timer"])


# ─── статистика ──────────────────────────────────────────────────────────────
SCHEMA = """
CREATE TABLE IF NOT EXISTS hits(hour INTEGER NOT NULL, dir TEXT NOT NULL, ip TEXT NOT NULL,
  port INTEGER NOT NULL, proto TEXT NOT NULL, cnt INTEGER NOT NULL,
  PRIMARY KEY(hour, dir, ip, port, proto));
CREATE TABLE IF NOT EXISTS ips(dir TEXT NOT NULL, ip TEXT NOT NULL, first_ts INTEGER NOT NULL,
  last_ts INTEGER NOT NULL, total INTEGER NOT NULL, PRIMARY KEY(dir, ip));
"""
LOG_RE = re.compile(r"shield-(in|out): .*?\bSRC=(\S+) DST=(\S+) .*?\bPROTO=(\S+)(?: .*?\bDPT=(\d+))?")


def db():
    os.makedirs(VAR, exist_ok=True)
    c = sqlite3.connect(DB_PATH, timeout=30)
    c.execute("PRAGMA journal_mode=WAL")
    c.executescript(SCHEMA)
    return c


def collect():
    """Раз в 3 минуты: проверить, что правила на месте, и забрать новые записи из журнала ядра."""
    cfg = load_config()
    if cfg.get("enabled") or cfg.get("out"):
        try:
            if not table_present():
                apply_rules()
                m = load_meta()
                m["healed_at"] = now()
                save_meta(m)
            elif sorted(ssh_ports(cfg)) != load_meta().get("applied_ssh"):
                apply_rules()
            elif cfg.get("out") and [str(ip) for ip in dns_servers()] != load_meta().get("applied_dns"):
                apply_rules()
        except Exception as e:
            print("shield: не удалось восстановить правила: %s" % e, file=sys.stderr)

    if shutil.which("journalctl"):
        base = ["journalctl", "_TRANSPORT=kernel", "-o", "json", "--no-pager", "-q"]
        cur = read_text(CURSOR_FILE).strip()
        p = run(base + (["--after-cursor=" + cur] if cur else ["--since=-15min"]), timeout=300)
        if p.returncode != 0 and cur:
            p = run(base + ["--since=-15min"], timeout=300)
        agg, seen, last = defaultdict(int), {}, None
        for line in p.stdout.splitlines():
            try:
                e = json.loads(line)
            except ValueError:
                continue
            last = e.get("__CURSOR") or last
            msg = e.get("MESSAGE")
            if isinstance(msg, list):
                try:
                    msg = bytes(msg).decode("utf-8", "replace")
                except (TypeError, ValueError):
                    continue
            if not isinstance(msg, str) or "shield-" not in msg:
                continue
            m = LOG_RE.search(msg)
            if not m:
                continue
            d, src, dst, proto, dpt = m.groups()
            ip = src if d == "in" else dst
            try:
                ts = int(e.get("__REALTIME_TIMESTAMP")) // 1000000
            except (TypeError, ValueError):
                ts = now()
            agg[(ts - ts % 3600, d, ip, int(dpt or 0), proto.lower())] += 1
            f, l, n = seen.get((d, ip), (ts, ts, 0))
            seen[(d, ip)] = (min(f, ts), max(l, ts), n + 1)
        if agg:
            with closing(db()) as c:
                with c:
                    c.executemany(
                        "INSERT INTO hits(hour,dir,ip,port,proto,cnt) VALUES(?,?,?,?,?,?) "
                        "ON CONFLICT(hour,dir,ip,port,proto) DO UPDATE SET cnt=cnt+excluded.cnt",
                        [k + (v,) for k, v in agg.items()])
                    c.executemany(
                        "INSERT INTO ips(dir,ip,first_ts,last_ts,total) VALUES(?,?,?,?,?) "
                        "ON CONFLICT(dir,ip) DO UPDATE SET first_ts=MIN(first_ts,excluded.first_ts), "
                        "last_ts=MAX(last_ts,excluded.last_ts), total=total+excluded.total",
                        [(d, ip, f, l, n) for (d, ip), (f, l, n) in seen.items()])
        if last:
            write_atomic(CURSOR_FILE, last)

    m = load_meta()
    if now() - m.get("pruned_at", 0) > 3600:
        cutoff = now() - int(cfg.get("retention_days", 90)) * 86400
        with closing(db()) as c:
            with c:
                c.execute("DELETE FROM hits WHERE hour < ?", (cutoff,))
                c.execute("DELETE FROM ips WHERE last_ts < ?", (cutoff,))
        m["pruned_at"] = now()
    m["collected_at"] = now()
    save_meta(m)


def clear_stats():
    with closing(db()) as c:
        with c:
            c.execute("DELETE FROM hits")
            c.execute("DELETE FROM ips")
        c.execute("VACUUM")


def _ts(d):
    return int(d.timestamp())


def buckets(period):
    n = dt.datetime.now()
    today = n.replace(hour=0, minute=0, second=0, microsecond=0)
    out = []
    if period == "24h":
        cur = n.replace(minute=0, second=0, microsecond=0)
        end = cur - dt.timedelta(hours=cur.hour % 2) + dt.timedelta(hours=2)
        for i in range(12, 0, -1):
            s = end - dt.timedelta(hours=2 * i)
            e = s + dt.timedelta(hours=2)
            out.append((_ts(s), _ts(e), "%02d–%02d" % (s.hour, e.hour)))
    elif period == "7d":
        for i in range(6, -1, -1):
            s = today - dt.timedelta(days=i)
            out.append((_ts(s), _ts(s + dt.timedelta(days=1)), "%s %02d" % (WD[s.weekday()], s.day)))
    elif period == "30d":
        end = today + dt.timedelta(days=1)
        for i in range(10, 0, -1):
            s = end - dt.timedelta(days=3 * i)
            e = s + dt.timedelta(days=3)
            last = e - dt.timedelta(days=1)
            out.append((_ts(s), _ts(e), "%02d–%02d.%02d" % (s.day, last.day, last.month)))
    else:
        for i in range(11, -1, -1):
            y, mo = n.year, n.month - i
            while mo <= 0:
                mo += 12
                y -= 1
            s = dt.datetime(y, mo, 1)
            e = dt.datetime(y + (1 if mo == 12 else 0), mo % 12 + 1, 1)
            out.append((_ts(s), _ts(e), "%s %02d" % (MONTHS[mo - 1], y % 100)))
    return out


def stats_rows(period):
    bks = buckets(period)
    res = [{"label": l, "s": s, "e": e, "in": 0, "out": 0, "ips": set(), "ports": Counter()}
           for s, e, l in bks]
    try:
        with closing(db()) as c:
            rows = c.execute("SELECT hour, dir, ip, port, SUM(cnt) FROM hits WHERE hour >= ? AND hour < ? "
                             "GROUP BY hour, dir, ip, port", (bks[0][0] - 3600, bks[-1][1])).fetchall()
            first = dict(c.execute("SELECT ip, first_ts FROM ips WHERE dir = 'in'").fetchall())
    except sqlite3.Error:
        rows, first = [], {}
    for hour, d, ip, port, cnt in rows:
        for b in res:
            if b["s"] <= hour < b["e"]:
                b[d] = b.get(d, 0) + cnt
                if d == "in":
                    b["ips"].add(ip)
                    b["ports"][port] += cnt
                break
    for b in res:
        b["new"] = sum(1 for ip in b["ips"] if first.get(ip, 0) >= b["s"])
        b["rep"] = len(b["ips"]) - b["new"]
    return res


def summary(since):
    r = {"in": 0, "in_ips": 0, "out": 0, "out_ips": 0}
    try:
        with closing(db()) as c:
            for d, n, k in c.execute("SELECT dir, SUM(cnt), COUNT(DISTINCT ip) FROM hits "
                                     "WHERE hour >= ? GROUP BY dir", (since,)):
                r[d] = n or 0
                r[d + "_ips"] = k or 0
    except sqlite3.Error:
        pass
    return r


def port_name(p):
    if not p:
        return "icmp"
    return "%d/%s" % (p, PORT_NAMES[p]) if p in PORT_NAMES else str(p)


def top_scanners(since, limit=30):
    out = []
    try:
        with closing(db()) as c:
            rows = c.execute("SELECT ip, SUM(cnt) AS n, MAX(hour) FROM hits WHERE dir='in' AND hour >= ? "
                             "GROUP BY ip ORDER BY n DESC LIMIT ?", (since, limit)).fetchall()
            for ip, n, last in rows:
                ports = c.execute("SELECT port, SUM(cnt) AS k FROM hits WHERE dir='in' AND ip=? AND hour>=? "
                                  "GROUP BY port ORDER BY k DESC LIMIT 3", (ip, since)).fetchall()
                out.append((ip, n, last, ",".join(port_name(p) for p, _ in ports), list_of(ip)))
    except sqlite3.Error:
        pass
    return out


# ─── сведения о системе ──────────────────────────────────────────────────────
_cache = {}


def cached(key, ttl, fn):
    t = time.time()
    hit = _cache.get(key)
    if hit and t - hit[0] < ttl:
        return hit[1]
    v = fn()
    _cache[key] = (t, v)
    return v


def res_info():
    try:
        du = shutil.disk_usage("/")
        disk = int(du.used * 100 / du.total)
    except OSError:
        disk = 0
    mem = 0
    try:
        mi = {}
        for line in read_text("/proc/meminfo").splitlines():
            k, v = line.split(":", 1)
            mi[k] = int(v.split()[0])
        mem = int((1 - mi["MemAvailable"] / mi["MemTotal"]) * 100)
    except (KeyError, ValueError, ZeroDivisionError):
        pass
    try:
        load = os.getloadavg()[0]
    except OSError:
        load = 0.0
    return disk, mem, load


def minibar(p):
    k = max(0, min(5, int(round(p / 20.0))))
    return "▮" * k + "▯" * (5 - k)


def autoupdate_enabled():
    return run(["systemctl", "is-enabled", "shield-update.timer"]).stdout.strip() == "enabled"


def next_update():
    out = run(["systemctl", "show", "shield-update.timer", "-p", "NextElapseUSecRealtime", "--value"]).stdout.strip()
    m = re.search(r"(\d{4})-(\d\d)-(\d\d) (\d\d):(\d\d)", out)
    if not m:
        return "—"
    return "%s.%s %s:%s %s" % (m.group(3), m.group(2), m.group(4), m.group(5), out.split()[-1])


def stale(meta):
    return now() - (meta.get("updated") or 0) > 36 * 3600


def uninstall(keep_data=False):
    run(["systemctl", "stop", "shield-rollback.timer"])
    run(["systemctl", "disable", "--now", "shield-update.timer", "shield-stats.timer", "shield.service"])
    remove_rules()
    for u in UNITS:
        p = "/etc/systemd/system/" + u
        if os.path.exists(p):
            os.remove(p)
    run(["systemctl", "daemon-reload"])
    rs = "/etc/rsyslog.d/30-shield.conf"
    if os.path.exists(rs):
        os.remove(rs)
        run(["systemctl", "restart", "rsyslog"])
    if not keep_data:
        shutil.rmtree(ETC, ignore_errors=True)
        shutil.rmtree(VAR, ignore_errors=True)
    if os.path.lexists(SELF):
        os.remove(SELF)
    shutil.rmtree(APP_DIR, ignore_errors=True)


# ─── меню (TUI) ──────────────────────────────────────────────────────────────
class TUIExit(Exception):
    """Выйти из меню и выполнить действие снаружи curses (например, обновление программы)."""


class TUI:
    def __init__(self, scr):
        self.s = scr
        self.msg, self.msg_attr, self.msg_time = "", 0, 0
        try:
            curses.curs_set(0)
        except curses.error:
            pass
        scr.keypad(True)
        scr.timeout(5000)
        self.B = curses.A_BOLD
        cp = lambda n: 0
        try:
            curses.start_color()
            curses.use_default_colors()
            for n, fg in ((1, curses.COLOR_YELLOW), (2, curses.COLOR_BLUE), (4, curses.COLOR_GREEN),
                          (5, curses.COLOR_YELLOW), (6, curses.COLOR_RED), (7, curses.COLOR_CYAN),
                          (8, curses.COLOR_MAGENTA)):
                curses.init_pair(n, fg, -1)
            curses.init_pair(3, curses.COLOR_WHITE, curses.COLOR_BLUE)
            cp = curses.color_pair
        except curses.error:
            pass
        self.TITLE, self.BORDER, self.SEL = cp(1) | self.B, cp(2), cp(3) | self.B
        self.OK, self.WARN, self.ERR = cp(4), cp(5) | self.B, cp(6) | self.B
        self.KEY, self.IN, self.OUT, self.DIM = cp(7), cp(7), cp(8), curses.A_DIM

    # ── рисование ──
    def put(self, y, x, s, attr=0, maxw=None):
        h, w = self.s.getmaxyx()
        if y < 0 or y >= h or x < 0 or x >= w:
            return
        lim = w - x - (1 if y == h - 1 else 0)
        if maxw is not None:
            lim = min(lim, maxw)
        if lim <= 0:
            return
        try:
            self.s.addstr(y, x, s[:lim], attr)
        except curses.error:
            pass

    def box(self, y, x, h, w, title=""):
        self.put(y, x, "┌" + "─" * (w - 2) + "┐", self.BORDER)
        for i in range(1, h - 1):
            self.put(y + i, x, "│", self.BORDER)
            self.put(y + i, x + w - 1, "│", self.BORDER)
        self.put(y + h - 1, x, "└" + "─" * (w - 2) + "┘", self.BORDER)
        if title:
            self.put(y, x + 2, " " + title + " ", self.TITLE)

    def frame(self, keys):
        self.s.erase()
        h, w = self.s.getmaxyx()
        if h < 24 or w < 80:
            self.put(0, 0, "Окно маловато: нужно минимум 80×24 (сейчас %d×%d)." % (w, h), self.WARN)
            self.put(1, 0, "Увеличьте окно терминала. 0 — выход.", self.DIM)
            return None
        self.put(0, 1, "shield", self.TITLE)
        self.put(0, 8, VERSION + " · " + socket.gethostname(), self.DIM)
        disk, mem, load = cached("res", 5, res_info)
        right = "диск %s %d %%   озу %s %d %%   нагр %.1f" % (minibar(disk), disk, minibar(mem), mem, load)
        self.put(0, w - len(right) - 2, right, self.DIM)
        self.put(h - 3, 1, "Списки сетей: github.com/C24Be/AS_Network_List (BSD-2) · спасибо автору C24Be",
                 self.DIM)
        if self.msg and time.time() - self.msg_time > 20:
            self.msg = ""
        if self.msg:
            self.put(h - 2, 1, self.msg, self.msg_attr)
        self.put(h - 1, 1, keys, self.KEY)
        return h, w

    def say(self, text, attr=None):
        self.msg, self.msg_time = text, time.time()
        self.msg_attr = self.WARN if attr is None else attr
        h, w = self.s.getmaxyx()
        self.put(h - 2, 0, " " * (w - 1))
        self.put(h - 2, 1, text, self.msg_attr)
        self.s.refresh()

    def menu(self, y, x, w, items, sel):
        for i, it in enumerate(items):
            k, label, (val, vattr) = it[0], it[1], it[2]
            if k == "0":
                self.put(y, x, "─" * w, self.BORDER)
                y += 1
            on = i == sel
            if on:
                self.put(y, x, " " * w, self.SEL)
            self.put(y, x, (" ▸ " if on else "   ") + k + "  " + label, self.SEL if on else 0)
            if val:
                self.put(y, x + w - len(val) - 1, val, self.SEL if on else vattr)
            y += 1

    def tabs(self, y, x, names, cur):
        for i, n in enumerate(names):
            t = "%d %s %s" % (i + 1, "●" if i == cur else "○", n)
            self.put(y, x, t, (self.KEY | self.B) if i == cur else self.DIM)
            x += len(t) + 3

    def dual(self, y, x, w, rows, mid_title, sel=None):
        """Двусторонний график: слева вход (сканеры), справа выход (в закрытые сети)."""
        mid = 9
        side = (w - mid - 2) // 2
        sx1 = x + side
        mx = sx1 + 1
        sx2 = mx + mid
        rx = sx2 + 1
        self.put(y, x, "← ВХОД".rjust(side), self.IN | self.B)
        self.put(y, mx, mid_title.center(mid), self.DIM)
        self.put(y, rx, "ВЫХОД →", self.OUT | self.B)
        self.put(y + 1, x, "сканеры".rjust(side), self.DIM)
        self.put(y + 1, rx, "в закрытые сети", self.DIM)
        mi = max([r["in"] for r in rows] + [1])
        mo = max([r["out"] for r in rows] + [1])
        room = max(1, side - 8)
        for i, r in enumerate(rows):
            yy = y + 2 + i
            self.put(yy, sx1, "│", self.BORDER)
            self.put(yy, sx2, "│", self.BORDER)
            self.put(yy, mx, r["label"].center(mid), self.SEL if i == sel else 0)
            if r["in"]:
                n = max(1, int(round(r["in"] * room / mi)))
                t = "%d " % r["in"]
                self.put(yy, sx1 - n - len(t), t, self.DIM)
                self.put(yy, sx1 - n, "█" * n, self.IN)
            if r["out"]:
                n = max(1, int(round(r["out"] * room / mo)))
                self.put(yy, rx, "█" * n, self.OUT)
                self.put(yy, rx + n + 1, str(r["out"]), self.DIM)
        yy = y + 2 + len(rows)
        self.put(yy, x, str(mi), self.DIM)
        self.put(yy, sx1 - 1, "0", self.DIM)
        self.put(yy, mx, "шкала".center(mid), self.DIM)
        self.put(yy, rx, "0", self.DIM)
        self.put(yy, rx + side - len(str(mo)), str(mo), self.DIM)
        return len(rows) + 3

    # ── ввод ──
    def getkey(self):
        k = self.s.getch()
        if k == -1 or k == curses.KEY_RESIZE:
            return None, None
        ch = chr(k).lower() if 0 < k < 256 else ""
        return k, ch

    def nav(self, k, ch, items, sel):
        if k == curses.KEY_UP:
            return (sel - 1) % len(items), None
        if k == curses.KEY_DOWN:
            return (sel + 1) % len(items), None
        if k in (10, 13, curses.KEY_ENTER):
            return sel, items[sel][0]
        if ch == "q" or k == 27:
            return sel, "0"
        for i, it in enumerate(items):
            if it[0] == ch:
                return i, ch
        return sel, None

    def confirm(self, question):
        while True:
            self.say(question + "   1 Да / 2 Нет", self.WARN)
            k, ch = self.getkey()
            if k is None:
                continue
            if ch in ("1", "y"):
                self.msg = ""
                return True
            if ch in ("2", "n", "0", "q") or k == 27:
                self.msg = ""
                return False

    def ask(self, prompt):
        h, w = self.s.getmaxyx()
        buf = ""
        try:
            curses.curs_set(1)
        except curses.error:
            pass
        try:
            while True:
                line = prompt + " " + buf
                self.put(h - 2, 0, " " * (w - 1))
                self.put(h - 2, 1, line[-(w - 3):], self.WARN)
                try:
                    self.s.move(h - 2, min(w - 2, 1 + len(line)))
                except curses.error:
                    pass
                self.s.refresh()
                k = self.s.getch()
                if k == -1:
                    continue
                if k in (10, 13, curses.KEY_ENTER):
                    return buf.strip()
                if k == 27:
                    return None
                if k in (curses.KEY_BACKSPACE, 127, 8):
                    buf = buf[:-1]
                elif 32 <= k < 127:
                    buf += chr(k)
        finally:
            try:
                curses.curs_set(0)
            except curses.error:
                pass

    def run_op(self, fn, ok_text="", lock=True):
        try:
            if lock:
                with Lock():
                    r = fn()
            else:
                r = fn()                       # update_lists сам берёт Lock только на применение
            _cache.clear()
            if ok_text:
                self.say(ok_text, self.OK)
            return r if r is not None else True
        except Exception as e:
            _cache.clear()
            self.say("Ошибка: %s" % e, self.ERR)
            return None

    def onoff(self, v):
        return ("✓ вкл", self.OK) if v else ("✗ выкл", self.ERR)

    def out_value(self, out):
        return (profile_of(out)[1], self.OK) if out else ("✗ выкл", self.ERR)

    # ── выход: режимы и категории ──
    def apply_out(self, names):
        """Включает набор категорий с проверкой: не закрыть ли сервер от самого себя."""
        names = norm_out(names)
        if missing_lists(names):
            self.say("Собираю списки — обычно 1–3 минуты…", self.WARN)
            self.run_op(lambda: update_lists(say=self.say), lock=False)
        hits = out_conflicts(names)
        if hits:
            ip, name = hits[0]
            if not self.confirm("IP сервера %s входит в «%s» — сервер сам не сможет ходить в эти сети. Всё равно?"
                                % (ip, SHORT[name])):
                return
        label = profile_of(names)[1]
        self.run_op(lambda: set_out(names), "Выход: %s. Входящие подключения не затронуты." % label)

    def out_wizard(self):
        """Подобрать режим: максимум два вопроса «да/нет»."""
        key = pick_profile(self.confirm, lambda m: self.say(m, self.WARN))
        names = dict((p[0], p[2]) for p in PROFILES)[key]
        if set(names) == set(load_config()["out"]):
            self.say("Подходит режим «%s» — он уже включён." % profile_of(names)[1], self.OK)
            return
        if self.confirm("Подходит режим «%s». Включить?" % profile_of(names)[1]):
            self.apply_out(names)

    def out_screen(self):
        labels = dict((p[0], p[1]) for p in PROFILES)
        profiles = dict((p[0], p[2]) for p in PROFILES)
        keys = dict(OUT_MENU)
        sel = 0
        while True:
            cfg, meta = load_config(), load_meta()
            cur = profile_of(cfg["out"])[0]
            hint = {"max": "рекомендуется", "basic": "без маршрутизации", "vk": "минимум",
                    "off": "сервер в РФ", "strong": ""}
            items = [("1", "Подобрать режим", ("2 вопроса", self.KEY), "wizard")]
            items += [(k, labels[v], ("●" if cur == v else hint[v], self.OK if cur == v else self.DIM), v)
                      for k, v in OUT_MENU]
            items += [("7", "Свой набор…", ("●" if cur == "custom" else "", self.OK), "custom"),
                      ("0", "Назад", ("", 0), "")]
            dims = self.frame("↑↓ · Enter · 1-7 сразу · 0 назад")
            if dims:
                h, w = dims
                top, bh, lw = 1, h - 4, 34
                self.box(top, 0, bh, lw, "ВЫХОД: ЧТО ЗАКРЫТЬ")
                self.menu(top + 1, 1, lw - 2, items, sel)
                rx, rw = lw + 1, w - lw - 1
                key = items[sel][3] or cur
                x, y, iw = rx + 2, top + 1, rw - 4
                if key == "wizard":
                    self.box(top, rx, bh, rw, "Подобрать режим")
                    text = ("Не знаете, что выбрать? Ответьте на один-два вопроса — shield включит подходящий "
                            "режим. Если сервер стоит в РФ, shield определит это сам.")
                    names = cfg["out"]
                else:
                    self.box(top, rx, bh, rw, "Режим: " + labels.get(key, "свой набор"))
                    text = "Когда выбирать: " + PROFILE_WHEN.get(key, "")
                    names = profiles.get(key, cfg["out"])
                for part in textwrap.wrap(text, iw)[:4]:
                    self.put(y, x, part, self.KEY)
                    y += 1
                y += 1
                self.put(y, x, "Сейчас: %s" % labels.get(cur, "свой набор") if key == "wizard" else "Что закрыто:",
                         self.DIM)
                y += 1
                lists = meta.get("lists", {})
                for n in OUT_LISTS:
                    on = n in names
                    cnt = lists.get(n, {}).get("count")
                    self.put(y, x, "✓" if on else "·", self.OK if on else self.DIM)
                    self.put(y, x + 2, "%-12s %6s" % (SHORT[n], cnt if cnt is not None else "—"), 0 if on else self.DIM)
                    self.put(y, x + 22, DESC[n], self.DIM, iw - 22)
                    y += 1
                self.put(top + bh - 2, x, "Подключения к VPN из РФ и SSH не затрагиваются.", self.DIM, iw)
            self.s.refresh()
            k, ch = self.getkey()
            if k is None:
                continue
            sel, key = self.nav(k, ch, items, sel)
            if key == "0":
                return
            if key == "1":
                self.out_wizard()
            elif key in keys:
                names = profiles[keys[key]]
                if set(names) == set(cfg["out"]):
                    continue
                if keys[key] == "max" and not self.confirm(
                        "Закрыть всю РФ? У клиентов должна быть маршрутизация «РФ — напрямую» в Happ/Incy"):
                    continue
                self.apply_out(names)
            elif key == "7":
                self.custom_screen()

    def custom_screen(self):
        sel = 0
        while True:
            cfg, meta = load_config(), load_meta()
            dims = self.frame("↑↓ выбрать · Enter/пробел вкл/выкл · a все · n ничего · 0 назад")
            if dims:
                h, w = dims
                top, bh = 1, h - 4
                self.box(top, 0, bh, w, "Свой набор: что закрыть на выход")
                self.put(top + 1, 2, "Сейчас: %s" % profile_of(cfg["out"])[1], self.KEY)
                y = top + 3
                lists = meta.get("lists", {})
                for i, n in enumerate(OUT_LISTS):
                    on, cur = n in cfg["out"], i == sel
                    if cur:
                        self.put(y, 1, " " * (w - 2), self.SEL)
                    cnt = lists.get(n, {}).get("count")
                    line = "%s [%s] %-12s %6s  %s" % ("▸" if cur else " ", "✓" if on else " ", SHORT[n],
                                                      cnt if cnt is not None else "—", DESC[n])
                    self.put(y, 2, line, self.SEL if cur else (self.OK if on else 0), w - 4)
                    y += 1
            self.s.refresh()
            k, ch = self.getkey()
            if k is None:
                continue
            if k == curses.KEY_UP:
                sel = (sel - 1) % len(OUT_LISTS)
            elif k == curses.KEY_DOWN:
                sel = (sel + 1) % len(OUT_LISTS)
            elif k in (10, 13, curses.KEY_ENTER) or ch == " ":
                n = OUT_LISTS[sel]
                self.apply_out([x for x in cfg["out"] if x != n] if n in cfg["out"] else cfg["out"] + [n])
            elif ch == "a":
                if self.confirm("Закрыть все категории, включая всю РФ?"):
                    self.apply_out(OUT_LISTS)
            elif ch == "n":
                if cfg["out"] and self.confirm("Открыть выход во все сети?"):
                    self.apply_out([])
            elif ch in ("0", "q") or k == 27:
                return

    # ── главный экран ──
    def main_items(self):
        cfg, meta = load_config(), load_meta()
        upd = meta.get("updated")
        return [
            ("1", "Выключить защиту" if cfg["enabled"] else "Включить защиту", self.onoff(cfg["enabled"]),
             "Сервер перестанет блокировать вход." if cfg["enabled"] else
             "Вход из госсетей и сетей VK будет отбрасываться. SSH открыт всегда."),
            ("2", "Выход: что закрыть", self.out_value(cfg["out"]),
             "Не знаете, что выбрать? Внутри — «Подобрать режим»: 2 вопроса «да/нет»."),
            ("3", "Обновить списки", ("от " + fmt_ts(upd, False) if upd else "нет",
                                      self.WARN if stale(meta) else self.DIM),
             "Обновить сейчас, откатить, проверить адрес, автообновление."),
            ("4", "Исключения", (str(len(read_user_entries(ALLOW_FILE))), self.DIM),
             "Адреса, которые никогда не блокируются."),
            ("5", "Свои добавки", (str(len(read_user_entries(CUSTOM_FILE))), self.DIM),
             "Ваши сети для блокировки входа в дополнение к спискам."),
            ("6", "Статистика", ("", 0), "Попытки входа и выхода по часам, дням, месяцам."),
            ("7", "Топ-30 сканеров", ("", 0), "Кто чаще всего стучался к серверу."),
            ("8", "Настройки и обновление", ("↑ " + newer_version(), self.WARN) if newer_version() else ("", 0),
             "Обновить shield, журнал попыток, срок хранения статистики, порты SSH."),
            ("9", "Удалить защиту", ("", 0), "Полностью удалить shield с сервера."),
            ("0", "Выход", ("", 0), ""),
        ]

    def draw_main(self, items, sel):
        dims = self.frame("↑↓ · Enter · 1-9 сразу · U обновление shield · 0 выход")
        if not dims:
            return
        h, w = dims
        cfg, meta = load_config(), load_meta()
        top, bh, lw = 1, h - 4, 34
        self.box(top, 0, bh, lw, "ДЕЙСТВИЯ")
        self.menu(top + 1, 1, lw - 2, items, sel)
        self.put(top + bh - 2, 2, "shield --help · shield stats", self.DIM)
        rx, rw = lw + 1, w - lw - 1
        self.box(top, rx, bh, rw, "Защита от сканеров")
        st = "%s вход · выход: %s" % ("✓" if cfg["enabled"] else "✗", profile_of(cfg["out"])[1].lower())
        self.put(top, rx + rw - len(st) - 4, " " + st + " ", self.OK if cfg["enabled"] else self.ERR)
        x, y, iw = rx + 2, top + 1, rw - 4
        rows = cached("main7", 4, lambda: stats_rows("7d"))
        y += self.dual(y, x, iw, rows, "день", sel=len(rows) - 1)
        hf = hour_floor()
        d1 = cached("sum1", 4, lambda: summary(hf - 23 * 3600))
        d7 = cached("sum7", 4, lambda: summary(hf - 167 * 3600))
        cx = x + 24
        self.put(y, cx, "СУТКИ   7 ДНЕЙ", self.DIM)
        y += 1
        mark = lambda v: ("✓", self.OK) if v else ("✗", self.ERR)
        for m, label, a, b in ((mark(cfg["enabled"]), "вход, попыток", d1["in"], d7["in"]),
                               (None, "адресов", d1["in_ips"], d7["in_ips"]),
                               (mark(cfg["out"]), "выход, закрыто", d1["out"], d7["out"])):
            if m:
                self.put(y, x, m[0], m[1])
            self.put(y, x + 2, label, 0 if m else self.DIM)
            self.put(y, cx, "%5d" % a)
            self.put(y, cx + 8, "%6d" % b)
            y += 1
        lists = meta.get("lists", {})
        closed = sum(lists.get(n, {}).get("count", 0) for n in cfg["out"])
        line = "Списки: госсети %s · закрыто на выход %d сетей · обновлены %s" % (
            lists.get("gov", {}).get("count", "—"), closed, fmt_ts(meta.get("updated")))
        self.put(y, x, line, self.WARN if stale(meta) else self.DIM, iw)
        y += 1
        if meta.get("last_error"):
            self.put(y, x, "! " + meta["last_error"], self.ERR, iw)
        y += 1
        nv = newer_version()
        if nv:
            line = "Вышла версия shield %s (у вас %s) — нажмите U, чтобы обновить" % (nv, VERSION)
            self.put(y, x, line if len(line) <= iw else "Вышла версия %s — нажмите U" % nv, self.WARN, iw)
        else:
            self.put(y, x, "сведения от %s · обновляются сами раз в 3 мин" % fmt_ts(meta.get("collected_at")),
                     self.DIM, iw)
        if items[sel][3]:
            self.put(top + bh - 2, x, "▸ " + items[sel][3], self.KEY, iw)

    def run(self):
        def look():                            # проверка версии не должна задерживать меню
            try:
                remember_latest(*check_latest(), save=False)
            except Exception:
                pass
        threading.Thread(target=look, daemon=True).start()
        try:
            return self.loop()
        except TUIExit as e:
            return e.args[0]

    def loop(self):
        sel = 0
        while True:
            items = self.main_items()
            self.draw_main(items, sel)
            self.s.refresh()
            k, ch = self.getkey()
            if k is None:
                continue
            if ch == "u":
                self.upgrade_screen()
                continue
            sel, key = self.nav(k, ch, items, sel)
            if key == "0":
                return None
            if key and self.action(key) == "removed":
                return "removed"

    def action(self, key):
        cfg = load_config()
        if key == "1":
            self.toggle_inbound()
        elif key == "2":
            self.out_screen()
        elif key == "3":
            self.lists_screen()
        elif key == "4":
            self.entries_screen(ALLOW_FILE, "Исключения", "allow")
        elif key == "5":
            self.entries_screen(CUSTOM_FILE, "Свои добавки", "custom")
        elif key == "6":
            self.stats_screen()
        elif key == "7":
            self.top_screen()
        elif key == "8":
            self.settings_screen()
        elif key == "9":
            if self.confirm("Удалить shield полностью: правила, списки, статистику, настройки?"):
                if self.run_op(uninstall):
                    return "removed"
        return None

    def toggle_inbound(self):
        if load_config()["enabled"]:
            if self.confirm("Выключить защиту от сканеров?"):
                self.run_op(lambda: set_flag("enabled", False), "Защита входа выключена.")
            return
        if not read_cached("gov"):
            self.run_op(lambda: update_lists(say=self.say), lock=False)
        armed = arm_rollback(120)
        if not self.run_op(lambda: set_flag("enabled", True)):
            if armed:
                disarm_rollback()
            return
        ports = ", ".join(map(str, load_meta().get("applied_ssh", [])))
        if not armed:
            self.say("Защита включена. SSH открыт: порт %s." % ports, self.OK)
            return
        good = self.confirm("Включено. Откройте НОВОЕ SSH-подключение — работает? (без ответа откат через 2 мин)")
        if not load_config()["enabled"]:
            self.say("Время вышло — защита была выключена автоматически.", self.WARN)
            return
        disarm_rollback()
        if good:
            self.say("Защита включена, доступ подтверждён. SSH открыт: порт %s." % ports, self.OK)
        else:
            self.run_op(lambda: set_flag("enabled", False), "Откатил: защита выключена.")

    # ── списки ──
    def report_update(self, r):
        done, errors = r
        parts = ["%s %d (+%d −%d)" % (TITLES[n], d["count"], d["added"], d["removed"]) for n, d in done.items()]
        if errors:
            self.say(("Частично: " + ", ".join(parts) + ". " if parts else "") + "Ошибка: " + errors[0], self.ERR)
        else:
            self.say("Списки обновлены: " + ", ".join(parts), self.OK)

    def lists_screen(self):
        sel = 0
        while True:
            meta = load_meta()
            auto = cached("auto", 10, autoupdate_enabled)
            items = [("1", "Обновить сейчас", ("", 0), "Собрать свежие списки и сразу применить."),
                     ("2", "Обновить принудительно", ("", 0),
                      "Применить, даже если новый список заметно меньше прежнего."),
                     ("3", "Откатить к прошлым", ("", 0), "Вернуть списки, которые стояли до обновления."),
                     ("4", "Проверить адрес", ("", 0), "В каком списке находится IP-адрес."),
                     ("5", "Автообновление", self.onoff(auto), "Проверка дважды в сутки по таймеру systemd."),
                     ("0", "Назад", ("", 0), "")]
            dims = self.frame("↑↓ · Enter · 1-5 сразу · 0 назад")
            if dims:
                h, w = dims
                top, bh, lw = 1, h - 4, 34
                self.box(top, 0, bh, lw, "СПИСКИ")
                self.menu(top + 1, 1, lw - 2, items, sel)
                rx, rw = lw + 1, w - lw - 1
                self.box(top, rx, bh, rw, "Списки сетей")
                x, y, iw = rx + 2, top + 1, rw - 4
                cfg = load_config()
                used = set(cfg["out"]) | ({"gov"} if cfg["enabled"] else set())
                fmt = "%s %-12s %7s  %s"
                self.put(y, x, fmt % (" ", "СПИСОК", "СЕТЕЙ", "ИЗМЕНЕНИЯ"), self.DIM, iw)
                y += 1
                for name in LISTS:
                    li = meta.get("lists", {}).get(name, {})
                    ch = "+%d −%d" % (li.get("added", 0), li.get("removed", 0)) if li else "не собран"
                    self.put(y, x, fmt % ("●" if name in used else " ", SHORT[name], li.get("count", "—"), ch),
                             0 if name in used else self.DIM, iw)
                    y += 1
                for label, val in (("Обновлены", "%s · проверка %s" % (fmt_ts(meta.get("updated")),
                                                                        fmt_ts(meta.get("last_check")))),
                                   ("Следующая", cached("next", 30, next_update) if auto else "автообновление выключено")):
                    self.put(y, x, label, self.DIM)
                    self.put(y, x + 11, val, self.WARN if label == "Обновлены" and stale(meta) else 0, iw - 11)
                    y += 1
                e = meta.get("last_error")
                if e:
                    self.put(y, x, "Последняя ошибка (%s):" % fmt_ts(meta.get("last_error_ts")), self.ERR)
                    y += 1
                    for part in textwrap.wrap(e, iw)[:max(1, top + bh - 3 - y)]:
                        self.put(y, x, part, self.ERR)
                        y += 1
                else:
                    self.put(y, x, "✓ ошибок нет", self.OK)
                if items[sel][3]:
                    self.put(top + bh - 2, x, "▸ " + items[sel][3], self.KEY, iw)
            self.s.refresh()
            k, ch = self.getkey()
            if k is None:
                continue
            sel, key = self.nav(k, ch, items, sel)
            if key == "0":
                return
            if key == "1":
                r = self.run_op(lambda: update_lists(say=self.say), lock=False)
                if r:
                    self.report_update(r)
            elif key == "2":
                if self.confirm("Обновить без проверки размера списков?"):
                    r = self.run_op(lambda: update_lists(force=True, say=self.say), lock=False)
                    if r:
                        self.report_update(r)
            elif key == "3":
                if self.confirm("Вернуть предыдущие списки?"):
                    self.run_op(rollback_lists, "Вернул прежние списки. Автообновление позже скачает свежие.")
            elif key == "4":
                v = self.ask("Адрес для проверки (Esc — отмена):")
                if v:
                    try:
                        f = check_ip(v)
                        self.say("%s: %s" % (v, "; ".join("%s (%s)" % t for t in f) if f else "нет ни в одном списке"),
                                 self.WARN if f else self.OK)
                    except ValueError:
                        self.say("Это не IP-адрес: " + v, self.ERR)
            elif key == "5":
                run(["systemctl", "disable" if auto else "enable", "--now", "shield-update.timer"])
                _cache.clear()
                self.say("Автообновление " + ("выключено" if auto else "включено"), self.WARN if auto else self.OK)

    # ── исключения и свои добавки ──
    def entries_screen(self, path, title, kind):
        sel, off = 0, 0
        my_ip = (os.environ.get("SSH_CLIENT") or "").split(" ")[0]
        while True:
            entries = read_user_entries(path)
            sel = max(0, min(sel, len(entries) - 1))
            dims = self.frame("↑↓ выбрать · a добавить · d удалить · 0 назад")
            if dims:
                h, w = dims
                top, bh = 1, h - 4
                self.box(top, 0, bh, w, title)
                if kind == "allow":
                    self.put(top + 1, 2, "Эти адреса и сети никогда не блокируются — ни на вход, ни на выход.", self.DIM)
                    if my_ip:
                        self.put(top + 2, 2, "Ваш IP сейчас: %s" % my_ip, self.KEY)
                else:
                    self.put(top + 1, 2, "Вход с этих адресов и сетей блокируется так же, как из госсетей.", self.DIM)
                y0 = top + 4
                vis = top + bh - 1 - y0
                if not entries:
                    self.put(y0, 2, "пусто — нажмите a, чтобы добавить", self.DIM)
                else:
                    if sel < off:
                        off = sel
                    if sel >= off + vis:
                        off = sel - vis + 1
                    for i in range(off, min(len(entries), off + vis)):
                        on = i == sel
                        if on:
                            self.put(y0 + i - off, 1, " " * (w - 2), self.SEL)
                        self.put(y0 + i - off, 2, ("▸ " if on else "  ") + entries[i], self.SEL if on else 0)
            self.s.refresh()
            k, ch = self.getkey()
            if k is None:
                continue
            if k == curses.KEY_UP and entries:
                sel = (sel - 1) % len(entries)
            elif k == curses.KEY_DOWN and entries:
                sel = (sel + 1) % len(entries)
            elif ch in ("0", "q") or k == 27:
                return
            elif ch == "a":
                v = self.ask("Адрес или сеть (1.2.3.4 или 1.2.3.0/24), Esc — отмена:")
                if v:
                    self.run_op(lambda: (add_user_entry(path, v, kind), apply_rules()), "Добавлено: " + v)
            elif ch == "d" and entries:
                e = entries[sel]
                if self.confirm("Удалить %s?" % e):
                    self.run_op(lambda: (del_user_entry(path, e), apply_rules()), "Удалено: " + e)

    # ── статистика ──
    def stats_screen(self):
        periods = [("24h", "24 часа", "часы"), ("7d", "7 дней", "день"),
                   ("30d", "месяц", "дни"), ("all", "всё время", "месяц")]
        p, sel = 0, None
        while True:
            pk_ = periods[p][0]
            rows = cached("st" + pk_, 4, lambda: stats_rows(pk_))
            if sel is None or sel >= len(rows):
                sel = len(rows) - 1
            cfg = load_config()
            dims = self.frame("1-4 период · ↑↓ строка · 5 топ-30 · 6 настройки · 0 назад")
            if dims:
                h, w = dims
                self.put(1, 1, "Статистика защиты", self.TITLE)
                self.tabs(1, 21, [n for _, n, _ in periods], p)
                st = "%s вход · выход: %s" % ("✓" if cfg["enabled"] else "✗", profile_of(cfg["out"])[1].lower())
                self.put(2, w - len(st) - 2, st, self.OK if cfg["enabled"] else self.ERR)
                cw = min(w * 55 // 100, 72)
                self.dual(3, 1, cw, rows, periods[p][2], sel)
                b, x, y = rows[sel], cw + 4, 3
                self.put(y, x, "СТРОКА · ↑↓", self.DIM); y += 1
                self.put(y, x, b["label"], self.TITLE); y += 1
                self.put(y, x, "вход", self.IN); self.put(y, x + 10, "%d попыток" % b["in"]); y += 1
                self.put(y, x, "выход", self.OUT); self.put(y, x + 10, "%d закрыто" % b.get("out", 0)); y += 2
                peak = max(rows, key=lambda r: r["in"])
                vals = sorted(r["in"] for r in rows)
                med = vals[len(vals) // 2]
                burst = peak["in"] >= 10 and peak["in"] > 3 * max(med, 1)
                self.put(y, x, "ПИК", self.DIM); y += 1
                self.put(y, x, "%s · %d" % (peak["label"], peak["in"]) if peak["in"] else "—"); y += 1
                self.put(y, x, "· всплеск!" if burst else "· всплеска нет", self.WARN if burst else self.DIM); y += 2
                self.put(y, x, "АДРЕСА", self.DIM); y += 1
                self.put(y, x, "новые"); self.put(y, x + 12, str(b["new"])); y += 1
                self.put(y, x, "повторные"); self.put(y, x + 12, str(b["rep"])); y += 2
                self.put(y, x, "ПОРТЫ · чаще всего", self.DIM); y += 1
                top_ports = b["ports"].most_common(4)
                if not top_ports:
                    self.put(y, x, "нет данных", self.DIM)
                for port, n in top_ports:
                    self.put(y, x, "%-12s ×%d" % (port_name(port), n)); y += 1
                if not cfg.get("log_enabled", True):
                    self.put(h - 4, 1, "Журнал попыток выключен — новые данные не собираются (меню 8).", self.WARN)
            self.s.refresh()
            k, ch = self.getkey()
            if k is None:
                continue
            if k == curses.KEY_UP:
                sel = (sel - 1) % len(rows)
            elif k == curses.KEY_DOWN:
                sel = (sel + 1) % len(rows)
            elif ch in ("1", "2", "3", "4"):
                p, sel = int(ch) - 1, None
            elif ch == "5":
                self.top_screen()
            elif ch == "6":
                self.settings_screen()
            elif ch in ("0", "q") or k == 27:
                return

    def top_screen(self):
        periods = [("24 часа", 86400), ("7 дней", 7 * 86400), ("месяц", 30 * 86400), ("всё время", None)]
        p, off = 3, 0
        while True:
            sec = periods[p][1]
            since = 0 if sec is None else hour_floor() - sec + 3600
            data = cached("top%d" % p, 10, lambda: top_scanners(since))
            dims = self.frame("1-4 период · ↑↓ листать · 0 назад")
            vis = 0
            if dims:
                h, w = dims
                self.put(1, 1, "Топ-30 сканеров", self.TITLE)
                self.tabs(1, 21, [n for n, _ in periods], p)
                ipw = max([len(r[0]) for r in data] + [15])
                fmt = "%3s  %-*s %8s  %-11s  %-18s %s"
                self.put(3, 1, fmt % ("#", ipw, "адрес", "попыток", "последний", "порты", "список"), self.DIM)
                y, vis = 4, h - 4 - 4
                if not data:
                    self.put(y, 1, "Пока никто не стучался — или журнал попыток выключен (меню 8).", self.DIM)
                off = max(0, min(off, len(data) - vis))
                for i in range(off, min(len(data), off + vis)):
                    ip, n, last, ports, cat = data[i]
                    self.put(y, 1, fmt % (i + 1, ipw, ip, n, fmt_ts(last), ports[:18], cat),
                             self.WARN if i < 3 else 0)
                    y += 1
            self.s.refresh()
            k, ch = self.getkey()
            if k is None:
                continue
            if k == curses.KEY_UP:
                off = max(0, off - 1)
            elif k == curses.KEY_DOWN:
                off += 1
            elif ch in ("1", "2", "3", "4"):
                p, off = int(ch) - 1, 0
            elif ch in ("0", "q") or k == 27:
                return

    def settings_screen(self):
        sel = 0
        descs = {
            "1": "Записывать заблокированные попытки в журнал ядра — из него строится статистика. "
                 "Без журнала защита работает, но графики пустые.",
            "2": "Сколько дней хранить статистику. Старое удаляется автоматически.",
            "3": "Максимум записей в секунду. Бережёт журнал при массовом сканировании, блокировку не ослабляет.",
            "4": "Порты, открытые всегда в дополнение к найденным SSH-портам. Нужно, если SSH на "
                 "нестандартном порту и автоопределение его не нашло.",
            "5": "Удалить всю накопленную статистику.",
            "6": "Проверить, вышла ли новая версия shield, посмотреть, что в ней нового, и установить. "
                 "Настройки, списки и статистика сохраняются.",
            "0": ""}
        while True:
            cfg = load_config()
            extra = " ".join(map(str, cfg.get("ssh_ports_extra") or [])) or "нет"
            items = [("1", "Журнал попыток", self.onoff(cfg.get("log_enabled", True))),
                     ("2", "Хранить статистику", ("%d дн." % cfg["retention_days"], self.DIM)),
                     ("3", "Лимит журнала", ("%d/с" % cfg["log_rate"], self.DIM)),
                     ("4", "Доп. порты SSH", (extra[:10], self.DIM)),
                     ("5", "Очистить статистику", ("", 0)),
                     ("6", "Обновить shield", ("↑ " + newer_version(), self.WARN) if newer_version()
                      else (VERSION, self.DIM)),
                     ("0", "Назад", ("", 0))]
            dims = self.frame("↑↓ · Enter · 1-6 сразу · 0 назад")
            if dims:
                h, w = dims
                top, bh, lw = 1, h - 4, 34
                self.box(top, 0, bh, lw, "НАСТРОЙКИ")
                br = current_branch()
                self.menu(top + 1, 1, lw - 2, items, sel)
                rx, rw = lw + 1, w - lw - 1
                self.box(top, rx, bh, rw, "Настройки")
                x, y, iw = rx + 2, top + 1, rw - 4
                ports = ", ".join(map(str, sorted(cached("ssh", 30, lambda: ssh_ports(cfg)))))
                try:
                    size = os.path.getsize(DB_PATH) // 1024
                except OSError:
                    size = 0
                for label, val in (("SSH открыт всегда", "порт " + ports),
                                   ("Версия", "%s%s" % (VERSION, "" if br == "main" else " · ветка " + br)),
                                   ("База статистики", "%d КБ" % size),
                                   ("Сбор данных", "каждые 3 минуты"),
                                   ("Журнал", "journalctl -k -g shield-")):
                    self.put(y, x, label, self.DIM)
                    self.put(y, x + 20, val, 0, iw - 20)
                    y += 1
                y += 1
                for part in textwrap.wrap(descs.get(items[sel][0], ""), iw):
                    self.put(y, x, part, self.KEY)
                    y += 1
            self.s.refresh()
            k, ch = self.getkey()
            if k is None:
                continue
            sel, key = self.nav(k, ch, items, sel)
            if key == "0":
                return
            if key == "1":
                v = not cfg.get("log_enabled", True)
                self.run_op(lambda: set_flag("log_enabled", v), "Журнал попыток " + ("включён" if v else "выключен"))
            elif key == "2":
                steps = [30, 90, 180, 365]
                cur = cfg["retention_days"]
                nv = steps[(steps.index(cur) + 1) % len(steps)] if cur in steps else 90
                self.run_op(lambda: save_config(dict(load_config(), retention_days=nv)), "Храню статистику %d дней" % nv)
            elif key == "3":
                steps = [5, 10, 20, 50, 100]
                cur = cfg["log_rate"]
                nv = steps[(steps.index(cur) + 1) % len(steps)] if cur in steps else 20
                self.run_op(lambda: set_flag("log_rate", nv), "Лимит журнала: %d записей в секунду" % nv)
            elif key == "4":
                v = self.ask("Порты через пробел (пусто — убрать все, Esc — отмена):")
                if v is not None:
                    try:
                        ports = sorted({int(x) for x in v.replace(",", " ").split()})
                        if any(not 0 < x < 65536 for x in ports):
                            raise ValueError
                        self.run_op(lambda: set_flag("ssh_ports_extra", ports), "Доп. порты: %s" % (ports or "нет"))
                    except ValueError:
                        self.say("Порты — это числа от 1 до 65535", self.ERR)
            elif key == "5":
                if self.confirm("Удалить всю статистику?"):
                    self.run_op(clear_stats, "Статистика очищена")
            elif key == "6":
                self.upgrade_screen()

    # ── обновление программы ──
    def check_now(self):
        v, notes = check_latest()
        remember_latest(v, notes)
        return v

    def upgrade_screen(self):
        sel = 0
        while True:
            nv, br = newer_version(), current_branch()
            latest, notes, at = known_latest()
            items = [("1", "Обновить до " + nv if nv else "Установить заново", ("", 0)),
                     ("2", "Проверить сейчас", ("", 0)),
                     ("0", "Назад", ("", 0))]
            descs = {"1": "Скачать и установить. Меню закроется на время установки и откроется снова. "
                          "Настройки, списки и статистика сохраняются.",
                     "2": "Спросить репозиторий, какая версия последняя. Меню проверяет это само при "
                          "открытии и при каждом обновлении списков.",
                     "0": ""}
            dims = self.frame("↑↓ · Enter · 1-2 сразу · 0 назад")
            if dims:
                h, w = dims
                top, bh, lw = 1, h - 4, 34
                self.box(top, 0, bh, lw, "ОБНОВЛЕНИЕ")
                self.menu(top + 1, 1, lw - 2, items, sel)
                rx, rw = lw + 1, w - lw - 1
                self.box(top, rx, bh, rw, "Обновление shield")
                x, y, iw = rx + 2, top + 1, rw - 4
                if nv:
                    state, attr = "вышла версия %s" % nv, self.WARN
                elif latest:
                    state, attr = "установлена последняя версия", self.OK
                else:
                    state, attr = "ещё не проверялось", self.DIM
                for label, val, a in (("Установлена", "%s%s" % (VERSION, "" if br == "main" else " · ветка " + br), 0),
                                      ("В репозитории", state, attr),
                                      ("Проверено", fmt_ts(at) if at else "—", 0),
                                      ("Источник", "github.com/%s" % REPO, 0)):
                    self.put(y, x, label, self.DIM)
                    self.put(y, x + 16, val, a, iw - 16)
                    y += 1
                y += 1
                if nv and notes:
                    self.put(y, x, "Что нового в %s:" % nv, self.B)
                    y += 1
                    lines = [("• " if not i else "  ") + part
                             for n in notes for i, part in enumerate(textwrap.wrap(n, iw - 2))]
                    room = top + bh - 5 - y                # внизу — место под пояснение к пункту меню
                    if len(lines) > room:
                        lines = lines[:max(room - 1, 0)] + ["  … полностью: CHANGELOG.md в репозитории"]
                    for part in lines:
                        self.put(y, x, part, 0, iw)
                        y += 1
                    y += 1
                for part in textwrap.wrap(descs.get(items[sel][0], ""), iw):
                    if y < top + bh - 1:
                        self.put(y, x, part, self.KEY)
                        y += 1
            self.s.refresh()
            k, ch = self.getkey()
            if k is None:
                continue
            sel, key = self.nav(k, ch, items, sel)
            if key == "0":
                return
            if key == "1":
                q = "Обновить shield %s → %s?" % (VERSION, nv) if nv else "Установить shield %s заново?" % VERSION
                if self.confirm(q + " Меню закроется на время установки"):
                    raise TUIExit("upgrade")
            elif key == "2":
                self.say("Проверяю версию в репозитории…", self.WARN)
                if self.run_op(self.check_now, lock=False):
                    nv = newer_version()
                    self.say("Вышла версия %s — пункт 1, чтобы обновить." % nv if nv
                             else "У вас последняя версия: %s." % VERSION, self.WARN if nv else self.OK)


def setup_locale():
    try:
        locale.setlocale(locale.LC_ALL, "")
    except locale.Error:
        pass
    if "utf" not in (locale.nl_langinfo(locale.CODESET) or "").lower():
        for loc in ("C.UTF-8", "C.utf8", "en_US.UTF-8"):
            try:
                locale.setlocale(locale.LC_ALL, loc)
                break
            except locale.Error:
                pass


def tui():
    if not sys.stdin.isatty():
        err("Меню работает только в терминале. Команды: shield --help")
        return 1
    os.environ.setdefault("ESCDELAY", "25")
    setup_locale()
    res = curses.wrapper(lambda scr: TUI(scr).run())
    if res == "removed":
        ok("shield удалён: правила сняты, таймеры отключены, файлы удалены.")
    elif res and res.startswith("upgrade"):
        try:
            rc = cmd_upgrade(res.split()[1:])
        except Exception as e:                 # нет сети и т. п. — как у команды shield upgrade
            err(str(e))
            info("Меню: shield")
            return 1
        if rc == 0:
            try:
                input("  Нажмите Enter, чтобы вернуться в меню ")
                sys.stdout.flush()
                os.execv(SELF, [SELF])         # меню уже новой версии
            except (EOFError, KeyboardInterrupt, OSError):
                print()
                info("Меню: shield")
        return rc
    return 0


# ─── команды ─────────────────────────────────────────────────────────────────
HELP = """shield %s — защита сервера от сканеров госсетей и утечек IP в сервисы РФ

  shield                     меню
  shield status              состояние
  shield on | off            защита входа (SSH открыт всегда)
  shield out                 выход: текущий режим и категории
  shield out auto            подобрать режим (вопросы «да/нет»)
  shield out off|vk|basic|strong|max    режим: ничего / VK / базовый / усиленный / вся РФ
  shield out add|del КАТЕГОРИЯ…         свой набор (категории: shield out list)
  shield vk on | off         то же, что out add vk / out del vk
  shield update [--force]    собрать и применить списки сейчас
  shield rollback            вернуть предыдущие списки
  shield check IP            в каких списках адрес
  shield allow list|add|del [IP/сеть]   исключения
  shield block list|add|del [IP/сеть]   свои добавки
  shield stats               статистика текстом
  shield top                 топ-30 сканеров
  shield upgrade [ВЕТКА]     обновить программу (настройки сохраняются); ветка — для тестов
  shield upgrade --check     узнать, вышла ли новая версия
  shield uninstall [--keep-data]        удалить

Данные: RIPE NCC; github.com/C24Be/AS_Network_List (BSD-2), спасибо автору C24Be.""" % VERSION


def yn(v):
    return _c("32", "вкл") if v else _c("31", "выкл")


def cmd_status():
    cfg, meta = load_config(), load_meta()
    br = current_branch()
    print("shield %s · %s%s" % (VERSION, socket.gethostname(), _c("33", " · ветка " + br) if br != "main" else ""))
    print("  Защита входа (сканеры):  %s" % yn(cfg["enabled"]))
    print("  Выход (не выпускать):    %s" % (_c("32", profile_of(cfg["out"])[1]) if cfg["out"] else yn(False)))
    if cfg["out"]:
        print("                           %s" % ", ".join(SHORT[n] for n in cfg["out"]))
    print("  Правила nftables:        %s" % ("загружены" if table_present() else "не загружены"))
    print("  SSH открыт всегда:       порт %s" % ", ".join(map(str, sorted(ssh_ports(cfg)))))
    if cfg["out"] and meta.get("applied_dns"):
        print("  DNS сервера не закрыт:   %s" % ", ".join(meta["applied_dns"]))
    for ip, name in out_conflicts(cfg["out"]) if cfg["out"] else []:
        print("  " + _c("33", "Внимание: IP сервера %s входит в «%s»" % (ip, SHORT[name])))
    print("  Списки:")
    for name in LISTS:
        li = meta.get("lists", {}).get(name)
        val = "%d сетей (+%d −%d)" % (li["count"], li.get("added", 0), li.get("removed", 0)) if li else "не собран"
        used = name in cfg["out"] or (name == "gov" and cfg["enabled"])
        print("    %s %-13s %s" % (_c("32", "●") if used else " ", SHORT[name], val))
    print("  Списки обновлены:        %s" % fmt_ts(meta.get("updated")))
    print("  Автообновление:          %s, следующее %s" % (yn(autoupdate_enabled()), next_update()))
    print("  Исключения / свои:       %d / %d" % (len(read_user_entries(ALLOW_FILE)),
                                                 len(read_user_entries(CUSTOM_FILE))))
    if newer_version(meta):
        print("  " + _c("33", "Вышла версия %s" % newer_version(meta)) + " — обновить: shield upgrade")
    if meta.get("auto_rollback"):
        print("  " + _c("33", "Автооткат защиты был: ") + fmt_ts(meta["auto_rollback"]))
    if meta.get("last_error"):
        print("  " + _c("31", "Последняя ошибка: ") + meta["last_error"])
    return 0


def cmd_on(rest):
    interactive = sys.stdin.isatty() and "--yes" not in rest
    if not read_cached("gov"):                 # до Lock: сборка может идти долго
        info("Собираю списки — обычно 1–3 минуты…")
        update_lists(say=info)
    with Lock():
        armed = interactive and arm_rollback(120)
        try:
            set_flag("enabled", True)
        except Exception:
            if armed:
                disarm_rollback()
            raise
    gov = len(read_cached("gov"))
    ports = ", ".join(map(str, load_meta().get("applied_ssh", [])))
    ok("Защита от сканеров включена: %d сетей не увидят портов этого сервера. SSH открыт (порт %s)." % (gov, ports))
    if not gov:
        warn("Списки пока пусты — проверьте доступ к GitHub: shield update")
    if armed:
        info("Проверка доступа: НЕ закрывая это окно, откройте новое SSH-подключение к серверу.")
        info("Если ответа не будет, через 2 минуты защита выключится сама.")
        try:
            ans = input("  Новое подключение работает? 1) Да  2) Нет: ").strip().lower()
        except EOFError:
            ans = "2"                          # связь оборвалась — доступ не подтверждён
        if not load_config()["enabled"]:
            warn("Время вышло — защита была выключена автоматически. Включить снова: shield on")
            return 1
        disarm_rollback()
        if ans in ("", "1", "y", "yes", "д", "да"):
            ok("Доступ подтверждён, защита остаётся включённой.")
        else:
            with Lock():
                set_flag("enabled", False)
            warn("Откатил: защита выключена. Проверьте порт SSH: shield status")
    return 0


def cmd_off(rest):
    with Lock():
        set_flag("enabled", False)
        if "--auto" in rest:
            m = load_meta()
            m["auto_rollback"] = now()
            save_meta(m)
    if "--quiet" not in rest and "--auto" not in rest:
        ok("Защита входа выключена. Включить снова: shield on")
    return 0


def confirm_out(names, rest):
    """Проверка перед закрытием выхода: не попадает ли сам сервер в закрываемые сети."""
    hits = out_conflicts(names)
    if not hits or "--force" in rest:
        return True
    for ip, name in hits:
        warn("IP сервера %s входит в «%s» — сервер сам не сможет ходить в эти сети." % (ip, SHORT[name]))
    if not sys.stdin.isatty():
        err("Не включаю без подтверждения. Если так и задумано: добавьте --force")
        return False
    try:
        return input("  Всё равно закрыть? 1) Да  2) Нет: ").strip().lower() in ("1", "y", "yes", "д", "да")
    except EOFError:
        return False


def change_out(names, rest):
    names = norm_out(names)
    if missing_lists(names):
        info("Собираю списки — обычно 1–3 минуты…")
        update_lists(say=info)
    if not confirm_out(names, rest):
        return 1
    with Lock():
        set_out(names)
    if not names:
        ok("Выход открыт: сервер и VPN-клиенты ходят куда угодно.")
        return 0
    meta = load_meta().get("lists", {})
    ok("Выход: %s — закрыто %d сетей:" % (profile_of(names)[1], sum(meta.get(n, {}).get("count", 0) for n in names)))
    for n in names:
        print("      • %-12s %s" % (SHORT[n], DESC[n]))
    info("Подключения к VPN из РФ и SSH работают как прежде. Закрыты только новые соединения в эти сети.")
    if "ru-all" in names:
        info("Клиентам нужна маршрутизация в Happ/Incy: geoip:ru и geosite:category-ru — напрямую.")
    return 0


def cmd_out(rest):
    cfg = load_config()
    profiles = dict((p[0], p[2]) for p in PROFILES)
    sub = rest[0] if rest else "status"
    if sub in ("status", "list"):
        print("Выход: %s" % profile_of(cfg["out"])[1])
        lists = load_meta().get("lists", {})
        for n in OUT_LISTS:
            cnt = lists.get(n, {}).get("count")
            print("  %s %-10s %-12s %6s  %s" % (_c("32", "✓") if n in cfg["out"] else "·", n, SHORT[n],
                                                cnt if cnt is not None else "—", DESC[n]))
        print("\nРежимы: " + ", ".join("%s (%s)" % (k, l) for k, l, _ in PROFILES))
        return 0
    if sub == "auto":
        if not sys.stdin.isatty():
            return change_out(profiles["vk"], rest[1:])

        def ask(q):
            try:
                return input("  %s 1) Да  2) Нет: " % q).strip().lower() in ("1", "y", "yes", "д", "да")
            except EOFError:
                return False
        return change_out(profiles[pick_profile(ask, info)], rest[1:])
    if sub in profiles:
        return change_out(profiles[sub], rest[1:])
    if sub in ("add", "del"):
        cats = [c for c in rest[1:] if not c.startswith("--")]
        bad = [c for c in cats if c not in OUT_LISTS]
        if not cats or bad:
            err("Неизвестная категория: %s. Список: shield out list" % (", ".join(bad) or "не указана"))
            return 1
        names = cfg["out"] + cats if sub == "add" else [n for n in cfg["out"] if n not in cats]
        return change_out(names, rest[1:])
    print("Использование: shield out [list] | auto | off|vk|basic|strong|max | add|del КАТЕГОРИЯ… [--force]")
    return 1


def cmd_vk(rest):
    if not rest or rest[0] not in ("on", "off"):
        print("Использование: shield vk on | off")
        return 1
    return cmd_out(["add" if rest[0] == "on" else "del", "vk"] + rest[1:])


def cmd_upgrade(rest):
    """Скачивает install.sh из репозитория и запускает его в режиме обновления.
    shield upgrade [ВЕТКА] — перейти на другую ветку (например, тестовую dev или обратно main).
    shield upgrade --check — только узнать, вышла ли новая версия."""
    if "--check" in rest:
        v, notes = check_latest()
        remember_latest(v, notes)
        if not newer_version():
            ok("Установлена последняя версия: %s" % VERSION)
            return 0
        warn("Вышла версия %s (установлена %s). Обновить: shield upgrade" % (v, VERSION))
        for n in notes:
            print("    • " + n)
        return 0
    branch = rest[0] if rest else current_branch()
    if not BRANCH_RE.match(branch) or ".." in branch:
        raise RuntimeError("странное имя ветки: %s" % branch)
    text = http_get_any([m + "install.sh" for m in self_mirrors(branch)], timeout=30)
    if not text.startswith("#!") or "shield" not in text[:400]:
        raise RuntimeError("скачанный install.sh не похож на установщик shield")
    fd, tmp = tempfile.mkstemp(prefix="shield-install-", suffix=".sh")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    info("Обновляю shield %s из ветки %s…" % (VERSION, branch))
    try:
        return subprocess.call(["bash", tmp], env=dict(os.environ, SHIELD_UPGRADE="1", SHIELD_BRANCH=branch))
    finally:
        os.unlink(tmp)


def cmd_update(rest):
    timer = "--timer" in rest
    done, errors = update_lists(force="--force" in rest, say=(lambda s: None) if timer else info)
    for name, d in done.items():
        ok("%s: %d сетей (+%d −%d)" % (TITLES[name], d["count"], d["added"], d["removed"]))
    for e in errors:
        warn(e)
    if not timer:
        for w in load_meta().get("warnings", [])[:10]:
            info(w)
    return 0 if not errors else (1 if not done else 2)


def cmd_rollback():
    with Lock():
        names = rollback_lists()
    ok("Вернул прежние списки: " + ", ".join(TITLES[n] for n in names))
    return 0


def cmd_check(rest):
    if not rest:
        print("Использование: shield check IP")
        return 1
    try:
        found = check_ip(rest[0])
    except ValueError:
        err("это не IP-адрес: " + rest[0])
        return 1
    if not found:
        ok("%s нет ни в одном списке" % rest[0])
    for title, net in found:
        warn("%s — %s (%s)" % (rest[0], title, net))
    return 0


def cmd_entries(path, kind, rest):
    sub = rest[0] if rest else "list"
    if sub == "list":
        e = read_user_entries(path)
        print("\n".join(e) if e else "(пусто)")
        return 0
    if sub not in ("add", "del") or len(rest) < 2:
        print("Использование: shield %s list | add IP/сеть | del IP/сеть" % ("allow" if kind == "allow" else "block"))
        return 1
    with Lock():
        for v in rest[1:]:
            if sub == "add":
                ok("добавлено: " + add_user_entry(path, v, kind))
            elif del_user_entry(path, v):
                ok("удалено: " + v)
            else:
                warn("нет в списке: " + v)
        apply_rules()
    return 0


def cmd_stats():
    hf = hour_floor()
    d1, d7 = summary(hf - 23 * 3600), summary(hf - 167 * 3600)
    print("                       сутки    7 дней")
    print("  вход, попыток     %8d  %8d" % (d1["in"], d7["in"]))
    print("  вход, адресов     %8d  %8d" % (d1["in_ips"], d7["in_ips"]))
    print("  выход, закрыто    %8d  %8d" % (d1["out"], d7["out"]))
    rows = top_scanners(hf - 167 * 3600, 10)
    if rows:
        print("\n  Топ-10 за 7 дней:")
        for i, (ip, n, last, ports, cat) in enumerate(rows, 1):
            print("  %2d. %-39s %6d  %s  %s" % (i, ip, n, ports, cat))
    return 0


def cmd_top():
    rows = top_scanners(0, 30)
    if not rows:
        print("Пока никто не стучался (или журнал попыток выключен).")
    for i, (ip, n, last, ports, cat) in enumerate(rows, 1):
        print("%2d. %-39s %7d  %s  %-18s %s" % (i, ip, n, fmt_ts(last), ports, cat))
    return 0


def cmd_apply():
    with Lock():
        apply_rules()
    return 0


def cmd_collect():
    with Lock():
        collect()
    return 0


def cmd_uninstall(rest):
    if sys.stdin.isatty() and "--yes" not in rest:
        if input("Удалить shield полностью? 1) Да  2) Нет: ").strip() != "1":
            return 0
    with Lock():
        uninstall(keep_data="--keep-data" in rest)
    ok("shield удалён: правила сняты, таймеры отключены.")
    return 0


def main():
    a = sys.argv[1:]
    if a and a[0] in ("-h", "--help", "help"):
        print(HELP)
        return 0
    if a and a[0] in ("-v", "--version", "version"):
        print(VERSION)
        return 0
    if os.geteuid() != 0:
        err("Нужны права root: sudo shield")
        return 1
    ensure_files()
    if not a:
        try:
            return tui()
        except KeyboardInterrupt:
            # Ctrl+C в меню или во время установки из него: curses уже вернул терминал в обычный вид.
            # Прочие ошибки меню не глушим — по ним нужен полный отчёт.
            print(flush=True)
            os._exit(130)
    cmd, rest = a[0], a[1:]
    commands = {
        "status": cmd_status, "on": lambda: cmd_on(rest), "off": lambda: cmd_off(rest),
        "vk": lambda: cmd_vk(rest), "out": lambda: cmd_out(rest), "upgrade": lambda: cmd_upgrade(rest),
        "update": lambda: cmd_update(rest), "rollback": cmd_rollback,
        "check": lambda: cmd_check(rest), "allow": lambda: cmd_entries(ALLOW_FILE, "allow", rest),
        "block": lambda: cmd_entries(CUSTOM_FILE, "custom", rest), "stats": cmd_stats, "top": cmd_top,
        "apply": cmd_apply, "collect": cmd_collect, "uninstall": lambda: cmd_uninstall(rest),
    }
    if cmd not in commands:
        err("Неизвестная команда: %s (см. shield --help)" % cmd)
        return 1
    try:
        return commands[cmd]() or 0
    except KeyboardInterrupt:
        # не ждать потоков, которые ещё качают списки: файлы пишутся атомарно, блокировки снимет ОС
        print(flush=True)
        os._exit(130)
    except Exception as e:
        err(str(e))
        return 1


if __name__ == "__main__":
    sys.exit(main())