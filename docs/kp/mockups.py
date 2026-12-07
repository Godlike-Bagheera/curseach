# -*- coding: utf-8 -*-
"""Каркасные макеты экранов сканера (wireframe) для пояснительной записки КП.

Структура экранов повторяет реальные шаблоны репозитория: login.html,
index.html (вкладки «Сканер» и «История»), vulns.html, report.html.

Раскладка потоковая: высота блока считается по содержимому, ширины — по
метрикам шрифта, поэтому подписи не налезают на рамки и друг на друга.
Кегль подобран для печати на 13–16 см (основные подписи ≈ 8–10 пт).

    python docs/kp/mockups.py [каталог]
"""
from __future__ import annotations

import math
import os
import sys

from PIL import Image, ImageDraw, ImageFont

INK, SUB, MUT = "#2E2E2E", "#5A5A5A", "#8F8F8F"
LINE, LINED = "#C6C6C6", "#9E9E9E"
PANEL, BLOCK, BLOCK2, WHITE, HEAD = "#FAFAFA", "#E6E6E6", "#D6D6D6", "#FFFFFF", "#EFEFEF"

T, H, B, S, XS, MO = 30, 24, 22, 18, 16, 18
W, MARGIN = 1100, 40
CW = W - 2 * MARGIN


def _font_paths():
    names = ("DejaVuSans.ttf", "DejaVuSans-Bold.ttf", "DejaVuSansMono.ttf", "DejaVuSansMono-Bold.ttf")
    try:
        import matplotlib
        p = os.path.join(os.path.dirname(matplotlib.__file__), "mpl-data", "fonts", "ttf")
        if os.path.exists(os.path.join(p, names[0])):
            return tuple(os.path.join(p, n) for n in names)
    except Exception:
        pass
    for base in ("/usr/share/fonts/truetype/dejavu", "/Library/Fonts", "C:/Windows/Fonts"):
        if os.path.exists(os.path.join(base, names[0])):
            return tuple(os.path.join(base, n) for n in names)
    raise SystemExit("Нужны шрифты DejaVu: pip install matplotlib")


FR, FB, FM, FMB = _font_paths()
_FC = {}


def F(size, bold=False, mono=False):
    k = (size, bold, mono)
    if k not in _FC:
        _FC[k] = ImageFont.truetype((FMB if bold else FM) if mono else (FB if bold else FR), size)
    return _FC[k]


def TW(s, size=B, bold=False, mono=False):
    bb = F(size, bold, mono).getbbox(s)
    return bb[2] - bb[0]


def LH(size):
    return int(round(size * 1.30))


def WRAP(s, size, maxw, bold=False, mono=False):
    out, cur = [], ""
    for word in s.split():
        probe = (cur + " " + word).strip()
        if cur and TW(probe, size, bold, mono) > maxw:
            out.append(cur)
            cur = word
        else:
            cur = probe
    if cur:
        out.append(cur)
    return out


class Layer:
    def __init__(self, w):
        self.w = w
        self.ops = []

    def rect(self, x, y, w, h, fill=None, outline=LINE, lw=2, r=6, dash=False):
        self.ops.append(("rect", (x, y, x + w, y + h), dict(fill=fill, outline=outline, lw=lw, r=r, dash=dash)))

    def ellipse(self, x, y, w, h, outline=MUT, lw=2):
        self.ops.append(("ellipse", (x, y, x + w, y + h), dict(outline=outline, lw=lw)))

    def line(self, x1, y1, x2, y2, fill=LINE, lw=2, dash=False):
        self.ops.append(("line", (x1, y1, x2, y2), dict(fill=fill, lw=lw, dash=dash)))

    def text(self, x, y, s, size=B, color=INK, bold=False, mono=False, center=False):
        self.ops.append(("text", (x, y), dict(s=s, size=size, color=color, bold=bold, mono=mono, center=center)))

    def merge(self, other, dx, dy):
        for kind, pts, kw in other.ops:
            self.ops.append((kind, tuple(v + (dx if i % 2 == 0 else dy) for i, v in enumerate(pts)), kw))


class Block(Layer):
    def __init__(self, w):
        super().__init__(w)
        self.y = 0

    def para(self, s, size=S, color=SUB, x=0, maxw=None, gap=0):
        for ln in WRAP(s, size, maxw if maxw is not None else self.w - x):
            self.text(x, self.y, ln, size, color)
            self.y += LH(size)
        self.y += gap


def button(b, x, y, label, size=S, primary=False, pad=18, h=None, width=None):
    w = width if width is not None else TW(label, size, True) + 2 * pad
    h = h or LH(size) + 14
    b.rect(x, y, w, h, fill=BLOCK2 if primary else WHITE, outline=LINED if primary else LINE, lw=2, r=4)
    b.text(x + w / 2, y + (h - LH(size)) / 2, label, size, INK if primary else SUB, bold=True, center=True)
    return w


def field(b, x, y, w, value, size=MO, h=None, ph=False):
    h = h or LH(size) + 14
    b.rect(x, y, w, h, fill=WHITE, outline=LINED, lw=2, r=4)
    b.text(x + 12, y + (h - LH(size)) / 2, value, size, MUT if ph else SUB, mono=True)
    return h


def chip(b, x, y, label, size=XS, fill=BLOCK):
    w, h = TW(label, size, True) + 18, LH(size) + 6
    b.rect(x, y, w, h, fill=fill, outline=LINED, lw=1, r=3)
    b.text(x + w / 2, y + 3, label, size, INK, bold=True, center=True)
    return w


def panel(parent, x, y, w, title, build, pad=18, help_q=False):
    inner = Block(w - 2 * pad)
    build(inner)
    head = LH(H) + 10 if title else 0
    h = pad + head + inner.y + pad
    parent.rect(x, y, w, h, fill=PANEL, outline=LINE, lw=2, r=8)
    if title:
        parent.text(x + pad, y + pad, ">", H, MUT, bold=True)
        parent.text(x + pad + TW(">", H, True) + 10, y + pad, title, H, INK, bold=True)
        if help_q:
            cx, cy = x + w - pad - 11, y + pad + LH(H) / 2
            parent.ellipse(cx - 11, cy - 11, 22, 22, outline=MUT, lw=1)
            parent.text(cx, cy - LH(XS) / 2, "?", XS, MUT, bold=True, center=True)
    parent.merge(inner, x + pad, y + pad + head)
    return h


def _header(b, user="admin"):
    b.text(0, 0, "DEVSECOPS // СКАНЕР REST API", T, INK, bold=True)
    tag = "ПОЛЬЗОВАТЕЛЬ: " + user
    bw, bh = TW(tag, S, True) + 28, LH(S) + 14
    b.rect(b.w - bw, 4, bw, bh, fill=PANEL, outline=LINED, lw=2, r=4)
    b.text(b.w - bw + 14, 4 + (bh - LH(S)) / 2, tag, S, SUB, bold=True)
    b.y = LH(T) + 10
    x = b.w
    for t in ("ВЫЙТИ", "СПРАВОЧНИК УЯЗВИМОСТЕЙ", "О ПРОЕКТЕ"):
        w, h = TW(t, S, True) + 28, LH(S) + 12
        x -= w
        b.rect(x, b.y, w, h, fill=WHITE, outline=LINED if t == "ВЫЙТИ" else LINE, lw=2, r=4)
        b.text(x + w / 2, b.y + (h - LH(S)) / 2, t, S, INK if t == "ВЫЙТИ" else SUB, bold=True, center=True)
        x -= 10
    b.y += LH(S) + 12 + 14
    b.line(0, b.y, b.w, b.y, fill=LINED, lw=3)
    b.y += 18


def _tabs(b, active):
    x = 0
    for name in ("СКАНЕР", "ИСТОРИЯ"):
        t = "[ " + name + " ]"
        w, h = TW(t, B, True) + 36, LH(B) + 18
        act = name == active
        b.rect(x, b.y, w, h, fill=BLOCK2 if act else WHITE, outline=LINED if act else LINE, lw=3 if act else 2, r=4)
        b.text(x + w / 2, b.y + (h - LH(B)) / 2, t, B, INK if act else MUT, bold=True, center=True)
        x += w + 12
    b.y += LH(B) + 18 + 10
    b.line(0, b.y, b.w, b.y, fill=LINE, lw=2)
    b.y += 20


def login():
    b = Block(CW)
    pw = 560

    def body(p):
        p.text(p.w / 2, p.y, "DEVSECOPS // ВХОД", T, INK, bold=True, center=True)
        p.y += LH(T) + 6
        p.text(p.w / 2, p.y, "СКАНЕР REST API", S, MUT, center=True)
        p.y += LH(S) + 18
        p.line(0, p.y, p.w, p.y, fill=LINE, lw=2)
        p.y += 22
        for lab, val in (("ЛОГИН", "admin"), ("ПАРОЛЬ", "••••••••")):
            p.text(0, p.y, lab, XS, SUB, bold=True)
            p.y += LH(XS) + 6
            field(p, 0, p.y, p.w, val)
            p.y += LH(MO) + 14 + 18
        button(p, 0, p.y, "ВОЙТИ", size=B, primary=True, width=p.w, h=LH(B) + 20)
        p.y += LH(B) + 20 + 20
        for xx in range(0, p.w, 18):
            p.line(xx, p.y, min(xx + 9, p.w), p.y, fill=LINE, lw=2)
        p.y += 16
        p.text(p.w / 2, p.y, "GUEST / GUEST — только просмотр", S, MUT, center=True)
        p.y += LH(S)

    b.y = panel(b, (CW - pw) // 2, 0, pw, None, body, pad=28)
    return b


def scanner():
    b = Block(CW)
    _header(b)
    _tabs(b, "СКАНЕР")

    def url(p):
        w1 = TW("ЗАПУСТИТЬ", B, True) + 36
        w2 = TW("ОСТАНОВИТЬ", B, True) + 36
        iw, h = p.w - w1 - w2 - 20, LH(B) + 18
        field(p, 0, p.y, iw, "http://127.0.0.1:8000", size=B, h=h)
        button(p, iw + 10, p.y, "ЗАПУСТИТЬ", size=B, primary=True, h=h)
        button(p, iw + w1 + 20, p.y, "ОСТАНОВИТЬ", size=B, h=h)
        p.y += h

    b.y += panel(b, 0, b.y, CW, "ЦЕЛЕВОЙ URL", url, help_q=True) + 16

    def mode(p):
        mw = (p.w - 20) // 3
        for i, (t, act) in enumerate((("БЫСТРЫЙ", False), ("ПОЛНЫЙ", True), ("СВОЙ", False))):
            x, h = i * (mw + 10), LH(B) + 18
            p.rect(x, p.y, mw, h, fill=BLOCK2 if act else WHITE, outline=LINED if act else LINE, lw=3 if act else 2, r=4)
            p.text(x + mw / 2, p.y + (h - LH(B)) / 2, t, B, INK if act else MUT, bold=True, center=True)
        p.y += LH(B) + 18 + 16
        p.line(0, p.y, p.w, p.y, fill=LINE, lw=2)
        p.y += 14
        p.text(0, p.y + 4, "ВЫБРАНО ПРОВЕРОК: 0 / 34", S, SUB, bold=True)
        x = p.w
        for t in ("СБРОС", "ВСЕ"):
            w = TW(t, XS, True) + 24
            x -= w
            button(p, x, p.y, t, size=XS, pad=12)
            x -= 8
        p.y += LH(S) + 14
        checks = (("SQL-инъекция", "CRITICAL", True), ("Отражённый XSS", "MEDIUM", True),
                  ("Нарушение контроля доступа", "CRITICAL", True), ("IDOR: auth vs аноним", "CRITICAL", True),
                  ("Заголовки безопасности", "MEDIUM", False), ("Утечка данных", "HIGH", False))
        colw = (p.w - 12) // 2
        for i, (name, lvl, ck) in enumerate(checks):
            cx, cy = (i % 2) * (colw + 12), p.y + (i // 2) * (LH(S) + 16)
            p.rect(cx, cy, colw, LH(S) + 10, fill=WHITE, outline=LINE, lw=2, r=3)
            p.rect(cx + 10, cy + 8, 16, 16, fill=BLOCK2 if ck else WHITE, outline=LINED, lw=2, r=2)
            p.text(cx + 36, cy + 5, name, S, SUB)
            bw = TW(lvl, XS, True) + 14
            p.rect(cx + colw - bw - 8, cy + 6, bw, LH(XS) + 2, fill=BLOCK, outline=LINED, lw=1, r=2)
            p.text(cx + colw - bw / 2 - 8, cy + 7, lvl, XS, INK, bold=True, center=True)
        p.y += 3 * (LH(S) + 16) + 2
        p.text(0, p.y, "Блок выбора проверок виден в режиме «Свой».", XS, MUT)
        p.y += LH(XS)

    b.y += panel(b, 0, b.y, CW, "РЕЖИМ СКАНИРОВАНИЯ", mode, help_q=True) + 16

    def auth(p):
        p.para("Учётные записи целевого API. Необязательны: без них проверяются только публичные эндпоинты.",
               size=XS, color=MUT, gap=12)
        for title, lv, pv, dash, hint in (
                ("АККАУНТ 1 — ОСНОВНОЙ («АЛИСА»)", "alice", "alice123", False, None),
                ("АККАУНТ 2 — ЧУЖОЙ АККАУНТ («БОБ»)", "bob", "bob123", True,
                 "Нужен для cross-user IDOR: может ли Боб открыть данные Алисы. Необязателен.")):
            extra = LH(XS) + 8 if hint else 0
            hh = 130 + extra
            p.rect(0, p.y, p.w, hh, fill=WHITE, outline=LINED, lw=2, r=4, dash=dash)
            y = p.y + 12
            p.text(14, y, title, XS, SUB, bold=True)
            y += LH(XS) + 8
            p.line(14, y, p.w - 14, y, fill=LINE, lw=1, dash=True)
            y += 12
            if hint:
                p.text(14, y, hint, XS, MUT)
                y += LH(XS) + 8
            fw = (p.w - 28 - 12) // 2
            for k, (lab, val) in enumerate((("ЛОГИН", lv), ("ПАРОЛЬ", pv))):
                fx = 14 + k * (fw + 12)
                p.text(fx, y, lab, XS, MUT, bold=True)
                field(p, fx, y + LH(XS) + 6, fw, val, size=MO)
            p.y += hh + 12

    b.y += panel(b, 0, b.y, CW, "АВТОРИЗАЦИЯ", auth, help_q=True) + 16

    sw = (CW - 50) // 6
    for i, (lab, val) in enumerate((("КРИТИЧНО", "0"), ("ВЫСОКО", "0"), ("СРЕДНЕ", "0"),
                                    ("НИЗКО", "0"), ("ОЦЕНКА", "100"), ("СТАТУС", "ОЖИДАНИЕ"))):
        x = i * (sw + 10)
        b.rect(x, b.y, sw, 88, fill=WHITE, outline=LINE, lw=2, r=4)
        b.text(x + sw / 2, b.y + 12, lab, XS, SUB, bold=True, center=True)
        vs = 30 if lab != "СТАТУС" else 20
        b.text(x + sw / 2, b.y + 44, val, vs, INK, bold=True, mono=True, center=True)
    b.y += 88 + 14
    b.rect(0, b.y, CW, 14, fill=HEAD, outline=LINE, lw=2, r=3)
    b.y += 14 + 6
    req = "ЗАПРОСОВ 0 / —"
    b.text(CW - TW(req, XS), b.y, req, XS, MUT)
    b.y += LH(XS) + 12
    th = 170
    b.rect(0, b.y, CW, th, fill=WHITE, outline=LINE, lw=2, r=4)
    b.text(14, b.y + 12, "> ожидание команды...", MO, MUT, mono=True)
    for i, w in enumerate((640, 520, 700, 430)):
        b.rect(14, b.y + 52 + i * 24, w, 10, fill=BLOCK, outline=None, r=3)
    b.y += th + 16
    labels = ("СФОРМИРОВАТЬ ОТЧЁТ (HTML / PDF)", "ЭКСПОРТ JSON", "ЭКСПОРТ CSV", "ЭКСПОРТ EXCEL")
    widths = [TW(t, S, True) + 36 for t in labels]
    x = CW - sum(widths) - 10 * (len(labels) - 1)
    for t, w in zip(labels, widths):
        button(b, x, b.y, t, size=S, width=w)
        x += w + 10
    b.y += LH(S) + 14
    return b


def history():
    b = Block(CW)
    _header(b)
    _tabs(b, "ИСТОРИЯ")

    def chart(p):
        ah = 200
        ax, ay = 40, p.y
        p.line(ax, ay, ax, ay + ah, fill=LINED, lw=2)
        p.line(ax, ay + ah, p.w - 10, ay + ah, fill=LINED, lw=2)
        for i in range(1, 4):
            p.line(ax, ay + ah * i // 4, p.w - 10, ay + ah * i // 4, fill=LINE, lw=1)
        for j, (col, dash) in enumerate((("#4A4A4A", False), ("#7A7A7A", (12, 6)), ("#A8A8A8", (4, 6)), ("#C8C8C8", (2, 8)))):
            pts = [(ax + 10 + i * (p.w - 60) // 12, ay + ah - 24 - j * 16 - int(26 * math.sin(i / 2.1 + j))) for i in range(13)]
            for i in range(len(pts) - 1):
                p.line(pts[i][0], pts[i][1], pts[i + 1][0], pts[i + 1][1], fill=col, lw=3, dash=bool(dash))
        p.y += ah + 16
        lx = 0
        for lab, col in (("CRIT", "#4A4A4A"), ("HIGH", "#7A7A7A"), ("MED", "#A8A8A8"), ("LOW", "#C8C8C8")):
            p.line(lx, p.y + 8, lx + 30, p.y + 8, fill=col, lw=4)
            p.text(lx + 38, p.y, lab, XS, SUB, bold=True)
            lx += 38 + TW(lab, XS, True) + 30
        p.y += LH(XS)

    b.y += panel(b, 0, b.y, CW, "ДИНАМИКА УЯЗВИМОСТЕЙ", chart, help_q=True) + 16

    def table(p):
        lab = "> ЦЕЛЬ"
        p.text(0, p.y + 8, lab, S, SUB, bold=True)
        off = TW(lab, S, True) + 16
        field(p, off, p.y, p.w - off, "фильтр по адресу цели…", size=S, ph=True, h=LH(S) + 12)
        p.y += LH(S) + 12 + 16
        cols = (("", 36), ("ID", 46), ("ДАТА (МСК)", 186), ("ЦЕЛЬ", 280),
                ("CRIT", 54), ("HIGH", 54), ("MED", 54), ("LOW", 54), ("ДЕЙСТВИЯ", 220))
        rows = (("14", "02.12.2026 12:04", "http://127.0.0.1:8000", "2", "5", "8", "4", True),
                ("13", "02.12.2026 10:15", "http://127.0.0.1:8000", "0", "1", "3", "2", False),
                ("12", "01.12.2026 18:30", "http://api.test.local", "1", "4", "5", "3", False))
        ty, rh = p.y, 78
        p.rect(0, ty, p.w, 34 + len(rows) * rh, fill=WHITE, outline=LINE, lw=2, r=4)
        p.rect(0, ty, p.w, 34, fill=HEAD, outline=None, r=0)
        cx = 8
        for name, cw in cols:
            if name:
                p.text(cx, ty + 9, name, 15, SUB, bold=True)
            cx += cw
        ry = ty + 34
        for row in rows:
            cx = 8
            p.rect(cx + 6, ry + 30, 15, 15, fill=BLOCK2 if row[7] else WHITE, outline=LINED, lw=2, r=2)
            cx += cols[0][1]
            for k in (0, 1, 2):
                p.text(cx + 6, ry + 30, row[k], 17, SUB, mono=True)
                cx += cols[k + 1][1]
            for k in range(4):
                v, cw = row[3 + k], cols[4 + k][1]
                p.rect(cx + (cw - 34) / 2, ry + 26, 34, 24, fill=WHITE, outline=LINED, lw=1, r=2)
                p.text(cx + cw / 2, ry + 29, v, 16, INK if v != "0" else MUT, bold=True, center=True)
                cx += cw
            for k, t in enumerate(("ОТЧЁТ", "ДИАГРАММА", "ZIP", "УДАЛИТЬ")):
                button(p, cx + 6 + (k % 2) * 110, ry + 8 + (k // 2) * 36, t, size=15, width=104, h=30)
            ry += rh
            p.line(6, ry, p.w - 6, ry, fill=LINE, lw=1)
        p.y = ty + 34 + len(rows) * rh + 14
        pg = "‹ НАЗАД    стр. 1 / 3 · показано 1–10 из 24    ВПЕРЁД ›"
        p.text(p.w / 2, p.y, pg, XS, SUB, center=True)
        p.y += LH(XS)

    b.y += panel(b, 0, b.y, CW, "ИСТОРИЯ СКАНИРОВАНИЙ", table, help_q=True) + 18
    button(b, 0, b.y, "ОЧИСТИТЬ ВСЮ ИСТОРИЮ", size=S)
    x = CW
    for t, pr in (("СРАВНИТЬ (0/2)", False), ("ОБНОВИТЬ", True), ("ЭКСПОРТ ИСТОРИИ (XLSX)", False)):
        w = TW(t, S, True) + 36
        x -= w
        button(b, x, b.y, t, size=S, primary=pr, width=w)
        x -= 10
    b.y += LH(S) + 14
    return b


def vulns():
    b = Block(CW)
    b.text(0, b.y, "← НАЗАД К СКАНЕРУ", S, MUT)
    b.y += LH(S) + 14
    b.text(0, b.y, "СПРАВОЧНИК УЯЗВИМОСТЕЙ", T, INK, bold=True)
    b.y += LH(T) + 10
    b.para("Каждая карточка — одна «дыра» в безопасности сайта или API: что это простыми словами, "
           "пример из жизни и как её закрыть. Значок показывает, насколько это опасно.", size=S, color=SUB, gap=16)

    def legend(p):
        x = 0
        for t in ("КРИТИЧЕСКИЙ РИСК", "ВЫСОКИЙ РИСК", "СРЕДНИЙ РИСК", "НИЗКИЙ РИСК", "БЫСТРЫЙ РЕЖИМ"):
            x += chip(p, x, p.y, t, size=XS, fill=WHITE if t == "БЫСТРЫЙ РЕЖИМ" else BLOCK) + 10
        p.y += LH(XS) + 6 + 12
        p.para("«Быстрый режим» — находка ловится экспресс-сканом. «Ловит проверка» — кодовое имя теста "
               "сканера (например, check_sqli): те же имена в режиме «Свой» и в отчётах. Коды CWE и OWASP "
               "совпадают с кодами в отчётах.", size=XS, color=MUT)

    b.y += panel(b, 0, b.y, CW, "Как читать справочник", legend) + 16
    sh = LH(B) + 16
    b.rect(0, b.y, CW, sh, fill=WHITE, outline=LINED, lw=2, r=6)
    b.ellipse(16, b.y + 12, 20, 20, outline=MUT, lw=2)
    b.line(34, b.y + 30, 44, b.y + 40, fill=MUT, lw=2)
    b.text(56, b.y + (sh - LH(B)) / 2, "Поиск по названию, CWE или описанию...", B, MUT)
    b.y += sh + 20
    b.text(0, b.y, "> Популярные уязвимости", H, INK, bold=True)
    b.y += LH(H) + 6
    b.text(0, b.y, "15 самых частых «дыр» — простыми словами, с примерами и уровнем опасности.", XS, MUT)
    b.y += LH(XS) + 14

    cards = (("SQL Injection", "SQL-инъекция", "CRITICAL", True,
              "Злоумышленник дописывает свой SQL в запрос и читает чужие данные.",
              "Параметризованные запросы вместо склейки строк.",
              "CWE-89 · OWASP A03:2021", "check_sqli"),
             ("Broken Object Level Authorization", "IDOR / BOLA", "CRITICAL", True,
              "По чужому id в адресе открывается чужой заказ или профиль.",
              "Проверять владельца объекта на каждом запросе.",
              "CWE-639 · OWASP API1:2023", "check_idor"),
             ("Cross-Site Scripting (XSS)", "Межсайтовый скриптинг", "MEDIUM", True,
              "Введённый текст возвращается страницей как код и выполняется.",
              "Экранировать вывод, задать строгую CSP.",
              "CWE-79 · OWASP A07:2021", "check_xss"),
             ("Security Misconfiguration", "Небезопасная конфигурация", "MEDIUM", False,
              "Нет заголовков защиты, открыт CORS, включена отладка.",
              "Заголовки безопасности, закрытый CORS, отладку выключить.",
              "CWE-16 · OWASP A05:2021", "check_headers"))
    cw = (CW - 20) // 2
    bodies = []
    for en, ru, lvl, quick, mean, prot, tags, chk in cards:
        p = Block(cw - 32)
        x = chip(p, 0, p.y, lvl + " РИСК", size=XS)
        if quick:
            chip(p, x + 8, p.y, "БЫСТРЫЙ РЕЖИМ", size=XS, fill=WHITE)
        p.y += LH(XS) + 6 + 10
        for ln in WRAP(en, B, p.w, bold=True):
            p.text(0, p.y, ln, B, INK, bold=True)
            p.y += LH(B)
        p.y += 2
        p.text(0, p.y, ru, S, SUB)
        p.y += LH(S) + 8
        p.para("Что это: " + mean, size=XS, color=SUB, gap=6)
        p.para("Как защититься: " + prot, size=XS, color=SUB, gap=8)
        p.text(0, p.y, tags, XS, MUT, mono=True)
        p.y += LH(XS) + 2
        p.text(0, p.y, "Ловит проверка: " + chk, XS, MUT, mono=True)
        p.y += LH(XS)
        bodies.append(p)
    chh = max(p.y for p in bodies) + 32
    for i, p in enumerate(bodies):
        x, y = (i % 2) * (cw + 20), b.y + (i // 2) * (chh + 16)
        b.rect(x, y, cw, chh, fill=PANEL, outline=LINE, lw=2, r=8)
        b.merge(p, x + 16, y + 16)
    b.y += 2 * (chh + 16) + 8
    b.text(0, b.y, "> Все проверки сканера (34)", H, INK, bold=True)
    b.y += LH(H) + 6
    b.text(0, b.y, "Что ищет каждый автоматический тест и ловится ли он в быстром режиме.", XS, MUT)
    b.y += LH(XS) + 14

    def reg(p):
        x = chip(p, 0, p.y, "CRITICAL РИСК", size=XS)
        chip(p, x + 8, p.y, "БЫСТРЫЙ РЕЖИМ", size=XS, fill=WHITE)
        p.y += LH(XS) + 6 + 10
        p.text(0, p.y, "SQL Injection", B, INK, bold=True)
        p.y += LH(B) + 2
        p.text(0, p.y, "check_sqli", MO, SUB, mono=True)
        p.y += LH(MO) + 8
        p.para("Что ищет: ошибки СУБД и изменения ответа при подстановке кавычки и UNION в path-, query- и body-параметры.",
               size=XS, color=SUB, gap=6)
        p.para("Как защититься: параметризованные запросы и валидация типов параметров.", size=XS, color=SUB, gap=8)
        p.text(0, p.y, "Служебная проверка — тест без отдельной карточки уязвимости", XS, MUT)
        p.y += LH(XS)

    b.y += panel(b, 0, b.y, CW, None, reg)
    return b


def report():
    b = Block(CW)
    x = CW
    for t, pr in (("Закрыть", False), ("С диаграммой", False), ("Скачать PDF", True), ("Скачать всё (ZIP)", True)):
        w = TW(t, S, True) + 32
        x -= w
        button(b, x, b.y, t, size=S, primary=pr, width=w)
        x -= 10
    b.y += LH(S) + 14 + 20
    px, pw = 20, CW - 40
    inner = Block(pw - 60)
    p = inner
    p.text(0, p.y, "Отчёт об аудите безопасности API", 24, INK, bold=True)
    right1, right2 = "Документ № 20261202-01", "Дата формирования (МСК): 02.12.2026 12:04"
    p.text(p.w - TW(right1, 17, True), p.y, right1, 17, INK, bold=True)
    p.y += LH(24) + 2
    p.text(0, p.y, "DevSecOps Security Assessment", 15, MUT, bold=True)
    p.text(p.w - TW(right2, 15), p.y, right2, 15, SUB)
    p.y += LH(15) + 14
    p.line(0, p.y, p.w, p.y, fill=INK, lw=2)
    p.y += 18
    meta = (("Целевой ресурс", "http://127.0.0.1:8000"), ("Режим сканирования", "Полный (34 проверки)"),
            ("Дата и время (МСК)", "02.12.2026 12:04"),
            ("Покрытие", "24 эндпоинта, 27 поверхностей, 714/3000 запросов"))
    kw = max(TW(k, 16, True) for k, _ in meta) + 26
    for k, v in meta:
        p.rect(0, p.y, kw, 40, fill=HEAD, outline=LINE, lw=1, r=0)
        p.rect(kw, p.y, p.w - kw, 40, fill=None, outline=LINE, lw=1, r=0)
        p.text(12, p.y + (40 - LH(16)) / 2, k, 16, SUB, bold=True)
        p.text(kw + 12, p.y + (40 - LH(16)) / 2, v, 16, INK)
        p.y += 40
    p.y += 22
    p.text(0, p.y, "СВОДКА РЕЗУЛЬТАТОВ", 17, INK, bold=True)
    p.y += LH(17) + 10
    sw = (p.w - 4 * 12) // 5
    for i, (lab, val) in enumerate((("Оценка безопасности", "0"), ("Критично", "2"), ("Высоко", "5"),
                                    ("Средне", "8"), ("Низко", "4"))):
        sx = i * (sw + 12)
        p.rect(sx, p.y, sw, 96, fill=WHITE, outline=LINE, lw=2, r=0)
        p.line(sx, p.y, sx + sw, p.y, fill=LINED, lw=3)
        p.text(sx + sw / 2, p.y + 14, val, 28, INK, bold=True, mono=True, center=True)
        lns = WRAP(lab, 14, sw - 10, bold=True)
        for j, ln in enumerate(lns):
            p.text(sx + sw / 2, p.y + 58 + j * LH(14), ln, 14, MUT, bold=True, center=True)
    p.y += 96 + 24
    p.text(0, p.y, "НАЙДЕННЫЕ УЯЗВИМОСТИ", 17, INK, bold=True)
    p.y += LH(17) + 10
    cols = (("Уровень", 110), ("Тип", 150), ("Эндпоинт", 180), ("Описание", 250), ("Рекомендация", 230))
    p.rect(0, p.y, p.w, 34, fill=INK, outline=None, r=0)
    cx = 0
    for name, cw in cols:
        p.text(cx + 10, p.y + (34 - LH(15)) / 2, name, 15, WHITE, bold=True)
        cx += cw
    p.y += 34
    findings = (("CRITICAL", "IDOR (BOLA)", "/api/orders/{id}", "Доступ к чужим заказам по id", "Проверять владельца объекта"),
                ("CRITICAL", "SQL Injection", "/api/users/{id}", "Инъекция в параметр id", "Параметризованные запросы"),
                ("MEDIUM", "Missing X-Frame", "/*", "Нет защиты от clickjacking", "X-Frame-Options: DENY"))
    for row in findings:
        cells = [WRAP(v, 16, cols[i][1] - 20, mono=(i == 2)) for i, v in enumerate(row)]
        rh = max(len(c) for c in cells) * LH(16) + 18
        cx = 0
        for i, (_name, cw) in enumerate(cols):
            p.rect(cx, p.y, cw, rh, fill=None, outline=LINE, lw=1, r=0)
            if i == 0:
                bw = TW(row[0], 14, True) + 16
                p.rect(cx + 8, p.y + (rh - LH(14) - 8) / 2, bw, LH(14) + 8, fill=BLOCK, outline=LINED, lw=1, r=2)
                p.text(cx + 8 + bw / 2, p.y + (rh - LH(14)) / 2, row[0], 14, INK, bold=True, center=True)
            else:
                for j, ln in enumerate(cells[i]):
                    p.text(cx + 10, p.y + 9 + j * LH(16), ln, 16, INK if i == 1 else SUB, mono=(i == 2))
            cx += cw
        p.y += rh
    p.y += 12
    p.rect(0, p.y, p.w, LH(15) + 16, fill=PANEL, outline=LINE, lw=1, r=0, dash=True)
    p.text(10, p.y + 8, "Evidence (доказательство): GET /api/orders/2 → HTTP 200 · ответ содержит данные чужого заказа", 15, SUB)
    p.y += LH(15) + 16 + 18
    p.line(0, p.y, p.w, p.y, fill=LINE, lw=1)
    p.y += 10
    p.text(0, p.y, "Отчёт сформирован автоматически системой DevSecOps Scanner", 15, MUT)
    foot = "02.12.2026 12:04"
    p.text(p.w - TW(foot, 15), p.y, foot, 15, MUT)
    p.y += LH(15)
    ph = inner.y + 60
    b.rect(px + 6, b.y + 6, pw, ph, fill="#DDDDDD", outline=None, r=0)
    b.rect(px, b.y, pw, ph, fill=WHITE, outline=LINE, lw=2, r=0)
    b.merge(inner, px + 30, b.y + 30)
    b.y += ph
    return b


def _dash_line(d, x0, y0, x1, y1, fill, lw, on=9, off=7):
    L = math.hypot(x1 - x0, y1 - y0)
    if L <= 0:
        return
    ux, uy = (x1 - x0) / L, (y1 - y0) / L
    t = 0.0
    while t < L:
        e = min(t + on, L)
        d.line((x0 + ux * t, y0 + uy * t, x0 + ux * e, y0 + uy * e), fill=fill, width=lw)
        t = e + off


def render(layer, path, w=W, margin=MARGIN, bg=WHITE):
    h = int(math.ceil(layer.y)) + 2 * margin
    im = Image.new("RGB", (w, h), bg)
    d = ImageDraw.Draw(im)
    for kind, pts, kw in layer.ops:
        q = [v + margin for v in pts]
        if kind == "text":
            d.text((q[0], q[1]), kw["s"], font=F(kw["size"], kw["bold"], kw["mono"]),
                   fill=kw["color"], anchor="ma" if kw["center"] else "la")
        elif kind == "rect":
            x0, y0, x1, y1 = q
            if kw["dash"]:
                if kw["fill"]:
                    d.rounded_rectangle((x0, y0, x1, y1), radius=kw["r"], fill=kw["fill"])
                for a, c in (((x0, y0), (x1, y0)), ((x1, y0), (x1, y1)), ((x1, y1), (x0, y1)), ((x0, y1), (x0, y0))):
                    _dash_line(d, a[0], a[1], c[0], c[1], kw["outline"] or LINE, kw["lw"])
            else:
                d.rounded_rectangle((x0, y0, x1, y1), radius=kw["r"], fill=kw["fill"],
                                    outline=kw["outline"], width=kw["lw"])
        elif kind == "ellipse":
            d.ellipse(tuple(q), outline=kw["outline"], width=kw["lw"])
        elif kind == "line":
            if kw["dash"]:
                _dash_line(d, q[0], q[1], q[2], q[3], kw["fill"], kw["lw"])
            else:
                d.line(tuple(q), fill=kw["fill"], width=kw["lw"])
    im.save(path)
    return im.size


def check(layer, size):
    w, h = size
    d = ImageDraw.Draw(Image.new("RGB", (w, h)))
    boxes = []
    for kind, pts, kw in layer.ops:
        if kind != "text":
            continue
        bb = d.textbbox((pts[0] + MARGIN, pts[1] + MARGIN), kw["s"],
                        font=F(kw["size"], kw["bold"], kw["mono"]), anchor="ma" if kw["center"] else "la")
        boxes.append((kw["s"], bb))
    probs = []
    for s, bb in boxes:
        if bb[0] < 0 or bb[1] < 0 or bb[2] > w or bb[3] > h:
            probs.append(("вне холста", s[:30]))
    for i in range(len(boxes)):
        for j in range(i + 1, len(boxes)):
            a, c = boxes[i][1], boxes[j][1]
            if min(a[2], c[2]) - max(a[0], c[0]) > 2 and min(a[3], c[3]) - max(a[1], c[1]) > 2:
                probs.append(("наложение", boxes[i][0][:22] + " | " + boxes[j][0][:22]))
    return probs


SCREENS = (("login", login), ("scanner", scanner), ("history", history), ("vulns", vulns), ("report", report))


def main(out=None):
    out = out or os.path.join(os.path.dirname(os.path.abspath(__file__)), "mock")
    os.makedirs(out, exist_ok=True)
    total = 0
    for name, fn in SCREENS:
        layer = fn()
        path = os.path.join(out, "mockup_%s.png" % name)
        size = render(layer, path)
        probs = check(layer, size)
        total += len(probs)
        print("  mockup_%s.png %s  проблем: %d" % (name, size, len(probs)))
        for p in probs[:10]:
            print("     !", p)
    return total


if __name__ == "__main__":
    sys.exit(1 if main(sys.argv[1] if len(sys.argv) > 1 else None) else 0)
