"""Генератор пояснительной записки курсового проекта (КП) по проекту curseach.

Создаёт .docx в оформлении, близком к образцу отчёта по практике:
рамка ГОСТ на каждом листе, штамп (Разработал/Проверил/Лист/Листов),
содержание, таблицы, листинги кода, рисунки (диаграммы строятся скриптом).

Запуск:
    pip install python-docx matplotlib
    python docs/kp/generate_kp.py

Результат: docs/kp/КП_Сканер_REST_API.docx (+ диаграммы в docs/kp/img/).
Скриншоты интерфейса вставляются вручную на места-заполнители.
Диаграммы для готового docs/kp/КП(Н).docx строятся модулем diagrams.py (крупный кегль),
каркасные макеты — модулем mockups.py.
Диаграммы для готового docs/kp/КП(Н).docx строятся модулем diagrams.py (крупный кегль),
каркасные макеты — модулем mockups.py.
"""

from __future__ import annotations

import argparse
from pathlib import Path

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Mm, Pt, RGBColor

STUDENT = "Н.И. Кузнецов"
SUPERVISOR = "А.Г. Сальманов"
COLLEGE = "ГАПОУ «Альметьевский политехнический техникум»"
GROUP = "ИС-243"
SPECIALTY = "09.02.07 «Информационные системы и программирование»"
DOC_CODE = "КП.09.02.07.243.17"
THEME = "Разработка информационной системы автоматизированного анализа безопасности REST API"
SHORT_TITLE = "Сканер безопасности REST API"
CITY = "Альметьевск"
YEAR = "2026"
MODULE = "ПМ.05 «Проектирование и разработка информационных систем»"

HERE = Path(__file__).resolve().parent


class Ctx:
    """Счётчики нумерации таблиц/рисунков/листингов."""

    def __init__(self) -> None:
        self.tab = 0
        self.fig = 0
        self.lst = 0


def _set_font(style, name: str, size: int, bold: bool = False, color=None) -> None:
    style.font.name = name
    style.font.size = Pt(size)
    style.font.bold = bold
    if color is not None:
        style.font.color.rgb = color
    rpr = style.element.get_or_add_rPr()
    rfonts = rpr.find(qn("w:rFonts"))
    if rfonts is None:
        rfonts = OxmlElement("w:rFonts")
        rpr.append(rfonts)
    for attr in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
        rfonts.set(qn(attr), name)


def setup_styles(doc: Document) -> None:
    normal = doc.styles["Normal"]
    _set_font(normal, "Times New Roman", 14)
    pf = normal.paragraph_format
    pf.line_spacing = 1.5
    pf.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    pf.first_line_indent = Cm(1.25)
    pf.space_after = Pt(0)
    pf.space_before = Pt(0)
    for lvl in (1, 2):
        st = doc.styles[f"Heading {lvl}"]
        _set_font(st, "Times New Roman", 14, bold=True, color=RGBColor(0, 0, 0))
        hpf = st.paragraph_format
        hpf.first_line_indent = Cm(1.25)
        hpf.space_before = Pt(12)
        hpf.space_after = Pt(6)
        hpf.line_spacing = 1.5
        hpf.keep_with_next = True
    listing = doc.styles.add_style("Listing", 1)
    _set_font(listing, "Consolas", 10)
    lpf = listing.paragraph_format
    lpf.line_spacing = 1.0
    lpf.first_line_indent = Cm(0)
    lpf.space_after = Pt(0)
    lpf.left_indent = Cm(0.5)
    caption = doc.styles.add_style("FigCaption", 1)
    _set_font(caption, "Times New Roman", 14)
    cpf = caption.paragraph_format
    cpf.alignment = WD_ALIGN_PARAGRAPH.CENTER
    cpf.first_line_indent = Cm(0)
    cpf.space_before = Pt(6)
    cpf.space_after = Pt(12)
    tabtext = doc.styles.add_style("TabText", 1)
    _set_font(tabtext, "Times New Roman", 12)
    tpf = tabtext.paragraph_format
    tpf.line_spacing = 1.0
    tpf.first_line_indent = Cm(0)
    tpf.space_after = Pt(2)
    placeholder = doc.styles.add_style("Placeholder", 1)
    _set_font(placeholder, "Times New Roman", 12, color=RGBColor(0x80, 0x80, 0x80))
    placeholder.font.italic = True
    ppf = placeholder.paragraph_format
    ppf.alignment = WD_ALIGN_PARAGRAPH.CENTER
    ppf.first_line_indent = Cm(0)
    ppf.space_before = Pt(24)
    ppf.space_after = Pt(24)


def p(doc: Document, text: str, style: str | None = None):
    return doc.add_paragraph(text, style=style)


def heading(doc: Document, text: str, level: int = 1):
    return doc.add_heading(text, level=level)


def _shade_paragraph(par, fill: str) -> None:
    ppr = par._p.get_or_add_pPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:fill"), fill)
    ppr.append(shd)


def _border_paragraph(par) -> None:
    ppr = par._p.get_or_add_pPr()
    borders = OxmlElement("w:pBdr")
    for edge in ("top", "left", "bottom", "right"):
        el = OxmlElement(f"w:{edge}")
        el.set(qn("w:val"), "single")
        el.set(qn("w:sz"), "4")
        el.set(qn("w:space"), "4")
        el.set(qn("w:color"), "BBBBBB")
        borders.append(el)
    ppr.append(borders)


def listing(doc: Document, ctx: Ctx, caption: str, code: str) -> None:
    ctx.lst += 1
    cap = doc.add_paragraph(f"Листинг {ctx.lst} — {caption}")
    cap.paragraph_format.first_line_indent = Cm(1.25)
    cap.paragraph_format.space_before = Pt(6)
    cap.paragraph_format.keep_with_next = True
    par = doc.add_paragraph(style="Listing")
    _shade_paragraph(par, "F5F5F5")
    _border_paragraph(par)
    lines = code.strip("\n").split("\n")
    for i, line in enumerate(lines):
        run = par.add_run(line)
        run.font.name = "Consolas"
        run.font.size = Pt(10)
        if i < len(lines) - 1:
            run.add_break()
    doc.add_paragraph().paragraph_format.space_after = Pt(2)


def _shade_cell(cell, fill: str) -> None:
    tcpr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:fill"), fill)
    tcpr.append(shd)


def table(doc: Document, ctx: Ctx, caption: str, headers: list[str], rows: list[list[str]]) -> None:
    ctx.tab += 1
    cap = doc.add_paragraph(f"Таблица {ctx.tab} — {caption}")
    cap.paragraph_format.first_line_indent = Cm(1.25)
    cap.paragraph_format.space_before = Pt(6)
    cap.paragraph_format.keep_with_next = True
    t = doc.add_table(rows=1, cols=len(headers))
    t.style = "Table Grid"
    for j, htext in enumerate(headers):
        par = t.rows[0].cells[j].paragraphs[0]
        par.style = doc.styles["TabText"]
        par.add_run(htext).bold = True
        _shade_cell(t.rows[0].cells[j], "E8E8E8")
    for row in rows:
        cells = t.add_row().cells
        for j, val in enumerate(row):
            par = cells[j].paragraphs[0]
            par.style = doc.styles["TabText"]
            par.add_run(str(val))
    doc.add_paragraph().paragraph_format.space_after = Pt(2)


def figure(doc: Document, ctx: Ctx, img, caption: str, width_cm: float = 16.0) -> None:
    ctx.fig += 1
    if img is not None and Path(img).exists():
        par = doc.add_paragraph()
        par.alignment = WD_ALIGN_PARAGRAPH.CENTER
        par.paragraph_format.first_line_indent = Cm(0)
        par.add_run().add_picture(str(img), width=Cm(width_cm))
    else:
        _border_paragraph(doc.add_paragraph(f"[Диаграмма не построена: {caption}]", style="Placeholder"))
    doc.add_paragraph(f"Рисунок {ctx.fig} — {caption}", style="FigCaption")


def screenshot_placeholder(doc: Document, ctx: Ctx, caption: str) -> None:
    ctx.fig += 1
    _border_paragraph(doc.add_paragraph(f"[Вставить скриншот: {caption}]", style="Placeholder"))
    doc.add_paragraph(f"Рисунок {ctx.fig} — {caption}", style="FigCaption")


def _field(par, instr: str) -> None:
    run = par.add_run()
    b = OxmlElement("w:fldChar")
    b.set(qn("w:fldCharType"), "begin")
    run._r.append(b)
    run2 = par.add_run()
    it = OxmlElement("w:instrText")
    it.set(qn("xml:space"), "preserve")
    it.text = instr
    run2._r.append(it)
    run3 = par.add_run()
    e = OxmlElement("w:fldChar")
    e.set(qn("w:fldCharType"), "end")
    run3._r.append(e)


def page_borders(section) -> None:
    sectpr = section._sectPr
    borders = OxmlElement("w:pgBorders")
    borders.set(qn("w:offsetFrom"), "page")
    for edge, space in (("top", "14"), ("left", "57"), ("bottom", "14"), ("right", "14")):
        el = OxmlElement(f"w:{edge}")
        el.set(qn("w:val"), "single")
        el.set(qn("w:sz"), "4")
        el.set(qn("w:space"), space)
        el.set(qn("w:color"), "000000")
        borders.append(el)
    sectpr.append(borders)


def _stamp_cell(cell, text: str, bold: bool = False, size: int = 9) -> None:
    par = cell.paragraphs[0]
    par.paragraph_format.first_line_indent = Cm(0)
    par.paragraph_format.line_spacing = 1.0
    par.paragraph_format.space_after = Pt(0)
    run = par.add_run(text)
    run.font.name = "Times New Roman"
    run.font.size = Pt(size)
    run.bold = bold


def _cell_field(cell, label: str, instr: str) -> None:
    par = cell.paragraphs[0]
    par.paragraph_format.first_line_indent = Cm(0)
    par.paragraph_format.line_spacing = 1.0
    par.paragraph_format.space_after = Pt(0)
    run = par.add_run(label)
    run.font.name = "Times New Roman"
    run.font.size = Pt(9)
    _field(par, instr)


def build_stamp(section) -> None:
    footer = section.footer
    footer.is_linked_to_previous = False
    widths = [22, 30, 20, 18, 15, 60]
    t = footer.add_table(rows=4, cols=6, width=Mm(165))
    t.style = "Table Grid"
    t.autofit = False
    for j, w in enumerate(widths):
        for r in range(4):
            t.cell(r, j).width = Mm(w)
    for j, htext in enumerate(["Изм.", "Лист", "№ докум.", "Подпись", "Дата"]):
        _stamp_cell(t.cell(0, j), htext)
    _stamp_cell(t.cell(1, 0), "Разработал")
    _stamp_cell(t.cell(1, 1), STUDENT)
    _stamp_cell(t.cell(2, 0), "Проверил")
    _stamp_cell(t.cell(2, 1), SUPERVISOR)
    _stamp_cell(t.cell(0, 5).merge(t.cell(1, 5)), DOC_CODE, bold=True, size=10)
    _stamp_cell(t.cell(2, 5), SHORT_TITLE, size=9)
    _stamp_cell(t.cell(3, 0).merge(t.cell(3, 3)), COLLEGE, size=8)
    _cell_field(t.cell(3, 4), "Лист ", "PAGE")
    _cell_field(t.cell(3, 5), "Листов ", "NUMPAGES")


def _plt():
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    plt.rcParams["font.family"] = "DejaVu Sans"
    plt.rcParams["axes.unicode_minus"] = False
    return plt


def _box(ax, x, y, w, h, text, fc="#EAF1FB", fs=9, bold=False):
    from matplotlib.patches import FancyBboxPatch

    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02", fc=fc, ec="#333333", lw=1.0))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=fs,
            fontweight="bold" if bold else "normal", wrap=True)


def _arrow(ax, xy1, xy2, label="", dashed=False):
    ax.annotate("", xy=xy2, xytext=xy1,
                arrowprops={"arrowstyle": "->", "lw": 1.0, "color": "#333333",
                            "linestyle": "--" if dashed else "-"})
    if label:
        ax.text((xy1[0] + xy2[0]) / 2, (xy1[1] + xy2[1]) / 2 + 0.12, label,
                ha="center", fontsize=7.5, color="#555555")


def draw_use_case(path):
    try:
        plt = _plt()
        from matplotlib.patches import Ellipse, Rectangle
    except ImportError:
        return None
    fig, ax = plt.subplots(figsize=(12, 8))
    ax.set_xlim(0, 12)
    ax.set_ylim(0, 8)
    ax.axis("off")
    ax.add_patch(Rectangle((2.7, 0.3), 6.6, 7.4, fill=False, ec="#333333", lw=1.2))
    ax.text(6.0, 7.45, "DevSecOps-сканер", ha="center", fontsize=11, fontweight="bold")

    def actor(x, y, name):
        ax.add_patch(plt.Circle((x, y + 0.42), 0.12, fill=False, ec="#333333"))
        ax.plot([x, x], [y + 0.30, y - 0.05], color="#333333", lw=1.2)
        ax.plot([x - 0.22, x + 0.22], [y + 0.18, y + 0.18], color="#333333", lw=1.2)
        ax.plot([x, x - 0.18], [y - 0.05, y - 0.32], color="#333333", lw=1.2)
        ax.plot([x, x + 0.18], [y - 0.05, y - 0.32], color="#333333", lw=1.2)
        ax.text(x, y - 0.52, name, ha="center", fontsize=9, fontweight="bold")

    def uc(x, y, text):
        ax.add_patch(Ellipse((x, y), 2.7, 0.62, fc="#EAF1FB", ec="#333333", lw=0.9))
        ax.text(x, y, text, ha="center", va="center", fontsize=7.8)
        return (x, y)

    actor(1.0, 4.6, "Администратор")
    actor(11.0, 6.4, "Гость")
    actor(11.0, 3.4, "Целевое API")
    actor(11.0, 1.4, "OSV.dev")
    left = [uc(4.3, 7.0, "Аутентификация"), uc(4.3, 6.1, "Запуск сканирования"),
            uc(4.3, 5.2, "Выбор режима и проверок"), uc(4.3, 4.3, "Наблюдение журнала (WS)"),
            uc(4.3, 3.4, "Остановка скана"), uc(4.3, 2.5, "Отчёты и экспорт"),
            uc(4.3, 1.6, "История и сравнение"), uc(4.3, 0.8, "Фильтр истории по датам")]
    guide = uc(7.7, 6.1, "Справочник уязвимостей")
    about = uc(7.7, 5.2, "О проекте")
    probe = uc(7.7, 3.4, "Запрос OpenAPI и зонды")
    osv = uc(7.7, 1.6, "Запрос сведений OSV")
    for (x, y) in left:
        ax.plot([1.25, x - 1.35], [4.6, y], color="#666666", lw=0.7)
    for (x, y) in (guide, about):
        ax.plot([1.25, x - 1.35], [4.6, y], color="#666666", lw=0.7)
        ax.plot([10.75, x + 1.35], [6.4, y], color="#666666", lw=0.7)
    ax.plot([10.75, probe[0] + 1.35], [3.4, probe[1]], color="#666666", lw=0.7)
    ax.plot([10.75, osv[0] + 1.35], [1.4, osv[1]], color="#666666", lw=0.7)
    _arrow(ax, (left[1][0] + 1.35, left[1][1]), (probe[0] - 1.35, probe[1]), "include", dashed=True)
    fig.tight_layout()
    fig.savefig(path, dpi=200, bbox_inches="tight")
    plt.close(fig)
    return path


def draw_er(path):
    try:
        plt = _plt()
    except ImportError:
        return None
    fig, ax = plt.subplots(figsize=(12, 8))
    ax.set_xlim(0, 12)
    ax.set_ylim(0, 8)
    ax.axis("off")

    def entity(x, y, w, title, fields):
        h = 0.42 + 0.26 * len(fields)
        _box(ax, x, y, w, h, "", fc="#FFFFFF")
        ax.add_patch(plt.Rectangle((x, y + h - 0.42), w, 0.42, fc="#DCE6F5", ec="#333333", lw=1.0))
        ax.text(x + w / 2, y + h - 0.21, title, ha="center", va="center", fontsize=9.5, fontweight="bold")
        for i, f in enumerate(fields):
            ax.text(x + 0.12, y + h - 0.60 - 0.26 * i, f, ha="left", va="center", fontsize=7.3, family="monospace")
        return (x, y, w, h)

    scans = entity(0.4, 0.7, 3.7, "scans — история сканирований", ["PK id BIGINT IDENTITY", "   target_url TEXT", "   scan_date TEXT (UTC ISO)",
        "   critical / high INTEGER", "   medium / low INTEGER", "   results_json TEXT (JSON)", "   mode TEXT",
        "   partial INTEGER", "   partial_reason TEXT", "   endpoints_count INTEGER", "   surfaces_count INTEGER",
        "   requests_used INTEGER", "   requests_max INTEGER", "   webhook_url TEXT", "FK project_id INTEGER"])
    projects = entity(5.4, 6.3, 3.2, "projects — проекты", ["PK id BIGINT IDENTITY", "   name TEXT UNIQUE"])
    profiles = entity(5.4, 3.5, 3.7, "auth_profiles — учётные записи цели", ["PK id BIGINT IDENTITY", "   name TEXT UNIQUE", "   auth_type TEXT",
        "   username / password TEXT", "   api_key_header / value TEXT", "   form_fields TEXT (JSON)", "   login_path TEXT"])
    schedules = entity(5.4, 0.4, 3.7, "schedules — расписания сканов", ["PK id BIGINT IDENTITY", "   target_url TEXT", "   mode TEXT",
        '   "interval" INTEGER (мин)', "FK profile_id INTEGER", "   webhook_url TEXT", "   enabled INTEGER", "   last_run DOUBLE PRECISION"])
    _arrow(ax, (scans[0] + scans[2], 6.9), (projects[0], projects[1] + 0.5), "N : 1")
    _arrow(ax, (schedules[0] + schedules[2] / 2, schedules[1] + schedules[3]),
           (profiles[0] + profiles[2] / 2, profiles[1]), "N : 1")
    ax.text(9.6, 7.4, "projects, auth_profiles, schedules используются только через REST API (планирование):\nв веб-интерфейсе (вкладки «Сканер» и «История») их нет. Связи логические (без FOREIGN KEY): целостность контролируется кодом.",
            fontsize=8, color="#555555", va="top")
    fig.tight_layout()
    fig.savefig(path, dpi=200, bbox_inches="tight")
    plt.close(fig)
    return path


def draw_architecture(path):
    try:
        plt = _plt()
    except ImportError:
        return None
    fig, ax = plt.subplots(figsize=(12, 7))
    ax.set_xlim(0, 12)
    ax.set_ylim(0, 7)
    ax.axis("off")
    _box(ax, 0.4, 4.6, 2.6, 1.3, "Браузер\nJinja2 + JavaScript", fc="#E8F5E9", bold=True)
    _box(ax, 4.0, 3.0, 4.0, 3.0, "", fc="#EAF1FB")
    ax.text(6.0, 5.6, "DEVSECOPS // СКАНЕР REST API", ha="center", fontsize=10, fontweight="bold")
    ax.text(6.0, 4.9, "FastAPI, порт 8001 · маршруты: вход,\nсканирование, история, планирование, профили", ha="center", fontsize=8)
    ax.text(6.0, 4.1, "движок ScanTask + 34 проверки", ha="center", fontsize=8)
    ax.text(6.0, 3.5, "отчёты: SARIF / PDF / XLSX / ZIP", ha="center", fontsize=8)
    _box(ax, 9.2, 4.6, 2.4, 1.3, "Учебная цель\nFastAPI :8000", fc="#FFF3E0", bold=True)
    _box(ax, 4.6, 0.5, 2.8, 1.0, "PostgreSQL 16\nистория сканирований", fc="#F3E5F5")
    _box(ax, 9.2, 0.9, 2.4, 1.0, "OSV.dev\n(внешний сервис)", fc="#FFFDE7")
    _box(ax, 0.4, 0.9, 2.6, 1.0, "Chromium\n(Playwright, PDF)", fc="#FCE4EC")
    _arrow(ax, (3.0, 5.2), (4.0, 5.2), "HTTP / WS")
    _arrow(ax, (8.0, 5.2), (9.2, 5.2), "HTTP-зонды")
    _arrow(ax, (6.0, 3.0), (6.0, 1.5), "SQL")
    _arrow(ax, (8.0, 3.4), (9.6, 1.9), "HTTPS")
    _arrow(ax, (4.0, 3.4), (2.4, 1.9), "рендер PDF")
    fig.tight_layout()
    fig.savefig(path, dpi=200, bbox_inches="tight")
    plt.close(fig)
    return path


def draw_scan_flow(path):
    try:
        plt = _plt()
    except ImportError:
        return None
    steps = ["Приём POST /scan: валидация URL, anti-SSRF", "Создание ScanTask, запуск в отдельном потоке",
        "Загрузка OpenAPI-спеки целевого API", "Построение поверхностей атаки (path / query / body)",
        "Параллельный прогон проверок (asyncio.gather, семафор 8)", "Перед каждым запросом: бюджет / RPS / отмена",
        "Агрегация и дедупликация находок", "Расчёт оценки: 100 - (20*C + 10*H + 5*M + 2*L)",
        "Сохранение в PostgreSQL, отправка webhook", "Отчёты: HTML / PDF / CSV / XLSX / JSON / SARIF / ZIP"]
    fig, ax = plt.subplots(figsize=(8, 12))
    ax.set_xlim(0, 8)
    ax.set_ylim(0, 12)
    ax.axis("off")
    y = 11.2
    centers = []
    for s in steps:
        _box(ax, 0.8, y - 0.42, 6.4, 0.84, s, fc="#EAF1FB", fs=8.5)
        centers.append((4.0, y))
        y -= 1.12
    for i in range(len(centers) - 1):
        _arrow(ax, (4.0, centers[i][1] - 0.42), (4.0, centers[i + 1][1] + 0.42))
    fig.tight_layout()
    fig.savefig(path, dpi=200, bbox_inches="tight")
    plt.close(fig)
    return path


CHECKS_TABLE = [
    ["SQL-инъекция", "CRITICAL", "injection", "да"], ["Отражённый XSS", "MEDIUM", "xss", "да"],
    ["Скрытые пути", "MEDIUM", "misc", "нет"], ["Нарушение контроля доступа", "CRITICAL", "access", "да"],
    ["IDOR: auth vs аноним", "CRITICAL", "access", "да"], ["Cross-user IDOR (BOLA)", "CRITICAL", "auth", "да"],
    ["BFLA (admin без роли)", "CRITICAL", "auth", "да"], ["JWT alg=none / подделка", "CRITICAL", "auth", "да"],
    ["Заголовки безопасности", "MEDIUM", "headers", "да"], ["Утечка данных", "HIGH", "data", "да"],
    ["Открытый CORS", "MEDIUM", "access", "да"], ["Ограничение запросов", "LOW", "misc", "нет"],
    ["Инъекция команд ОС", "CRITICAL", "injection", "да"], ["Утечка через ошибки", "MEDIUM", "injection", "да"],
    ["HTTP без HTTPS", "MEDIUM", "misc", "да"], ["Защита от CSRF", "MEDIUM", "access", "нет"],
    ["Опасные HTTP-методы", "MEDIUM", "headers", "нет"], ["Валидация Content-Type", "LOW", "misc", "нет"],
    ["Утечка манифеста зависимостей", "MEDIUM", "data", "нет"], ["Защита от брутфорса", "MEDIUM", "access", "нет"],
    ["Бизнес-логика", "HIGH", "logic", "нет"], ["Пагинация", "LOW", "logic", "нет"],
    ["TLS и сертификат", "HIGH", "headers", "нет"], ["Массовое присвоение", "HIGH", "logic", "нет"],
    ["GraphQL-интроспекция", "MEDIUM", "logic", "нет"], ["SCA: уязвимые зависимости (OSV)", "CRITICAL", "data", "нет"],
    ["SSRF (запросы от имени сервера)", "HIGH", "ssrf", "нет"], ["Path Traversal / LFI", "HIGH", "traversal", "да"],
    ["Открытый редирект", "MEDIUM", "traversal", "да"], ["Флаги cookie", "MEDIUM", "cookies", "да"],
    ["Хранимый XSS", "HIGH", "xss", "нет"], ["JWT: срок действия", "HIGH", "auth", "да"],
    ["security.txt", "LOW", "misc", "нет"], ["JWT: слабый секрет", "CRITICAL", "auth", "да"],
]

STACK_TABLE = [
    ["Язык сервера", "Python 3.12 / 3.13", "Асинхронность, типизация, экосистема ИБ"],
    ["Веб-фреймворк", "FastAPI 0.165 + Starlette", "async, WebSocket, валидация Pydantic"],
    ["HTTP-клиент движка", "httpx 0.28 (AsyncClient)", "Асинхронные зонды, таймауты, DNS-пиннинг"],
    ["ASGI-сервер", "uvicorn 0.54", "Стандартный сервер для FastAPI"],
    ["База данных", "PostgreSQL 16 (psycopg2)", "Серверная СУБД; история сканов, MVCC"],
    ["Шаблоны", "Jinja2 3.1", "Серверный рендеринг страниц и отчётов"],
    ["Клиент", "Нативный JavaScript (ES2020)", "Без сборщика; строгая CSP, офлайн"],
    ["Графики", "Chart.js 4 (локальный UMD)", "Динамика уязвимостей без CDN"],
    ["Шрифты", "JetBrains Mono (woff2)", "Кириллица, моноширинный терминал, офлайн"],
    ["Отчёты Excel", "openpyxl 3.1", "Формирование XLSX с кириллицей"],
    ["Отчёты PDF", "Playwright 1.65.2 + Chromium", "Точная вёрстка, корректная кириллица"],
    ["Тестирование", "pytest 9.2 + pytest-cov", "Юнит-, сквозные и UI-тесты, покрытие"],
    ["Линтер / типы", "ruff 0.17.6, mypy 2.4.1", "Контроль качества и типизации в CI"],
    ["Контейнеризация", "Docker, Docker Compose", "Воспроизводимый стенд"],
    ["CI/CD", "GitHub Actions, CodeQL, Dependabot", "Конвейер проверок и обновления"],
    ["Среда разработки", "Visual Studio Code", "Редактор кода, отладка, интеграция с Git"],
    ["Система контроля версий", "Git, GitHub", "История изменений, ветки, ревью кода"],
]

SCANS_TABLE = [
    ["id", "Код записи (PK)", "BIGINT, IDENTITY (BY DEFAULT)"],
    ["target_url", "Адрес проверяемого API", "TEXT, NOT NULL"],
    ["scan_date", "Время скана (aware UTC ISO)", "TEXT, NOT NULL"],
    ["critical / high / medium / low", "Счётчики находок по уровням", "INTEGER, DEFAULT 0"],
    ["results_json", "Полный список находок (JSON)", "TEXT, NOT NULL"],
    ["mode", "Режим (quick / full / custom)", "TEXT, DEFAULT 'full'"],
    ["partial / partial_reason", "Признак и причина неполноты", "INTEGER / TEXT"],
    ["endpoints_count", "Число найденных эндпоинтов", "INTEGER, DEFAULT 0"],
    ["surfaces_count", "Число поверхностей атаки", "INTEGER, DEFAULT 0"],
    ["requests_used / requests_max", "Израсходованный / предельный бюджет", "INTEGER, DEFAULT 0"],
    ["webhook_url", "Адрес уведомления о завершении", "TEXT, DEFAULT ''"],
    ["project_id", "Привязка к проекту (логический FK)", "INTEGER"],
]

PROFILES_TABLE = [
    ["id", "Код записи (PK)", "BIGINT, IDENTITY (BY DEFAULT)"],
    ["name", "Название учётной записи (уникальное)", "TEXT, NOT NULL, UNIQUE"],
    ["auth_type", "Тип (bearer / form / apikey)", "TEXT, DEFAULT 'bearer'"],
    ["username / password", "Учётные данные", "TEXT"],
    ["api_key_header / api_key_value", "Заголовок и значение ключа", "TEXT"],
    ["form_fields", "Поля формы входа (JSON)", "TEXT"],
    ["login_path", "Путь эндпоинта входа", "TEXT"],
]

SCHEDULES_TABLE = [
    ["id", "Код задания (PK)", "BIGINT, IDENTITY (BY DEFAULT)"],
    ["target_url", "Адрес цели", "TEXT, NOT NULL"],
    ["mode", "Режим сканирования", "TEXT, DEFAULT 'full'"],
    ["interval", "Периодичность, мин", "INTEGER, DEFAULT 60"],
    ["profile_id", "Учётная запись цели (логический FK)", "INTEGER"],
    ["webhook_url", "Адрес уведомления", "TEXT"],
    ["enabled", "Включено (1/0)", "INTEGER, DEFAULT 1"],
    ["last_run", "Время последнего запуска (UNIX)", "DOUBLE PRECISION"],
]

API_TABLE = [
    ["GET / POST", "/login", "Вход в систему (форма / cookie-сессия)", "все"],
    ["POST", "/logout", "Выход, завершение сессии", "все"],
    ["GET", "/", "Главная страница (Сканер / История)", "все"],
    ["GET", "/available-checks", "Список доступных проверок", "админ"],
    ["POST", "/scan", "Запуск сканирования", "админ"],
    ["GET", "/status/{task_id}", "Статус и прогресс задачи", "админ"],
    ["POST", "/scan/{task_id}/cancel", "Кооперативная остановка скана", "админ"],
    ["WS", "/ws/scan/{task_id}", "Поток журнала и статусов", "админ"],
    ["GET", "/report/{html|json|csv|xlsx}/{id}", "Live-отчёты по задаче", "админ"],
    ["GET", "/history", "История сканов (фильтры, пагинация)", "админ"],
    ["GET", "/history/{id}/view|chart|full", "HTML-страницы отчётов", "админ"],
    ["GET", "/history/{id}/pdf|full/pdf|view/pdf", "Серверный PDF (Chromium)", "админ"],
    ["GET", "/history/{id}/json|csv|sarif|bundle", "Экспорт находок / ZIP-архив", "админ"],
    ["GET", "/history/export.xlsx", "Сводный XLSX по истории", "админ"],
    ["GET", "/history/diff", "Сравнение двух сканов", "админ"],
    ["GET", "/history/trend", "Тренд уязвимостей по проекту", "админ"],
    ["DELETE", "/history/{id} ; /history", "Удаление записи / всей истории", "админ"],
    ["GET / POST / DELETE", "/projects", "Проекты (группировка сканов)", "админ"],
    ["GET / POST / DELETE", "/schedules", "Расписания сканов", "админ"],
    ["GET / POST / DELETE", "/auth-profiles", "Сохранённые учётные записи цели", "админ"],
    ["GET", "/vulns", "Справочник уязвимостей и проверок", "все"],
    ["GET", "/about", "Описание проекта", "все"],
    ["GET", "/healthz", "Проверка живости сервиса", "все"],
]

TESTS_TABLE = [
    ["1", "Расчёт оценки при отсутствии находок", "100", "100"],
    ["2", "SQL-инъекция на /api/users/{id}", "Находка CRITICAL", "Создана"],
    ["3", "Повторный скан с тем же seed", "Идентичный профиль", "Совпадает"],
    ["4", "Отмена скана кнопкой «Остановить»", "cancelled, частичный результат", "Выполнено"],
    ["5", "Цель 169.254.169.254 (anti-SSRF)", "Отказ, HTTP 400", "Заблокировано"],
    ["6", "11-я попытка входа за минуту", "HTTP 429", "Ограничено"],
    ["7", "Экспорт XLSX", "Файл .xlsx скачан", "Скачан"],
    ["8", "Экспорт SARIF 2.1.0", "rules, partialFingerprints", "Сформирован"],
    ["9", "Гость обращается к /scan", "HTTP 403", "Запрещено"],
    ["10", "Время в JSON / отображении", "UTC ISO / МСК", "Корректно"],
    ["11", "OSV: уязвимая зависимость", "Находка с CVSS", "Создана"],
    ["12", "Сквозной скан учебной цели", "completed, находки > 0", "39 находок"],
]

BUGS_TABLE = [
    ["1", "Ложные JWT/IDOR на публичных эндпоинтах", "Baseline «эндпоинт требует авторизации»"],
    ["2", "Разнобой времени UTC/МСК в отчётах", "scan_date — UTC ISO, отображение — МСК"],
    ["3", "PDF: футер отрывался, таблица рвалась", "@page margin boxes, повтор thead"],
    ["4", "«export.xlsx» парсился как scan_id", "Маршрут объявлен до /history/{id}"],
    ["5", "Остановка скана теряла результаты", "Статус «Остановлен» + частичные находки"],
    ["6", "TLS-зонд не работал на новых OpenSSL", "SECLEVEL=0, принудительный handshake"],
    ["7", "Замечания по XLSX и палитре", "Единая палитра уровней, правки выгрузки"],
]

ENV_TABLE = [
    ["DATABASE_URL", "postgresql://curseach:curseach@localhost:5432/curseach", "Подключение к PostgreSQL"],
    ["SCANNER_ADMIN_PASSWORD", "admin", "Пароль администратора сканера"],
    ["SCANNER_GUEST_PASSWORD", "guest", "Пароль гостя"],
    ["SCAN_CONCURRENCY", "8", "Одновременных запросов внутри скана"],
    ["SCAN_MAX_REQUESTS", "3000", "Общий бюджет запросов на скан"],
    ["SCAN_RPS", "20", "Запросов в секунду (0 — без лимита)"],
    ["SCAN_TOTAL_TIMEOUT", "300", "Общий таймаут скана, с"],
    ["MAX_CONCURRENT_SCANS", "3", "Одновременных сканов на процесс"],
    ["SCAN_PIN_DNS", "1", "Пиннить проверенный IP (anti-rebinding)"],
    ["SCANNER_ALLOW_PRIVATE_TARGETS", "1", "Разрешить приватные адреса целей"],
    ["LOGIN_MAX_ATTEMPTS", "10", "Попыток входа в минуту на IP"],
    ["ALLOWED_HOSTS", "localhost,…", "Разрешённые источники (origin)"],
    ["SCANNER_TRUST_PROXY", "0", "Доверять X-Forwarded-* за прокси"],
    ["SCANNER_COOKIE_SECURE / HSTS", "0", "Форсировать Secure-cookie / HSTS"],
    ["SCANNER_PUBLIC_URL", "—", "Внешний адрес для ссылок в SARIF"],
    ["SCANNER_HOST / SCANNER_PORT", "127.0.0.1 / 8001", "Адрес и порт сканера"],
    ["API_HOST / API_PORT", "127.0.0.1 / 8000", "Адрес и порт учебной цели"],
]


def _center(doc, text, size=14, bold=False, space_after=6):
    par = doc.add_paragraph()
    par.alignment = WD_ALIGN_PARAGRAPH.CENTER
    par.paragraph_format.first_line_indent = Cm(0)
    par.paragraph_format.space_after = Pt(space_after)
    run = par.add_run(text)
    run.font.name = "Times New Roman"
    run.font.size = Pt(size)
    run.bold = bold
    return par


def build_title(doc):
    _center(doc, "Министерство образования и науки Республики Татарстан", 12)
    _center(doc, COLLEGE, 13, bold=True)
    _center(doc, f"Специальность {SPECIALTY}", 12)
    _center(doc, f"Группа {GROUP}", 12, space_after=24)
    _center(doc, "КУРСОВОЙ ПРОЕКТ", 20, bold=True, space_after=12)
    _center(doc, f"по профессиональному модулю {MODULE}", 12, space_after=18)
    _center(doc, "Тема:", 13)
    _center(doc, f"«{THEME}»", 15, bold=True, space_after=24)
    _center(doc, f"Пояснительная записка {DOC_CODE}", 12, space_after=30)
    _center(doc, f"Разработал: студент группы {GROUP} ____________ {STUDENT}", 12, space_after=10)
    _center(doc, f"Проверил: ____________ {SUPERVISOR}", 12, space_after=30)
    _center(doc, f"{CITY}, {YEAR}", 13)
    doc.add_section(WD_SECTION.NEW_PAGE)


def build_toc(doc):
    heading(doc, "Содержание")
    par = doc.add_paragraph()
    par.paragraph_format.first_line_indent = Cm(0)
    run = par.add_run()
    b = OxmlElement("w:fldChar")
    b.set(qn("w:fldCharType"), "begin")
    run._r.append(b)
    run2 = par.add_run()
    it = OxmlElement("w:instrText")
    it.set(qn("xml:space"), "preserve")
    it.text = 'TOC \\o "1-2" \\h \\z \\u'
    run2._r.append(it)
    run3 = par.add_run()
    sep = OxmlElement("w:fldChar")
    sep.set(qn("w:fldCharType"), "separate")
    run3._r.append(sep)
    par.add_run("Содержание формируется автоматически: выделите это поле и нажмите F9 (Обновить поле).")
    run4 = par.add_run()
    e = OxmlElement("w:fldChar")
    e.set(qn("w:fldCharType"), "end")
    run4._r.append(e)
    doc.add_page_break()


def _bullet(doc, text):
    par = doc.add_paragraph(text, style="List Bullet")
    par.paragraph_format.first_line_indent = Cm(0)


def build_intro(doc):
    heading(doc, "Введение")
    p(doc, "Современные информационные системы всё чаще строятся вокруг программных интерфейсов "
           "приложения (REST API): через них взаимодействуют веб- и мобильные клиенты, микросервисы "
           "и партнёрские интеграции. Вместе с ростом числа API увеличивается и поверхность атаки. "
           "Организация OWASP выделяет отдельный перечень десяти наиболее критичных рисков API "
           "(OWASP API Security Top 10): нарушение контроля доступа на уровне объектов (BOLA/IDOR) "
           "и функций (BFLA), недостатки аутентификации, массовое присвоение полей, инъекции, "
           "небезопасная конфигурация и другие. Это делает задачу автоматизированного поиска "
           "уязвимостей в API актуальной как для промышленной разработки, так и для обучения.")
    p(doc, "Подход DevSecOps предполагает перенос проверок безопасности на ранние этапы жизненного "
           "цикла («shift-left») и встраивание их в конвейер непрерывной интеграции. Для этого "
           "применяются инструменты динамического анализа (DAST), которые исследуют работающее "
           "приложение «снаружи», отправляя специально сформированные запросы и анализируя ответы. "
           "Однако распространённые сканеры сложны в освоении, а учебные материалы по ним, как "
           "правило, англоязычны. Это обосновывает разработку простого русскоязычного сканера, "
           "совмещённого с намеренно уязвимой целью-тренажёром.")
    p(doc, "Цель курсового проекта — разработка информационной системы автоматизированного анализа "
           "безопасности REST API (DAST-сканера) с веб-интерфейсом, историей сканирований и "
           "многоформатной отчётностью.")
    p(doc, "Для достижения цели поставлены следующие задачи:")
    for item in ["проанализировать предметную область и составить техническое задание;",
                 "спроектировать диаграмму прецедентов и схему данных;",
                 "обосновать выбор средств разработки;",
                 "разработать базу данных, серверную и клиентскую части;",
                 "провести тестирование и исправить выявленные ошибки;",
                 "подготовить инструкции пользователя и программиста."]:
        _bullet(doc, item)
    p(doc, "Объект исследования — процесс поиска уязвимостей в REST API. Предмет исследования — "
           "методы и средства динамического анализа безопасности (DAST) и их программная реализация.")
    p(doc, "Практическая значимость работы состоит в создании учебного стенда «сканер + уязвимая "
           "цель», пригодного для подготовки специалистов, а также инструмента, который может "
           "использоваться командами разработки: экспорт результатов в формате SARIF позволяет "
           "загружать находки в систему отслеживания уязвимостей GitHub (Security tab).")
    p(doc, "Пояснительная записка состоит из введения, двух глав (проектирование и разработка), "
           "заключения, списка источников и двух приложений: инструкции пользователя (А) и "
           "инструкции программиста (Б).")


# ---------------------------------------------------------------------------
# Глава 1. Проектирование информационной системы.
# ---------------------------------------------------------------------------
def build_ch1(doc: Document, ctx: Ctx, img: Path) -> None:
    heading(doc, "1. Проектирование информационной системы")

    heading(doc, "1.1. Анализ предметной области", 2)
    p(doc, "Предметной областью является динамический анализ безопасности программных интерфейсов "
           "REST API. Приложение такого типа обменивается с клиентами данными в формате JSON по "
           "протоколу HTTP, а структура его эндпоинтов, как правило, описывается спецификацией "
           "OpenAPI. Сканер безопасности использует эту спецификацию (или discovers эндпоинты "
           "самостоятельно), формирует набор проверочных запросов и по ответам сервера делает вывод "
           "о наличии уязвимостей.")
    p(doc, "Классификация типовых уязвимостей опирается на перечень OWASP API Security Top 10. "
           "Наиболее значимые для REST API классы: нарушение контроля доступа на уровне объектов "
           "(BOLA/IDOR) — когда пользователь получает доступ к чужим ресурсам по идентификатору; "
           "нарушение контроля доступа на уровне функций (BFLA) — обращение к административным "
           "эндпоинтам без соответствующей роли; недостатки аутентификации (слабые секреты JWT, "
           "алгоритм alg=none, отсутствие ограничения перебора); массовое присвоение полей; "
           "инъекции (SQL, команды ОС, XSS); подделка запросов от имени сервера (SSRF); "
           "небезопасная конфигурация (открытый CORS, отсутствие заголовков безопасности, "
           "устаревшие версии TLS); использование уязвимых зависимостей (SCA).")
    p(doc, "Существующие средства анализа можно разделить на три группы: статические (SAST) "
           "исследуют исходный код; динамические (DAST) — работающее приложение; анализ состава "
           "ПО (SCA) — сторонние зависимости. К известным DAST-инструментам относятся OWASP ZAP, "
           "Burp Suite, Nuclei. Они функциональны, но сложны для начинающих и не содержат встроенной "
           "учебной цели. Разрабатываемая система занимает нишу учебного DAST-сканера: в одном "
           "репозитории размещены и сканер, и намеренно уязвимое приложение-цель.")
    p(doc, "Особенность учебной цели — профиль уязвимостей randomизируется при каждом сканировании "
           "(заголовок X-Scan-Seed фиксирует профиль для детерминизма тестов, значение 0 включает "
           "все уязвимости). Это превращает стенд в тренажёр: обучающийся не может «запомнить ответы», "
           "а вынужден анализировать поведение приложения. Часть уязвимостей реализована по-настоящему "
           "(SQL-инъекция в БД учебной цели, IDOR в заказах, JWT alg=none), часть — безопасными "
           "симулированными ответами (командная инъекция, SSRF, traversal), что исключает риск для "
           "хост-системы.")
    p(doc, "Пользователи системы: администратор сканера (полный доступ — запуск сканов, история, "
           "отчёты, расписания) и гость (только просмотр справочника уязвимостей и описания проекта). "
           "Внешними участниками являются целевое REST API и сервис сведений об уязвимостях OSV.dev.")

    heading(doc, "1.2. Техническое задание", 2)
    p(doc, "Назначение системы — автоматизированный поиск уязвимостей в REST API с наглядным "
           "веб-интерфейсом, сохранением истории и формированием отчётов. Цель ТЗ — обеспечить "
           "специалисту единый инструмент запуска проверок, наблюдения за ходом сканирования, "
           "анализа результатов и их выгрузки во внешние системы.")
    p(doc, "Функциональные требования:")
    for item in [
        "аутентификация пользователей с ролями «администратор» и «гость»;",
        "запуск сканирования в режимах «быстрый», «полный», «выборочный»;",
        "выбор произвольного набора проверок в выборочном режиме;",
        "указание двух учётных записей цели для cross-user проверки IDOR;",
        "наблюдение журнала сканирования в реальном времени (WebSocket);",
        "кооперативная остановка скана с сохранением частичных результатов;",
        "формирование отчётов HTML, PDF, CSV, XLSX, JSON, SARIF и ZIP-архива;",
        "ведение истории сканов с фильтрами по дате и цели, пагинацией;",
        "сравнение двух сканов (новые и исправленные находки);",
        "график динамики уязвимостей;",
        "справочник уязвимостей и проверок с поиском;",
        "расписания сканов, проекты и учётные записи цели (через API).",
    ]:
        par = doc.add_paragraph(item, style="List Bullet")
        par.paragraph_format.first_line_indent = Cm(0)
    p(doc, "Нефункциональные требования: бюджет не более 3000 запросов на скан; ограничение "
           "интенсивности 20 запросов/с; общий таймаут скана 300 с; не более 3 одновременных "
           "сканов; работа интерфейса офлайн (шрифты и графики локальные); строгая политика CSP "
           "без unsafe-inline; единое отображение времени в московском поясе (UTC+3).")
    p(doc, "Требования безопасности: хранение паролей сканера в виде PBKDF2-хешей (100 000 "
           "итераций); ограничение попыток входа (10 в минуту на IP); защита от SSRF при выборе "
           "цели (блокировка адресов метаданных, приватных диапазонов по флагу, пиннинг "
           "проверенного IP против DNS-rebinding); редактирование секретов в evidence отчётов; "
           "атомарность операций изменения состояния.")

    heading(doc, "1.3. Проектирование диаграммы прецедентов", 2)
    p(doc, "Диаграмма прецедентов (use-case) описывает взаимодействие актёров с системой. "
           "Выделены два внутренних актёра (Администратор, Гость) и два внешних (Целевое API, "
           "OSV.dev). Состав прецедентов приведён в таблице ниже, графическое представление — "
           "на рисунке.")
    table(doc, ctx, "Актёры и их прецеденты", ["Актёр", "Прецеденты"], [
        ["Администратор", "Вход; запуск сканирования; выбор режима и проверок; наблюдение журнала; "
         "остановка скана; отчёты и экспорт; история и сравнение; расписания, проекты и профили; "
         "справочник; о проекте"],
        ["Гость", "Вход; просмотр справочника уязвимостей; просмотр описания проекта"],
        ["Целевое API (внешний)", "Предоставление OpenAPI-спеки; ответы на проверочные запросы"],
        ["OSV.dev (внешний)", "Предоставление сведений об уязвимостях зависимостей"],
    ])
    figure(doc, ctx, draw_use_case(img / "use_case.png"), "Диаграмма прецедентов системы")
    p(doc, "Прецедент «Запуск сканирования» включает (include) прецедент «Запрос OpenAPI и зонды»: "
           "движок обращается к целевому API за спецификацией и далее отправляет проверочные "
           "запросы. Прецедент «SCA: уязвимые зависимости» при наличии сети обращается к OSV.dev. "
           "Гостю доступны только информационные прецеденты; все изменяющие состояние операции "
           "требуют роли администратора.")

    heading(doc, "1.4. Проектирование схемы данных", 2)
    p(doc, "В качестве СУБД выбрана PostgreSQL: серверная база с MVCC корректно переживает "
           "параллельную запись из потоков сканирования и чтение из цикла событий веб-сервера, "
           "а развёртывание выполняется одной командой docker compose. "
           "Логическая модель включает четыре сущности: scans (история сканирований — вкладка «История»), projects "
           "(проекты — группировка сканов), auth_profiles (сохранённые учётные записи цели) и schedules "
           "(расписания сканов). Таблицы projects, auth_profiles и schedules используются только через REST API — в веб-интерфейсе (вкладки «Сканер» и «История») их нет. Связи: scans.project_id → projects.id и schedules.profile_id → "
           "auth_profiles.id (логические, целостность контролируется кодом). ER-диаграмма "
           "приведена на рисунке.")
    figure(doc, ctx, draw_er(img / "er.png"), "ER-диаграмма базы данных")
    table(doc, ctx, "Сущность «История сканирований» (scans)", ["Атрибут", "Описание", "Тип"], SCANS_TABLE)
    table(doc, ctx, "Сущность «Учётная запись цели» (auth_profiles)", ["Атрибут", "Описание", "Тип"], PROFILES_TABLE)
    table(doc, ctx, "Сущность «Расписание сканов» (schedules)", ["Атрибут", "Описание", "Тип"], SCHEDULES_TABLE)
    p(doc, "Сущность projects содержит два атрибута: id (PK, BIGINT) и name (TEXT, UNIQUE). "
           "Полный список находок каждого скана хранится в поле results_json как JSON-массив; "
           "это избавляет от отдельной таблицы находок и упрощает выгрузку отчётов. Для ускорения "
           "выборок истории создан индекс idx_scans_scan_date по убыванию даты скана.")

    heading(doc, "1.5. Средства разработки", 2)
    p(doc, "Выбор технологического стека обоснован в таблице. Разработка велась в среде Visual "
           "Studio Code; система контроля версий — Git, удалённый репозиторий размещён на GitHub. "
           "Для локального запуска используется скрипт start.py, поднимающий оба сервиса; "
           "демонстрационный стенд развёртывается в контейнерах Docker.")
    table(doc, ctx, "Технологический стек", ["Компонент", "Технология", "Обоснование"], STACK_TABLE)
    p(doc, "Серверная часть построена на FastAPI: асинхронная модель хорошо подходит для "
           "I/O-нагруженного сканера, а встроенная поддержка WebSocket позволяет транслировать "
           "журнал сканирования в браузер. Клиент реализован на нативном JavaScript без сборщика — "
           "это упрощает развёртывание и позволяет применить строгую политику безопасности "
           "содержимого (CSP). Отчёты PDF формируются headless-браузером Chromium через Playwright, "
           "что гарантирует корректную вёрстку и кириллицу.")


# ---------------------------------------------------------------------------
# Глава 2. Разработка информационной системы.
# ---------------------------------------------------------------------------
LISTING_SCANS = """CREATE TABLE IF NOT EXISTS scans (
    id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    target_url TEXT NOT NULL,
    scan_date TEXT NOT NULL,
    critical INTEGER DEFAULT 0,
    high INTEGER DEFAULT 0,
    medium INTEGER DEFAULT 0,
    low INTEGER DEFAULT 0,
    results_json TEXT NOT NULL,
    mode TEXT DEFAULT 'full',
    partial INTEGER DEFAULT 0,
    partial_reason TEXT DEFAULT '',
    endpoints_count INTEGER DEFAULT 0,
    surfaces_count INTEGER DEFAULT 0,
    requests_used INTEGER DEFAULT 0,
    requests_max INTEGER DEFAULT 0,
    webhook_url TEXT DEFAULT '',
    project_id INTEGER
);
CREATE INDEX IF NOT EXISTS idx_scans_scan_date ON scans(scan_date DESC);"""

LISTING_SCORE = """def calculate_score(critical: int, high: int, medium: int, low: int) -> int:
    penalty = critical * 20 + high * 10 + medium * 5 + low * 2
    return max(0, 100 - penalty)"""

LISTING_SAFE = """async def _safe_request(client, method, url, **kwargs):
    ctx = _SCAN_CTX.get(None)
    sem = None
    if ctx is not None:
        if ctx.cancel_event is not None and ctx.cancel_event.is_set():
            raise ScanCancelled()
        if ctx.budget is not None and not ctx.budget.take():
            return None
        if ctx.limiter is not None:
            await ctx.limiter.wait()
        sem = ctx.semaphore
    if sem is not None:
        async with sem:
            return await _do_request(client, method, url, kwargs)
    return await _do_request(client, method, url, kwargs)"""

LISTING_SURFACE = """@dataclass
class Surface:
    path: str
    method: str
    path_params: dict[str, str] = field(default_factory=dict)
    query: dict[str, Any] = field(default_factory=dict)
    body: Any | None = None
    injectable: list[tuple[str, str]] = field(default_factory=list)

    @property
    def label(self) -> str:
        return f"{self.method.upper()} {self.path}\""""

LISTING_SCAN = """@router.post("/scan")
async def start_scan(req: ScanRequest, user: str = Depends(require_admin)):
    if req.mode not in ("quick", "full", "custom"):
        raise HTTPException(status_code=400, detail="Invalid mode")
    url_err = validate_target_url(req.url)
    if url_err:
        raise HTTPException(status_code=400, detail=url_err)
    task = ScanTask(req.url.strip(), mode=req.mode,
                    selected_checks=req.checks, account1=req.account1,
                    account2=req.account2, seed=req.seed)
    task.loop = asyncio.get_running_loop()
    tasks[task.id] = task
    run_scan_in_thread(task)
    return {"task_id": task.id, "mode": task.mode}"""

LISTING_WS = """function handleWsEvent(data) {
    switch (data.type) {
        case 'init':
            clearTerminal();
            (data.logs || []).forEach(appendTerminal);
            setStatus(data);
            break;
        case 'log':
            appendTerminal(data.message);
            break;
        case 'status':
            setStatus(data);
            break;
        case 'complete':
            setStatus({ status: data.status });
            htmlBtn.disabled = false;
            jsonBtn.disabled = false;
            closeWebSocket();
            break;
    }
}"""

LISTING_SARIF = """def results_to_sarif(target_url, scan_date, findings):
    rules, results = {}, []
    for f in findings:
        vtype = f.get("type", "Unknown")
        sarif_level, _ = _SEVERITY_TO_SARIF.get(f.get("level", "LOW"), ("note", 0.1))
        if vtype not in rules:
            rules[vtype] = {
                "id": vtype,
                "helpUri": f"{public_base}/vulns#{slugify(vtype)}",
                "defaultConfiguration": {"level": sarif_level},
                "properties": {"security-severity": _SECURITY_SEVERITY[...]},
            }
    return {"version": "2.1.0", "runs": [{"tool": {...}, "results": results}]}"""


def build_ch2(doc, ctx, img):
    heading(doc, "2. Разработка информационной системы")
    p(doc, "Система реализована как два сервиса в одном репозитории: учебная уязвимая цель "
           "(main.py, порт 8000) и сканер (пакет scanner/, порт 8001). Общая архитектура "
           "приведена на рисунке.")
    figure(doc, ctx, draw_architecture(img / "architecture.png"), "Архитектура системы")

    heading(doc, "2.1. Разработка базы данных", 2)
    p(doc, "Доступ к данным инкапсулирован в модуле database.py. Соединение с PostgreSQL "
           "открывается на каждую операцию драйвером psycopg2 по строке подключения DATABASE_URL; "
           "конкурентный доступ разруливает MVCC самого Postgres, поэтому глобальный lock не нужен. "
           "Сессия работает в часовом поясе UTC. Функция init_db идемпотентна (CREATE TABLE IF "
           "NOT EXISTS) и дополняет схему недостающими столбцами через ALTER TABLE ... ADD COLUMN "
           "IF NOT EXISTS (список столбцов читается из information_schema.columns), что обеспечивает "
           "совместимость при обновлении версии.")
    listing(doc, ctx, "Создание таблицы scans и индекса (database.py)", LISTING_SCANS)
    p(doc, "Сохранение скана выполняет функция save_scan: время фиксируется в формате aware UTC "
           "ISO, список находок сериализуется в JSON. Выборки истории (get_all_scans, query_scans) "
           "поддерживают фильтрацию по дате и цели и пагинацию; для графиков используется "
           "get_scans_with_results, возвращающая последние сканы вместе с находками в хронологическом "
           "порядке. Предусмотрена очистка истории (delete_scan, delete_all_scans) и политика "
           "хранения (retention).")

    heading(doc, "2.2. Разработка серверной части", 2)
    p(doc, "Сервер сканера построен на FastAPI. Маршруты сгруппированы в пакете scanner/routes/ "
           "по областям: auth (вход/выход), scan (запуск и наблюдение), history (просмотр и экспорт), "
           "planning (проекты, расписания сканов, тренд), profiles (учётные записи цели), misc (справочник, "
           "о проекте, healthz). Состав программного интерфейса приведён в таблице.")
    table(doc, ctx, "Основные эндпоинты сканера", ["Метод", "URL", "Назначение", "Доступ"], API_TABLE)
    p(doc, "Запуск сканирования защищён зависимостью require_admin и валидацией целевого адреса "
           "(anti-SSRF). После проверки создаётся объект ScanTask и запускается в отдельном потоке, "
           "чтобы не блокировать цикл событий веб-сервера.")
    listing(doc, ctx, "Маршрут запуска сканирования (scanner/routes/scan.py)", LISTING_SCAN)
    p(doc, "Движок сканирования (scanner/tasks.py) организует проверки как асинхронные задачи: "
           "asyncio.gather запускает их параллельно, семафор ограничивает число одновременных "
           "запросов (8), бюджет ограничивает общее число запросов (3000), лимитер — интенсивность "
           "(20 запросов/с). Перед каждым запросом проверяется флаг отмены. Алгоритм работы "
           "сканирования приведён на рисунке.")
    figure(doc, ctx, draw_scan_flow(img / "scan_flow.png"), "Алгоритм работы сканирования", width_cm=12.0)
    p(doc, "Единой точкой всех запросов проверок служит функция _safe_request: она применяет "
           "семафор, бюджет, RPS-лимит и отмену, а также прикрепляет к ответу evidence (запрос/ответ) "
           "для отчётов. Вне движка (в юнит-тестах) она работает как обычный запрос.")
    listing(doc, ctx, "Единая точка запросов проверок (checks/base.py)", LISTING_SAFE)
    p(doc, "Поверхности атаки строятся из OpenAPI-спеки (checks/surface.py): для каждого пути и "
           "метода (GET/POST/PUT/PATCH/DELETE) выделяются path-, query-параметры и тело запроса, "
           "пример которого генерируется из JSON-схемы. Инъекции и XSS проверяются во всех этих "
           "точках. Ограничения — не более 40 поверхностей и 8 параметров на поверхность.")
    listing(doc, ctx, "Структура поверхности атаки (checks/surface.py)", LISTING_SURFACE)
    p(doc, "Реестр проверок содержит 34 функции, сгруппированные по модулям (injection, xss, "
           "access, auth, data, headers, logic, misc, ssrf, traversal, cookies). Каждая проверка "
           "возвращает список находок с уровнем критичности; метаданные (имя, уровень, признак "
           "быстрого режима) хранятся в CHECK_METADATA. Полный состав приведён в таблице.")
    table(doc, ctx, "Состав проверок безопасности (34)", ["Проверка", "Уровень", "Модуль", "Быстрый режим"], CHECKS_TABLE)
    p(doc, "Итоговая оценка безопасности вычисляется вычитанием штрафов из 100: критичная находка "
           "−20, высокая −10, средняя −5, низкая −2 (не ниже нуля).")
    listing(doc, ctx, "Расчёт оценки безопасности (scanner/config.py)", LISTING_SCORE)
    p(doc, "Безопасность самого сканера обеспечивается несколькими механизмами: пароли хранятся "
           "как PBKDF2-хеши (100 000 итераций); сессии — в памяти процесса со скользящим TTL 8 ч; "
           "вход ограничен по частоте (10 попыток/мин на IP); выбор цели защищён от SSRF "
           "(блокировка адресов метаданных, приватных диапазонов по флагу, пиннинг проверенного IP "
           "против DNS-rebinding); секреты редактируются в evidence; ответы защищены строгой "
           "политикой CSP. Сессии и задачи хранятся в памяти, поэтому используется один воркер "
           "uvicorn.")
    p(doc, "Отчётность реализована в scanner/reporting.py и scanner/pdf.py. Поддерживаются форматы "
           "HTML, PDF, CSV, XLSX, JSON, SARIF 2.1.0 и ZIP-архив со всеми форматами. PDF рендерится "
           "на сервере headless-браузером Chromium (Playwright): диаграммы заменяются на SVG, "
           "футер размещается в полях страницы, заголовок таблицы повторяется при переносе. "
           "Экспорт SARIF содержит стабильные идентификаторы правил и partialFingerprints, что "
           "обеспечивает сопоставление находок между сканами при загрузке в GitHub Security.")
    listing(doc, ctx, "Формирование SARIF (scanner/reporting.py, фрагмент)", LISTING_SARIF)
    p(doc, "Время во всех машинных интерфейсах (БД, JSON, SARIF) хранится как aware UTC ISO, "
           "а для отображения пользователю конвертируется в московский пояс (UTC+3) функцией "
           "format_msk — это устраняет разнобой между отчётами и историей.")

    heading(doc, "2.3. Разработка клиентской части", 2)
    p(doc, "Клиент реализован на нативном JavaScript без сборщика и серверных шаблонах Jinja2. "
           "Страницы: вход (login.html), главная (index.html) с вкладками «Сканер» и «История», "
           "отчёты (report.html, chart.html, report_full.html), сравнение (diff.html), справочник "
           "(vulns.html). Оформление — тёмная тема в стиле ЭЛТ-монитора с моноширинным шрифтом "
           "JetBrains Mono, размещённым локально (работа офлайн). Весь JavaScript вынесен в "
           "статические файлы, что позволяет применить строгую CSP без unsafe-inline.")
    screenshot_placeholder(doc, ctx, "Главная страница сканера (вкладка «Сканер»)")
    p(doc, "На вкладке «Сканер» размещены поле целевого URL, переключатель режимов (быстрый / "
           "полный / выборочный), список проверок для выборочного режима, два блока учётных записей "
           "цели (для cross-user IDOR), счётчики находок по уровням и итоговая оценка, прогресс-бар, "
           "терминал журнала и кнопки экспорта. Журнал транслируется по WebSocket; обработчик "
           "событий приведён в листинге. При обрыве соединения выполняется экспоненциальное "
           "переподключение.")
    listing(doc, ctx, "Обработка событий WebSocket (static/script.js)", LISTING_WS)
    screenshot_placeholder(doc, ctx, "Журнал сканирования и счётчики находок")
    p(doc, "Вкладка «История» содержит график динамики уязвимостей (Chart.js), таблицу сканов с "
           "серверной фильтрацией по датам (московский пояс) и цели, пагинацию, выбор двух сканов "
           "для сравнения и экспорт сводного XLSX. Сравнение показывает новые (регресс) и "
           "исправленные находки. Справочник уязвимостей поддерживает поиск с толерантностью к "
           "раскладке клавиатуры (йцукен ↔ qwerty). Для новичков предусмотрены всплывающие "
           "подсказки «?».")
    screenshot_placeholder(doc, ctx, "Вкладка «История» с графиком динамики")
    screenshot_placeholder(doc, ctx, "Справочник уязвимостей (/vulns)")

    heading(doc, "2.4. Тестирование информационной системы", 2)
    p(doc, "Тестирование организовано на pytest и включает три уровня: юнит-тесты проверок и "
           "утилит на httpx.MockTransport (без сети), сквозные (e2e) тесты с поднятием учебной "
           "цели и UI-тесты через Playwright. Всего в репозитории 62 тестовых файла и 367 "
           "тест-функций. Отдельные группы регрессий закрепляют исправления ложных срабатываний, "
           "единый контракт времени, вёрстку PDF и защиту от SSRF.")
    p(doc, "При локальном прогоне (без Chromium) получено 337 пройденных тестов и 18 пропущенных "
           "(пропуски — PDF/UI-тесты, требующие браузера); сквозные тесты и тесты OSV — 9 "
           "пройденных. Контрольный живой скан учебной цели через HTTP API завершился статусом "
           "completed и выявил 39 находок (7 критичных, 8 высоких, 17 средних, 7 низких), итоговая "
           "оценка 0; израсходовано 714 запросов из 3000, обнаружено 24 эндпоинта и 27 поверхностей "
           "атаки. Все форматы отчётов (HTML/JSON/CSV/XLSX/SARIF/ZIP) сформированы корректно. "
           "Результаты выборочных тест-кейсов приведены в таблице.")
    table(doc, ctx, "Тест-кейсы и результаты", ["№", "Тест-кейс", "Ожидаемый результат", "Факт"], TESTS_TABLE)
    p(doc, "Непрерывная интеграция (GitHub Actions) выполняет на Python 3.12 и 3.13: проверку "
           "синтаксиса JS, линтер ruff, контроль типов mypy, тесты с покрытием не ниже 75 %, "
           "сборку Docker-образа и UI-тесты. Отдельные конвейеры запускают CodeQL и само-сканирование "
           "с порогом по критичным находкам. Выявленные в ходе разработки ошибки и их исправления "
           "приведены в таблице.")
    table(doc, ctx, "Выявленные ошибки и исправления", ["№", "Ошибка", "Исправление"], BUGS_TABLE)


# ---------------------------------------------------------------------------
# Заключение, источники, приложения.
# ---------------------------------------------------------------------------
def build_conclusion(doc):
    heading(doc, "Заключение")
    p(doc, "В ходе курсового проекта разработана информационная система автоматизированного "
           "анализа безопасности REST API — DAST-сканер, совмещённый с учебной уязвимой целью. "
           "Цель работы достигнута, все поставленные задачи выполнены.")
    p(doc, "Проанализирована предметная область динамического анализа безопасности API и "
           "составлено техническое задание. Спроектированы диаграмма прецедентов (два внутренних "
           "и два внешних актёра) и схема данных из четырёх сущностей. Обоснован технологический "
           "стек (Python, FastAPI, httpx, PostgreSQL, Jinja2, нативный JavaScript, Chart.js, "
           "Playwright). Разработаны база данных PostgreSQL со схемой из четырёх сущностей, серверная "
           "часть с 34 проверками, движком сканирования и семью форматами отчётов, а также "
           "клиентская часть с тёмной темой, журналом реального времени и историей сканов.")
    p(doc, "Проведено многоуровневое тестирование: 367 тест-функций, из которых при локальном "
           "прогоне 337 пройдены и 18 пропущены (требуют браузера); сквозной скан учебной цели "
           "выявил 39 находок четырёх уровней. Выявленные ошибки (ложные срабатывания, разнобой "
           "времени, вёрстка PDF и др.) исправлены и закреплены регрессионными тестами. "
           "Подготовлены инструкции пользователя и программиста.")
    p(doc, "Приобретённые навыки: проектирование баз данных и программных интерфейсов; "
           "асинхронная разработка на FastAPI; реализация проверок безопасности и работа с "
           "форматом SARIF; серверная генерация PDF; контейнеризация и настройка конвейеров "
           "непрерывной интеграции; работа с системой контроля версий Git.")
    p(doc, "Перспективы развития: добавление веб-интерфейса для расписаний сканов, webhook и сохранённых учётных записей цели "
           "(сейчас доступны через API); аутентификация сканера по JWT с ролевой моделью; "
           "новые проверки (GraphQL, gRPC); "
           "интеграция с реальным оборудованием и промышленными конвейерами CI/CD.")


def build_sources(doc):
    heading(doc, "Список использованных источников")
    sources = [
        "Гвоздева, Т. В. Проектирование информационных систем / Т. В. Гвоздева, Б. А. Баллод. — "
        "2-е изд. — СПб.: Лань, 2022. — 120 с.",
        "Миронов, А. И. Тестирование и верификация ПО / А. И. Миронов, С. М. Трушин, А. А. Петренко. "
        "— М.: РТУ МИРЭА, 2022. — 65 с.",
        "Федорова, Г. Н. Разработка, внедрение и адаптация ПО отраслевой направленности. — "
        "М.: КУРС: ИНФРА-М, 2022. — 336 с.",
        "Полищук, Ю. В. Базы данных и их безопасность / Ю. В. Полищук, А. С. Боровский. — "
        "М.: ИНФРА-М, 2022. — 210 с.",
        "OWASP API Security Top 10. — URL: https://owasp.org/API-Security/ (дата обращения: 01.12.2026).",
        "FastAPI Documentation. — URL: https://fastapi.tiangolo.com/ (дата обращения: 01.12.2026).",
        "HTTPX Documentation. — URL: https://www.python-httpx.org/ (дата обращения: 01.12.2026).",
        "PostgreSQL Documentation. — URL: https://www.postgresql.org/docs/ (дата обращения: 01.12.2026).",
        "Jinja2 Documentation. — URL: https://jinja.palletsprojects.com/ (дата обращения: 01.12.2026).",
        "Playwright for Python. — URL: https://playwright.dev/python/ (дата обращения: 01.12.2026).",
        "Chart.js Documentation. — URL: https://www.chartjs.org/docs/ (дата обращения: 01.12.2026).",
        "openpyxl Documentation. — URL: https://openpyxl.readthedocs.io/ (дата обращения: 01.12.2026).",
        "pytest Documentation. — URL: https://docs.pytest.org/ (дата обращения: 01.12.2026).",
        "SARIF Specification 2.1.0. — URL: https://docs.oasis-open.org/sarif/sarif/v2.1.0/ (дата "
        "обращения: 01.12.2026).",
        "OSV — Open Source Vulnerabilities. — URL: https://osv.dev/ (дата обращения: 01.12.2026).",
        "Docker Documentation. — URL: https://docs.docker.com/ (дата обращения: 01.12.2026).",
    ]
    for i, s in enumerate(sources, 1):
        par = doc.add_paragraph(f"{i}. {s}")
        par.paragraph_format.first_line_indent = Cm(0)


TREE = """curseach/
├── main.py              # учебная уязвимая цель (порт 8000)
├── web_app.py           # точка входа сканера (shim)
├── start.py             # запуск обоих сервисов
├── database.py          # доступ к PostgreSQL (psycopg2)
├── report_csv.py / report_xlsx.py
├── scanner/
│   ├── app.py, config.py, security.py
│   ├── tasks.py         # движок ScanTask
│   ├── reporting.py, pdf.py, vuln_guide.py
│   ├── scheduler.py, webhook.py
│   └── routes/          # auth, scan, history, planning, profiles, misc
├── checks/              # 34 проверки (injection, xss, access, auth, ...)
├── static/              # script.js, style.css, chart.umd.min.js, шрифты
├── templates/           # index, login, report, chart, vulns, diff
├── tests/               # 62 файла, 367 тест-функций
├── scripts/             # cli, self_scan, gen_about
├── docs/kp/             # генератор пояснительной записки (этот скрипт)
├── Dockerfile, compose.yaml
└── .github/workflows/   # ci, security-scan, codeql"""

NEW_CHECK = """# checks/mycheck.py
from .base import ScanContext, _safe_request, ev


async def check_my_header(ctx: ScanContext) -> list[dict]:
    r = await _safe_request(ctx.client, "GET", ctx.target_url + "/")
    if r is None:
        return []
    if "x-my-header" not in r.headers:
        return [{
            "type": "Missing X-My-Header",
            "level": "LOW",
            "endpoint": "/",
            "details": {"plain": "Ответ не содержит заголовок X-My-Header."},
            "evidence": ev(r),
        }]
    return []


# checks/__init__.py: добавить в ALL_CHECKS и CHECK_METADATA
# CHECK_METADATA["check_my_header"] = {"name": "Заголовок X-My", "quick": True, "level": "LOW"}"""


def build_app_a(doc, ctx):
    heading(doc, "Приложение А\n(обязательное)\nИнструкция пользователя")
    p(doc, "А.1. Запуск системы. Локальный запуск выполняется одной командой из корня проекта:")
    listing(doc, ctx, "Локальный запуск (Windows / Linux)", "python start.py")
    p(doc, "Скрипт установит зависимости, при необходимости загрузит Chromium для PDF, подберёт "
           "свободные порты и откроет браузер. Сканер доступен по адресу http://127.0.0.1:8001, "
           "учебная цель — http://127.0.0.1:8000. Альтернативный запуск в контейнерах:")
    listing(doc, ctx, "Запуск в Docker", "docker compose up -d --build")
    p(doc, "А.2. Вход в систему. На странице входа введите учётные данные: администратор — "
           "admin / admin (полный доступ); гость — guest / guest (только справочник и описание "
           "проекта). Пароли рекомендуется переопределить переменными SCANNER_ADMIN_PASSWORD и "
           "SCANNER_GUEST_PASSWORD перед публичным развёртыванием.")
    screenshot_placeholder(doc, ctx, "Страница входа в систему")
    p(doc, "А.3. Сканирование. На вкладке «Сканер»: 1) укажите целевой URL (по умолчанию "
           "http://127.0.0.1:8000); 2) выберите режим — «Быстрый» (основные проверки), «Полный» "
           "(все 34) или «Свой» (отметьте нужные проверки); 3) при необходимости заполните две "
           "учётные записи цели (alice / alice123 и bob / bob123) для проверки cross-user IDOR; "
           "4) нажмите «Запустить». Ход выполнения отображается в терминале, счётчики находок и "
           "оценка обновляются в реальном времени. Кнопка «Остановить» прерывает скан с "
           "сохранением частичных результатов.")
    p(doc, "А.4. Отчёты. После завершения становятся доступны кнопки экспорта: HTML/PDF, JSON, "
           "CSV, Excel. В истории для каждого скана доступны страницы «Отчёт», «Диаграмма», "
           "«Полный отчёт», серверный PDF и ZIP-архив со всеми форматами, а также SARIF для "
           "загрузки в GitHub Security.")
    p(doc, "А.5. История и сравнение. Вкладка «История» показывает график динамики уязвимостей "
           "и таблицу сканов. Доступны фильтр по датам (московский пояс) и цели, пагинация, "
           "экспорт сводного XLSX. Отметьте два скана и нажмите «Сравнить» — отобразятся новые "
           "и исправленные находки.")
    p(doc, "А.6. Типовые проблемы. Если PDF возвращает ошибку 503 — установите Chromium: "
           "python -m playwright install chromium. Если проверка зависимостей (OSV) не даёт "
           "находок — проверьте доступ к сети (api.osv.dev). Если порт занят — задайте "
           "SCANNER_PORT / API_PORT. Приватные адреса целей разрешены флагом "
           "SCANNER_ALLOW_PRIVATE_TARGETS=1 (по умолчанию для учебного стенда).")


def build_app_b(doc, ctx):
    heading(doc, "Приложение Б\n(обязательное)\nИнструкция программиста")
    p(doc, "Б.1. Структура репозитория приведена в листинге.")
    listing(doc, ctx, "Структура проекта", TREE)
    p(doc, "Б.2. Установка окружения разработки и запуск проверок:")
    listing(doc, ctx, "Команды разработки",
            "pip install -r requirements-dev.txt\n"
            "pip install playwright==1.65.2 && python -m playwright install chromium\n"
            "ruff check . && ruff format --check .\n"
            "mypy checks scanner/security.py\n"
            "pytest -q --cov=checks --cov=scanner --cov-fail-under=75")
    p(doc, "Б.3. Переменные окружения для настройки поведения приведены в таблице.")
    table(doc, ctx, "Переменные окружения", ["Переменная", "По умолчанию", "Назначение"], ENV_TABLE)
    p(doc, "Б.4. Добавление новой проверки. Создайте асинхронную функцию в соответствующем "
           "модуле checks/, использующую _safe_request (бюджет, RPS, отмена, evidence) и "
           "возвращающую список находок. Зарегистрируйте её в ALL_CHECKS и CHECK_METADATA "
           "(checks/__init__.py). Пример приведён в листинге.")
    listing(doc, ctx, "Шаблон новой проверки", NEW_CHECK)
    p(doc, "Б.5. Добавление эндпоинта. Маршруты группируются в scanner/routes/. Создайте "
           "APIRouter, защитите изменяющие операции зависимостью require_admin, подключите "
           "роутер в scanner/app.py. Помните о порядке объявления: статические пути (например, "
           "/history/export.xlsx) должны предшествовать параметрическим (/history/{id}).")
    p(doc, "Б.6. Конвейер CI/CD. GitHub Actions запускает линтер, типизацию, тесты с покрытием "
           "≥ 75 %, сборку Docker и UI-тесты; отдельные конвейеры — CodeQL и само-сканирование. "
           "Зависимости закреплены хешами (pip --require-hashes), базовый образ — по digest, "
           "действия — по commit SHA. Обновления приходят через Dependabot.")
    p(doc, "Б.7. Безопасность сопровождения. Не коммитьте секреты и токены; при утечке "
           "немедленно отзывайте токен и выпускайте новый с минимальными правами. Для публичного "
           "развёртывания обязательно переопределите пароли сканера, настройте ALLOWED_HOSTS, "
           "SCANNER_COOKIE_SECURE и HSTS, разместите сервис за обратным прокси с TLS.")


# ---------------------------------------------------------------------------
# Сборка документа.
# ---------------------------------------------------------------------------
def _configure_section(section, body: bool) -> None:
    section.page_width = Mm(210)
    section.page_height = Mm(297)
    section.left_margin = Mm(30)
    section.right_margin = Mm(15)
    section.top_margin = Mm(20)
    section.bottom_margin = Mm(30 if body else 20)
    if body:
        section.footer_distance = Mm(8)
        page_borders(section)
        build_stamp(section)


def build(out_path: Path) -> Path:
    img = out_path.parent / "img"
    img.mkdir(parents=True, exist_ok=True)
    doc = Document()
    setup_styles(doc)
    _configure_section(doc.sections[0], body=False)
    ctx = Ctx()
    build_title(doc)                      # создаёт section[1]
    _configure_section(doc.sections[1], body=True)
    build_toc(doc)
    build_intro(doc)
    doc.add_page_break()
    build_ch1(doc, ctx, img)
    doc.add_page_break()
    build_ch2(doc, ctx, img)
    doc.add_page_break()
    build_conclusion(doc)
    doc.add_page_break()
    build_sources(doc)
    doc.add_page_break()
    build_app_a(doc, ctx)
    doc.add_page_break()
    build_app_b(doc, ctx)
    doc.save(str(out_path))
    return out_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Генератор пояснительной записки КП (curseach).")
    parser.add_argument("--out", default=str(HERE / "КП_Сканер_REST_API.docx"), help="Путь к .docx")
    args = parser.parse_args()
    out = Path(args.out).resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    build(out)
    print(f"Готово: {out}")


if __name__ == "__main__":
    main()
