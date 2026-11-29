"""Регрессия вёрстки истории: ячейка цели должна оставаться табличной.

display:flex на <td> выкидывает ячейку из табличной вёрстки: vertical-align
строк перестаёт работать и адрес «съезжает» к верху ячейки. Тест не даёт
вернуть flex на ячейку; адрес и пометка — строчные (inline-block) элементы.
"""

import os
import re

CSS = os.path.join(os.path.dirname(__file__), "..", "static", "style.css")


def _rule(css, selector):
    m = re.search(re.escape(selector) + r"\s*\{([^}]*)\}", css)
    return m.group(1) if m else ""


def test_url_cell_not_flex():
    css = open(CSS, encoding="utf-8").read()
    body = _rule(css, ".history-table .url-cell")
    assert body, "правило .history-table .url-cell не найдено"
    assert "display: flex" not in body and "display:flex" not in body


def test_url_children_inline_block():
    css = open(CSS, encoding="utf-8").read()
    assert "display: inline-block" in _rule(css, ".history-table .url-cell .url-text")
    assert "display: inline-block" in _rule(css, ".scan-flag")
