"""Path Traversal / LFI, открытый редирект и null-byte обход фильтра файлов."""

import re
from urllib.parse import unquote

from .base import ScanContext, _body, _is_auth_endpoint, _is_spa_shell, _safe_get, ev
from .data import _fixed_versions, _osv_lookup, _osv_severity, parse_package_json
from .descriptions import get_vuln_info
from .surface import build_surfaces, probe

_TRAVERSAL_PAYLOADS = [
    "../../../../../../etc/passwd",
    "..%2f..%2f..%2f..%2f..%2fetc%2fpasswd",
    "....//....//....//....//etc/passwd",
]
_TRAVERSAL_SIGS = ["root:x:0:0", "root:*:0:0", "[boot loader]", "; for 16-bit app support"]


def _traversal_signature(body: str) -> bool:
    if any(sig in body for sig in _TRAVERSAL_SIGS):
        return True
    if ":/bin/bash" in body or ":/bin/sh" in body:
        return "root:" in body or ":0:0" in body
    return False


_FILE_PARAMS = {
    "file",
    "path",
    "page",
    "doc",
    "document",
    "folder",
    "dir",
    "include",
    "template",
    "load",
    "read",
    "download",
    "filename",
    "filepath",
    "name",
    "f",
}


async def check_path_traversal(ctx: ScanContext, endpoints: list[str]) -> list[dict]:
    """Traversal по path/query/body-параметрам всех поверхностей (до 50)."""
    findings: list[dict] = []
    seen: set = set()
    for s in build_surfaces(ctx, endpoints)[:50]:
        if _is_auth_endpoint(s.path):
            continue
        for kind, name in s.injectable:
            if (s.path, name) in seen:
                continue
            for payload in _TRAVERSAL_PAYLOADS:
                over = {name: payload}
                r = await probe(
                    ctx,
                    s,
                    path_over=over if kind == "path" else None,
                    query_over=over if kind == "query" else None,
                    body_over=over if kind == "body" else None,
                )
                if r is None or r.status_code >= 500:
                    continue
                body = _body(r)
                if _traversal_signature(body):
                    seen.add((s.path, name))
                    findings.append(
                        {
                            "level": "HIGH",
                            "type": "Path Traversal",
                            "endpoint": s.path,
                            "method": s.method.upper(),
                            "param": name,
                            "desc": f"Path traversal в параметре «{name}»: ответ содержит сигнатуру системного файла",
                            "confidence": "high",
                            "details": get_vuln_info("Path Traversal"),
                            "evidence": ev(r),
                        }
                    )
                    break
    return findings


_REDIRECT_PARAMS = {
    "redirect",
    "next",
    "url",
    "return",
    "returnurl",
    "return_url",
    "redirect_uri",
    "redirect_url",
    "go",
    "target",
    "dest",
    "destination",
    "forward",
    "continue",
    "rurl",
    "to",
}
_EVIL = "https://evil.example/"


async def check_open_redirect(ctx: ScanContext, endpoints: list[str]) -> list[dict]:
    """Параметры redirect/next/url… с внешним адресом: смотрим Location у 3xx и meta-refresh в 200.

    Лимит [:50] (было [:15]) — теперь доходим до /api/redirect на встроенной цели
    (это 23-я поверхность по порядку OpenAPI).
    """
    findings: list[dict] = []
    seen: set = set()
    for s in build_surfaces(ctx, endpoints)[:50]:
        for kind, name in s.injectable:
            if name.lower() not in _REDIRECT_PARAMS or (s.path, name) in seen:
                continue
            over = {name: _EVIL}
            r = await probe(
                ctx,
                s,
                path_over=over if kind == "path" else None,
                query_over=over if kind == "query" else None,
                body_over=over if kind == "body" else None,
            )
            if r is None:
                continue
            loc = r.headers.get("location", "")
            body = _body(r)
            hit = (300 <= r.status_code < 400 and loc.startswith(_EVIL)) or (
                r.status_code == 200
                and "evil.example" in body
                and ("url=https://evil.example" in body or "window.location" in body or "http-equiv" in body)
            )
            if hit:
                seen.add((s.path, name))
                findings.append(
                    {
                        "level": "MEDIUM",
                        "type": "Open Redirect",
                        "endpoint": s.path,
                        "method": s.method.upper(),
                        "param": name,
                        "desc": f"Открытый редирект: параметр «{name}» уводит на произвольный внешний адрес",
                        "confidence": "high",
                        "details": get_vuln_info("Open Redirect"),
                        "evidence": ev(r),
                    }
                )
    return findings


# ---------- Null-byte обход фильтра файлов (Juice Shop /ftp/*.bak%2500.md) ----------
_NULLBYTE_DIRS = ("/ftp", "/uploads", "/files", "/backup", "/static", "/media")
_NULLBYTE_SUFFIXES = ("%2500.md", "%2500.pdf", "%2500")


def _listing_names(body: str) -> list[str]:
    """Имена файлов из листинга serve-index (href), без каталогов и служебных ссылок."""
    names: list[str] = []
    for href in re.findall(r'href="([^"]+)"', body):
        if href.endswith("/") or href.startswith(("?", "#")):
            continue  # каталоги (в т.ч. "../") и якоря сортировки
        name = unquote(href.split("?")[0].rstrip("/").split("/")[-1])
        if not name or name in (".", ".."):
            continue
        if name not in names:
            names.append(name)
    return names


async def check_null_byte(ctx: ScanContext, endpoints: list[str]) -> list[dict]:
    """serve-index листинг + poison null byte: файл, отдающий 403 напрямую,
    открывается с суффиксом %2500.md (двойное декодирование обрезает проверку расширения).

    Для package.json.bak дополнительно парсим манифест и сверяем зависимости с OSV.
    """
    findings: list[dict] = []
    for d in _NULLBYTE_DIRS:
        r = await _safe_get(ctx.client, f"{ctx.target_url}{d}", headers={"Accept": "text/html"})
        if r is None or r.status_code != 200:
            continue
        body = r.text or ""
        low = body.lower()
        if 'id="files"' not in low and "index of" not in low:
            continue
        if _is_spa_shell(body):
            continue
        for name in _listing_names(body)[:12]:
            direct = await _safe_get(ctx.client, f"{ctx.target_url}{d}/{name}")
            if direct is None or direct.status_code not in (400, 403, 404, 405):
                continue
            for suffix in _NULLBYTE_SUFFIXES:
                rr = await _safe_get(ctx.client, f"{ctx.target_url}{d}/{name}{suffix}")
                if rr is None or rr.status_code != 200:
                    continue
                txt = rr.text or ""
                if _is_spa_shell(txt):
                    continue
                findings.append(
                    {
                        "level": "HIGH",
                        "type": "Null Byte Injection",
                        "endpoint": f"{d}/{name}",
                        "method": "GET",
                        "param": "path",
                        "desc": (
                            f"Null-byte обход фильтра: {d}/{name} напрямую отдаёт {direct.status_code}, "
                            f"но с суффиксом {suffix} — HTTP 200 (poison null byte, двойное декодирование)"
                        ),
                        "confidence": "high",
                        "details": get_vuln_info("Null Byte Injection"),
                        "evidence": ev(rr),
                    }
                )
                if "package.json" in name.lower():
                    findings.append(
                        {
                            "level": "MEDIUM",
                            "type": "Dependency Manifest Exposed",
                            "endpoint": f"{d}/{name}",
                            "method": "GET",
                            "param": "path",
                            "desc": f"Манифест зависимостей {d}/{name} доступен извне — раскрывает стек и версии библиотек",
                            "details": get_vuln_info("Dependency Manifest Exposed"),
                            "evidence": ev(rr),
                        }
                    )
                    deps = [(n, v, "npm") for n, v in parse_package_json(txt)[:50]]
                    pairs = await _osv_lookup(deps, cancel_event=ctx.cancel_event)
                    for (n, v, eco), doc in pairs:
                        level, score = _osv_severity(doc)
                        vid = doc.get("id", "")
                        aliases = doc.get("aliases") or []
                        cves = [a for a in aliases if a.startswith("CVE-")]
                        summary = (doc.get("summary") or doc.get("details") or "")[:140]
                        findings.append(
                            {
                                "level": level,
                                "type": "Vulnerable Dependency (OSV)",
                                "endpoint": f"{d}/{name}",
                                "method": "GET",
                                "param": "path",
                                "desc": f"{n}=={v}: {vid} ({', '.join(cves) if cves else vid}) — {summary}",
                                "details": get_vuln_info("Vulnerable Dependency (OSV)"),
                                "confidence": "high",
                                "evidence": {
                                    "osv_id": vid,
                                    "aliases": aliases,
                                    "package": n,
                                    "version": v,
                                    "ecosystem": eco,
                                    "fixed": _fixed_versions(doc, n, eco),
                                    "severity_score": score,
                                },
                            }
                        )
                break
    return findings
