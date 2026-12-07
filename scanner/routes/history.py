"""Роуты истории сканов: просмотр, экспорт (HTML/JSON/CSV/XLSX/SARIF/ZIP/PDF).

PDF рендерится на сервере через Playwright/Chromium (/history/{id}/pdf, /full/pdf,
/view/pdf). Браузерная печать (window.print()) осталась как резерв.
"""

import json

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, JSONResponse, Response

import database
import report_xlsx

from ..config import MODE_TITLES_REPORT, calculate_score
from ..reporting import (
    build_chart_context,
    build_scan_bundle,
    format_msk,
    msk_stamp,
    results_to_sarif,
    scan_csv_bytes,
    scan_json_payload,
    utc_iso,
)
from ..security import require_admin, safe_host_for_filename
from . import common

router = APIRouter()


async def _get_scan_or_404(scan_id: int) -> dict:
    # Синхронный psycopg2 не должен блокировать event loop.
    scan = await run_in_threadpool(database.get_scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan


# ---------- Экспорт всей истории ----------
# ВАЖНО: /history/export.xlsx объявлен ДО /history/{scan_id},
# иначе "export.xlsx" парсился бы как scan_id (как в исходном web_app.py).
def _filter_scans_by_date(scans: list, date_from: str | None, date_to: str | None) -> list:
    """Фильтр сканов по дате (YYYY-MM-DD, МСК). Пустые границы — без фильтра.

    Время в БД — aware UTC ISO; здесь конвертируем в МСК через format_msk()
    и сравниваем только дату (первые 10 символов).
    """
    if not date_from and not date_to:
        return scans
    out = []
    for s in scans:
        d = format_msk(s.get("scan_date") or "")[:10]
        if date_from and d < date_from:
            continue
        if date_to and d > date_to:
            continue
        out.append(s)
    return out


@router.get("/history/export.xlsx")
async def export_history_xlsx(
    user: str = Depends(require_admin),
    date_from: str | None = Query(None, alias="from"),
    date_to: str | None = Query(None, alias="to"),
):
    """Сводный XLSX по сканам истории (опционально — за период ?from=&to=)."""
    if not report_xlsx.is_available():
        raise HTTPException(
            status_code=503,
            detail="openpyxl не установлен. Выполните: pip install openpyxl",
        )

    scans = await run_in_threadpool(database.get_all_scans)
    scans = _filter_scans_by_date(scans, date_from, date_to)
    # Фильтр выше работает по МСК-датам, и в таблицу печатаем время проверки в МСК.
    content = report_xlsx.generate_history_xlsx([{**s, "scan_date": format_msk(s["scan_date"])} for s in scans])
    if content is None:
        raise HTTPException(
            status_code=500,
            detail="Не удалось сформировать XLSX-отчёт",
        )

    date_part = msk_stamp()
    filename = f"history_{date_part}.xlsx"

    return Response(
        content=content,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# ---------- Diff двух сканов ----------
# Объявлено ДО /history/{scan_id}, иначе "diff" парсился бы как scan_id.
def _finding_key(f: dict) -> tuple:
    return (f.get("type", ""), f.get("endpoint", ""), f.get("method", "") or "", f.get("param", "") or "")


def _build_diff(sa: dict, sb: dict) -> dict:
    """Сравнение находок: added — новые в B (регресс), fixed — исчезли из B (починено)."""
    ka = {_finding_key(f): f for f in (sa.get("results") or [])}
    kb = {_finding_key(f): f for f in (sb.get("results") or [])}
    added = [kb[k] for k in kb if k not in ka]
    fixed = [ka[k] for k in ka if k not in kb]
    unchanged = sum(1 for k in ka if k in kb)

    def meta(s: dict) -> dict:
        return {
            "id": s["id"],
            "target_url": s["target_url"],
            "scan_date": utc_iso(s["scan_date"]),
            "scan_date_display": format_msk(s["scan_date"]),
            "critical": s["critical"],
            "high": s["high"],
            "medium": s["medium"],
            "low": s["low"],
            "score": calculate_score(s["critical"], s["high"], s["medium"], s["low"]),
        }

    return {
        "a": meta(sa),
        "b": meta(sb),
        "added": added,
        "fixed": fixed,
        "added_count": len(added),
        "fixed_count": len(fixed),
        "unchanged": unchanged,
        "same_target": sa["target_url"] == sb["target_url"],
    }


@router.get("/history/diff")
async def diff_history(a: int = Query(...), b: int = Query(...), user: str = Depends(require_admin)):
    """JSON-diff двух сканов: новые/исправленные находки."""
    if a == b:
        raise HTTPException(status_code=400, detail="Выберите два разных скана")
    sa = await _get_scan_or_404(a)
    sb = await _get_scan_or_404(b)
    return JSONResponse(_build_diff(sa, sb))


@router.get("/history/diff/view", response_class=HTMLResponse)
async def diff_history_view(
    request: Request, a: int = Query(...), b: int = Query(...), user: str = Depends(require_admin)
):
    """Страница сравнения двух сканов (документный стиль, печать)."""
    if a == b:
        raise HTTPException(status_code=400, detail="Выберите два разных скана")
    sa = await _get_scan_or_404(a)
    sb = await _get_scan_or_404(b)
    return common.templates.TemplateResponse(request, "diff.html", _build_diff(sa, sb))


# ---------- История (JSON) ----------
@router.get("/history")
async def get_history(
    user: str = Depends(require_admin),
    date_from: str | None = Query(None, alias="from"),
    date_to: str | None = Query(None, alias="to"),
    target: str | None = Query(None),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
):
    """История сканов с серверной фильтрацией по дате/цели и пагинацией."""
    items, total = await run_in_threadpool(database.query_scans, date_from, date_to, target, limit, offset)
    # Единый JSON-контракт: scan_date — машинный aware UTC ISO,
    # scan_date_display — строка МСК для таблицы истории и графика.
    items = [
        {**s, "scan_date": utc_iso(s["scan_date"]), "scan_date_display": format_msk(s["scan_date"])} for s in items
    ]
    return JSONResponse(items, headers={"X-Total-Count": str(total)})


@router.get("/history/{scan_id}")
async def get_history_item(scan_id: int, user: str = Depends(require_admin)):
    scan = await _get_scan_or_404(scan_id)
    return JSONResponse(
        {**scan, "scan_date": utc_iso(scan["scan_date"]), "scan_date_display": format_msk(scan["scan_date"])}
    )


@router.delete("/history/{scan_id}")
async def delete_history_item(scan_id: int, user: str = Depends(require_admin)):
    await _get_scan_or_404(scan_id)
    await run_in_threadpool(database.delete_scan, scan_id)
    return {"status": "deleted"}


@router.delete("/history")
async def delete_all_history(user: str = Depends(require_admin)):
    count = await run_in_threadpool(database.delete_all_scans)
    return {"status": "deleted", "count": count}


# ---------- Страницы отчётов (HTML; серверный PDF — ниже) ----------
@router.get("/history/{scan_id}/view", response_class=HTMLResponse)
async def view_history_report(scan_id: int, request: Request, user: str = Depends(require_admin)):
    scan = await _get_scan_or_404(scan_id)
    score = calculate_score(scan["critical"], scan["high"], scan["medium"], scan["low"])
    return common.templates.TemplateResponse(
        request,
        "report.html",
        {
            "target_url": scan["target_url"],
            "findings": scan["results"],
            "critical": scan["critical"],
            "high": scan["high"],
            "medium": scan["medium"],
            "low": scan["low"],
            "score": score,
            "mode_ru": MODE_TITLES_REPORT.get(scan.get("mode") or "full", "ПОЛНАЯ ПРОВЕРКА"),
            "scan_date": format_msk(scan["scan_date"]),
            "source": "history",
            "scan_id": scan["id"],
            "endpoints_count": scan.get("endpoints_count", 0),
            "surfaces_count": scan.get("surfaces_count", 0),
            "requests_used": scan.get("requests_used", 0),
            "requests_max": scan.get("requests_max", 0),
        },
    )


@router.get("/history/{scan_id}/chart", response_class=HTMLResponse)
async def view_history_chart(scan_id: int, request: Request, user: str = Depends(require_admin)):
    scan = await _get_scan_or_404(scan_id)
    ctx = build_chart_context(scan)
    return common.templates.TemplateResponse(request, "chart.html", ctx)


@router.get("/history/{scan_id}/full", response_class=HTMLResponse)
async def view_history_full(scan_id: int, request: Request, user: str = Depends(require_admin)):
    """Страница с объединённым отчётом: диаграмма + таблица находок."""
    scan = await _get_scan_or_404(scan_id)
    ctx = build_chart_context(scan, include_findings=True)
    return common.templates.TemplateResponse(request, "report_full.html", ctx)


# ---------- Серверный PDF (Playwright/Chromium, без колонтитулов браузера) ----------
async def _render_pdf(template_name: str, ctx: dict, filename: str) -> Response:
    from .. import pdf as pdf_mod

    if not pdf_mod.is_available():
        raise HTTPException(
            status_code=503,
            detail="Playwright недоступен. Выполните: pip install playwright==1.65.2 "
            "&& python -m playwright install chromium",
        )

    def _render() -> bytes:
        html_str = common.templates.get_template(template_name).render(**ctx)
        return pdf_mod.html_to_pdf(html_str, ctx)

    try:
        # PDF-рендер (Chromium) — CPU-bound: рендерим в threadpool, не блокируя event loop.
        pdf_bytes = await run_in_threadpool(_render)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=500, detail=f"Ошибка генерации PDF: {exc}") from exc
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/history/{scan_id}/pdf")
async def download_history_pdf(scan_id: int, user: str = Depends(require_admin)):
    """PDF страницы «Диаграмма» (SVG-диаграммы вместо Canvas)."""
    scan = await _get_scan_or_404(scan_id)
    ctx = build_chart_context(scan)
    return await _render_pdf("chart.html", ctx, f"scan_{scan_id}_chart.pdf")


@router.get("/history/{scan_id}/full/pdf")
async def download_history_full_pdf(scan_id: int, user: str = Depends(require_admin)):
    """PDF полного объединённого отчёта."""
    scan = await _get_scan_or_404(scan_id)
    ctx = build_chart_context(scan, include_findings=True)
    return await _render_pdf("report_full.html", ctx, f"scan_{scan_id}_full_report.pdf")


@router.get("/history/{scan_id}/view/pdf")
async def download_history_view_pdf(scan_id: int, user: str = Depends(require_admin)):
    """PDF классического отчёта по находкам."""
    scan = await _get_scan_or_404(scan_id)
    score = calculate_score(scan["critical"], scan["high"], scan["medium"], scan["low"])
    ctx = {
        "target_url": scan["target_url"],
        "findings": scan["results"],
        "critical": scan["critical"],
        "high": scan["high"],
        "medium": scan["medium"],
        "low": scan["low"],
        "score": score,
        "mode_ru": MODE_TITLES_REPORT.get(scan.get("mode") or "full", "ПОЛНАЯ ПРОВЕРКА"),
        "scan_date": format_msk(scan["scan_date"]),
        "source": "history",
        "scan_id": scan["id"],
        "endpoints_count": scan.get("endpoints_count", 0),
        "surfaces_count": scan.get("surfaces_count", 0),
        "requests_used": scan.get("requests_used", 0),
        "requests_max": scan.get("requests_max", 0),
    }
    return await _render_pdf("report.html", ctx, f"scan_{scan_id}_report.pdf")


# ---------- Экспорт ----------
@router.get("/history/{scan_id}/json")
async def download_history_json(scan_id: int, user: str = Depends(require_admin)):
    scan = await _get_scan_or_404(scan_id)
    return Response(
        content=scan_json_payload(scan),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="scan_{scan_id}.json"'},
    )


@router.get("/history/{scan_id}/csv")
async def download_history_csv(scan_id: int, user: str = Depends(require_admin)):
    scan = await _get_scan_or_404(scan_id)
    return Response(
        content=scan_csv_bytes(scan),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="scan_{scan_id}.csv"'},
    )


@router.get("/history/{scan_id}/sarif")
async def download_history_sarif(scan_id: int, user: str = Depends(require_admin)):
    scan = await _get_scan_or_404(scan_id)
    sarif = results_to_sarif(scan["target_url"], scan["scan_date"], scan.get("results") or [])
    filename = f"scan_{scan_id}.sarif"
    return Response(
        content=json.dumps(sarif, ensure_ascii=False, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# ---------- ZIP-архив со всеми форматами ----------
@router.get("/history/{scan_id}/bundle")
async def download_history_bundle(scan_id: int, user: str = Depends(require_admin)):
    scan = await _get_scan_or_404(scan_id)
    host_part = safe_host_for_filename(scan["target_url"])
    zip_bytes, zip_name = await run_in_threadpool(build_scan_bundle, scan, host_part)
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{zip_name}"'},
    )
