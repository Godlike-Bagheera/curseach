"""Покрытие Juice Shop: NoSQLi, null-byte, валидация hostname, безопасный change-password."""

import asyncio

import httpx

import checks.traversal as trav
from checks.base import ScanContext
from checks.injection import check_nosqli
from checks.traversal import check_null_byte
from scanner import security
from scanner.target_profiles import JUICE_SHOP_SPEC


def _run(fn, handler, endpoints, spec=None, has_auth=False, target="http://t"):
    async def runner():
        async with (
            httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c,
            httpx.AsyncClient(transport=httpx.MockTransport(handler)) as anon,
        ):
            ctx = ScanContext(target_url=target, client=c, anon_client=anon, has_auth=has_auth, openapi=spec)
            return await fn(ctx, endpoints)

    return asyncio.run(runner())


_TRACK_SPEC = {
    "paths": {
        "/rest/track-order/{id}": {
            "get": {
                "security": [],
                "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "string", "example": "1"}}],
            }
        }
    }
}


def test_nosqli_track_order_flagged():
    def handler(r):
        oid = r.url.path.rsplit("/", 1)[-1]
        if "||" in oid:
            return httpx.Response(200, json={"data": [{"orderId": i} for i in range(6)]})
        return httpx.Response(200, json={"data": [{"orderId": 1}]})

    f = _run(check_nosqli, handler, ["/rest/track-order/{id}"], _TRACK_SPEC)
    assert any(x["type"] == "NoSQL Injection" and x["level"] == "CRITICAL" for x in f)


def test_nosqli_sql_endpoint_not_flagged():
    def handler(r):
        if "'" in str(r.url.query) or "'" in r.url.path:
            return httpx.Response(500, text="SQLITE_ERROR: syntax error")
        return httpx.Response(200, json={"data": [{"id": 1}]})

    spec = {"paths": {"/api/search": {"get": {"parameters": [{"name": "q", "in": "query", "schema": {"type": "string"}}]}}}}
    assert _run(check_nosqli, handler, ["/api/search"], spec) == []


def test_null_byte_flagged_with_manifest(monkeypatch):
    async def fake_osv(deps, cancel_event=None):
        return []

    monkeypatch.setattr(trav, "_osv_lookup", fake_osv)
    listing = '<html><body><ul id="files"><li><a href="package.json.bak">package.json.bak</a></li></ul></body></html>'
    manifest = '{"name":"juice-shop","dependencies":{"lodash":"4.17.4"}}'

    def handler(r):
        p = r.url.path
        if p == "/ftp":
            return httpx.Response(200, text=listing)
        if p.endswith("package.json.bak"):
            return httpx.Response(403, text="forbidden")
        if "package.json.bak" in p:
            return httpx.Response(200, text=manifest)
        return httpx.Response(404)

    f = _run(check_null_byte, handler, [])
    assert any(x["type"] == "Null Byte Injection" and x["level"] == "HIGH" for x in f)
    assert any(x["type"] == "Dependency Manifest Exposed" for x in f)


def test_null_byte_spa_not_flagged():
    spa = "<html><head><title>OWASP Juice Shop</title></head><body><app-root></app-root></body></html>"
    assert _run(check_null_byte, lambda r: httpx.Response(200, text=spa), []) == []


def test_hostname_single_label_allowed(monkeypatch):
    monkeypatch.setattr(security, "SSRF_ALLOW_PRIVATE", True)
    assert security.validate_target_url("http://juice:3000") is None
    assert security.validate_target_url("http://bad_host") is not None


def test_change_password_params_safe():
    params = JUICE_SHOP_SPEC["paths"]["/rest/user/change-password"]["get"]["parameters"]
    names = {p["name"] for p in params}
    assert "current" in names and "old" not in names
    examples = {p["name"]: p["schema"]["example"] for p in params}
    assert examples["new"] != examples["repeat"]  # сервер не сменит пароль
