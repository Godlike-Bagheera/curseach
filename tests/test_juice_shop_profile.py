"""Адаптивный логин, автопоиск спеки и профиль Juice Shop (без БД и сети)."""

import asyncio
import json

import httpx

from scanner.target_profiles import detect_target_profile
from scanner.tasks import (
    AccountConfig,
    _extract_login_token,
    _extract_swagger_doc,
    discover_spec,
    login_and_get_token,
)

NL = chr(10)


def _spec_js():
    doc = {"openapi": "3.0.0", "paths": {"/b2b/v2/orders": {"post": {}}}, "note": 'say "hi" {x}'}
    return "let options = {" + NL + '  "swaggerDoc": ' + json.dumps(doc) + NL + "};"


def test_extract_swagger_doc():
    spec = _extract_swagger_doc(_spec_js())
    assert spec and "/b2b/v2/orders" in spec["paths"]
    assert spec["note"] == 'say "hi" {x}'
    assert _extract_swagger_doc("no spec here") is None


def test_extract_login_token():
    assert _extract_login_token({"token": "t1"}) == "t1"
    assert _extract_login_token({"authentication": {"token": "t2"}}) == "t2"
    assert _extract_login_token({"access_token": "t3"}) == "t3"
    assert _extract_login_token({"foo": 1}) is None
    assert _extract_login_token(None) is None


def test_login_fallback_juice_shop():
    def handler(request):
        body = json.loads(request.content) if request.content else {}
        if request.url.path == "/rest/user/login" and body.get("email") == "admin@juice-sh.op":
            return httpx.Response(200, json={"authentication": {"token": "JWT.TEST"}})
        return httpx.Response(401)

    acc = AccountConfig(username="admin@juice-sh.op", password="admin123")
    assert (
        asyncio.run(login_and_get_token("http://127.0.0.1:9", acc, transport=httpx.MockTransport(handler)))
        == "JWT.TEST"
    )


def test_login_default_contract_first():
    calls = []

    def handler(request):
        calls.append(request.url.path)
        if request.url.path == "/api/auth/login":
            return httpx.Response(200, json={"token": "OWN"})
        return httpx.Response(404)

    acc = AccountConfig(username="alice", password="alice123")
    token = asyncio.run(login_and_get_token("http://127.0.0.1:9", acc, transport=httpx.MockTransport(handler)))
    assert token == "OWN" and calls == ["/api/auth/login"]


def test_discover_spec_swagger_ui_init():
    def handler(request):
        if request.url.path == "/api-docs/swagger-ui-init.js":
            return httpx.Response(200, text=_spec_js())
        return httpx.Response(404)

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
            return await discover_spec(c, "http://127.0.0.1:9")

    spec, src = asyncio.run(go())
    assert src == "/api-docs/swagger-ui-init.js" and "/b2b/v2/orders" in spec["paths"]


def test_profile_detection():
    def handler(request):
        if request.url.path == "/":
            return httpx.Response(200, text="<title>OWASP Juice Shop</title>")
        return httpx.Response(404)

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
            return await detect_target_profile(c, "http://127.0.0.1:9")

    prof = asyncio.run(go())
    assert prof and prof[0] == "OWASP Juice Shop" and len(prof[1]["paths"]) == 14
