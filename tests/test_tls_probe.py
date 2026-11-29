"""Регрессия TLS-зонда: он должен уметь согласовать устаревшие протоколы.

create_default_context() имеет minimum_version=TLSv1_2 — без явного TLSv1
проверка Weak TLS Version не срабатывала никогда (false negative).
"""

import asyncio
import ssl

import httpx

from checks import headers
from checks.base import ScanContext


class _FakeSock:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _FakeTLS:
    def __init__(self, version="TLSv1"):
        self._version = version

    def version(self):
        return self._version

    def getpeercert(self):
        return {}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_tls_probe_allows_legacy_protocols(monkeypatch):
    contexts = []
    cipher_calls = []
    orig_set_ciphers = ssl.SSLContext.set_ciphers

    def fake_wrap(self, sock, server_hostname=None):
        contexts.append(self)
        return _FakeTLS()

    def spy_set_ciphers(self, ciphers):
        cipher_calls.append(ciphers)
        return orig_set_ciphers(self, ciphers)

    monkeypatch.setattr(ssl.SSLContext, "wrap_socket", fake_wrap)
    monkeypatch.setattr(ssl.SSLContext, "set_ciphers", spy_set_ciphers)
    monkeypatch.setattr(headers.socket, "create_connection", lambda *a, **k: _FakeSock())

    out = headers._tls_probe("example.com", 443)

    assert out["version"] == "TLSv1"
    assert contexts[0].minimum_version == ssl.TLSVersion.TLSv1
    assert any("@SECLEVEL=0" in s for s in cipher_calls)
    # legacy-зонд с жёстко заданным протоколом тоже выполнен
    assert out.get("weak_version") == "TLSv1"
    assert any(c.maximum_version == ssl.TLSVersion.TLSv1 for c in contexts[1:])


def test_tls_legacy_detected_alongside_modern(monkeypatch):
    """Сервер согласовывает TLS 1.3, но принимает и TLS 1.0 — находка обязана быть."""

    def fake_wrap(self, sock, server_hostname=None):
        if self.maximum_version == ssl.TLSVersion.TLSv1:
            return _FakeTLS("TLSv1")
        return _FakeTLS("TLSv1.3")

    monkeypatch.setattr(ssl.SSLContext, "wrap_socket", fake_wrap)
    monkeypatch.setattr(headers.socket, "create_connection", lambda *a, **k: _FakeSock())

    out = headers._tls_probe("example.com", 443)
    assert out["version"] == "TLSv1.3"
    assert out["weak_version"] == "TLSv1"


def test_check_tls_flags_legacy_support(monkeypatch):
    monkeypatch.setattr(
        headers,
        "_tls_probe",
        lambda h, p: {"version": "TLSv1.3", "weak_version": "TLSv1", "trusted": True},
    )

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(200))) as c:
            ctx = ScanContext(target_url="https://t", client=c, anon_client=c, openapi=None)
            return await headers.check_tls_version(ctx, [])

    findings = asyncio.run(run())
    assert any(f["type"] == "Weak TLS Version" for f in findings)
