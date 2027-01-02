"""``impersonate=None``: sistem OpenSSL'i ile TLS, HTTP/2 dahil (senkron + async)."""
from __future__ import annotations

import asyncio
import socket
import ssl
import threading
import time
from pathlib import Path

import pytest

import fasthttpc as fh
from app_server import AppServer, Client
from fasthttpc import AsyncSession, Retry, Session, Timeout
from fasthttpc.security import openssl
from interop import pki
from test_proxy import FakeProxy
from test_sync_websocket import WSServer

both = pytest.mark.parametrize("mode", ["sync", "async"])


def echo(req):
    return 200, [("X-Path", req.path)], b"%d" % len(req.body) if req.body else b"ok"


def run(mode, srv, fn, **kw):
    async def go():
        async with Client(mode, srv, impersonate=None, **{"timeout": 5, **kw}) as c:
            return await fn(c)
    return asyncio.run(go())


@pytest.fixture(params=["h1", "h2"])
def srv(request):
    s = AppServer(echo, request.param)
    yield s
    s.close()


@both
def test_get_post_ve_baglanti_yeniden_kullanilir(mode, srv):
    async def go(c):
        for i in range(3):
            r = await c("GET", f"/{i}")
            assert (r.status_code, r.content, r.headers["x-path"]) == (200, b"ok", f"/{i}")
        big = b"z" * 300_000
        assert (await c("POST", "/p", data=big)).content == b"300000"
        return r
    r = run(mode, srv, go)
    assert r.http_version == ("HTTP/2" if srv.kind == "h2" else "HTTP/1.1")
    assert {q.conn for q in srv.requests} == {1}
    assert r.tls_info["version"] == "TLSv1.3" and r.tls_info["cipher_name"].startswith("TLS_")
    assert r.tls_info["forward_secret"] is True


@both
def test_tarayici_basligi_gonderilmez(mode, srv):
    run(mode, srv, lambda c: c("GET", "/"))
    h = srv.requests[0].headers
    assert not any(k.startswith("sec-") for k in h) and "chrome" not in h.get("user-agent", "").lower()


def test_kendi_tls_yigini_hic_kullanilmaz(srv, monkeypatch):
    from fasthttpc.security.tls_adapter import TLSAdapter
    from fasthttpc.tls13 import AsyncTLSStream

    def boom(*a, **k):
        raise AssertionError("kendi yığını çağrıldı")
    monkeypatch.setattr(TLSAdapter, "negotiate", boom)
    monkeypatch.setattr(AsyncTLSStream, "connect", boom)
    for mode in ("sync", "async"):
        assert run(mode, srv, lambda c: c("GET", "/")).content == b"ok"


@both
def test_guvenilmeyen_sertifika_ve_yanlis_ad(mode, srv):
    for kw, url in (({"verify": True}, srv.base), ({}, srv.base.replace("localhost", "127.0.0.1"))):
        with pytest.raises(fh.CertificateError):
            run(mode, srv, lambda c: c("GET", url + "/"), retries=Retry(3, backoff_factor=0), **kw)
    assert not srv.requests and srv.accepted == 2               # yeniden denenmedi


@both
def test_akis_ve_sse(mode):
    s = AppServer(lambda r: (200, [("Content-Type", "text/event-stream")],
                             [b"data: 1\n\n", b"data: 2\n\n"]), "h2", piece_delay=0.05)

    async def go(c):
        if mode == "sync":
            with c.s.get(s.base + "/", stream=True) as r:
                return [e.data for e in r.iter_sse()]
        async with c.s.stream("GET", s.base + "/") as r:
            return [e.data async for e in r.aiter_sse()]
    try:
        assert run(mode, s, go) == ["1", "2"]
    finally:
        s.close()


@both
def test_proxy_tuneli_icinde(mode, srv):
    proxy = FakeProxy("http", srv.port)
    assert run(mode, srv, lambda c: c("GET", "/t"), proxy=f"http://{proxy.url_base}").content == b"ok"
    assert proxy.target == f"localhost:{srv.port}"


@both
@pytest.mark.parametrize("imp", [None, "chrome_158"])
def test_pre_warm_baglantisi_dogru_protokolle_kullanilir(mode, srv, imp):
    """Senkron pre_warm h2 pazarlığı yapılmış bağlantıya HTTP/1.1 yazıyordu."""
    async def go():
        async with Client(mode, srv, impersonate=imp, timeout=5) as c:
            w = c.s.pre_warm([f"localhost:{srv.port}"], count=1)
            assert (w if mode == "sync" else await w) == {f"localhost:{srv.port}": 1}
            return await c("GET", "/")
    r = asyncio.run(go())
    assert r.content == b"ok" and r.http_version == ("HTTP/2" if srv.kind == "h2" else "HTTP/1.1")
    assert srv.accepted == 1


@pytest.fixture(scope="module")
def certs(tmp_path_factory):
    d = tmp_path_factory.mktemp("ossl")
    ca = pki.make_cert("O CA", None, "p256", ca=True)
    return pki.write_ca(d, "ca", ca), pki.write(d, "srv", pki.make_cert("localhost", ca, "rsa2048"))


class OneShot:
    """Tek sürümlü / tek şifreli TLS sunucusu; ``act(sock)`` bağlantıyı yürütür."""

    def __init__(self, certs, act, version=ssl.TLSVersion.TLSv1_2, ciphers=None, alpn=("http/1.1",)):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(*certs[1])
        ctx.minimum_version = ctx.maximum_version = version
        if ciphers:
            ctx.set_ciphers(ciphers)
        if alpn:
            ctx.set_alpn_protocols(list(alpn))
        self.ls, self.ctx, self.act = socket.create_server(("127.0.0.1", 0)), ctx, act
        self.base = f"https://localhost:{self.ls.getsockname()[1]}"
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            try:
                c, _ = self.ls.accept()
            except OSError:
                return
            c.settimeout(5)
            try:
                with self.ctx.wrap_socket(c, server_side=True) as s:
                    self.act(s)
            except OSError:
                pass
            finally:
                c.close()

    def close(self):
        self.ls.close()


def _get(mode, url, **kw):
    async def a():
        async with AsyncSession(impersonate=None, **kw) as s:
            return await s.get(url)
    if mode == "async":
        return asyncio.run(a())
    with Session(impersonate=None, **kw) as s:
        return s.get(url)


def _reply(s):
    s.recv(65536)
    s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
    s.close()


@both
@pytest.mark.parametrize("alpn", [("http/1.1",), None])
def test_tls12_ve_alpnsiz_sunucu(mode, certs, alpn):
    s = OneShot(certs, _reply, alpn=alpn)
    r = _get(mode, s.base, verify=certs[0], timeout=5)
    s.close()
    assert r.content == b"ok" and r.http_version == "HTTP/1.1"
    assert r.tls_info["version"] == "TLSv1.2" and r.tls_info["cipher_name"].startswith("ECDHE-")


@both
def test_statik_rsa_yalniz_legacy_tls_ile(mode, certs):
    s = OneShot(certs, _reply, ciphers="AES128-SHA256")
    with pytest.raises(fh.TLSError):
        _get(mode, s.base, verify=certs[0], timeout=5)
    r = _get(mode, s.base, verify=certs[0], timeout=5, legacy_tls=True)
    s.close()
    assert r.content == b"ok" and r.tls_info["forward_secret"] is False and r.tls_info["legacy_tls"] is True


def test_sifre_takimlari_derlemeden_bagimsiz():
    """Python'un nasıl derlendiğinden bağımsız: her TLS 1.2 takımı ileri gizlilikli ve AEAD/SHA-2."""
    from fasthttpc.security.openssl import client_context
    names = [c["name"] for c in client_context().get_ciphers() if not c["name"].startswith("TLS_")]
    assert names and all(n.startswith(("ECDHE-", "DHE-")) for n in names), names
    assert not [n for n in names if n.endswith("-SHA") or "PSK" in n]


@both
def test_okuma_ve_baglanti_zaman_asimi(mode, certs):
    s = OneShot(certs, lambda c: time.sleep(1))
    with pytest.raises(fh.ReadTimeout):
        _get(mode, s.base, verify=certs[0], timeout=Timeout(5, read=0.2))
    s.close()
    with socket.create_server(("127.0.0.1", 0)) as ls:          # TCP kabul, TLS yanıtı yok
        with pytest.raises(fh.ConnectTimeout):
            _get(mode, f"https://localhost:{ls.getsockname()[1]}", verify=certs[0], timeout=Timeout(0.2))


@both
def test_yarida_kesilen_govde_hata_verir(mode, certs):
    def act(s):
        s.recv(65536)
        s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nyarim")
        socket.socket.close(s)                                  # close_notify'sız TCP kapanışı
    s = OneShot(certs, act)
    with pytest.raises(fh.NetworkError):
        _get(mode, s.base, verify=certs[0], timeout=5)
    s.close()


@both
def test_wss(mode, certs):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(*certs[1])
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    ws_srv = WSServer(ctx)
    url = f"wss://localhost:{ws_srv.port}/"

    async def a():
        async with AsyncSession(impersonate=None, verify=certs[0], timeout=5) as s:
            async with await s.websocket(url) as ws:
                await ws.send_text("x" * 70000)
                return await ws.recv_text()
    if mode == "async":
        got = asyncio.run(a())
    else:
        with Session(impersonate=None, verify=certs[0], timeout=5) as s, s.websocket(url) as ws:
            ws.send_text("x" * 70000)
            got = ws.recv_text()
    ws_srv.close()
    assert got == "echo:" + "x" * 70000 and ws_srv.alpns == ["http/1.1"]


def test_baglam_onbellegi_ve_guven_kokleri(certs, tmp_path, monkeypatch):
    a = openssl.client_context(certs[0])
    assert openssl.client_context(certs[0]) is a
    assert openssl.client_context(certs[0], alpn=("http/1.1",)) is not a
    assert a.verify_mode == ssl.CERT_REQUIRED and a.check_hostname
    assert a.minimum_version == ssl.TLSVersion.TLSv1_2
    assert len(a.get_ca_certs()) == 1                            # verify="ca.pem": YALNIZ o dosya
    p = tmp_path / "ca.pem"
    p.write_bytes(Path(certs[0]).read_bytes())
    b = openssl.client_context(str(p))
    p.write_bytes(Path(certs[0]).read_bytes() * 2)
    assert openssl.client_context(str(p)) is not b              # dosya değişti
    with pytest.raises(fh.CertificateError, match="CA bundle"):
        openssl.client_context(str(tmp_path / "yok.pem"))
    # verify=True: işletim sistemi deposu (Windows/macOS) da yüklenir; bozuk tek kök diğerlerini düşürmez
    everything = len(openssl.client_context().get_ca_certs())
    monkeypatch.setattr(openssl.cert_validator, "os_roots", lambda: ())
    n = len(openssl.client_context().get_ca_certs())
    assert everything >= n
    der = ssl.PEM_cert_to_DER_cert(Path(certs[0]).read_text())
    monkeypatch.setattr(openssl.cert_validator, "os_roots", lambda: (b"bozuk", der))
    assert n > 50 and len(openssl.client_context().get_ca_certs()) == n + 1


def test_async_h1_kaynaginda_ilk_dalga_sirayla_beklemez():
    """Protokolü bilinmeyen kaynağa aynı anda giden isteklerde yalnız İLK el sıkışma beklenir;
    0.8'de HTTP/1.1 kaynağında hepsi sırayla bağlanıyordu."""
    s = AppServer(echo, "h1")
    real, now, peak, lock = s.ctx.wrap_socket, [0], [0], threading.Lock()

    def slow(*a, **k):
        with lock:
            now[0] += 1
            peak[0] = max(peak[0], now[0])
        try:
            time.sleep(0.1)
            return real(*a, **k)
        finally:
            with lock:
                now[0] -= 1
    s.ctx.wrap_socket = slow

    async def go():
        async with AsyncSession(verify=s.verify, timeout=10) as c:
            return [r.status_code for r in await asyncio.gather(*[c.get(f"{s.base}/{i}") for i in range(8)])]
    try:
        assert asyncio.run(go()) == [200] * 8
    finally:
        s.close()
    assert peak[0] > 1                 # el sıkışmalar üst üste bindi


@pytest.mark.parametrize("mode", ["sync", "async"])
def test_h2_penceresi_buyuk_govde_icin_genis(mode, monkeypatch):
    """64 KB'lık varsayılan pencerede her DATA bir WINDOW_UPDATE isterdi (indirme ~5 kat yavaş)."""
    from fasthttpc.protocol import async_h2, http2_parser
    seen = []
    for mod, cls in ((http2_parser, "Http2Connection"), (async_h2, "AsyncHttp2Connection")):
        real = getattr(mod, cls).__init__

        def init(self, *a, _real=real, **k):
            _real(self, *a, **k)
            seen.append(self)
        monkeypatch.setattr(getattr(mod, cls), "__init__", init)
    body = bytes(9000)
    srv = AppServer(lambda r: (200, [], body), "h2")

    async def go():
        async with Client(mode, srv, impersonate=None, timeout=10) as c:
            return (await c("GET", "/")).content
    try:
        assert asyncio.run(go()) == body
    finally:
        srv.close()
    conn = seen[0]
    assert (4, 4194304) in conn._h2["settings"] and conn._h2["window_update"] == 15663105
