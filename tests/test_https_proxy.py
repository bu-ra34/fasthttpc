"""``https://`` proxy: proxy'nin kendisine TLS, sertifika ve ad doğrulaması, CONNECT ve mutlak biçim."""
from __future__ import annotations

import asyncio
import base64
import contextlib
import random
import ssl
import sys
import threading
import time
from pathlib import Path

import pytest

import fasthttpc as fh
from app_server import AppServer, Client
from fasthttpc import AsyncSession, ProxyError, Session
from fasthttpc.transport.proxy import parse_proxy_url
from interop import pki
from test_sync_websocket import WSServer

both = pytest.mark.parametrize("mode", ["sync", "async"])
imps = pytest.mark.parametrize("imp", ["chrome", None])
BODY = random.Random(3).randbytes(1_500_000)
AUTH = "Basic " + base64.b64encode("ali:gizli ş".encode()).decode()


@pytest.fixture(autouse=True)
def _tls_icinde_tls(request):
    """Python 3.10'un asyncio'su OpenSSL'i TLS içinde kuramaz: o birleşim açık hata verir (son test)."""
    p = getattr(getattr(request.node, "callspec", None), "params", {})
    if sys.version_info < (3, 11) and p.get("mode") == "async" and "imp" in p and p["imp"] is None:
        pytest.skip("Python 3.10 asyncio: TLS içinde OpenSSL yok")


def pieces(b, n=16000):
    return [b[i:i + n] for i in range(0, len(b), n)]


class TLSProxy:
    """TLS dinleyen CONNECT + mutlak biçim proxy'si; baytları iki yönde küçük parçalarla taşır."""

    def __init__(self, cert, *, auth=None, reply=None, chunk=65536):
        self.cert, self.auth, self.reply, self.chunk = cert, auth, reply, chunk
        self.heads, self.snis, self.tasks, self.writers, self.ready = [], [], [], [], threading.Event()

    def __enter__(self):
        self.t = threading.Thread(target=lambda: asyncio.run(self._main()), daemon=True)
        self.t.start()
        assert self.ready.wait(5)
        return self

    def __exit__(self, *exc):
        self.loop.call_soon_threadsafe(self.stop.set)
        self.t.join(5)

    async def _main(self):
        self.loop, self.stop = asyncio.get_running_loop(), asyncio.Event()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(*self.cert)
        ctx.set_alpn_protocols(["h2", "http/1.1"])
        ctx.sni_callback = lambda s, name, c: self.snis.append(name)
        srv = await asyncio.start_server(self._conn, "127.0.0.1", 0, ssl=ctx)
        self.port = srv.sockets[0].getsockname()[1]
        self.ready.set()
        await self.stop.wait()
        srv.close()
        for w in self.writers:
            w.transport.abort()
        await asyncio.sleep(0.05)

    async def _conn(self, r, w):
        self.writers.append(w)
        with contextlib.suppress(OSError, asyncio.IncompleteReadError):
            while True:
                head = (await r.readuntil(b"\r\n\r\n")).decode("latin-1")
                self.heads.append(head)
                method, target, _ = head.split("\r\n")[0].split(" ")
                if self.auth and f"Proxy-Authorization: {self.auth}\r\n" not in head:
                    w.write(b"HTTP/1.1 407 No\r\nContent-Length: 0\r\n\r\n")
                elif self.reply is not None:
                    w.write(self.reply)
                    break
                elif method != "CONNECT":
                    w.write(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nduzok")
                else:
                    ur, uw = await asyncio.open_connection("127.0.0.1", int(target.rpartition(":")[2]))
                    self.writers.append(uw)
                    w.write(b"HTTP/1.1 200 OK\r\n\r\n")
                    self.tasks = [asyncio.ensure_future(p) for p in (self._pipe(r, uw), self._pipe(ur, w))]
                    await asyncio.wait(self.tasks)
                    break
        w.close()

    async def _pipe(self, r, w):
        with contextlib.suppress(OSError, asyncio.CancelledError):
            while data := await r.read(self.chunk):
                w.write(data)
                await w.drain()
        w.close()


@pytest.fixture(scope="module")
def certs(tmp_path_factory):
    """Hedef ve proxy aynı kökten; proxy'nin adı 'localhost', hedefinki ``AppServer``'ınki."""
    d = tmp_path_factory.mktemp("px")
    ca = pki.make_cert("P CA", None, "p256", ca=True)
    return {"ca": pki.write_ca(d, "ca", ca), "proxy": pki.write(d, "px", pki.make_cert("localhost", ca, "p256")),
            "baska": pki.write(d, "bk", pki.make_cert("baska.test", ca, "p256"))}


@pytest.fixture
def verify(certs, tmp_path):
    """Hem proxy'nin hem hedefin kökünü içeren demet."""
    def make(srv):
        p = tmp_path / "ikisi.pem"
        p.write_bytes(b"\n".join(Path(x).read_bytes() for x in (certs["ca"], srv.ca_path)))
        return str(p)
    return make


@pytest.fixture(params=["h1", "h2"])
def srv(request):
    def app(req):
        if req.path == "/buyuk":
            return 200, [], pieces(BODY)
        return 200, [], b"%d" % len(req.body) if req.body else b"ok"
    s = AppServer(app, request.param)
    yield s
    s.close()


def run(mode, srv, fn, **kw):
    async def go():
        async with Client(mode, srv, **{"timeout": 8, **kw}) as c:
            return await fn(c)
    return asyncio.run(go())


@both
@imps
def test_tunel_icinde_istekler(mode, imp, srv, certs, verify):
    """TLS içinde TLS, iki yığınla: küçük, büyük indirme, büyük gönderim; tek tünel yeniden kullanılır."""
    with TLSProxy(certs["proxy"], auth=AUTH, chunk=7001) as px:
        async def go(c):
            out = [(await c("GET", "/a")).content, (await c("GET", "/buyuk")).content,
                   (await c("POST", "/p", data=BODY)).content]
            r = await c("GET", "/b")
            return out + [r.content, r.http_version]
        got = run(mode, srv, go, impersonate=imp, verify=verify(srv),
                  proxy=f"https://ali:gizli%20%C5%9F@localhost:{px.port}")
        assert got == [b"ok", BODY, b"%d" % len(BODY), b"ok", "HTTP/2" if srv.kind == "h2" else "HTTP/1.1"]
        assert len(px.heads) == 1 and px.heads[0].startswith(f"CONNECT localhost:{srv.port} HTTP/1.1\r\n")
        assert px.snis == ["localhost"] and srv.accepted == 1


@imps
def test_senkron_h2_coklama_tunelde(imp, certs, verify):
    """Birçok iş parçacığı TLS içinde TLS'te aynı HTTP/2 bağlantısını paylaşır, iki yönde büyük gövdeyle."""
    s = AppServer(lambda r: (200, [], pieces(r.body[::-1])), "h2")
    with TLSProxy(certs["proxy"]) as px, Session(impersonate=imp, verify=verify(s), timeout=20,
                                                 proxy=f"https://localhost:{px.port}") as c:
        assert c.post(s.base + "/", data=b"ab").content == b"ba"
        bad = []

        def work(i):
            for k in range(5):
                body = random.Random(i * 10 + k).randbytes(150_000)
                try:
                    if c.post(s.base + "/", data=body).content != body[::-1]:
                        bad.append("fark")
                except Exception as e:  # noqa: BLE001
                    bad.append(repr(e))
        ts = [threading.Thread(target=work, args=(i,)) for i in range(8)]
        [t.start() for t in ts]
        [t.join(30) for t in ts]
        assert not bad and s.accepted == 1
    s.close()


@both
@imps
def test_proxynin_sertifikasi_dogrulanir(mode, imp, certs, verify):
    """Adı uymayan ve kökü güvenilmeyen proxy'ye CONNECT (ve parola) gönderilmez."""
    s = AppServer(lambda r: (200, [], b"ok"), "h1")
    for cert, ver in (("baska", verify(s)), ("proxy", s.ca_path)):
        with TLSProxy(certs[cert]) as px:
            with pytest.raises(ProxyError, match="TLS handshake with the proxy failed.*certificate verify failed"):
                run(mode, s, lambda c: c("GET", "/"), impersonate=imp, verify=ver,
                    proxy=f"https://ali:gizli@localhost:{px.port}")
            assert not px.heads and not s.accepted
    s.close()


@both
@imps
def test_hedefin_sertifikasi_tunelde_de_dogrulanir(mode, imp, certs):
    s = AppServer(lambda r: (200, [], b"ok"), "h1")
    with TLSProxy(certs["proxy"]) as px, pytest.raises(fh.CertificateError):
        run(mode, s, lambda c: c("GET", "/"), impersonate=imp, verify=certs["ca"],
            proxy=f"https://localhost:{px.port}")
    assert not s.requests
    s.close()


@both
@imps
def test_bosta_kapanan_tunel_yenisiyle_surer(mode, imp, srv, certs, verify):
    with TLSProxy(certs["proxy"]) as px:
        async def go(c):
            a = (await c("GET", "/")).content
            px.loop.call_soon_threadsafe(lambda: [t.cancel() for t in px.tasks])
            await asyncio.sleep(0.3)
            return a, (await c("POST", "/", data=b"x" * 9)).content
        assert run(mode, srv, go, impersonate=imp, verify=verify(srv),
                   proxy=f"https://localhost:{px.port}") == (b"ok", b"9")
        assert len(px.heads) == 2


@both
def test_duz_http_hedef_mutlak_bicimle(mode, certs):
    with TLSProxy(certs["proxy"], auth=AUTH) as px:
        async def go(c):
            return [(await c("GET", "http://hedef.test/yol?x=1")).content for _ in range(2)]
        assert run(mode, None, go, verify=certs["ca"],
                   proxy=f"https://ali:gizli%20%C5%9F@localhost:{px.port}") == [b"duzok"] * 2
        assert len(px.snis) == 1 and all(h.startswith("GET http://hedef.test/yol?x=1 HTTP/1.1\r\n") for h in px.heads)


@both
def test_407_ve_ret(mode, certs):
    with TLSProxy(certs["proxy"], auth=AUTH) as px, pytest.raises(ProxyError, match="407"):
        run(mode, None, lambda c: c("GET", "https://hedef.test/"), verify=certs["ca"],
            proxy=f"https://localhost:{px.port}")
    with TLSProxy(certs["proxy"], reply=b"HTTP/1.1 502 Kapali\r\n\r\n") as px, pytest.raises(ProxyError, match="502"):
        run(mode, None, lambda c: c("GET", "https://hedef.test/"), verify=certs["ca"],
            proxy=f"https://localhost:{px.port}")


@both
def test_tls_konusmayan_proxy_ve_susan_proxy(mode, certs):
    """TLS yerine düz HTTP konuşan ve el sıkışmada susan proxy: ProxyError, connect süresi içinde."""
    import socket
    with socket.create_server(("127.0.0.1", 0)) as ls:
        t = time.perf_counter()
        with pytest.raises((ProxyError, TimeoutError)):
            run(mode, None, lambda c: c("GET", "https://hedef.test/"), verify=certs["ca"], timeout=0.5,
                proxy=f"https://localhost:{ls.getsockname()[1]}", retries=0)
        assert time.perf_counter() - t < 3


@both
@imps
def test_wss_tunelde(mode, imp, certs):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(*certs["proxy"])
    ws = WSServer(ctx)
    url = f"wss://localhost:{ws.port}/"
    with TLSProxy(certs["proxy"]) as px:
        kw = {"impersonate": imp, "verify": certs["ca"], "timeout": 8, "proxy": f"https://localhost:{px.port}"}

        async def go():
            async with AsyncSession(**kw) as s, await s.websocket(url) as c:
                await c.send_text("selam")
                return await c.recv()
        if mode == "async":
            assert asyncio.run(go()) == (1, b"echo:selam")
        else:
            with Session(**kw) as s, s.websocket(url) as c:
                c.send_text("selam")
                assert c.recv() == (1, b"echo:selam")
        assert px.heads[0].startswith(f"CONNECT localhost:{ws.port} ")
    ws.close()


def test_trio_altinda(srv, certs, verify):
    anyio = pytest.importorskip("anyio")
    pytest.importorskip("trio")
    with TLSProxy(certs["proxy"]) as px:
        async def go():
            for imp in ("chrome", None):
                async with AsyncSession(impersonate=imp, verify=verify(srv), timeout=8,
                                        proxy=f"https://localhost:{px.port}") as s:
                    assert (await s.get(srv.base + "/buyuk")).content == BODY
        anyio.run(go, backend="trio")


def test_url_ve_ortam(monkeypatch):
    p = parse_proxy_url("https://a:b%40@[::1]")
    assert (p.scheme, p.host, p.port, p.username, p.password) == ("https", "::1", 443, "a", "b@")
    assert "b@" not in repr(p)
    monkeypatch.setenv("https_proxy", "https://proxy.test:8443")
    from fasthttpc.models.urls import URL
    with Session() as s:
        got = s.pool.proxy_for(URL("https://a.test/"))
    assert (got.scheme, got.port) == ("https", 8443)


def test_python_310_async_openssl_acik_hata(certs, monkeypatch):
    """asyncio'nun TLS içinde TLS kuramadığı sürümde proxy'ye hiç bağlanmadan açık hata."""
    monkeypatch.setattr("fasthttpc.async_session._TLS_IN_TLS", False)
    with TLSProxy(certs["proxy"]) as px, pytest.raises(ProxyError, match="3.11"):
        run("async", None, lambda c: c("GET", "https://localhost:1/"), impersonate=None, verify=certs["ca"],
            proxy=f"https://localhost:{px.port}")
    assert not px.snis
