"""Ortak hata sınıfları: senkron ve async oturum AYNI hatayı aynı sınıfla verir ve 0.8'de
yakalanan yerleşik hatalar yakalanmaya devam eder."""
from __future__ import annotations

import asyncio
import pickle
import socket
import ssl
import threading
import time

import pytest

import fasthttpc as fh
from app_server import AppServer, Client
from fasthttpc import Limits, MockTransport, Response, Retry, Session, Timeout
from fasthttpc.exceptions import translate
from netutil import refused_port
from plain_servers import ThreadedHTTPServer
from thread_servers import StallServer

both = pytest.mark.parametrize("mode", ["sync", "async"])


def fails(mode, url, *, method="GET", client=None, **kw):
    async def go():
        async with Client(mode, None, **(client or {})) as c:
            with pytest.raises(Exception) as ei:
                await c(method, url, **kw)
            return ei.value
    return asyncio.run(go())


def is_(e, cls, *builtins):
    assert type(e).__name__ == cls.__name__ and isinstance(e, cls), type(e).__mro__
    assert isinstance(e, fh.HTTPError)
    for b in builtins:
        assert isinstance(e, b)
    assert str(e)


@both
def test_baglanti_reddi(mode):
    e = fails(mode, f"http://127.0.0.1:{refused_port()}/")
    is_(e, fh.ConnectError, ConnectionError)


@both
def test_ad_cozulemedi(mode, monkeypatch):
    def no(*a, **k):
        raise socket.gaierror(-2, "Name or service not known")
    monkeypatch.setattr(socket, "getaddrinfo", no)
    is_(fails(mode, "http://yok.invalid/"), fh.ConnectError, OSError)


@both
def test_tls_el_sikismasi_suresi(mode):
    with StallServer(tls=False) as srv:
        e = fails(mode, f"https://localhost:{srv.port}/", timeout=Timeout(5, connect=0.3))
    is_(e, fh.ConnectTimeout, TimeoutError, ConnectionError, asyncio.TimeoutError)
    assert isinstance(e, fh.TimeoutException) and isinstance(e, fh.ConnectError)


@both
@pytest.mark.parametrize("kind", ["plain", "h1", "h2"])
def test_okuma_suresi(mode, kind):
    import time
    with AppServer(lambda r: (time.sleep(1.2), (200, [], b""))[1], kind) as srv:
        e = fails(mode, srv.base, client={"verify": srv.verify}, timeout=Timeout(5, read=0.2))
        is_(e, fh.ReadTimeout, TimeoutError, asyncio.TimeoutError)
        e = fails(mode, srv.base, client={"verify": srv.verify}, timeout=Timeout(5, total=0.3))
        is_(e, fh.TotalTimeout, TimeoutError)


@both
def test_yazma_suresi(mode):
    with StallServer(tls=False, rcvbuf=4096) as srv:
        e = fails(mode, f"http://localhost:{srv.port}/", method="POST", data=b"x" * 30_000_000,
                  timeout=Timeout(5, write=0.3))
    is_(e, fh.WriteTimeout, TimeoutError)


@both
def test_havuz_suresi(mode):
    async def go():
        with AppServer(lambda r: (200, [], [b"a", b"b"]), "plain", piece_delay=0.1) as srv:
            async with Client(mode, srv, limits=Limits(max_connections=1)) as c:
                r = await c("GET", "/", stream=True)
                with pytest.raises(fh.PoolTimeout) as ei:
                    await c("GET", "/", timeout=Timeout(5, pool=0.1))
                is_(ei.value, fh.PoolTimeout, TimeoutError)
                r.close()
    asyncio.run(go())


@both
def test_sertifika_hatasi_ve_yeniden_denenmez(mode):
    with AppServer(lambda r: (200, [], b""), "h1") as srv:      # CA'sı güvenilir değil
        e = fails(mode, srv.base, client={"retries": Retry(3)})
        assert srv.accepted == 1
    is_(e, fh.CertificateError, ConnectionError)
    assert isinstance(e, fh.TLSError) and isinstance(e, fh.ConnectError)


@both
def test_ag_hatasi_yeniden_denenir(mode):
    n = []

    def h(r):
        n.append(1)
        return (b"HTTP/1.1 200 OK\r\n",) if len(n) < 3 else b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"

    async def go():
        with ThreadedHTTPServer(h) as srv:
            async with Client(mode, None, retries=3) as c:
                assert (await c("GET", f"http://localhost:{srv.port}/")).status_code == 200
    asyncio.run(go())
    assert len(n) == 3


@both
def test_kopan_baglanti_eski_dar_sinifla_da_yakalanir(mode):
    with ThreadedHTTPServer(lambda r: (b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc",)) as srv:
        url = f"http://localhost:{srv.port}/"
        e = fails(mode, url)
        is_(e, fh.NetworkError, ConnectionResetError)
        assert isinstance(e.__cause__, ConnectionResetError)

        async def go():                       # aynı kopma akış okunurken
            async with Client(mode, None) as c:
                r = await c("GET", url, stream=True)
                with pytest.raises(fh.NetworkError) as ei:
                    r.read() if mode == "sync" else await r.aread()
                is_(ei.value, fh.NetworkError, ConnectionResetError)
        asyncio.run(go())


@both
@pytest.mark.parametrize("raw", [
    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
    b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab",
])
def test_bozuk_yanit(mode, raw):
    with ThreadedHTTPServer(lambda r: (raw,)) as srv:
        is_(fails(mode, f"http://localhost:{srv.port}/"), fh.ProtocolError, ConnectionError)


@both
def test_yonlendirme_siniri(mode):
    with AppServer(lambda r: (302, [("Location", "/")], b""), "plain") as srv:
        is_(fails(mode, srv.base, client={"max_redirects": 2}), fh.TooManyRedirects, ConnectionError)


@both
@pytest.mark.parametrize("url", ["/goreli", "http://", "http://a:99999/"])
def test_gecersiz_url(mode, url):
    is_(fails(mode, url), fh.InvalidURL, ValueError)


@both
def test_proxy_reddi(mode):
    e = fails(mode, "http://a.test/", proxy=f"http://127.0.0.1:{refused_port()}")
    is_(e, fh.ProxyError, ConnectionError)


@both
def test_acilamayan_govde(mode):
    import gzip
    import os
    bad = bytearray(gzip.compress(os.urandom(200_000)))
    bad[-6] ^= 1                                   # CRC tutmuyor
    with AppServer(lambda r: (200, [("Content-Encoding", "gzip")], bytes(bad)), "plain") as srv:
        is_(fails(mode, srv.base), fh.DecodeError, ValueError)


def test_durum_hatasi_ve_govde_hatasi_ayni_tabanda():
    with pytest.raises(fh.HTTPError) as ei:
        Response(500).raise_for_status()
    assert type(ei.value) is fh.HTTPStatusError and ei.value.response.status_code == 500
    assert not isinstance(ei.value, fh.RequestError)
    assert issubclass(fh.UnrewindableBodyError, (fh.RequestError, RuntimeError))


@both
def test_kullanici_transportunun_hatalari(mode):
    def boom(exc):
        def h(req):
            raise exc
        return {"transport": MockTransport(h)}
    is_(fails(mode, "http://a.test/", client=boom(ConnectionError("x"))), fh.NetworkError)
    is_(fails(mode, "http://a.test/", client=boom(TimeoutError("x"))), fh.ReadTimeout)
    e = KeyError("program hatasi")
    assert fails(mode, "http://a.test/", client=boom(e)) is e           # ağ hatası değil: aynen


def test_eklenti_yeni_sinifi_gorur():
    seen = []

    class P(fh.Plugin):
        def on_error(self, e):
            seen.append(type(e))
            return e
    with Session() as s, pytest.raises(fh.ConnectError):
        s.use(P())
        s.get(f"http://127.0.0.1:{refused_port()}/")
    assert seen == [fh.ConnectError]


@pytest.mark.parametrize("raw,connecting,cls", [
    (BrokenPipeError(32, "Broken pipe"), False, fh.NetworkError),
    (ConnectionRefusedError(111, "refused"), True, fh.ConnectError),
    (ssl.SSLError(1, "bad"), True, fh.TLSError),
    (TimeoutError(), False, fh.ReadTimeout),
    (asyncio.TimeoutError(), True, fh.ConnectTimeout),
])
def test_translate_yerlesik_sinifi_errno_ve_pickle(raw, connecting, cls):
    e = translate(raw, connecting)
    is_(e, cls, type(raw))
    assert getattr(e, "errno", None) == getattr(raw, "errno", None) and e.__cause__ is raw
    back = pickle.loads(pickle.dumps(e))
    assert type(back) is cls and back.args == e.args
    assert translate(e) is e
    assert type(translate(type(raw)(*raw.args), connecting)) is type(e)       # tür bir kez üretilir


def test_iptal_ve_kesme_cevrilmez():
    from fasthttpc.exceptions import raise_translated
    for e in (KeyboardInterrupt(), asyncio.CancelledError()):
        with pytest.raises(type(e)) as ei:
            raise_translated(e)
        assert ei.value is e


def test_rotasyon_hatasi_parolayi_yazmaz(capsys, caplog):
    with Session() as s:
        s.set_proxies([f"http://ali:gizli@127.0.0.1:{refused_port()}"])
        with caplog.at_level("DEBUG", "fasthttpc"), pytest.raises(fh.ProxyError):
            s.get("http://a.test/")
    out = capsys.readouterr()
    assert "proxy disabled" in caplog.text
    assert "gizli" not in caplog.text + out.out + out.err and not out.out


def test_her_sey_disari_acik():
    from fasthttpc import exceptions
    for n in exceptions.__all__:
        assert getattr(fh, n) is getattr(exceptions, n) and n in fh.__all__


def test_async_yavas_ama_ilerleyen_yukleme_write_suresine_takilmaz():
    """``Timeout.write`` gövdenin tamamını değil ilerlemesiz süreyi sınırlar (senkronla aynı)."""
    ls = socket.create_server(("127.0.0.1", 0))
    size = 40_000_000

    def serve():
        c, _ = ls.accept()
        with c:
            got, start = 0, None
            while start is None or got < start + size:
                d = c.recv(1_000_000)
                got += len(d)
                if start is None:
                    start = d.index(b"\r\n\r\n") + 4
                time.sleep(0.02)                # saniyede en çok 50 MB
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
    t = threading.Thread(target=serve, daemon=True)
    t.start()

    async def main():
        async with fh.AsyncSession(timeout=Timeout(20, write=0.4)) as s:
            return (await s.post(f"http://127.0.0.1:{ls.getsockname()[1]}/", data=b"x" * size)).text
    begin = time.perf_counter()
    assert asyncio.run(main()) == "ok"
    assert time.perf_counter() - begin > 0.6
    t.join(5)
    ls.close()
