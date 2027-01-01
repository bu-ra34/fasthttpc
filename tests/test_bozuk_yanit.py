"""Bozuk veri testinin ortaya çıkardığı davranışlar: ara yanıtlar, durum satırı, yönlendirme
adresi, art arda gzip üyeleri, başlık kodlaması (ağ yalnız 127.0.0.1)."""
import asyncio
import gzip
import zlib

import pytest

from app_server import AppServer, Client
from fasthttpc import AsyncSession, Headers, InvalidURL, ProtocolError, Response, Session
from fasthttpc.models.urls import URL
from fasthttpc.protocol.http1_parser import HTTP1Parser, parse_head
from fasthttpc.session import _resolve_location
from fasthttpc.streaming import IncrementalDecoder, decode_body
from plain_servers import ThreadedHTTPServer

both = pytest.mark.parametrize("mode", ["sync", "async"])
OK = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"


def ask(mode, raw, method="GET", headers=None):
    """``raw`` yanıtını veren sunucuya tek istek; sunucunun gördüğü istekle birlikte döner."""
    async def go():
        with ThreadedHTTPServer(lambda req: (raw,)) as srv:
            s = (Session if mode == "sync" else AsyncSession)(trust_env=False, timeout=5)
            try:
                r = s.request(method, f"http://127.0.0.1:{srv.port}/", headers=headers)
                return (r if mode == "sync" else await r), srv
            finally:
                c = s.close()
                if c is not None:
                    await c
    return asyncio.run(go())


@both
def test_ara_yanitlar_atlanir(mode):
    hints = b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n"
    r, _ = ask(mode, b"HTTP/1.1 100 Continue\r\n\r\n" + hints * 3 + OK)
    assert (r.status_code, r.content) == (200, b"ok") and "link" not in r.headers


@both
def test_ara_yanit_sayisi_sinirli(mode):
    with pytest.raises(ProtocolError, match="interim"):
        ask(mode, b"HTTP/1.1 103 E\r\n\r\n" * 40 + OK)


@both
@pytest.mark.parametrize("line", [b"1 200 OK", b"HTTP/2 200", b"HTTP/1.1 20", b"HTTP/1.1 2000 OK", b"HTTP/1.1", b"ICY 200 OK"])
def test_durum_satiri_http1_degilse_hata(mode, line):
    with pytest.raises(ProtocolError, match="status line"):
        ask(mode, line + b"\r\nContent-Length: 0\r\n\r\n")


def test_baslik_blogu():
    status, http10, h = parse_head(b"HTTP/1.0 404\r\nX-Uzun: bir\r\n  iki\r\n\t uc\r\nbozuk\r\n: adsiz\r\nX-Uzun: dort")
    assert (status, http10, h.get_list("x-uzun")) == (404, True, ["bir iki uc", "dort"]) and len(h) == 1
    assert HTTP1Parser.parse(OK).content == b"ok"


@both
def test_aksanli_baslik_degeri_gider(mode):
    _, srv = ask(mode, OK, headers={"X-Ad": "çörek"})
    assert dict(srv.requests[0].headers)["X-Ad"] == "çörek"


def test_baslik_adi_ascii_disi():
    h = Headers()
    h.add("Êx", "1")
    assert list(h.items()) == [("Êx", "1")] and h["Êx"] == "1"


@pytest.mark.parametrize("location,target", [
    ("/b", "http://h:8/b"), ("c?x=1", "http://h:8/a/c?x=1"), ("?y=2", "http://h:8/a/b?y=2"), ("../c", "http://h:8/c"),
    ("//z/q", "http://z/q"), ("HTTPS://Z/q", "HTTPS://Z/q"), ("http://z", "http://z")])
def test_goreli_yonlendirme(location, target):
    assert _resolve_location(URL("http://h:8/a/b?x"), location) == target


def test_yonlendirme_ipv6_ve_baska_sema():
    assert _resolve_location(URL("http://[::1]:8/a"), "/b") == "http://[::1]:8/b"
    for bad in ("ftp://h/", "javascript:alert(1)", "http://[::1", "file:///etc/passwd"):
        with pytest.raises(InvalidURL):
            _resolve_location(URL("http://h/"), bad)


@both
@pytest.mark.parametrize("status", [301, 302, 303])
def test_head_yonlendirmede_head_kalir(mode, status):
    def h(req):
        return (status, [("Location", "/b")], b"") if req.path == "/a" else (200, [], b"govde")

    async def go():
        with AppServer(h, "plain") as srv:
            async with Client(mode, srv) as c:
                assert (await c("HEAD", "/a")).content == b""
                assert (await c("POST", "/a", data=b"x")).content == b"govde"
            return [q.method for q in srv.requests]
    assert asyncio.run(go()) == ["HEAD", "HEAD", "POST", "GET"]


def test_url_istek_satirina_sigar():
    assert URL("http://h/a b/ı?q=ş x&z=%20").raw_path == b"/a%20b/%C4%B1?q=%C5%9F%20x&z=%20"
    for bad in ("http://a b/", "http://a\x7f/", "http://a<b/", "http://h:x/", "http://[::1/"):
        with pytest.raises(InvalidURL):
            URL(bad)


def every_split(data, coding):
    out = set()
    for n in (1, 2, 3, 7, len(data)):
        d = IncrementalDecoder(coding)
        out.add(b"".join(d.decode(data[i:i + n]) for i in range(0, len(data), n)) + d.flush())
    assert len(out) == 1
    return out.pop()


def test_acma_sonucu_bolunuse_bagli_degil():
    raw = zlib.compressobj(9, zlib.DEFLATED, -15)
    body = raw.compress(b"merhaba " * 50) + raw.flush()
    assert every_split(body, "deflate") == b"merhaba " * 50              # zlib sarmalı olmayan deflate
    assert every_split(b"duz metin, sikistirilmamis", "gzip") == b"duz metin, sikistirilmamis"
    assert every_split(b"duz metin, sikistirilmamis", "deflate") == b"duz metin, sikistirilmamis"


def test_art_arda_gzip_uyeleri():
    two = gzip.compress(b"bir ") + gzip.compress(b"iki")
    assert every_split(two, "gzip") == decode_body(two + bytes(40), "gzip") == b"bir iki"


@pytest.mark.parametrize("charset", ["zlib", "idna", "punycode", "undefined", "unicode_escape", "yok", "a\0b", "base64"])
def test_metin_olmayan_charset_utf8_sayilir(charset):
    r = Response(200, Headers([("Content-Type", f"text/plain; charset={charset}")]), "\\x41 ş".encode())
    assert r.text == "\\x41 ş" and "".join(r.iter_text()) == "\\x41 ş"


def test_sunucu_cerezle_oturumu_bozamaz():
    from fasthttpc.cookies import parse_set_cookie
    for bad in ("a=b\x00c", "a=b\rc", "a\x1f=b", "a\tb=c", "a=b; Path=/\tx"):
        assert parse_set_cookie(bad, "h", "/") is None
    assert parse_set_cookie("a=b\tc; Max-Age=" + "9" * 400, "h", "/").value == "b\tc"
