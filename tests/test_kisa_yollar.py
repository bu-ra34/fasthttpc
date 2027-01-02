"""0.9.0 kısa yolları: ``fasthttpc.get()``, ``base_url=``, istek düzeyi ``proxy=``,
``r.cookies`` ve çerezleri dosyaya kaydetme."""
from __future__ import annotations

import asyncio
import os
import stat
import sys
import time

import pytest

import fasthttpc
from app_server import KINDS, AppServer, Client
from fasthttpc import CookieJar, Response, Session
from plain_servers import ForwardProxy

MODES = ("sync", "async")
both = pytest.mark.parametrize("mode", MODES)


def echo(req):
    return 200, [("X-Method", req.method)], req.path.encode()


# --- modül düzeyi ---------------------------------------------------------------

@pytest.mark.parametrize("kind", KINDS)
def test_modul_duzeyi_fiiller(kind):
    with AppServer(echo, kind) as srv:
        v = {"verify": srv.verify}
        r = fasthttpc.get(srv.base + "/a", params={"q": "1"}, **v)
        assert (r.status_code, r.text, r.headers["x-method"]) == (200, "/a?q=1", "GET")
        for name in ("post", "put", "patch"):
            r = getattr(fasthttpc, name)(srv.base, json={"a": 1}, **v)
            assert r.headers["x-method"] == name.upper() and srv.requests[-1].body == b'{"a": 1}'
        for name in ("delete", "head", "options"):
            assert getattr(fasthttpc, name)(srv.base, **v).headers["x-method"] == name.upper()
        assert fasthttpc.request("PROPFIND", srv.base, **v).headers["x-method"] == "PROPFIND"


@pytest.mark.parametrize("kind", KINDS)
def test_modul_duzeyi_akis_oturum_kapandiktan_sonra_okunur(kind):
    big = os.urandom(300_000)
    with AppServer(lambda r: (200, [], [big[i:i + 15_000] for i in range(0, len(big), 15_000)]),
                   kind) as srv:
        r = fasthttpc.get(srv.base, stream=True, verify=srv.verify)
        assert b"".join(r.iter_bytes()) == big
        with fasthttpc.stream("GET", srv.base, verify=srv.verify) as r:
            assert next(iter(r.iter_bytes(10))) == big[:10]


def test_modul_duzeyi_head_yonlendirmeyi_izlemez():
    with AppServer(lambda r: (302, [("Location", "/b")], b""), "plain") as srv:
        assert fasthttpc.head(srv.base + "/a").status_code == 302


# --- base_url ---------------------------------------------------------------------

@pytest.mark.parametrize("base,url,want", [
    ("https://a.test", "/x", "https://a.test/x"),
    ("https://a.test/", "x", "https://a.test/x"),
    ("https://a.test/api", "users", "https://a.test/api/users"),
    ("https://a.test/api/", "/users?x=1", "https://a.test/api/users?x=1"),
    ("https://a.test/api", "", "https://a.test/api"),
    ("https://a.test/api", "?q=1", "https://a.test/api?q=1"),
    ("https://a.test/api", "http://b.test/y", "http://b.test/y"),
    ("https://a.test/api", "wss://b.test/y", "wss://b.test/y"),
    ("https://a.test/api", "a:b/c", "https://a.test/api/a:b/c"),
])
def test_base_url_birlestirme(base, url, want):
    from fasthttpc import _api
    assert _api.join_base(_api.check_base_url(base), url) == want


@pytest.mark.parametrize("bad", ["a.test", "/api", "ftp://a.test", "https://a.test/?x=1"])
def test_gecersiz_base_url(bad):
    with pytest.raises(ValueError, match="base_url"):
        Session(base_url=bad)


def test_base_url_sema_goreli_reddedilir():
    """``//evil.test/x`` kullanıcı girdisinden gelirse başka siteye gitmemeli."""
    with Session(base_url="https://a.test") as s, pytest.raises(ValueError, match="Scheme-relative"):
        s.get("//evil.test/x")


@both
def test_base_url_istekte(mode):
    async def go():
        with AppServer(echo, "plain") as srv:
            async with Client(mode, None, base_url=srv.base + "/v1", params={"k": "1"}) as c:
                assert (await c("GET", "/users")).text == "/v1/users?k=1"
                assert (await c("GET", srv.base + "/dis")).text == "/dis?k=1"
                c.s.base_url = srv.base
                assert (await c("GET", "users")).text == "/users?k=1"
    asyncio.run(go())


def test_base_url_yoksa_goreli_url_hata():
    with Session() as s, pytest.raises(ValueError):
        s.get("/x")


# --- istek düzeyi proxy -----------------------------------------------------------

@both
def test_istek_duzeyi_proxy(mode):
    async def go():
        with AppServer(echo, "plain") as srv, ForwardProxy() as p1, ForwardProxy() as p2:
            u1, u2 = (f"http://localhost:{p.port}" for p in (p1, p2))
            async with Client(mode, srv, proxy=u1) as c:
                await c("GET", "/1")
                await c("GET", "/2", proxy=u2)
                await c("GET", "/3", proxy={"http": u2})
                await c("GET", "/4", proxy=None)               # doğrudan
                await c("GET", "/5")                           # yine oturumunki
                await c("GET", "/6", proxy={"https": u2})      # http için proxy yok: doğrudan
            paths = [[r.target.rsplit("/", 1)[1] for r in p.requests] for p in (p1, p2)]
            assert paths == [["1", "5"], ["2", "3"]]
            assert [r.path for r in srv.requests if r.path in ("/4", "/6")] == ["/4", "/6"]
    asyncio.run(go())


@both
def test_istek_duzeyi_proxy_rotasyonu_ve_ortami_ezer(mode, monkeypatch):
    async def go():
        with AppServer(echo, "plain") as srv, ForwardProxy() as p1:
            url = f"http://localhost:{p1.port}"
            monkeypatch.setenv("HTTP_PROXY", url)
            async with Client(mode, srv) as c:
                await c("GET", "/a", proxy=None)
                assert not p1.requests
                await c("GET", "/b")
                assert len(p1.requests) == 1
                c.s.set_proxies([url])
                await c("GET", "/c", proxy=None)
                assert len(p1.requests) == 1
                await c("GET", "/d")
                assert len(p1.requests) == 2
    asyncio.run(go())


@both
def test_gecersiz_istek_proxysi_sonraki_istege_sizmaz(mode):
    async def go():
        with AppServer(echo, "plain") as srv:
            async with Client(mode, srv) as c:
                for bad in ("ftp://x:1", {"https": "socks4://x:1"}):
                    with pytest.raises(ValueError):
                        await c("GET", "/a", proxy=bad)
                with pytest.raises(ConnectionError):
                    await c("GET", "/b", proxy="http://127.0.0.1:9")
                assert (await c("GET", "/c")).text == "/c"
                assert [r.path for r in srv.requests] == ["/c"]
    asyncio.run(go())


# --- r.cookies ----------------------------------------------------------------------

@both
def test_yanit_cerezleri(mode):
    past = "Thu, 01 Jan 1970 00:00:00 GMT"

    def h(req):
        if req.path == "/git":
            return 302, [("Location", "/son"), ("Set-Cookie", "ara=1; Path=/")], b""
        return 200, [("Set-Cookie", "a=1"), ("Set-Cookie", "b=x=y; Path=/; HttpOnly"),
                     ("Set-Cookie", f"sil=; Expires={past}"),
                     ("Set-Cookie", "yabanci=1; Domain=baska.test")], b""

    async def go():
        with AppServer(h, "plain") as srv:
            async with Client(mode, srv) as c:
                r = await c("GET", "/git")
                assert r.cookies == {"a": "1", "b": "x=y"}
                assert r.history[0].cookies == {"ara": "1"}
                assert c.s.cookies == {"ara": "1", "a": "1", "b": "x=y"}
    asyncio.run(go())
    assert Response(200).cookies == {}


# --- çerez dosyası ------------------------------------------------------------------

def _jar():
    jar = CookieJar()
    jar.update_from_headers([
        "oturum=abc; Path=/; Secure; HttpOnly",
        f"kalici=d\u00fcz; Domain=ornek.test; Path=/x; Max-Age=3600",
        "bos=; Path=/",
    ], "www.ornek.test", "/a/b")
    return jar


def test_cerez_kaydet_ve_yukle(tmp_path):
    p = tmp_path / "cookies.txt"
    jar = _jar()
    assert jar.save(p) == 3
    other = CookieJar()
    assert other.load(p) == 3
    for host, path, secure in (("www.ornek.test", "/x/y", True), ("www.ornek.test", "/", False),
                               ("alt.ornek.test", "/x", True), ("baska.test", "/", True)):
        assert other.header_for(host, path, secure) == jar.header_for(host, path, secure)
    a, b = ({k: (c.host_only, c.http_only, c.secure) for k, c in j._cookies.items()}
            for j in (jar, other))
    assert a == b
    assert jar.save(p, session_cookies=False) == 1
    if sys.platform != "win32":
        assert stat.S_IMODE(p.stat().st_mode) == 0o600
    assert os.listdir(tmp_path) == ["cookies.txt"]


def test_stdlib_ile_ayni_bicim(tmp_path):
    from http.cookiejar import MozillaCookieJar
    p = tmp_path / "c.txt"
    _jar().save(p)
    m = MozillaCookieJar(str(p))
    # Oturum çerezinin süresi curl'deki gibi 0 yazılır; eski http.cookiejar sürümleri
    # bunu "süresi geçmiş" sayar (yenileri saymaz), bu yüzden ignore_expires.
    m.load(ignore_discard=True, ignore_expires=True)
    assert {(c.name, c.domain, c.path, c.secure) for c in m} == {
        ("oturum", "www.ornek.test", "/", True), ("kalici", ".ornek.test", "/x", False),
        ("bos", "www.ornek.test", "/", False)}
    m.save(ignore_discard=True, ignore_expires=True)
    j = CookieJar()
    assert j.load(p) == 3


def test_yukleme_gecmisi_atlar_bozukta_hic_eklemez(tmp_path):
    p = tmp_path / "c.txt"
    p.write_text("# yorum\r\n\r\n.a.test\tTRUE\t/\tFALSE\t1\teski\tx\r\n"
                 f".a.test\tTRUE\t/\tFALSE\t{int(time.time()) + 99}\tyeni\ta\tb\r\n")
    j = CookieJar()
    assert j.load(p) == 1 and j.as_dict() == {"yeni": "a\tb"}
    p.write_text(".a.test\tTRUE\t/\tFALSE\t0\tiyi\tx\nbozuk satir\n")
    j = CookieJar()
    with pytest.raises(ValueError, match="line 2"):
        j.load(p)
    assert len(j) == 0


def test_kaydetme_basarisizsa_eski_dosya_durur(tmp_path, monkeypatch):
    p = tmp_path / "c.txt"
    p.write_text("eski")
    monkeypatch.setattr(os, "replace", lambda *a: (_ for _ in ()).throw(OSError("dolu")))
    with pytest.raises(OSError, match="dolu"):
        _jar().save(p)
    assert p.read_text() == "eski" and os.listdir(tmp_path) == ["c.txt"]


def test_oturumla_kaydet_yukle(tmp_path):
    p = tmp_path / "c.txt"
    with AppServer(lambda r: (200, [("Set-Cookie", "s=1; Path=/")], r.headers.get("cookie", "-").encode()),
                   "plain") as srv:
        with Session() as s:
            s.get(srv.base)
            s.cookie_jar.save(p)
        with Session() as s:
            s.cookie_jar.load(p)
            assert s.get(srv.base).text == "s=1"
