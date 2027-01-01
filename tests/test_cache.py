"""Yanıt önbelleği: gerçek (yerel) sunucuda, üç taşıma ve iki oturum türünde.

0.8.0'da ``Session(cache=True)`` hiçbir şey saklamıyordu (boş önbellek ``__len__``
yüzünden yanlış sayılıyordu). Buradaki testlerin ağırlığı bu yüzden BAYAT YANIT'ta:
önbellek ilk kez gerçekten çalışıyor."""
from __future__ import annotations

import asyncio
import time
from email.utils import formatdate

import pytest

import fasthttpc.cache as cache_mod
from app_server import KINDS, AppServer, Client
from fasthttpc import Headers, Response, ResponseCache, Session

MODES = ("sync", "async")
every = pytest.mark.parametrize("kind", KINDS)
both = pytest.mark.parametrize("mode", MODES)


class Clock:
    """cache modülünün saati (monotonic + duvar) ileri sarılabilir."""

    def __init__(self, monkeypatch):
        self.skew = 0.0
        real_m, real_t = time.monotonic, time.time

        class T:
            monotonic = staticmethod(lambda: real_m() + self.skew)
            time = staticmethod(lambda: real_t() + self.skew)
        monkeypatch.setattr(cache_mod, "time", T)

    def advance(self, s: float) -> None:
        self.skew += s


@pytest.fixture
def clock(monkeypatch):
    return Clock(monkeypatch)


def run(kind, mode, handler, steps, **kw):
    """``steps(c, srv)`` coroutine'ini koşturur."""
    kw.setdefault("cache", True)

    async def go():
        with AppServer(handler, kind) as srv:
            async with Client(mode, srv, **kw) as c:
                await steps(c, srv)
            assert srv.errors == []
    asyncio.run(go())


def versioned(*headers, status=200):
    """Her 200'de artan sürüm; ETag eşleşirse 304."""
    state = {"v": 1}

    def h(req):
        etag = f'"v{state["v"]}"'
        if req.method == "GET" and req.headers.get("if-none-match") == etag:
            return 304, [("ETag", etag), *headers], b""
        if req.method == "GET":
            return status, [("ETag", etag), *headers], b"v%d" % state["v"]
        return 200, [], b"yazildi"
    h.state = state
    return h


@every
@both
def test_taze_yanit_aga_cikmaz_suresi_dolunca_sorulur(kind, mode, clock):
    h = versioned(("Cache-Control", "max-age=60"))

    async def steps(c, srv):
        a = await c("GET", "/x")
        b = await c("GET", "/x")
        assert (a.content, b.content) == (b"v1", b"v1")
        assert (a.from_cache, b.from_cache) == (False, True)
        assert len(srv.requests) == 1
        assert b.url.endswith("/x") and b.status_code == 200 and b.metrics is not None
        clock.advance(61)
        d = await c("GET", "/x")                       # 304: gövde önbellekten
        assert d.content == b"v1" and d.from_cache and d.status_code == 200
        assert srv.requests[1].headers["if-none-match"] == '"v1"'
        e = await c("GET", "/x")                       # 304 süreyi yeniledi
        assert e.from_cache and len(srv.requests) == 2
        h.state["v"] = 2
        clock.advance(61)
        f = await c("GET", "/x")                       # içerik değişti: BAYAT DÖNMEZ
        assert f.content == b"v2" and not f.from_cache
        assert (await c("GET", "/x")).content == b"v2"
        assert len(srv.requests) == 3
    run(kind, mode, h, steps)


@every
@both
def test_sure_bildirmeyen_yanit_her_seferinde_sorulur(kind, mode):
    h = versioned()

    async def steps(c, srv):
        assert (await c("GET", "/x")).content == b"v1"
        assert (await c("GET", "/x")).content == b"v1"
        h.state["v"] = 2
        assert (await c("GET", "/x")).content == b"v2"     # cache=True tek başına bayat vermez
        assert len(srv.requests) == 3
    run(kind, mode, h, steps)


@both
def test_dogrulayicisiz_ve_suresiz_yanit_saklanmaz(mode):
    n = {"i": 0}

    def h(req):
        n["i"] += 1
        return 200, [], b"%d" % n["i"]

    async def steps(c, srv):
        assert [(await c("GET", "/")).content for _ in range(3)] == [b"1", b"2", b"3"]
        assert len(c.s._cache) == 0
    run("plain", mode, h, steps)


@both
def test_cache_ttl_bilincli_secim(mode, clock):
    n = {"i": 0}

    def h(req):
        n["i"] += 1
        return 200, [], b"%d" % n["i"]

    async def steps(c, srv):
        assert [(await c("GET", "/")).content for _ in range(3)] == [b"1"] * 3
        clock.advance(31)
        assert (await c("GET", "/")).content == b"2"
    run("plain", mode, h, steps, cache_ttl=30)


@both
@pytest.mark.parametrize("cc", ["no-store", "max-age=60, no-store", "No-Store, private",
                                'private="x, max-age=5", no-store'])
def test_no_store_asla_saklanmaz(mode, cc):
    h = versioned(("Cache-Control", cc))

    async def steps(c, srv):
        await c("GET", "/x")
        await c("GET", "/x")
        assert len(srv.requests) == 2 and len(c.s._cache) == 0
        assert "if-none-match" not in srv.requests[1].headers
    run("plain", mode, h, steps)


@both
@pytest.mark.parametrize("hdrs", [
    [("Cache-Control", "no-cache")],
    [("Cache-Control", "no-cache, max-age=600")],
    [("Cache-Control", "max-age=0")],
    [("Cache-Control", "max-age=abc")],
    [("Expires", "0")],
    [("Expires", formatdate(time.time() - 100, usegmt=True))],
    [("Cache-Control", "max-age=60"), ("Age", "60")],
    [("Cache-Control", "max-age=60"), ("Date", formatdate(time.time() - 3600, usegmt=True))],
])
def test_bayat_sayilan_yanitlar_her_seferinde_dogrulanir(mode, hdrs):
    h = versioned(*hdrs)

    async def steps(c, srv):
        await c("GET", "/x")
        h.state["v"] = 2
        assert (await c("GET", "/x")).content == b"v2"
        assert len(srv.requests) == 2
    run("plain", mode, h, steps)


@both
def test_expires_ve_age_hesabi(mode, clock):
    now = time.time()
    h = versioned(("Expires", formatdate(now + 100, usegmt=True)),
                  ("Date", formatdate(now, usegmt=True)), ("Age", "40"))

    async def steps(c, srv):
        await c("GET", "/x")
        clock.advance(55)
        r = await c("GET", "/x")
        assert r.from_cache and 94 <= int(r.headers["age"]) <= 97
        clock.advance(10)                              # 40 + 65 > 100
        await c("GET", "/x")
        assert len(srv.requests) == 2
    run("plain", mode, h, steps)


@both
def test_vary_dil_basina_ayri_kayit(mode):
    def h(req):
        lang = req.headers.get("accept-language", "-")
        return 200, [("Cache-Control", "max-age=60"), ("Vary", "Accept-Language")], lang.encode()

    async def steps(c, srv):
        for lang in ("tr", "en", "tr", "en"):
            r = await c("GET", "/", headers={"Accept-Language": lang})
            assert r.content == lang.encode()
        assert len(srv.requests) == 2 and len(c.s._cache) == 2
    run("plain", mode, h, steps)


@both
def test_vary_yildiz_saklanmaz(mode):
    h = versioned(("Cache-Control", "max-age=60"), ("Vary", "*"))

    async def steps(c, srv):
        await c("GET", "/")
        await c("GET", "/")
        assert len(srv.requests) == 2 and len(c.s._cache) == 0
    run("plain", mode, h, steps)


@both
def test_baska_kimlige_yanit_verilmez(mode):
    """Sunucu Vary yazmayı unutsa da bir kullanıcının yanıtı ötekine gitmez."""
    def h(req):
        return 200, [("Cache-Control", "max-age=60")], req.headers.get("authorization", "-").encode()

    async def steps(c, srv):
        for tok in ("Bearer a", "Bearer b", None):
            kw = {"headers": {"Authorization": tok}} if tok else {}
            assert (await c("GET", "/ben", **kw)).content == (tok or "-").encode()
        assert len(srv.requests) == 3
        assert (await c("GET", "/ben", headers={"Authorization": "Bearer a"})).from_cache
    run("plain", mode, h, steps)


@both
def test_private_yanit_cerez_degisince_verilmez(mode):
    def h(req):
        return 200, [("Cache-Control", "private, max-age=60")], req.headers.get("cookie", "-").encode()

    async def steps(c, srv):
        for who in ("a", "b"):
            r = await c("GET", "/ben", cookies={"oturum": who})
            assert r.content == f"oturum={who}".encode()
        assert len(srv.requests) == 2
    run("plain", mode, h, steps)


@every
@both
@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
def test_yazma_istegi_kaydi_siler(kind, mode, method):
    h = versioned(("Cache-Control", "max-age=600"))

    async def steps(c, srv):
        await c("GET", "/kayit/1")
        h.state["v"] = 2
        await c(method, "/kayit/1")
        assert (await c("GET", "/kayit/1")).content == b"v2"
    run(kind, mode, h, steps)


@both
def test_basarisiz_yazma_kaydi_silmez(mode):
    def h(req):
        if req.method == "POST":
            return 500, [], b""
        return 200, [("Cache-Control", "max-age=600")], b"x"

    async def steps(c, srv):
        await c("GET", "/a")
        await c("POST", "/a")
        assert (await c("GET", "/a")).from_cache
    run("plain", mode, h, steps)


@both
def test_istek_cache_control(mode):
    h = versioned(("Cache-Control", "max-age=600"))

    async def steps(c, srv):
        await c("GET", "/x")
        h.state["v"] = 2
        for n, cc in enumerate(({"Cache-Control": "no-cache"}, {"Cache-Control": "max-age=0"},
                                {"Pragma": "no-cache"}), 2):
            assert (await c("GET", "/x", headers=cc)).content == b"v2"
            assert len(srv.requests) == n
        h.state["v"] = 3
        r = await c("GET", "/x", headers={"Cache-Control": "no-store"})
        assert r.content == b"v3" and "if-none-match" not in srv.requests[-1].headers
    run("plain", mode, h, steps)


@every
@both
def test_kullanicinin_kosullu_istegi_ona_aittir(kind, mode):
    h = versioned(("Cache-Control", "max-age=600"))

    async def steps(c, srv):
        await c("GET", "/x")
        r = await c("GET", "/x", headers={"If-None-Match": '"v1"'})
        assert r.status_code == 304 and not r.from_cache and r.content == b""
    run(kind, mode, h, steps)


@both
def test_range_istegi_onbellege_karismaz(mode):
    def h(req):
        if "range" in req.headers:
            return 206, [("Content-Range", "bytes 0-1/6"), ("Cache-Control", "max-age=60")], b"01"
        return 200, [("Cache-Control", "max-age=60")], b"012345"

    async def steps(c, srv):
        assert (await c("GET", "/f", headers={"Range": "bytes=0-1"})).content == b"01"
        assert (await c("GET", "/f")).content == b"012345"
        assert (await c("GET", "/f", headers={"Range": "bytes=0-1"})).status_code == 206
    run("plain", mode, h, steps)


@every
@both
def test_stream_onbellege_girmez(kind, mode):
    h = versioned(("Cache-Control", "max-age=600"))

    async def steps(c, srv):
        for _ in range(2):
            r = await c("GET", "/x", stream=True)
            assert (r.read() if mode == "sync" else await r.aread()) == b"v1"
        assert len(srv.requests) == 2 and len(c.s._cache) == 0
    run(kind, mode, h, steps)


@both
def test_304_basliklari_gunceller_govde_basliklarini_korur(mode, clock):
    def h(req):
        if "if-none-match" in req.headers:
            return 304, [("ETag", '"1"'), ("Cache-Control", "max-age=5"), ("X-Yeni", "2"),
                         ("Content-Type", "text/yanlis")], b""
        return 200, [("ETag", '"1"'), ("Cache-Control", "max-age=5"), ("X-Yeni", "1"),
                     ("Content-Type", "text/plain")], b"govde"

    async def steps(c, srv):
        await c("GET", "/")
        clock.advance(6)
        for _ in range(2):
            r = await c("GET", "/")
            assert (r.headers["x-yeni"], r.headers["content-type"], r.content) == (
                "2", "text/plain", b"govde")
        assert len(srv.requests) == 2
    run("plain", mode, h, steps)


@both
def test_baglanti_kapanisli_304_sonrasi_oturum_calisir(mode, clock):
    def h(req):
        if "if-none-match" in req.headers:
            return 304, [("ETag", '"1"'), ("Connection", "close")], b""
        return 200, [("ETag", '"1"')], b"g"

    async def steps(c, srv):
        for _ in range(5):
            assert (await c("GET", "/")).content == b"g"
        assert srv.accepted >= 4                        # her 304'ten sonra yeni bağlantı
    run("h1", mode, h, steps, max_connections=1)


@both
def test_kullanicinin_degistirdigi_yanit_onbellegi_bozmaz(mode):
    h = versioned(("Cache-Control", "max-age=60"))

    async def steps(c, srv):
        a = await c("GET", "/x")
        a.headers["X-Kirli"] = "1"
        a._body = b"kirli"
        b = await c("GET", "/x")
        assert b.content == b"v1" and "x-kirli" not in b.headers and b is not a
    run("plain", mode, h, steps)


@both
def test_404_yalniz_sure_verilirse_saklanir(mode):
    def h(req):
        return 404, [("ETag", '"1"')] + (
            [("Cache-Control", "max-age=60")] if req.path == "/b" else []), b"yok"

    async def steps(c, srv):
        for p in ("/a", "/a", "/b", "/b"):
            await c("GET", p)
        assert [r.path for r in srv.requests] == ["/a", "/a", "/b"]
    run("plain", mode, h, steps)


@both
def test_yonlendirme_sonrasi_kayit_dogru_urlde(mode):
    def h(req):
        if req.path == "/eski":
            return 301, [("Location", "/yeni"), ("Cache-Control", "max-age=60")], b""
        return 200, [("Cache-Control", "max-age=60")], b"yeni"

    async def steps(c, srv):
        for _ in range(3):
            r = await c("GET", "/eski")
            assert r.content == b"yeni" and r.url.endswith("/yeni") and len(r.history) == 1
        assert len(srv.requests) == 2
    run("plain", mode, h, steps)


def test_eklenti_ve_kanca_onbellekten_gelende_de_calisir():
    seen = []
    with AppServer(versioned(("Cache-Control", "max-age=60")), "plain") as srv:
        with Session(cache=True, hooks={"response": lambda r, **k: seen.append(r.from_cache)}) as s:
            s.get(srv.base)
            s.get(srv.base)
    assert seen == [False, True]


def test_iki_oturum_ayni_onbellegi_paylasir():
    c = ResponseCache()
    with AppServer(versioned(("Cache-Control", "max-age=60")), "plain") as srv:
        for want in (False, True):
            with Session(cache=c) as s:
                assert s.get(srv.base).from_cache is want


# --- birim --------------------------------------------------------------------

def _r(body=b"x", **h):
    return Response(200, headers={k.replace("_", "-"): v for k, v in h.items()}, body=body)


def test_bos_onbellek_dogru_sayilir():
    c = ResponseCache()
    assert len(c) == 0 and bool(c)
    with Session(cache=c) as s:
        assert s._cache is c


def test_kayit_ve_bayt_siniri_en_eskiyi_atar():
    c = ResponseCache(max_size=2)
    for i in "abc":
        assert c.store(f"http://t/{i}", "GET", _r(cache_control="max-age=9"))
        c.get("http://t/a")                       # a sürekli kullanılıyor: kalır
    assert len(c) == 2
    assert c.get("http://t/a") and c.get("http://t/c") and not c.get("http://t/b")
    c = ResponseCache(max_bytes=1000)
    for i in range(10):
        c.store(f"http://t/{i}", "GET", _r(b"x" * 300, cache_control="max-age=9"))
    assert 1 <= len(c) <= 3 and c._bytes <= 1000
    assert not c.store("http://t/dev", "GET", _r(b"x" * 2000, cache_control="max-age=9"))
    c.clear()
    assert (len(c), c._bytes) == (0, 0)


def test_cok_cesit_sinirli():
    c = ResponseCache()
    for i in range(50):
        c.store("http://t/", "GET", _r(vary="x-a", cache_control="max-age=9"),
                Headers({"X-A": str(i)}))
    assert len(c) == cache_mod._MAX_VARIANTS
    assert c.get("http://t/", headers={"X-A": "49"}) and not c.get("http://t/", headers={"X-A": "1"})


def test_parca_kisaltmasi_ayni_kayittir():
    c = ResponseCache()
    c.store("http://t/a#x", "GET", _r(cache_control="max-age=9"))
    assert c.get("http://t/a#y") and not c.get("http://t/a", "POST")
    c.invalidate("http://t/a")
    assert len(c) == 0


def test_cok_is_parcacigi_sayac_tutarli():
    from concurrent.futures import ThreadPoolExecutor
    c = ResponseCache(max_size=20, max_bytes=5000)

    def work(n):
        for i in range(400):
            u = f"http://t/{(n * 7 + i) % 40}"
            c.store(u, "GET", _r(b"x" * (i % 90), cache_control="max-age=9"))
            c.get(u)
            if i % 11 == 0:
                c.invalidate(u)
    with ThreadPoolExecutor(8) as ex:
        list(ex.map(work, range(8)))
    flat = [e for v in c._store.values() for e in v]
    assert len(c) == len(flat) <= 20 and c._bytes == sum(e.size for e in flat) <= 5000
