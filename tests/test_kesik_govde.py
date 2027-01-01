"""Eksik gelen gövde sessizce verilmez: kesik Content-Encoding verisi ve HTTP/2'de content-length'e
uymayan gövde (RFC 9113 §8.1.1)."""
import asyncio
import gzip
import random
import socket
import threading
import zlib

import pytest

from fasthttpc import AsyncSession, DecodeError, ProtocolError, Session
from fasthttpc.protocol.http1_parser import HTTP1Parser
from fasthttpc.protocol.http2_parser import FrameType, Http2StreamError, h2_body_length
from fasthttpc.streaming import IncrementalDecoder, TruncatedBodyError, _ZstdFrames, decode_body

from async_fakes import start_h2
from tls13_fakeserver import PKI

DATA = b"".join(b"%d satir %d\n" % (i, i * i) for i in range(20000))


def _raw_deflate(d):
    c = zlib.compressobj(wbits=-15)
    return c.compress(d) + c.flush()


def _compress(enc, data=DATA):
    if enc == "gzip":
        return gzip.compress(data)
    if enc == "gzip-iki-uye":
        return gzip.compress(data[:1000]) + gzip.compress(data[1000:])
    if enc == "deflate":
        return zlib.compress(data)
    if enc == "deflate-ham":
        return _raw_deflate(data)
    if enc == "br":
        return pytest.importorskip("brotli").compress(data, quality=5)
    zstd = pytest.importorskip("zstandard")
    if enc == "zstd":
        return zstd.ZstdCompressor().compress(data)
    c = zstd.ZstdCompressor(write_checksum=True, write_content_size=False).compressobj()     # akış biçimi
    return c.compress(data[:50000]) + c.flush(zstd.COMPRESSOBJ_FLUSH_BLOCK) + c.compress(data[50000:]) + c.flush()


ALL = ["gzip", "gzip-iki-uye", "deflate", "deflate-ham", "br", "zstd", "zstd-akis"]


def _name(enc):
    return enc.split("-")[0]


@pytest.mark.parametrize("enc", ALL)
def test_kesik_veri_hata_verir_tam_veri_acilir(enc):
    z = _compress(enc)
    assert decode_body(z, _name(enc)) == DATA
    for cut in (len(z) // 2, len(z) - 1, len(z) - 5, 40):
        with pytest.raises(TruncatedBodyError, match="truncated"):
            decode_body(z[:cut], _name(enc))
        assert isinstance(decode_body(z[:cut], _name(enc), partial=True), bytes)       # 206


@pytest.mark.parametrize("enc", ALL)
def test_parcalar_nasil_bolunurse_bolunsun_ayni(enc):
    rnd = random.Random(3)
    z = _compress(enc, DATA[:30000])
    for whole in (True, False) * 6:
        body = z if whole else z[:rnd.randrange(30, len(z))]
        d, out, pos = IncrementalDecoder(_name(enc)), b"", 0
        while pos < len(body):
            n = rnd.choice([1, 2, 3, 7, 300, 5000])
            out += b"".join(d.decode_iter(body[pos:pos + n]))
            pos += n
        if whole:
            assert out + d.flush() == DATA[:30000]
        else:
            assert DATA.startswith(out)                     # gelen kısım doğru, sonu hata
            with pytest.raises(TruncatedBodyError):
                d.flush()


@pytest.mark.parametrize("enc", ["gzip", "deflate", "br", "zstd"])
def test_govdesiz_yanit_kesik_sayilmaz(enc):
    d = IncrementalDecoder(enc)
    assert d.decode(b"") + d.flush() == b"" and decode_body(b"", enc) == b""


def test_cikti_tam_parca_katiyken_kesik_sayilmaz():
    """Açılmış boyut 64 KiB'ın katıysa son üye bitince yeni üye beklenmez."""
    for n in (65536, 1 << 20):
        assert decode_body(gzip.compress(bytes(n)), "gzip") == bytes(n)
    assert decode_body(gzip.compress(DATA) + b"\x00" * 50, "gzip") == DATA     # dolgu yok sayılır


def test_bastan_bozuk_veri_ham_kalir():
    assert decode_body(b"<html>sikistirilmamis</html>", "gzip") == b"<html>sikistirilmamis</html>"


def test_zincirde_ic_katman_kesikse_hata():
    z = gzip.compress(zlib.compress(DATA)[:-20])
    with pytest.raises(TruncatedBodyError, match="deflate"):
        decode_body(z, "deflate, gzip")


def test_http1parser_kesik_govdeyi_ham_vermez():
    z = gzip.compress(DATA)[:-30]
    raw = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n" % len(z) + z
    with pytest.raises(DecodeError, match="truncated"):
        HTTP1Parser.parse(raw)


def test_zstd_cerceve_siniri():
    zstd = pytest.importorskip("zstandard")
    rnd = random.Random(9)
    for _ in range(150):
        body = b""
        for _ in range(rnd.randrange(1, 4)):
            if rnd.random() < 0.3:
                skip = rnd.randbytes(rnd.randrange(50))
                body += bytes([0x50 + rnd.randrange(16)]) + b"\x2a\x4d\x18" + len(skip).to_bytes(4, "little") + skip
                continue
            raw = rnd.choice([b"", b"a" * rnd.randrange(300000), rnd.randbytes(rnd.randrange(5000)), DATA[:70000]])
            body += zstd.ZstdCompressor(level=rnd.choice([1, 3, 9]), write_checksum=rnd.random() < .5,
                                        write_content_size=rnd.random() < .5).compress(raw)
        f, pos, ends = _ZstdFrames(), 0, []
        while pos < len(body):
            n = rnd.choice([1, 3, 255, 4096])
            f.feed(body[pos:pos + n])
            pos += n
            ends.append(f.complete)
        assert f.complete
        cut = _ZstdFrames()
        cut.feed(body[:-1])
        assert not cut.complete


# ------------------------------------------------------------------ uçtan uca, HTTP/1.1
@pytest.fixture
def h1():
    """Yola göre yanıt veren düz HTTP sunucusu: /kesik/<enc>, /tam/<enc>, /206/<enc>, /bos/<enc>."""
    srv = socket.create_server(("127.0.0.1", 0))

    def serve(c):
        with c:
            f = c.makefile("rb")
            while True:
                line = f.readline()
                if not line:
                    return
                while f.readline() not in (b"\r\n", b""):
                    pass
                method, path, _v = line.decode().split()
                _e, kind, enc = path.split("/")
                z = _compress(enc)
                body = {"kesik": z[:len(z) // 2], "206": z[:len(z) // 2], "tam": z, "bos": b""}[kind]
                status = {"206": "206 Partial Content", "bos": "204 No Content"}.get(kind, "200 OK")
                head = f"HTTP/1.1 {status}\r\nContent-Encoding: {_name(enc)}\r\n"
                head += "" if kind == "bos" else f"Content-Length: {len(body)}\r\n"
                c.sendall(head.encode() + b"\r\n" + (b"" if method == "HEAD" else body))

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=serve, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    yield f"http://127.0.0.1:{srv.getsockname()[1]}"
    srv.close()


@pytest.mark.parametrize("enc", ["gzip", "deflate", "br", "zstd"])
def test_h1_kesik_govde_senkron_ve_async(h1, enc):
    _compress(enc)
    with Session(trust_env=False, timeout=5) as s:
        with pytest.raises(DecodeError):
            s.get(f"{h1}/kesik/{enc}")
        with s.get(f"{h1}/kesik/{enc}", stream=True) as r:
            got = b""
            with pytest.raises(DecodeError):
                for c in r.iter_bytes():
                    got += c
            assert DATA.startswith(got)
        assert s.get(f"{h1}/tam/{enc}").content == DATA
        assert DATA.startswith(s.get(f"{h1}/206/{enc}").content)
        assert s.get(f"{h1}/bos/{enc}").content == b"" and s.head(f"{h1}/kesik/{enc}").content == b""

    async def main():
        async with AsyncSession(trust_env=False, timeout=5) as a:
            with pytest.raises(DecodeError):
                await a.get(f"{h1}/kesik/{enc}")
            r = await a.get(f"{h1}/kesik/{enc}", stream=True)
            with pytest.raises(DecodeError):
                async for _c in r.aiter_bytes():
                    pass
            await r.aclose()
            assert (await a.get(f"{h1}/tam/{enc}")).content == DATA
            assert DATA.startswith((await a.get(f"{h1}/206/{enc}")).content)
            assert (await a.get(f"{h1}/bos/{enc}")).content == b""
    asyncio.run(main())


# ------------------------------------------------------------------ HTTP/2 content-length
@pytest.fixture(scope="module")
def pki():
    return PKI("localhost")


@pytest.fixture
def ca(pki, tmp_path):
    p = tmp_path / "ca.pem"
    p.write_bytes(pki.ca_pem())
    return str(p)


@pytest.mark.parametrize("method,status,headers,want", [
    ("GET", 200, [("content-length", "5")], 5),
    ("GET", 200, [], None),
    ("HEAD", 200, [("content-length", "5")], None),
    ("GET", 204, [("content-length", "5")], None),
    ("GET", 304, [("content-length", "5")], None),
    ("GET", 200, [("content-length", "5"), ("content-length", "5")], 5),
    ("GET", 200, [("content-length", "5, 5")], 5),
])
def test_h2_body_length(method, status, headers, want):
    assert h2_body_length(method, status, headers) == want


@pytest.mark.parametrize("value", ["", "-1", "+5", "5 6", "0x5", "٥", "5, 6", "9" * 30])
def test_h2_gecersiz_content_length(value):
    with pytest.raises(Http2StreamError):
        h2_body_length("GET", 200, [("content-length", value)])


#: yol -> (durum, content-length, DATA parçaları, sonda trailer var mı)
CASES = {
    "/kisa": (200, "100", [b"12345"], False), "/uzun": (200, "3", [b"12345"], False),
    "/uzun-parcali": (200, "3", [b"12", b"345", b"67"], False), "/bos-kisa": (200, "7", [], False),
    "/trailer-kisa": (200, "9", [b"12345"], True), "/gecersiz": (200, "bes", [b"12345"], False),
    "/tam": (200, "5", [b"12", b"345"], False), "/trailer-tam": (200, "5", [b"12345"], True),
    "/yok": (200, None, [b"12345"], False), "/304": (304, "5", [], False), "/204": (204, "5", [], False),
    "/sifir": (200, "0", [], False),
}
BAD = ["/kisa", "/uzun", "/uzun-parcali", "/bos-kisa", "/trailer-kisa", "/gecersiz"]


async def _script(c):
    await c.handshake()
    while True:
        f = await c.next_frame(FrameType.HEADERS)
        if f is None:
            return
        req = dict(c.requests[f.stream_id]["headers"])
        status, length, parts, trailer = CASES[req[":path"]]
        parts = [] if req[":method"] == "HEAD" else parts
        hs = [] if length is None else [("content-length", length)]
        c.send(c.response_headers(f.stream_id, status, hs, end=not parts and not trailer))
        for i, p in enumerate(parts):
            c.send(c.data(f.stream_id, p, end=i == len(parts) - 1 and not trailer))
        if trailer:
            c.send(c.trailers(f.stream_id, [("x-son", "1")]))
        await c.flush()


def _with_server(pki, client):
    async def main():
        srv, port, conns = await start_h2(pki, _script)
        async with srv:
            await client(f"https://localhost:{port}")
        return conns
    return asyncio.run(main())


@pytest.mark.parametrize("stream", [False, True])
def test_h2_content_length_senkron(pki, ca, stream):
    def work(base):
        with Session(impersonate="chrome_158", verify=ca, timeout=5) as s:
            def get(path, method="GET"):
                r = s.request(method, base + path, stream=stream)
                return r.status_code, r.content
            for path in BAD:
                with pytest.raises(ProtocolError, match="content-length"):
                    get(path)
                assert get("/tam") == (200, b"12345")       # bağlantı ve öbür istekler sağlam
            assert get("/trailer-tam") == get("/yok") == (200, b"12345")
            assert get("/304") == (304, b"") and get("/204") == (204, b"") and get("/sifir") == (200, b"")
            assert get("/kisa", "HEAD") == (200, b"")
    conns = _with_server(pki, lambda base: asyncio.to_thread(work, base))
    assert len(conns) == 1


@pytest.mark.parametrize("stream", [False, True])
def test_h2_content_length_async(pki, ca, stream):
    async def work(base):
        async with AsyncSession(impersonate="chrome_158", verify=ca, timeout=5) as s:
            async def get(path, method="GET"):
                r = await s.request(method, base + path, stream=stream)
                return r.status_code, await r.aread() if stream else r.content
            for path in BAD:
                with pytest.raises(ProtocolError, match="content-length"):
                    await get(path)
                assert await get("/tam") == (200, b"12345")
            assert await get("/trailer-tam") == await get("/yok") == (200, b"12345")
            assert await get("/304") == (304, b"") and await get("/204") == (204, b"")
            assert await get("/sifir") == (200, b"") and await get("/kisa", "HEAD") == (200, b"")
    assert len(_with_server(pki, work)) == 1
