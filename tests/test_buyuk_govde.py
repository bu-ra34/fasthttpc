"""Büyük gövdenin kopyasız yolu (kayıtlar doğrudan hedef belleğe çözülür): kayıt ve TCP sınırları nasıl
düşerse düşsün sonuç olağan yolla aynı; araya giren kayıtlar, hatalar ve süreler kaybolmaz."""
import asyncio
import random
import threading
import time
from io import BytesIO

import pytest

from fasthttpc import AsyncSession, NetworkError, Session, TLSError, TotalTimeout, crypto_math
from fasthttpc.protocol.http2_parser import FrameType
from fasthttpc.tls13.async_stream import _PAUSE, _Inbox

from async_fakes import RawH2Conn
from tls13_fakeserver import PKI, FakeTLS13Server, hs

BODY = random.Random(1).randbytes(700_000)
PKI_ = PKI("localhost")


@pytest.fixture(scope="module")
def ca(tmp_path_factory):
    p = tmp_path_factory.mktemp("ca") / "ca.pem"
    p.write_bytes(PKI_.ca_pem())
    return str(p)


@pytest.fixture(params=["decrypt_into", "eski cryptography"])
def aead(request, monkeypatch):
    """cryptography < 47'de ``decrypt_into`` yok: kayıtlar tek tek çözülür, sonuç aynıdır."""
    if request.param != "decrypt_into":
        monkeypatch.setattr(crypto_math, "_open_into", lambda aead: None)
    return request.param


class Server:
    """Ayrı iş parçacığında asyncio sunucusu. ``script(srv, n)`` n. isteğin telden gidecek parçaları:
    bayt (yazılır), sayı (o kadar sn beklenir) ya da ``None`` (bağlantı kapatılır)."""

    def __init__(self, script, **kw):
        self.script, self.kw, self.conns = script, kw, []
        self.ready = threading.Event()

    def __enter__(self):
        self.t = threading.Thread(target=lambda: asyncio.run(self._main()), daemon=True)
        self.t.start()
        assert self.ready.wait(5)
        return f"https://localhost:{self.port}/"

    def __exit__(self, *exc):
        self.loop.call_soon_threadsafe(self.stop.set)
        self.t.join(5)

    async def _main(self):
        self.loop, self.stop = asyncio.get_running_loop(), asyncio.Event()
        server = await asyncio.start_server(self._conn, "localhost", 0)
        self.port = server.sockets[0].getsockname()[1]
        if len(server.sockets) > 1:             # ::1 ve 127.0.0.1 ayrı kapı almasın
            server.close()
            server = await asyncio.start_server(self._conn, "127.0.0.1", self.port)
        self.ready.set()
        await self.stop.wait()
        server.close()

    async def _conn(self, r, w):
        srv, n = FakeTLS13Server(PKI_, **self.kw), 0
        self.conns.append(srv)
        try:
            while data := await r.read(65536):
                if out := srv.receive(data):
                    w.write(out)
                if b"\r\n\r\n" not in b"".join(srv.app_in):
                    continue
                srv.app_in.clear()
                n += 1
                for piece in self.script(srv, n):
                    if piece is None:
                        return
                    if isinstance(piece, (int, float)):
                        await asyncio.sleep(piece)
                        continue
                    w.write(piece)
                    await w.drain()
        except OSError:
            pass
        finally:
            w.close()


def _head(n, extra=b""):
    return b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n%s\r\n" % (n, extra)


def _get(kind, url, ca, **kw):
    kw.setdefault("timeout", 10)
    if kind == "sync":
        with Session(verify=ca, impersonate="chrome", **kw) as s:
            return [s.get(url).content for _ in range(2)]

    async def main():
        async with AsyncSession(verify=ca, impersonate="chrome", **kw) as s:
            return [(await s.get(url)).content for _ in range(2)]
    return asyncio.run(main())


KINDS = pytest.mark.parametrize("kind", ["sync", "async"])


def _ticket():
    return hs(4, b"\0\0\x0e\x10" + b"\0" * 4 + b"\x01\x01" + b"\0\x10" + b"t" * 16 + b"\0\0")


def _messy(seed):
    """Rastgele boylu, kimi dolgulu kayıtlar; arada bilet, KeyUpdate ve boş kayıt; rastgele TCP parçaları."""
    def script(srv, n):
        rnd = random.Random(seed * 10 + n)
        wire, pos, data = bytearray(), 0, _head(len(BODY)) + BODY
        while pos < len(data):
            x = rnd.random()
            if x < 0.03:
                wire += srv.write.seal(_ticket(), 22)
            elif x < 0.06:
                wire += srv.send_key_update(rnd.random() < 0.5)
            elif x < 0.08:
                wire += srv.write.seal(b"", 23)
            size = rnd.choice([1, 200, 5000, 16383, 16384, 16384, 16384])
            pad = min(rnd.choice([0, 0, 0, 0, 1, 50]), 16384 - size)      # RFC 8446 §5.4: toplam en çok 2^14+1
            wire += srv.write.seal(data[pos:pos + size], 23, pad=pad)
            pos += size
        out, pos = [], 0
        while pos < len(wire):
            k = rnd.choice([1, 4, 6, 1000, 16406, 16407, 70000, 300000])
            out.append(bytes(wire[pos:pos + k]))
            pos += k
        return out
    return script


@KINDS
@pytest.mark.parametrize("seed", range(4))
def test_kayit_ve_tcp_sinirlari_sonucu_degistirmez(kind, seed, ca, aead):
    with Server(_messy(seed)) as url:
        assert _get(kind, url, ca) == [BODY, BODY]


@KINDS
def test_govdeden_fazlasi_verilmez_baglanti_birakilir(kind, ca, aead):
    """Son kayıt gövdeyi aşıyor: gövde doğru, artakalan bayt sonraki yanıt sanılmaz."""
    def script(srv, n):
        return [srv.send_app(_head(len(BODY)) + BODY + b"HTTP/1.1 500 sahte\r\n\r\n")]
    server = Server(script)
    with server as url:
        assert _get(kind, url, ca) == [BODY, BODY]
    assert len(server.conns) == 2


@KINDS
def test_ortada_bozulan_kayit_hata_verir(kind, ca, aead):
    def script(srv, n):
        wire = bytearray(srv.send_app(_head(len(BODY)) + BODY))
        wire[400_000] ^= 1
        return [bytes(wire)]
    with Server(script) as url, pytest.raises(TLSError, match="bad_record_mac"):
        _get(kind, url, ca)


@KINDS
@pytest.mark.parametrize("end", ["eof", "close_notify", "alert"])
def test_yarida_kesilen_govde_hata_verir(kind, end, ca, aead):
    def script(srv, n):
        out = [srv.send_app(_head(len(BODY)) + BODY[:300_000])]
        if end != "eof":
            out.append(srv.send_alert(2, 80) if end == "alert" else srv.send_alert(1, 0))
        return out + [0.05, None]
    with Server(script) as url, pytest.raises(NetworkError) as e:
        _get(kind, url, ca)
    assert "internal_error" in str(e.value) if end == "alert" else True


@KINDS
def test_sureler(kind, ca, aead):
    """Parçalar aralıklı gelirse ``read`` her parçada yeniden başlar; susan sunucuda dolar; ``total``
    parça gelmeye devam etse de keser."""
    from fasthttpc import Timeout

    def drip(srv, n):
        yield srv.send_app(_head(len(BODY)))
        for i in range(0, len(BODY), 50_000):
            yield srv.send_app(BODY[i:i + 50_000])
            yield 0.05

    def stall(srv, n):
        return [srv.send_app(_head(len(BODY)) + BODY[:300_000]), 3]
    with Server(drip) as url:
        assert _get(kind, url, ca, timeout=Timeout(connect=5, read=0.4)) == [BODY, BODY]      # toplam ~0,7 sn
        with pytest.raises(TotalTimeout):
            _get(kind, url, ca, timeout=Timeout(connect=5, read=5, total=0.3))
    with Server(stall) as url:
        t = time.perf_counter()
        with pytest.raises(TimeoutError) as e:
            _get(kind, url, ca, timeout=Timeout(connect=5, read=0.3))
        assert not isinstance(e.value, TotalTimeout) and 0.25 < time.perf_counter() - t < 2


def test_async_iptal_govdenin_ortasinda(ca):
    def stall(srv, n):
        if n == 1 and not stalled:
            stalled.append(1)
            return [srv.send_app(_head(len(BODY)) + BODY[:300_000]), 1]
        return [srv.send_app(_head(len(BODY)) + BODY)]
    stalled = []

    async def main(url):
        async with AsyncSession(verify=ca, timeout=10) as s:
            with pytest.raises(asyncio.TimeoutError):
                await asyncio.wait_for(s.get(url), 0.4)
            assert (await s.get(url)).content == BODY        # iptal edilen bağlantı havuza dönmedi
    with Server(stall) as url:
        asyncio.run(main(url))


def test_bildirilen_uzunluk_kadar_bellek_bastan_ayrilmaz():
    buf = crypto_math.BodyBuffer(BytesIO(), 1 << 40)
    seen = []

    def opener(dst, pos, end):
        seen.append(len(dst))
        dst[pos:pos + 10] = b"0123456789"
        return pos + 10 if len(seen) < 5 else pos
    assert buf.fill(opener) and max(seen) <= 1 << 19
    assert buf.finish() == 40 and buf.out.getvalue() == b"0123456789" * 4


def test_okunmayan_veri_birikince_okuma_durur():
    """Kimse okumuyorken soketten sınırsız veri alınmaz; okununca sürer."""
    calls = []

    class T:
        def pause_reading(self):
            calls.append("dur")

        def resume_reading(self):
            calls.append("sür")

    async def main():
        rec = b"\x17\x03\x03\x40\x11" + bytes(16401)
        reader = asyncio.StreamReader()
        box = _Inbox(reader, T(), b"")
        while not calls:
            reader.feed_data(rec * 3)
        assert box._size <= _PAUSE + 3 * len(rec)
        n = 0
        while at := box.peek():
            assert bytes(at[0][at[1]:at[2]]) == rec
            box.consume(at[2] - at[1])
            n += 1
        assert calls == ["dur", "sür"] and box._size == 0 and n == box._size // len(rec) + n
    asyncio.run(main())


def test_gelen_kutusu_tek_zamanlayici_kurar():
    async def main():
        loop = asyncio.get_running_loop()
        made, orig = [], loop.call_at
        loop.call_at = lambda *a, **k: (made.append(a), orig(*a, **k))[1]
        reader = asyncio.StreamReader()
        box = _Inbox(reader, None, b"")
        for _ in range(50):
            loop.call_soon(reader.feed_data, b"x")
            assert await box.wait(30)
        assert len(made) == 1
        t = loop.time()
        with pytest.raises(asyncio.TimeoutError):
            await box.wait(0.05)                 # kısa süre, kurulu uzun zamanlayıcıyı beklemez
        assert loop.time() - t < 1
        reader.feed_eof()
        assert not await box.wait(1)
        box.close()
    asyncio.run(main())


# ------------------------------------------------------------------------------------------- HTTP/2
@KINDS
def test_h2_govde_frame_ve_kayit_sinirlari(kind, ca, aead):
    """DATA frame'leri kayıtlara rastgele bölünür, dolgulu olanlar da var; iki yanıt iç içe gelir."""
    async def script(conn):
        rnd = random.Random(5)
        await conn.handshake()
        for _ in range(2):
            sid = (await conn.next_frame(FrameType.HEADERS)).stream_id
            wire = conn.response_headers(sid, headers=[("content-length", str(len(BODY)))])
            pos = 0
            while pos < len(BODY):
                n = rnd.choice([0, 1, 700, 16000, 16384])
                part = BODY[pos:pos + n]
                if rnd.random() < 0.2 and n < 16000:
                    wire += conn.frame(FrameType.DATA, 8, sid, b"\x05" + part + bytes(5))
                else:
                    wire += conn.data(sid, part)
                pos += n
            wire += conn.data(sid, b"", end=True)
            pos = 0
            while pos < len(wire):
                n = rnd.choice([1, 8, 9, 500, 16384, 16384])
                conn.writer.write(conn.srv.send_app(wire[pos:pos + n]))
                pos += n
            await conn.flush()
        while await conn.next_frame(timeout=5):
            pass

    async def on_conn(r, w):
        try:
            await RawH2Conn(PKI_, r, w).run(script)
        except Exception:  # noqa: BLE001 - istemci kapattı
            pass
        finally:
            w.close()
    server = Server(None)
    server._conn = on_conn
    with server as url:
        assert _get(kind, url, ca) == [BODY, BODY]
