"""WebSocket çekirdeği: parçalı mesajlar, permessage-deflate, sınırlar, kapanış.

Çekirdek bölümü ağsızdır; uçtan uca bölümde sunucu, kütüphanenin çekirdeğini DEĞİL yalnız
stdlib ``zlib``'i kullanır, böylece iki uç aynı hatayı paylaşmaz.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import os
import random
import socket
import struct
import threading
import zlib

import pytest

import fasthttpc as fh
from fasthttpc import AsyncSession, Session
from fasthttpc.protocol.websocket import (DEFLATE_OFFER, PerMessageDeflate, WebSocketCore, WebSocketFrame as F)


def frame(op, payload=b"", fin=True, rsv=0, mask=False):
    """Sunucu frame'i (kütüphanenin serialize'ından bağımsız)."""
    n = len(payload)
    b1 = 0x80 if mask else 0
    head = bytes([(0x80 if fin else 0) | rsv << 4 | op])
    head += (bytes([b1 | n]) if n < 126 else bytes([b1 | 126]) + struct.pack("!H", n) if n < 65536
             else bytes([b1 | 127]) + struct.pack("!Q", n))
    return head + (b"\0\0\0\0" if mask else b"") + payload


def sent(core):
    """Çekirdeğin göndermek istediği frame'ler: [(opcode, yük)]."""
    out, buf = [], bytes(core.outgoing)
    while buf:
        f, n = F.parse(buf)
        out.append((f.opcode, f.payload)); buf = buf[n:]
    return out


def drain(core):
    out = []
    while (m := core.next_message()) is not None:
        out.append(m)
        if m[0] == F.OP_CLOSE:
            break
    return out


# ------------------------------------------------------------------ frame
@pytest.mark.parametrize("n", [0, 1, 3, 125, 126, 65535, 65536, 70001])
def test_frame_gidis_donus_ve_maske(n):
    data = os.urandom(n)
    raw = F(F.OP_BINARY, data).serialize()
    assert raw[1] & 0x80                                   # istemci frame'i maskelidir
    key = raw[-n - 4:-n] if n else raw[-4:]
    assert bytes(b ^ key[i % 4] for i, b in enumerate(raw[len(raw) - n:])) == data
    f, used = F.parse(raw + b"fazla")
    assert (f.opcode, f.payload, f.fin, used) == (F.OP_BINARY, data, True, len(raw))
    assert F.parse(raw[:-1]) == (None, 0)


# ------------------------------------------------------------------ birleştirme
def test_parcali_mesaj_birlesir_araya_giren_ping_yanitlanir():
    """0.8'de her parça ayrı mesaj gibi dönüyordu."""
    c = WebSocketCore()
    data = (frame(1, "mer".encode(), fin=False) + frame(9, b"p") + frame(0, "ha\u011f".encode()[:3], fin=False)
            + frame(0, "ha\u011f".encode()[3:]) + frame(2, b"\x00\xff") + frame(10, b"istenmemis"))
    for i in range(len(data)):
        c.feed(data[i:i + 1])
    assert drain(c) == [(1, "merha\u011f".encode()), (2, b"\x00\xff")]
    assert sent(c) == [(F.OP_PONG, b"p")]


@pytest.mark.parametrize("raw,code,match", [
    (frame(0, b"x"), 1002, "continuation frame without"),
    (frame(1, b"x", fin=False) + frame(1, b"y"), 1002, "new message started"),
    (frame(1, b"x", rsv=4), 1002, "reserved bits"),           # sıkıştırma pazarlık edilmedi
    (frame(1, b"x", rsv=2), 1002, "reserved bits"),
    (frame(3, b"x"), 1002, "unknown opcode 3"),
    (frame(9, b"x", fin=False), 1002, "control frame"),
    (frame(9, b"x" * 126), 1002, "control frame"),
    (frame(1, b"x", mask=True), 1002, "masked frame"),
    (b"\x82\x7f" + b"\xff" * 8, 1002, "invalid frame length"),
    (frame(8, b"\x03"), 1002, "malformed close"),
    (frame(1, b"\xff"), 1007, "UTF-8"),
    (frame(1, b"\xe2\x82", fin=False) + frame(0, b"x", fin=False), 1007, "UTF-8"),
    (frame(1, b"\xe2\x82"), 1007, "UTF-8"),
    (b"\x82\x7e\x10\x01", 1009, "limit of 4096"),              # yük gelmeden, uzunluktan
    (frame(2, b"x" * 4000, fin=False) + b"\x00\x7d", 1009, "limit of 4096"),
])
def test_protokol_hatalari_dogru_kodla_kapatir(raw, code, match):
    c = WebSocketCore(max_size=4096)
    c.feed(frame(2, b"once gelen") + raw)
    assert c.next_message() == (2, b"once gelen")             # önceki mesaj kaybolmaz
    with pytest.raises(fh.ProtocolError, match=match):
        c.next_message()
    assert sent(c) == [(F.OP_CLOSE, struct.pack("!H", code))]
    assert c.next_message() == (F.OP_CLOSE, b"")
    with pytest.raises(fh.ProtocolError, match="closed"):
        c.send(1, b"x")


@pytest.mark.parametrize("payload,echo", [
    (b"", 1000), (struct.pack("!H", 1000) + b"bye", 1000), (struct.pack("!H", 4001), 4001),
    (struct.pack("!H", 1005), 1002), (struct.pack("!H", 999), 1002)])
def test_kapanis_yanitlanir(payload, echo):
    c = WebSocketCore()
    c.feed(frame(8, payload) + frame(1, b"kapanistan sonra"))
    assert drain(c) == [(F.OP_CLOSE, payload)]
    assert sent(c) == [(F.OP_CLOSE, struct.pack("!H", echo))]
    assert c.close() == b""                                    # ikinci kez gönderilmez


# ------------------------------------------------------------------ permessage-deflate
def _raw_deflate(comp, data):
    return (comp.compress(data) + comp.flush(zlib.Z_SYNC_FLUSH))[:-4]


def test_rfc7692_ornekleri():
    """RFC 7692 §7.2.3: aynı "Hello" için sözlüklü/sözlüksüz, parçalı ve saklı bloklar."""
    c = WebSocketCore(PerMessageDeflate())
    c.feed(bytes.fromhex("c107f248cdc9c90700"))                 # §7.2.3.1
    c.feed(bytes.fromhex("4103f248cd") + bytes.fromhex("8004c9c90700"))   # aynısı iki parça
    c.feed(bytes.fromhex("c105f200110000"))                     # §7.2.3.2: pencereden
    c.feed(bytes.fromhex("c10b000500faff48656c6c6f00"))         # §7.2.3.3: sıkıştırılmamış blok
    c.feed(bytes.fromhex("c108f348cdc9c9070000"))               # §7.2.3.4: BFINAL=1
    c.feed(bytes.fromhex("c10df248050000 00ffffcac9c90700".replace(" ", "")))   # §7.2.3.5: iki blok
    c.feed(frame(1, b"duz"))                                    # sıkıştırılmamış mesaj da geçerli
    assert drain(c) == [(1, b"Hello")] * 6 + [(1, b"duz")]


@pytest.mark.parametrize("no_ctx", [False, True])
@pytest.mark.parametrize("bits", [8, 9, 12, 15])
def test_gonderilen_mesajlar_acilir(no_ctx, bits):
    d = PerMessageDeflate(client_no_context_takeover=no_ctx, client_max_window_bits=bits)
    c = WebSocketCore(d)
    peer = zlib.decompressobj(wbits=-max(bits, 9))
    rnd, sizes = random.Random(2), []
    for i in range(20):
        msg = b"" if i == 5 else (b"ayni metin " * 50 if i % 3 else rnd.randbytes(3000))
        f, _ = F.parse(c.send(2, msg))
        if not f.rsv1:
            assert f.payload == msg and (bits == 8 or not msg)
            continue
        if no_ctx:
            peer = zlib.decompressobj(wbits=-bits)
        assert peer.decompress(f.payload + b"\0\0\xff\xff") == msg
        sizes.append(len(f.payload))
    assert not sizes or min(sizes) < 40


@pytest.mark.parametrize("no_ctx", [False, True])
def test_alinan_mesajlar_acilir(no_ctx):
    c = WebSocketCore(PerMessageDeflate(server_no_context_takeover=no_ctx))
    comp, rnd, want = zlib.compressobj(wbits=-15), random.Random(3), []
    for i in range(30):
        if no_ctx:
            comp = zlib.compressobj(wbits=-15)
        msg = b"tekrar eden metin " * 100 if i % 2 else rnd.randbytes(5000)
        z = _raw_deflate(comp, msg)
        cut = rnd.randrange(len(z) + 1)
        c.feed(frame(2, z[:cut], fin=False, rsv=4) + frame(0, z[cut:]))
        want.append((2, msg))
    assert drain(c) == want


def test_sikistirma_bombasi_sinirda_durur():
    z = _raw_deflate(zlib.compressobj(wbits=-15), b"\0" * 50_000_000)
    c = WebSocketCore(PerMessageDeflate(), max_size=1_000_000)
    c.feed(frame(2, z, rsv=4))
    with pytest.raises(fh.ProtocolError, match="limit of 1000000"):
        c.next_message()
    assert sent(c) == [(F.OP_CLOSE, struct.pack("!H", 1009))]
    c = WebSocketCore(PerMessageDeflate(), max_size=1000)       # tam sınırdaki mesaj geçer
    c.feed(frame(2, _raw_deflate(zlib.compressobj(wbits=-15), b"x" * 1000), rsv=4))
    assert c.next_message() == (2, b"x" * 1000)


@pytest.mark.parametrize("raw,code", [
    (frame(2, b"\xff\xff\xff", rsv=4), 1007),
    (frame(1, _raw_deflate(zlib.compressobj(wbits=-15), b"\xff\xfe"), rsv=4), 1007),
    (frame(2, b"", fin=False, rsv=4) + frame(0, b"", rsv=4), 1002),    # RSV1 yalnız ilk parçada
    (frame(9, b"", rsv=4), 1002)])
def test_bozuk_sikistirilmis_veri(raw, code):
    c = WebSocketCore(PerMessageDeflate())
    c.feed(raw)
    with pytest.raises(fh.ProtocolError):
        c.next_message()
    assert sent(c) == [(F.OP_CLOSE, struct.pack("!H", code))]


def test_uzanti_pazarligi():
    N = PerMessageDeflate.from_response
    assert N([]) is None
    d = N(["permessage-deflate; server_no_context_takeover; client_max_window_bits=10"])
    assert d.server_no_context_takeover and not d.client_no_context_takeover and d.client_max_window_bits == 10
    assert N(['permessage-deflate; server_max_window_bits="9"']).server_max_window_bits == 9
    for bad in (["x-webkit-deflate-frame"], ["permessage-deflate, permessage-deflate"],
                ["permessage-deflate; client_max_window_bits=7"], ["permessage-deflate; client_max_window_bits"],
                ["permessage-deflate; server_max_window_bits=16"], ["permessage-deflate; bilinmeyen"],
                ["permessage-deflate; server_max_window_bits=09"],
                ["permessage-deflate; server_no_context_takeover=1"],
                ["permessage-deflate; server_no_context_takeover; server_no_context_takeover"]):
        with pytest.raises(fh.ProtocolError):
            N(bad)


# ------------------------------------------------------------------ uçtan uca
class DeflateServer:
    """Düz TCP WebSocket sunucusu; ``script(sock, recv, state)`` bağlantıyı yürütür."""

    def __init__(self, script, extensions=None):
        self.script, self.extensions, self.heads = script, extensions, []
        self.frames: "list[tuple[int, bytes]]" = []
        self.ls = socket.create_server(("127.0.0.1", 0))
        self.url = f"ws://127.0.0.1:{self.ls.getsockname()[1]}/"
        self.t = threading.Thread(target=self._run, daemon=True)
        self.t.start()

    def _run(self):
        s, _ = self.ls.accept()
        with s:
            s.settimeout(10)
            head = b""
            while b"\r\n\r\n" not in head:
                head += s.recv(4096)
            self.heads.append(head.decode())
            key = [ln[19:] for ln in head.split(b"\r\n") if ln.startswith(b"Sec-WebSocket-Key: ")][0]
            acc = base64.b64encode(hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
            ext = f"Sec-WebSocket-Extensions: {self.extensions}\r\n".encode() if self.extensions else b""
            s.sendall(b"HTTP/1.1 101 X\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                      b"Sec-WebSocket-Accept: " + acc + b"\r\n" + ext + b"\r\n")
            buf = bytearray()

            def recv():
                while True:
                    f, n = F.parse(buf)
                    if f:
                        del buf[:n]
                        self.frames.append((f.opcode, f.payload))
                        return f
                    d = s.recv(65536)
                    if not d:
                        return None
                    buf.extend(d)
            try:
                self.script(s, recv)
            except OSError:
                pass

    def close(self):
        self.ls.close()
        self.t.join(5)


class WS:
    """Senkron ve async WebSocket'i aynı testten sürer."""

    def __init__(self, mode, url, **kw):
        self.mode, self.url, self.kw = mode, url, kw

    async def __aenter__(self):
        self.s = (Session if self.mode == "sync" else AsyncSession)(timeout=5)
        try:
            self.ws = await self._(self.s.websocket(self.url, **self.kw))
        except BaseException:
            await self._(self.s.close())
            raise
        return self

    async def _(self, r):
        return await r if asyncio.iscoroutine(r) else r

    async def __aexit__(self, *a):
        await self._(self.ws.close())
        await self._(self.s.close())

    def __getattr__(self, name):
        async def call(*a):
            return await self._(getattr(self.ws, name)(*a))
        return call


both = pytest.mark.parametrize("mode", ["sync", "async"])


@both
@pytest.mark.parametrize("ext", ["permessage-deflate", "permessage-deflate; server_no_context_takeover; "
                                 "client_no_context_takeover; client_max_window_bits=10", None])
def test_uctan_uca_sikistirma(mode, ext):
    flags = []

    def script(s, recv):
        inf, comp = zlib.decompressobj(wbits=-15), zlib.compressobj(wbits=-15)
        while (f := recv()) is not None and f.opcode != 8:
            flags.append(f.rsv1)
            if ext and "no_context" in ext:
                inf, comp = zlib.decompressobj(wbits=-15), zlib.compressobj(wbits=-15)
            data = inf.decompress(f.payload + b"\0\0\xff\xff") if f.rsv1 else f.payload
            s.sendall(frame(f.opcode, _raw_deflate(comp, data), rsv=4) if ext else frame(f.opcode, data))

    srv = DeflateServer(script, ext)
    big = os.urandom(70000) + b"z" * 300000

    async def go():
        async with WS(mode, srv.url) as ws:
            for _ in range(3):
                await ws.send_text("selam \u011f" * 30)
                assert await ws.recv_text() == "selam \u011f" * 30
            await ws.send_binary(big)
            assert await ws.recv() == (F.OP_BINARY, big)
    asyncio.run(go())
    srv.close()
    assert f"\r\nSec-WebSocket-Extensions: {DEFLATE_OFFER}\r\n" in srv.heads[0]
    assert flags == [bool(ext)] * 4


@both
def test_sikistirma_kapatilabilir(mode):
    srv = DeflateServer(lambda s, recv: recv())

    async def go():
        async with WS(mode, srv.url, compression=False) as ws:
            await ws.send_text("x")
    asyncio.run(go())
    srv.close()
    assert "Extensions" not in srv.heads[0] and srv.frames[0] == (1, b"x")
    srv = DeflateServer(lambda s, recv: recv(), "permessage-deflate")       # teklif edilmedi

    async def bad():
        async with WS(mode, srv.url, compression=False):
            pass
    with pytest.raises(fh.ProtocolError, match="not offered"):
        asyncio.run(bad())
    srv.close()


@both
@pytest.mark.parametrize("tail,want", [(b"", b""), (frame(8, b"\x03\xe9git"), b"\x03\xe9git")])
def test_sunucu_kapatinca_recv_doner(mode, tail, want):
    """0.8: düz TCP'de sunucu CLOSE göndermeden kapatınca senkron recv() sonsuz dönüyordu."""
    def script(s, recv):
        s.sendall(frame(1, b"son") + tail)
        if tail:
            recv()

    srv = DeflateServer(script)

    async def go():
        async with WS(mode, srv.url) as ws:
            assert await ws.recv_text() == "son"
            assert await ws.recv() == (F.OP_CLOSE, want)
            assert await ws.recv_text() == ""
            if tail:
                with pytest.raises(fh.ProtocolError):
                    await ws.send_text("gec")
    asyncio.run(asyncio.wait_for(go(), 5))
    srv.close()
    assert srv.frames == ([(8, b"\x03\xe9")] if tail else [])


@both
def test_ping_yanitlanir_ve_sinir_asimi_1009(mode):
    def script(s, recv):
        s.sendall(frame(9, b"canli mi"))
        recv()
        s.sendall(frame(2, b"x" * 2000))
        recv()

    srv = DeflateServer(script)

    async def go():
        async with WS(mode, srv.url, max_size=1000) as ws:
            with pytest.raises(fh.ProtocolError, match="limit of 1000"):
                await ws.recv()
    asyncio.run(go())
    srv.close()
    assert srv.frames == [(F.OP_PONG, b"canli mi"), (F.OP_CLOSE, struct.pack("!H", 1009))]


@both
def test_baglanti_ve_el_sikisma_hatalari_ortak_sinifta(mode):
    async def go(url):
        async with WS(mode, url):
            pass
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    with pytest.raises(fh.ConnectError):
        asyncio.run(go(f"ws://127.0.0.1:{port}/"))
