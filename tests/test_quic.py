"""Kendi QUIC istemcimiz: RFC vektörleri ve eşi elle kurulan bağlantı (G/Ç yok)."""
import os
import random

import pytest

from fasthttpc.http3 import fingerprint as fp
from fasthttpc.http3.quic import connection as qc
from fasthttpc.http3.quic import packet as pk
from fasthttpc.http3.quic.connection import Inbox, QuicConnection, Ranges
from fasthttpc.http3.quic.packet import HANDSHAKE, INITIAL, ONE_RTT, put_varint
from fasthttpc.http3.quic.recovery import Congestion, Rtt, Sent

h = bytes.fromhex


# -- RFC 9000 Ek A ---------------------------------------------------------------------

@pytest.mark.parametrize("raw,value", [("c2197c5eff14e88c", 151288809941952652), ("9d7f3e7d", 494878333),
                                       ("7bbd", 15293), ("25", 37)])
def test_varint(raw, value):
    assert pk.get_varint(h(raw), 0) == (value, len(raw) // 2)
    assert put_varint(value) == h(raw)


def test_varint_sinirlar():
    assert pk.get_varint(h("4025"), 0) == (37, 2)               # en kısa biçim zorunlu değil
    for n in (0, 63, 64, 16383, 16384, (1 << 30) - 1, 1 << 30, (1 << 62) - 1):
        assert pk.get_varint(put_varint(n), 0)[0] == n
    with pytest.raises(ValueError):
        put_varint(1 << 62)
    for bad in (b"", h("40"), h("c2197c5eff14e8")):
        with pytest.raises(IndexError):
            pk.get_varint(bad, 0)


def test_paket_numarasi_tamamlama():
    assert pk.expand_number(0x9B32, 2, 0xA82F30EA + 1) == 0xA82F9B32
    rng = random.Random(1)
    for _ in range(3000):
        expected = rng.randrange(1 << rng.randrange(1, 60))
        size = rng.randint(1, 4)
        number = max(0, expected + rng.randint(-(1 << 8 * size) // 2 + 1, (1 << 8 * size) // 2 - 1))
        assert pk.expand_number(number & (1 << 8 * size) - 1, size, expected) == number


# -- RFC 9001 Ek A ---------------------------------------------------------------------

def test_initial_anahtarlari():
    client, server = pk.initial_keys(h("8394c8f03e515708"))
    assert client.iv == int("fa044b2f42a3fd3b46fb255c", 16)
    assert client._hp_key == h("9f50449e04a0e810283a1e9933adedd2")
    assert server.iv == int("0ac1493ca1905853b0bba03e", 16)
    assert server._hp_key == h("c206b8d9b9f0f37644430b490eeaa314")
    assert client.mask(h("d1b1c98dd7689fb8ec11d242b123dc9b"))[:5] == h("437b9aec36")


def test_sunucu_initial_paketi():
    """A.3: başlığı ve örneği bilinen paket."""
    _, server = pk.initial_keys(h("8394c8f03e515708"))
    assert server.mask(h("2cd0991cd25b0aac406a5816b6394100"))[:5] == h("2ec0d8356a")
    payload = h("02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf73988cfc79825df566dc5430b9a04"
                "5a1200130100002e00330024001d00209d3c940d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9"
                "da1a002b00020304")
    packet = pk.protect(server, bytearray(h("c1000000010008f067a5502a4262b50040750001")), 1, 2, payload)
    assert packet.hex().startswith("cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a5816b6394100")
    head = pk.parse_header(packet, 0, 0)
    assert (head.kind, head.scid, head.end) == (INITIAL, h("f067a5502a4262b5"), len(packet))
    first, number, header, sealed = pk.unprotect(server, packet, 0, head, -1)
    assert number == 1 and server.open(number, header, sealed) == payload


def test_retry_butunlugu():
    packet = h("ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba")
    assert pk.retry_is_valid(h("8394c8f03e515708"), packet)
    assert not pk.retry_is_valid(h("8394c8f03e515709"), packet)
    assert not pk.retry_is_valid(h("8394c8f03e515708"), packet[:-1] + b"\0")
    head = pk.parse_header(packet, 0, 0)
    assert head.kind == pk.RETRY and head.token == b"token" and head.scid == h("f067a5502a4262b5")


def test_chacha20_kisa_baslik():
    keys = pk.Keys(h("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b"), 0x1303)
    assert keys.iv == int("e0459b3474bdd0e44a41c144", 16)
    assert keys._hp_key == h("25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4")
    assert keys.update().secret == h("1223504755036d556342ee9361d253421a826c9ecdf3c7148684b36b714881f9")
    assert keys.update()._hp_key == keys._hp_key
    packet = pk.protect(keys, bytearray(h("4200bff4")), 654360564, 3, b"\x01")
    assert packet == h("4cfe4189655e5cd55c41f69080575d7999c25a5bfb")
    got = pk.unprotect(keys, packet, 0, pk.parse_header(packet, 0, 0), 654360563)
    assert got[1] == 654360564 and keys.open(*got[1:]) == b"\x01"


@pytest.mark.parametrize("bad", [b"", b"\xc0", h("c000000001"), h("c00000000108"), h("80000000010000"),
                                 h("c0000000010000004404"), b"\x00" * 30])
def test_bozuk_baslik(bad):
    with pytest.raises(pk.PacketError):
        head = pk.parse_header(bad, 0, 0)
        pk.unprotect(pk.initial_keys(b"x" * 8)[0], bad, 0, head, -1)


# -- yapı taşları ----------------------------------------------------------------------

def test_ranges_rastgele():
    rng = random.Random(2)
    for _ in range(200):
        r, seen = Ranges(), set()
        for n in (rng.randrange(40) for _ in range(60)):
            assert r.add(n) == (n not in seen)
            seen.add(n)
            flat = [x for lo, hi in r.items for x in range(lo, hi + 1)]
            assert flat == sorted(seen)
            assert all(a[1] + 1 < b[0] for a, b in zip(r.items, r.items[1:]))


def test_ranges_sinirli():
    r = Ranges()
    for n in range(0, 400, 2):
        assert r.add(n)
    assert len(r.items) == qc.MAX_ACK_RANGES and not r.add(1)     # unutulan bölge: yinelenmiş sayılır


def test_inbox_rastgele():
    rng = random.Random(3)
    for _ in range(300):
        data = os.urandom(rng.randint(1, 300))
        box, out, sent = Inbox(), b"", 0
        parts = [(a, data[a:a + rng.randint(1, 50)]) for a in range(len(data))]
        rng.shuffle(parts)
        for at, part in parts:
            out += box.push(at, part)
            sent += 1
        assert out == data and box.buffered == 0 and not box._parts


def test_rtt_ve_pencere():
    rtt = Rtt()
    assert rtt.pto(1) == pytest.approx(0.3)                       # Chromium: ilk yoklama 300 ms
    rtt.update(0.05, 0.02)
    assert rtt.smoothed == 0.05 and rtt.variance == 0.025
    rtt.update(0.09, 0.02)
    assert rtt.smoothed == pytest.approx(0.0525)
    cc = Congestion(1000)
    a = [Sent(i, i, 1000, True, []) for i in range(4)]
    cc.in_flight = 4000
    cc.on_ack(a[0], True)
    assert cc.window == 33000 and cc.in_flight == 3000
    cc.on_lost([a[1]], now=10)
    assert cc.window == 16500
    cc.on_lost([a[2]], now=11)                                     # aynı toparlanma dönemi
    assert cc.window == 16500 and cc.in_flight == 1000
    cc.on_ack(a[3], True)
    assert cc.window == 16500 and cc.in_flight == 0


# -- el ile kurulan eş -----------------------------------------------------------------

class Peer:
    """El sıkışmasını atlayıp 1-RTT anahtarlarını elle koyan sunucu."""

    def __init__(self, profile="chrome_158", **params):
        self.q = q = QuicConnection("h.example", profile, fp.browser_for(profile))
        q.start(0.0)
        q.transmit(0.0)
        self.c2s, self.s2c = pk.Keys(b"c" * 32, 0x1301), pk.Keys(b"s" * 32, 0x1301)
        q._server_cid = q.dcid = b"SRVCID"
        q._on_keys(HANDSHAKE, b"c" * 32, b"s" * 32, 0x1301)
        q._on_keys(ONE_RTT, b"c" * 32, b"s" * 32, 0x1301)
        values = {0x04: 1 << 20, 0x05: 1 << 18, 0x06: 1 << 18, 0x07: 1 << 18, 0x08: 10, 0x09: 10, **params}
        raw = {0x00: q._original_dcid, 0x0F: b"SRVCID", 0x02: b"T" * 16}
        raw.update({k: v if isinstance(v, bytes) else put_varint(v) for k, v in values.items()})
        q._on_peer_parameters(self.encode(raw))
        q.handshake_complete = True
        self.n = 0
        self.now = 1.0
        self.phase = 0
        self.got: "list[tuple[int, bytes]]" = []

    @staticmethod
    def encode(raw):
        return b"".join(put_varint(k) + put_varint(len(v)) + v for k, v in raw.items() if v is not None)

    def packet(self, frames, number=None, keys=None, first=0x40):
        number = self.n if number is None else number
        self.n = max(self.n, number + 1)
        raw = (number & 0xFFFF).to_bytes(2, "big")
        header = bytearray((first | self.phase << 2 | 1,)) + self.q.scid + raw
        return pk.protect(keys or self.s2c, header, number, 2, frames.ljust(4, b"\0"))

    def send(self, frames, **kw):
        self.q.receive(self.packet(frames, **kw), self.now)
        return list(self.q.events)

    def take(self):
        """İstemcinin gönderdiği 1-RTT çerçeveleri (ham yük)."""
        out = []
        for d in self.q.transmit(self.now):
            if d[0] & 0x80:
                continue
            head = pk.parse_header(d, 0, 6)
            first, number, header, sealed = pk.unprotect(self.c2s, d, 0, head, self.got[-1][0] if self.got else -1)
            p = self.c2s.open(number, header, sealed)
            assert p is not None
            self.got.append((number, p))
            out.append(p)
        return out

    def ack(self, *numbers):
        for n in numbers:
            self.send(b"\x02" + put_varint(n) + b"\0\0\0")

    def error(self):
        assert self.q.closed is not None
        return self.q.closed.code


def stream(sid, offset, data, fin=False):
    return qc._stream_bytes(sid, offset, data, fin)


def test_akis_sirasiz_ve_yinelenmis():
    p = Peer()
    sid = p.q.open_stream()
    p.q.send(sid, b"istek", True)
    assert stream(sid, 0, b"istek", True) in p.take()[0]
    p.send(stream(sid, 3, b"def"))
    p.send(stream(sid, 6, b"ghi", True))
    assert not p.q.events
    p.send(stream(sid, 0, b"abcd"))
    assert p.q.events.popleft() == ("data", sid, b"abcdefghi", True)
    assert sid not in p.q.streams
    p.send(stream(sid, 0, b"abcd"))                                # bitmiş akışa geç gelen: yok sayılır
    assert p.q.closed is None and not p.q.events


def test_ayni_paket_iki_kez():
    p = Peer()
    sid = p.q.open_stream()
    d = p.packet(stream(sid, 0, b"a"))
    p.q.receive(d, p.now)
    p.q.receive(d, p.now)
    assert len(p.q.events) == 1


def test_bozulan_paket_atilir():
    p = Peer()
    sid = p.q.open_stream()
    d = bytearray(p.packet(stream(sid, 0, b"a")))
    d[-1] ^= 1
    p.q.receive(bytes(d), p.now)
    assert p.q.closed is None and not p.q.events


@pytest.mark.parametrize("frames,code", [
    (b"\x0a\x04\x01x", qc.STREAM_STATE_ERROR),                              # hiç açılmamış akış
    (b"\x0a\x02\x01x", qc.STREAM_STATE_ERROR),                              # yalnız gönderdiğimiz akışa veri
    (b"\x0b\x00\x01x\x0a\x00\x02xy", qc.FINAL_SIZE_ERROR),
    (b"\x0e\x00\x05\x01x\x0b\x00\x01x", qc.FINAL_SIZE_ERROR),
    (b"\x04\x00\x00\x05\x04\x00\x00\x06", qc.FINAL_SIZE_ERROR),
    (b"\x0e\x00" + put_varint(6291456) + b"\x01x", qc.FLOW_CONTROL_ERROR),
    (b"\x0a" + put_varint(3 + 4 * 103) + b"\x01x", qc.STREAM_LIMIT_ERROR),
    (b"\x0a\x00\x3fx", qc.FRAME_ENCODING_ERROR),
    (b"\x21", qc.FRAME_ENCODING_ERROR),
    (b"\x02\x3f\x00\x00\x00", qc.PROTOCOL_VIOLATION),                       # gönderilmemiş paketin onayı
    (b"\x19\x05", qc.PROTOCOL_VIOLATION),
    (b"\x07\x00", qc.FRAME_ENCODING_ERROR),
    (b"\x12" + put_varint((1 << 60) + 1), qc.FRAME_ENCODING_ERROR),
    (b"\x18\x01\x02\x04abcd" + b"t" * 16, qc.FRAME_ENCODING_ERROR),
    (b"\x18\x01\x00\x00" + b"t" * 16, qc.FRAME_ENCODING_ERROR),
    (b"\x18\x01\x00\x04abcd", qc.FRAME_ENCODING_ERROR),
    (b"".join(b"\x18" + bytes((i,)) + b"\x00\x04abc" + bytes((i,)) + b"t" * 16 for i in (1, 2)),
     qc.CONNECTION_ID_LIMIT_ERROR),
    (b"\x05\x07\x00", qc.STREAM_STATE_ERROR),
])
def test_eshin_ihlalleri(frames, code):
    p = Peer()
    p.q.open_stream()
    p.q.open_stream(unidirectional=True)
    p.send(frames)
    assert p.error() == code and not p.q.closed.remote
    closing = p.q.transmit(p.now)
    assert len(closing) == 1 and p.q.transmit(p.now) == []


def test_ayrilmis_bitler():
    p = Peer()
    p.send(b"\x01", first=0x48)
    assert p.error() == qc.PROTOCOL_VIOLATION


def test_el_sikismada_yasak_cerceve():
    p = Peer()
    space = p.q.spaces[HANDSHAKE]
    header = bytearray(b"\xe0\0\0\0\1\0\x06SRVCID") + (4 + 1 + 16 | 0x4000).to_bytes(2, "big") + b"\0"
    d = pk.protect(space.open, header, 0, 1, b"\x10\x05\x00\x00")
    p.q.receive(d, p.now)
    assert p.error() == qc.PROTOCOL_VIOLATION


@pytest.mark.parametrize("changes", [
    {0x00: b"yanlis"}, {0x0F: b"yanlis"}, {0x10: b"x"}, {0x03: 1199}, {0x0A: 21}, {0x0B: 1 << 14}, {0x0E: 1},
    {0x02: b"kisa"}, {0x08: (1 << 60) + 1}, {0x04: b"\x40"}, {0x04: b"\x01\x01"}, {0x00: None}, {0x0F: None}])
def test_bozuk_tasima_parametreleri(changes):
    q = Peer().q
    raw = {0x00: q._original_dcid, 0x0F: b"SRVCID"}
    raw.update({k: v if isinstance(v, bytes) or v is None else put_varint(v) for k, v in changes.items()})
    with pytest.raises(qc.QuicError) as e:
        q._on_peer_parameters(Peer.encode(raw))
    assert e.value.code == qc.TRANSPORT_PARAMETER_ERROR


def test_yinelenen_ve_kesik_parametre():
    q = Peer().q
    for raw in (b"\x04\x01\x01\x04\x01\x01", b"\x04\x05\x01", b"\x04"):
        with pytest.raises(qc.QuicError):
            q._on_peer_parameters(raw)


def test_akis_denetimi_gonderimde():
    p = Peer()
    p.q._send_limit, p.q._peer_stream_data = 3000, [2000, 100]
    a, b = p.q.open_stream(), p.q.open_stream()
    p.q.send(a, b"a" * 5000, True)
    p.q.send(b, b"b" * 5000, True)
    p.take()
    sent = p.q.streams[a].sent, p.q.streams[b].sent
    assert sum(sent) == 3000 and max(sent) <= 2000
    p.send(b"\x10" + put_varint(20000))
    p.take()
    assert p.q.streams[a].sent == p.q.streams[b].sent == 2000
    for s in (a, b):
        p.send(b"\x11" + put_varint(s) + put_varint(9000))
    p.take()
    assert a not in p.q._sendable and p.q.streams[a].fin_sent and p.q.streams[b].fin_sent


def test_akis_siniri_dolunca_bekler():
    p = Peer()
    p.q._stream_limit[0] = 1
    ids = [p.q.open_stream() for _ in range(3)]
    for s in ids:
        p.q.send(s, b"q%d" % s, True)
    sent = b"".join(p.take())
    assert b"q0" in sent and b"q4" not in sent
    p.send(b"\x12\x02")
    sent = b"".join(p.take())
    assert b"q4" in sent and b"q8" not in sent
    p.send(b"\x12\x03")
    assert b"q8" in b"".join(p.take())


def test_alma_penceresi_yarida_buyur():
    p = Peer()
    sid = p.q.open_stream()
    half = 6291456 // 2
    chunk, at = b"d" * 1000, 0
    while at <= half:
        p.send(stream(sid, at, chunk))
        at += len(chunk)
        p.now += 0.0001
    sent = b"".join(p.take())
    assert b"\x11" + put_varint(sid) + put_varint(p.q.streams[sid].limit) in sent
    assert p.q.streams[sid].limit > 6291456 + half - 2000


def test_kayip_paket_yeniden_gider():
    p = Peer()
    sid = p.q.open_stream()
    p.q.send(sid, bytes(range(256)) * 40, True)
    first = p.take()
    assert len(first) >= 8
    numbers = [n for n, _ in p.got]
    p.now += 0.05
    for n in numbers[1:]:
        p.ack(n)
    again = b"".join(p.take())
    lost = first[0][first[0].index(b"\x0a"):] if b"\x0a" in first[0] else first[0]
    assert lost[10:200] in again
    assert p.q.cc.window < 32 * 1250                                # bir kez küçüldü


def test_pto_yoklar_ve_geri_ceker():
    p = Peer()
    p.q._confirm()
    sid = p.q.open_stream()
    p.q.send(sid, b"merhaba", True)
    p.take()
    times = []
    for _ in range(4):
        t = p.q.deadline()
        times.append(t - p.now)
        p.now = t
        p.q.handle_timer(p.now)
        assert b"merhaba" in b"".join(p.take())
    assert times[1] == pytest.approx(2 * times[0], rel=0.01) and times[3] == pytest.approx(8 * times[0], rel=0.01)


def test_bosta_kalma_ve_kisa_sure_bildirilir():
    p = Peer()
    p.q.handle_timer(p.now + 1000)
    assert p.q.closed.reason == "idle timeout" and p.q.transmit(0) == []     # sessiz kapanış
    q = QuicConnection("h.example", "chrome_158", fp.browser_for("chrome_158"), idle_timeout=1.0)
    q.start(0.0)
    q.transmit(0.0)
    q.handle_timer(50.0)
    assert q.closed and len(q.transmit(50.0)) == 1                           # ilan edilenden erken: bildirilir


def test_acik_istek_varken_canli_tutar():
    p = Peer()
    p.q._confirm()
    sid = p.q.open_stream()
    p.q.send(sid, b"x", True)
    p.take()
    p.ack(p.got[-1][0])
    t = p.q.deadline()
    assert 14 < t - p.now <= 15
    p.now = t
    p.q.handle_timer(t)
    assert p.take()[0][:1] == b"\x01"


def test_anahtar_degisimi():
    p = Peer()
    sid = p.q.open_stream()
    p.send(stream(sid, 0, b"a"))
    old = p.packet(stream(sid, 2, b"c"))
    p.s2c, p.phase = p.s2c.update(), 1
    p.send(stream(sid, 1, b"b"))
    p.q.receive(old, p.now)                          # değişimden önceki, geç gelen paket
    assert b"".join(e[2] for e in p.q.events) == b"abc"
    p.c2s = p.c2s.update()
    p.q.send(sid, b"yeni", True)
    assert b"yeni" in b"".join(p.take())
    d = p.q.transmit(p.now)
    assert p.q._phase == 1 and not d
    # Sunucu, istemciden onay beklemeden bir kez daha değiştirebilir (istemci yalnız ACK gönderir).
    p.s2c, p.phase = p.s2c.update(), 0
    p.send(stream(sid, 3, b"d"))
    assert p.q.closed is None and p.q.events[-1][2] == b"d"


def test_sahte_anahtar_degisimi_durumu_bozmaz():
    p = Peer()
    sid = p.q.open_stream()
    d = bytearray(p.packet(b"\x01\0\0\0", keys=pk.Keys(b"z" * 32, 0x1301)))
    for bit in range(256):
        d[0] = 0x40 | bit & 0x3F
        p.q.receive(bytes(d), p.now)
    assert p.q._phase == 0 and p.q.closed is None
    p.send(stream(sid, 0, b"a"))
    assert p.q.events[-1][2] == b"a"


def test_kendi_anahtar_degisimimiz():
    p = Peer()
    p.q._confirm()
    sid = p.q.open_stream()
    p.q._sealed = qc.KEY_LIMIT + 1
    p.q.send(sid, b"yeni donem", True)
    p.c2s = p.c2s.update()
    assert b"yeni donem" in b"".join(p.take()) and p.q._phase == 1


def test_durumsuz_sifirlama():
    p = Peer()
    p.q.receive(b"\x40" + os.urandom(20) + b"T" * 15 + b"X", p.now)
    assert p.q.closed is None
    p.q.receive(b"\x40" + os.urandom(20) + b"T" * 16, p.now)
    assert p.q.closed.remote and "stateless reset" in p.q.closed.reason


def test_baglanti_kimligi_degisimi():
    p = Peer()
    p.send(b"\x18\x01\x01\x06YENIID" + b"t" * 16)
    assert p.q.dcid == b"YENIID"
    sent = b"".join(p.take())
    assert b"\x19\x00" in sent and p.q.closed is None


def test_yol_yoklamasina_yanit():
    p = Peer()
    p.send(b"\x1a12345678")
    assert b"\x1b12345678" in b"".join(p.take())


def test_iptal_iki_yonu_keser_ve_veriyi_sayar():
    p = Peer()
    sid = p.q.open_stream()
    p.q.send(sid, b"yarim")
    p.take()
    p.q.cancel(sid, 0x10C)
    sent = b"".join(p.take())
    assert b"\x05\x00\x41\x0c" in sent and b"\x04\x00\x41\x0c\x05" in sent
    p.send(stream(sid, 0, b"gec gelen"))
    assert not p.q.events and p.q._data_received == 9
    p.send(b"\x04\x00\x00\x14")                      # RESET_STREAM, son boyut 20
    assert p.q._data_received == 20 and sid not in p.q.streams and not p.q.events


def test_sunucu_okumayi_birakirsa_gonderim_kesilir():
    p = Peer()
    sid = p.q.open_stream()
    p.q.send(sid, b"x" * (1 << 20), True)
    p.take()
    p.ack(p.got[0][0])
    p.send(b"\x05\x00\x07")
    sent = b"".join(p.take())
    assert ("stop", sid, 7) in p.q.events and b"\x04\x00\x07" in sent and not p.q.streams[sid].pending


def test_eshin_kapatmasi():
    p = Peer()
    p.send(b"\x1d\x41\x00\x03bye")
    assert p.q.closed == qc.Closed(0x100, "bye", True, True) and p.q.transmit(p.now) == []


def test_surum_uzlasmasi():
    def fresh():
        q = QuicConnection("h.example", "chrome_158", fp.browser_for("chrome_158"))
        q.start(0.0)
        q.transmit(0.0)
        return q

    def vn(q, versions, scid=None, dcid=b""):
        scid = q.dcid if scid is None else scid
        return (b"\x80\0\0\0\0" + bytes((len(dcid),)) + dcid + bytes((len(scid),)) + scid
                + b"".join(v.to_bytes(4, "big") for v in versions))
    q = fresh()
    q.receive(vn(q, [0x6B3343CF]), 0.1)
    assert q.closed and "version 1" in q.closed.reason
    for make in (lambda q: vn(q, [0x6B3343CF, 1]), lambda q: vn(q, [0x6B3343CF], scid=b"baskasi1"),
                 lambda q: vn(q, [])):
        q = fresh()
        q.receive(make(q), 0.1)
        assert q.closed is None


def test_retry_bir_kez_ve_dogrulanir():
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    q = QuicConnection("h.example", "chrome_158", fp.browser_for("chrome_158"))
    q.start(0.0)
    hello = sum(len(d) for d in q.transmit(0.0))
    odcid = q.dcid

    def retry(token, scid=b"YENISCID", tag=None):
        body = b"\xf0\0\0\0\1\0" + bytes((len(scid),)) + scid + token
        good = AESGCM(pk._RETRY_KEY).encrypt(pk._RETRY_NONCE, b"", bytes((len(odcid),)) + odcid + body)
        return body + (tag or good)
    q.receive(retry(b"t" * 90, tag=bytes(16)), 0.1)
    assert q.dcid == odcid
    q.receive(retry(b"t" * 90), 0.1)
    assert q.dcid == b"YENISCID" and q._token == b"t" * 90
    again = q.transmit(0.1)
    assert len(again) >= 2 and {len(d) for d in again} == {1250} and hello == 2500
    assert all(pk.parse_header(d, 0, 0).token == b"t" * 90 for d in again)
    q.receive(retry(b"u" * 10, scid=b"IKINCI"), 0.2)
    assert q.dcid == b"YENISCID"
