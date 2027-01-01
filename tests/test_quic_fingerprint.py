"""QUIC parmak izi: kendi ürettiğimiz ilk datagramlar çözülüp tarayıcı yakalamalarındaki değerlerle
karşılaştırılır (kaynaklar: fasthttpc/http3/fingerprint.py)."""
import hashlib
import struct

import pytest

from fasthttpc.http3 import fingerprint as fp
from fasthttpc.http3.quic import packet as pk
from fasthttpc.http3.quic.connection import QuicConnection
from fasthttpc.security.keyshare import HAVE_MLKEM

GREASE16 = {0x0A0A + 0x1010 * i for i in range(16)}


def first_flight(profile, host="www.example.com", **kw):
    """(datagramlar, [(paket no, no uzunluğu, [(tür, uzaklık, boy)...])], ClientHello, başlık)"""
    q = QuicConnection(host, profile, fp.browser_for(profile), **kw)
    q.start(0.0)
    datagrams = q.transmit(0.0)
    keys = None
    packets, crypto = [], {}
    for d in datagrams:
        h = pk.parse_header(d, 0, 0)
        keys = keys or pk.initial_keys(h.dcid)[0]
        first, number, header, sealed = pk.unprotect(keys, d, 0, h, -1)
        p = keys.open(number, header, sealed)
        assert p is not None
        at, frames = 0, []
        while at < len(p):
            if p[at] in (0, 1):
                start = at
                while at < len(p) and p[at] == p[start] and (p[at] == 0 or at == start):
                    at += 1
                frames.append(("ping" if p[start] else "pad", 0, at - start))
                continue
            assert p[at] == 6
            offset, at = pk.get_varint(p, at + 1)
            size, at = pk.get_varint(p, at)
            crypto[offset] = p[at:at + size]
            frames.append(("crypto", offset, size))
            at += size
        packets.append((number, (first & 3) + 1, frames, h))
    hello = b""
    while len(hello) in crypto:
        hello += crypto[len(hello)]
    assert len(hello) == sum(map(len, crypto.values())) == 4 + int.from_bytes(hello[1:4], "big")
    return datagrams, packets, hello, q


def parse_hello(hello):
    at = 4 + 2 + 32
    session, at = hello[at + 1:at + 1 + hello[at]], at + 1 + hello[at]
    n = struct.unpack("!H", hello[at:at + 2])[0]
    suites = list(struct.unpack(f"!{n // 2}H", hello[at + 2:at + 2 + n]))
    at += 2 + n
    at += 1 + hello[at] + 2
    exts = []
    while at < len(hello):
        kind, size = struct.unpack("!HH", hello[at:at + 4])
        exts.append((kind, hello[at + 4:at + 4 + size]))
        at += 4 + size
    return session, suites, exts


def parameters(raw):
    at, out = 0, []
    while at < len(raw):
        key, at = pk.get_varint(raw, at)
        size, at = pk.get_varint(raw, at)
        out.append((key, raw[at:at + size]))
        at += size
    return out


def u16s(raw):
    return list(struct.unpack(f"!{len(raw) // 2}H", raw))


def ja4(hello):
    _, suites, exts = parse_hello(hello)
    short = lambda s: hashlib.sha256(s.encode()).hexdigest()[:12]      # noqa: E731
    kinds = [k for k, _ in exts if k not in GREASE16]
    suites = [s for s in suites if s not in GREASE16]
    sigalgs = [s for s in u16s(dict(exts)[13][2:]) if s not in GREASE16]
    alpn = dict(exts)[16][3:].decode()
    return (f"q13d{len(suites):02}{len(kinds):02}{alpn[0]}{alpn[-1]}"
            f"_{short(','.join(f'{s:04x}' for s in sorted(suites)))}"
            f"_{short(','.join(f'{k:04x}' for k in sorted(kinds) if k not in (0, 16)) + '_' + ','.join(f'{s:04x}' for s in sigalgs))}")


CHROMIUM_PARAMETERS = {0x01: 30000, 0x03: 1472, 0x04: 15728640, 0x05: 6291456, 0x06: 6291456, 0x07: 6291456,
                       0x08: 100, 0x09: 103, 0x20: 65536}


def test_chrome_ja4_foxio_degeriyle_ayni():
    """FoxIO'nun ve üç ayrı yakalama deposunun Chrome QUIC için verdiği JA4."""
    assert ja4(first_flight("chrome_158")[2]) == "q13d0312h3_55b375c5d22e_178839b6cec1"


def test_edge_trust_anchors_olmadan():
    assert ja4(first_flight("edge_159")[2]) == "q13d0311h3_55b375c5d22e_653d80c3fe9d"    # [C147] ile aynı


@pytest.mark.parametrize("profile", ["chrome_158", "chrome_158_android", "edge_159"])
def test_chromium_client_hello(profile):
    _, _, hello, _ = first_flight(profile)
    session, suites, exts = parse_hello(hello)
    e = dict(exts)
    assert session == b"" and suites == [0x1301, 0x1302, 0x1303]
    assert not GREASE16 & {k for k, _ in exts}
    assert e[16] == e[0x44CD] == b"\x00\x03\x02h3"
    assert u16s(e[43][1:]) == [0x0304]
    assert u16s(e[13][2:]) == [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201]
    groups = [0x11EC, 0x1D, 0x17, 0x18] if HAVE_MLKEM else [0x1D, 0x17, 0x18]
    assert u16s(e[10][2:]) == groups
    assert (0xCA34 in e) == (profile != "edge_159")
    assert e[0xFE0D][:1] == b"\x00"


def test_chromium_tasima_parametreleri():
    orders = set()
    for _ in range(20):
        raw = parameters(dict(parse_hello(first_flight("chrome_158")[2])[2])[0x39])
        p = dict(raw)
        for key, value in CHROMIUM_PARAMETERS.items():
            assert pk.get_varint(p.pop(key), 0) == (value, len(pk.put_varint(value)))
        assert p.pop(0x0F) == b"" and p.pop(0x3128) == b"ORIG"
        versions = p.pop(0x11)
        assert versions[:4] == b"\0\0\0\1" and len(versions) == 12
        others = sorted([versions[4:8], versions[8:]])
        assert others[0] == b"\0\0\0\1" and all(b & 15 == 10 for b in others[1])
        (key, value), = p.items()                      # kalan tek parametre GREASE
        assert key % 31 == 27 and len(value) <= 15
        orders.add(tuple(k for k, _ in raw if k != key))
    assert len(orders) > 15                            # her bağlantıda karışık


def test_chromium_ilk_ucus_yakalamadaki_duzende():
    """[C147]: 1250 baytlık iki Initial, numaralar 1 ve 2 (ikincisi 2 bayt), uzunluk alanı 1232,
    ilk pakette ClientHello'nun ilk 55-86 baytı ve sonu, arada PING ve dolgu."""
    shuffled = 0
    for _ in range(30):
        datagrams, packets, hello, _ = first_flight("chrome_158")
        assert [len(d) for d in datagrams] == [1250, 1250]
        assert [(n, size) for n, size, _, _ in packets] == [(1, 1), (2, 2)]
        for d, (_, _, _, h) in zip(datagrams, packets):
            assert d[6 + 8 + 1:][:3] == b"\x00\x44\xd0" and h.end == 1250 and len(h.dcid) == 8 and h.scid == b""
        size = len(hello)
        first = sorted((o, n) for kind, o, n in packets[0][2] if kind == "crypto")
        assert sum(n for _, n in first) == (size - 4) // 2
        end = 0
        for o, n in first:
            if o != end:
                break
            end += n
        assert 55 <= end <= 86                         # baştaki kesintisiz parça
        for _, _, frames, _ in packets:
            crypto = [f for f in frames if f[0] == "crypto"]
            assert 3 <= len(crypto) <= 13 and 2 <= sum(f[0] == "ping" for f in frames) <= 10
            shuffled += [f[1] for f in crypto] != sorted(f[1] for f in crypto)
    assert shuffled > 40


def test_ipv6_datagrami_daha_kucuk():
    assert {len(d) for d in first_flight("chrome_158", ipv6=True)[0]} == {1230}


def test_firefox():
    numbers, dcids = set(), set()
    for _ in range(40):
        datagrams, packets, hello, q = first_flight("firefox_160")
        session, suites, exts = parse_hello(hello)
        assert session == b"" and suites == [0x1301, 0x1303, 0x1302]
        assert [k for k, _ in exts][-2:] == [0x39, 0xFE0D]
        assert [(k, v) for k, v in parameters(dict(exts)[0x39]) if k not in (0x0F, 0x11)] == [
            (k, v if isinstance(v, bytes) else pk.put_varint(v)) for k, v in
            [(1, 30000), (4, 25165824), (5, 12582912), (6, 1048576), (7, 1048576), (8, 100), (9, 100),
             (0x0B, 20), (0x0E, 8), (0x1D, b""), (0xFF02DE1A, 1000), (0x20, 65535)]]
        versions = dict(parameters(dict(exts)[0x39]))[0x11]
        assert versions[:4] == versions[12:] == b"\0\0\0\1" and versions[8:12] == bytes.fromhex("6b3343cf")
        assert len(datagrams) == 2 and {len(d) for d in datagrams} == {1252}
        # Adın ortasından bölünür: önce ikinci yarı, sonra (kalanla) ilk yarı.
        middle = packets[0][2][0][1]
        name = hello.index(b"www.example.com")
        assert name < middle < name + 15
        sent = b"".join(hello[o:o + n] for _, _, frames, _ in packets for _, o, n in frames)
        assert sent == hello[middle:] + hello[:middle]
        assert abs(sum(f[2] for f in packets[0][2]) - len(hello) / 2) <= 1
        assert not any(f[0] == "pad" for _, _, frames, _ in packets for f in frames)
        h = packets[0][3]
        assert len(h.scid) == 3 and packets[1][0] == packets[0][0] + 1
        numbers.add(packets[0][0])
        dcids.add(len(h.dcid))
    assert min(numbers) >= 1 and max(numbers) <= 1024 and len(numbers) > 5
    assert min(dcids) == 8 and max(dcids) > 8


@pytest.mark.parametrize("profile", ["safari_27", "safari_27_ios"])
def test_safari(profile):
    orders = set()
    for _ in range(30):
        datagrams, packets, hello, _ = first_flight(profile)
        session, suites, exts = parse_hello(hello)
        kinds = [k for k, _ in exts]
        assert session == b"" and suites[0] in GREASE16 and suites[1:] == [0x1302, 0x1303, 0x1301]
        assert kinds[0] in GREASE16 and kinds[kinds.index(0x39) + 1] == 0x1B
        assert not {0x17, 0xFF01, 0x0B} & set(kinds)
        p = parameters(dict(exts)[0x39])
        assert {k: v for k, v in p if k != 0x0F} == {k: pk.put_varint(v) for k, v in
                                                     {1: 300000, 4: 16777216, 5: 2097152, 6: 2097152, 7: 2097152,
                                                      9: 8, 14: 64}.items()}
        order = [k for k, _ in p]
        at = order.index(1)
        assert order[at:] + order[:at] == [1, 4, 5, 6, 7, 9, 14, 15]      # döndürülmüş, karışık değil
        orders.add(at)
        assert {len(d) for d in datagrams} == {1200}
        assert [n for n, _, _, _ in packets] == [0, 1]
        assert packets[0][2][0] == ("crypto", 0, 999) and packets[0][2][1][0] == "pad"
    assert len(orders) > 3


def test_eski_profiller_aioquic_ister():
    for name in ("chrome_131", "firefox_133", "default", None):
        assert fp.browser_for(name) is None
    with pytest.raises(ValueError):
        fp.browser_for("chrome_999")
