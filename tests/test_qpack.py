"""QPACK (RFC 9204): Ek B örnekleri, sınırlar ve rastgele kodlayıcıyla karşılaştırma."""
import random

import pytest

from fasthttpc.http3 import qpack
from fasthttpc.http3.qpack import Blocked, Decoder, QpackError, encode, put_int, put_string

h = bytes.fromhex


def test_ek_b():
    """RFC 9204 Ek B.1-B.5: aynı çözücüde art arda."""
    d = Decoder(220, 10, 65536)
    assert d.decode(0, h("0000510b2f696e6465782e68746d6c")) == [(b":path", b"/index.html")]
    assert d.out == b""
    d.feed(h("3fbd01c00f7777772e6578616d706c652e636f6dc10c2f73616d706c652f70617468"))
    assert d.decode(4, h("03811011")) == [(b":authority", b"www.example.com"), (b":path", b"/sample/path")]
    assert d.out == h("84")
    d.feed(h("4a637573746f6d2d6b65790c637573746f6d2d76616c7565"))
    d.report_inserts()
    assert d.out == h("8401")
    with pytest.raises(Blocked):
        d.decode(8, h("05 00 80 c1 81".replace(" ", "")))
    d.feed(h("02"))
    (sid, section), = d.unblocked()
    assert sid == 8 and d.decode(8, section) == [
        (b":authority", b"www.example.com"), (b":path", b"/"), (b"custom-key", b"custom-value")]
    assert d.out == h("840188")
    d.cancel(12)
    assert d.out == h("8401884c")
    d.feed(h("810d637573746f6d2d76616c756532"))
    assert d.inserted == 5 and d._size == 215 and d._entries[-1] == (b"custom-key", b"custom-value2")


def test_statik_kodlama():
    fields = [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.example"), (b":path", b"/"),
              (b"accept-encoding", b"gzip, deflate, br"), (b"x-ozel", b"\xff\x00"), (b"bos", b"")]
    raw = encode(fields)
    assert raw[:4] == b"\x00\x00\xd1\xd7" and Decoder(0, 0, 65536).decode(0, raw) == fields


@pytest.mark.parametrize("section", [
    "", "00", "0000ff", "0000ff24", "00008a", "000051", "00005105", "0000c0ffffffffffffffffffff01",
    "000027ff", "01", "0100", "ff00", "0000100a", "00000a00"])
def test_bozuk_bolum(section):
    with pytest.raises(QpackError):
        Decoder(0, 0, 65536).decode(0, h(section))


@pytest.mark.parametrize("instruction", ["3fe11f", "ff24 00", "80 00", "00", "c0 03616263"])
def test_bozuk_komut(instruction):
    d = Decoder(4096, 0, 65536)
    if instruction != "3fe11f":
        d.feed(h("20"))                                  # tablo boyutu 0: hiçbir şey eklenemez
    else:
        instruction = "3fe21f"                           # 4097 > 4096
    with pytest.raises(QpackError):
        d.feed(h(instruction.replace(" ", "")))


def test_sinirlar():
    d = Decoder(4096, 1, 100)
    with pytest.raises(QpackError, match="larger"):
        d.decode(0, encode([(b"a", b"b" * 40), (b"c", b"d" * 40)]))
    with pytest.raises(QpackError, match="longer"):
        d.decode(0, b"\0\0\x50" + put_string(b"\xff" * 200, 7, 0))
    for sid in (0, 4):
        with pytest.raises(Blocked if sid == 0 else QpackError):
            d.decode(sid, h("0200"))
    with pytest.raises(QpackError):
        d.feed(b"\x40" + b"\x7f" + b"\xff" * 20)
    d = Decoder(4096, 1, 100)
    with pytest.raises(QpackError):                      # bitmeyen komut bellekte büyüyemez
        for _ in range(100):
            d.feed(b"\x5f\xff" + b"\x7f" * 200)


def test_onaylanan_giristen_sonrasina_basvurulamaz():
    d = Decoder(4096, 0, 65536)
    d.feed(h("3fe11f") + b"\x41a\x01b" + b"\x41c\x01d")
    assert d.decode(0, h("0300") + b"\x80\x81") == [(b"c", b"d"), (b"a", b"b")]
    with pytest.raises(QpackError):
        d.decode(0, h("0200") + b"\x10")                 # gereken ekleme 1, ikinci girişe başvuru


def test_rastgele_dinamik_kodlayici():
    """Basit bir dinamik kodlayıcının ürettiği her şey, akışlar rastgele bölünse de çözülür."""
    rng = random.Random(4)
    for _ in range(40):
        cap = rng.choice([64, 200, 1000, 4096])
        d = Decoder(cap, 100, 1 << 20)
        out, table, inserted, size = bytearray(put_int(cap, 5, 0x20)), [], 0, 0
        for sid in range(0, 4 * rng.randint(1, 60), 4):
            fields, body, need = [], b"", 0
            base = inserted
            for _ in range(rng.randint(1, 6)):
                name, value = b"n%d" % rng.randrange(6), b"v" * rng.randrange(20)
                fields.append((name, value))
                live = {pair: i for i, pair in table}
                if (name, value) in live and rng.random() < 0.7:
                    i = live[(name, value)]
                elif size_of(name, value) <= cap and rng.random() < 0.6:
                    out += put_string(name, 5, 0x40) + put_string(value, 7, 0)
                    i, inserted = inserted, inserted + 1
                    table.append((i, (name, value)))
                    size += size_of(name, value)
                    while size > cap:
                        size -= size_of(*table.pop(0)[1])
                else:
                    body += put_string(name, 3, 0x20) + put_string(value, 7, 0)
                    continue
                need = max(need, i + 1)
                body += put_int(base - 1 - i, 6, 0x80) if i < base else put_int(i - base, 4, 0x10)
            oldest = table[0][0] if table else inserted
            if need and any_evicted(body, oldest, base):
                body, need = b"".join(put_string(n, 3, 0x20) + put_string(v, 7, 0) for n, v in fields), 0
            full = 2 * (cap // 32)
            head = put_int(need % full + 1 if need else 0, 8, 0)
            head += put_int(base - need, 7, 0) if base >= need else put_int(need - base - 1, 7, 0x80)
            # Çözücü bu noktaya kadarki komutları alınca bölümü çözebilmeli.
            stream = bytes(out)
            out.clear()
            late = rng.random() < 0.5
            if not late:
                feed(d, stream, rng)
            try:
                got = d.decode(sid, head + body if need else h("0000") + body)
            except Blocked:
                assert late
                feed(d, stream, rng)
                (ready, section), = d.unblocked()
                assert ready == sid
                got = d.decode(sid, section)
            else:
                if late:
                    feed(d, stream, rng)
            assert got == fields and d.inserted == inserted


def size_of(name, value):
    return len(name) + len(value) + 32


def any_evicted(body, oldest, base):
    """Bölümde anılan bir giriş aynı bölüm kurulurken tablodan düştüyse statik biçime dönülür."""
    pos = 0
    while pos < len(body):
        b = body[pos]
        if b & 0x80:
            index, pos = qpack.get_int(body, pos, 6)
            if base - 1 - index < oldest:
                return True
        elif b & 0x10 and not b & 0x60:
            index, pos = qpack.get_int(body, pos, 4)
            if base + index < oldest:
                return True
        else:
            _, pos = qpack.get_string(body, pos, 3, 1 << 20)
            _, pos = qpack.get_string(body, pos, 7, 1 << 20)
    return False


def feed(d, data, rng):
    at = 0
    while at < len(data):
        n = rng.randint(1, 30)
        d.feed(data[at:at + n])
        at += n
