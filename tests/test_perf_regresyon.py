"""Sıcak yol performans regresyon testleri (zamanlama YOK: sistem çağrısı, TLS
record'u ve frame sayıları ile algoritmik davranış ölçülür; bkz. docs/performance.md)."""
import asyncio
import os
import random
import re
import struct

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import fasthttpc.models.urls as urls_module
from fasthttpc import _backend as B
from fasthttpc.fingerprint import (drop_h2_only_defaults, h1_header_list, merge_default_headers, order_h1,
                                   request_headers)
from fasthttpc.models.headers import Headers
from fasthttpc.models.urls import URL
from fasthttpc.protocol.async_h2 import AsyncHttp2Connection
from fasthttpc.protocol.http2_parser import (
    HpackDecoder, HpackDecodingError, HpackEncoder, Http2ConnectionError, _hpack_huffman_decode,
    _huffman_decode_bits, hpack_huffman_encode,
    WU_BATCH_MAX, FrameType, HTTP2Frame, Http2Connection, h2_for_profile, h2_setting, h2_wu_thresholds,
)
from fasthttpc.security.tls_adapter import EncryptedSocket, _nonce
from fasthttpc.tls13._records import RecordQueue
from fasthttpc.tls13.async_stream import AsyncTLSStream
from fasthttpc.tls13.events import ApplicationData


# ------------------------------------------------------------------ record katmanı
class _Sock:
    def __init__(self, data=b""):
        self.data, self.pos, self.recv_calls, self.sent = data, 0, 0, []

    def recv(self, n):
        self.recv_calls += 1
        out = self.data[self.pos:self.pos + n]
        self.pos += len(out)
        return out

    def sendall(self, b):
        self.sent.append(bytes(b))


def _state():
    k, iv = os.urandom(16), os.urandom(12)
    return {"is_tls13": True, "using_app_keys": True, "cipher_name": "AES",
            "app_server_write_key": k, "app_server_write_iv": iv,
            "app_client_write_key": k, "app_client_write_iv": iv,
            "app_server_seq_num": 0, "app_client_seq_num": 0}


def test_nonce_rfc8446_ile_ayni():
    iv = os.urandom(12)
    for seq in (0, 1, 255, 2 ** 32 + 7, 2 ** 64 - 1):
        eski = bytes(a ^ b for a, b in zip(iv, b"\x00" * 4 + seq.to_bytes(8, "big")))
        assert _nonce(iv, seq) == eski


def test_tam_boy_recordlar_az_sistem_cagrisiyla_okunur():
    """16 KiB'lik okuma her tam boy record'u iki recv()'e bölüyordu; artık
    toplam/64 KiB civarı çağrı yeter (O(veri/recv_boyu))."""
    st = _state()
    aead = AESGCM(st["app_server_write_key"])
    n, size = 64, 16384
    wire = bytearray()
    for seq in range(n):
        inner = bytes([seq % 256]) * size + b"\x17"
        h = struct.pack("!BHH", 0x17, 0x0303, len(inner) + 16)
        wire += h + aead.encrypt(_nonce(st["app_server_write_iv"], seq), inner, h)
    sock = _Sock(bytes(wire))
    es = EncryptedSocket(sock, st)
    for seq in range(n):
        assert es.recv_record() == (bytes([seq % 256]) * size, 0x17)
    assert sock.recv_calls <= len(wire) // EncryptedSocket._BULK + 3
    assert es._r == es._w


def test_send_record_tek_sendall_ve_dogru_sifreli():
    st = _state()
    sock = _Sock()
    es = EncryptedSocket(sock, st)
    es.send_record(b"merhaba")
    assert len(sock.sent) == 1
    rec = sock.sent[0]
    pt = AESGCM(st["app_client_write_key"]).decrypt(_nonce(st["app_client_write_iv"], 0), rec[5:], rec[:5])
    assert pt == b"merhaba\x17"


# ------------------------------------------------------------------ HTTP/2 akış kontrolü
class _Rec:
    """send_record'ları ayrı ayrı kaydeden, verilen frame'leri teker teker döndüren soket."""

    def __init__(self, frames):
        self.incoming = [f.serialize() for f in frames]
        self.out: list[bytes] = []

    def send_record(self, data, content_type=0x17, use_app_keys=True):
        self.out.append(bytes(data))

    def recv_record(self, skip_post_handshake=False):
        return self.incoming.pop(0), 23


def _parse(buf):
    pos, out = 0, []
    while pos + 9 <= len(buf):
        n = int.from_bytes(buf[pos:pos + 3], "big")
        out.append(HTTP2Frame.parse(buf[pos:pos + 9 + n]))
        pos += 9 + n
    assert pos == len(buf)
    return out


def _download(profile, body, ack=False):
    frames = [HTTP2Frame(0, FrameType.SETTINGS, 0, 0, b""), HTTP2Frame(1, FrameType.HEADERS, 0x4, 1, b"\x88")]
    for i in range(0, len(body), 16384):
        p = body[i:i + 16384]
        frames.append(HTTP2Frame(len(p), FrameType.DATA, 1 if i + 16384 >= len(body) else 0, 1, p))
    n_data = len(frames) - 2
    if ack:
        frames.insert(1, HTTP2Frame(0, FrameType.SETTINGS, 1, 0, b""))
    sock = _Rec(frames)
    conn = Http2Connection(sock, profile=profile)
    status, _h, got = conn.request("GET", "x", "/", [])
    assert status == 200 and got == body
    wu_records = [r for r in sock.out if _parse(r) and all(f.type == FrameType.WINDOW_UPDATE for f in _parse(r))]
    wus = [(f.stream_id, struct.unpack("!I", f.payload)[0]) for r in wu_records for f in _parse(r)]
    return n_data, wu_records, wus


def test_varsayilan_profil_her_data_icin_tek_record():
    """65535 pencerede davranış aynı (her DATA'da kredi), ama bağlantı + stream
    WINDOW_UPDATE'i iki ayrı record yerine TEK record'da gider."""
    body = os.urandom(200_000)
    n_data, recs, wus = _download(None, body)
    assert len(recs) == n_data
    assert sum(n for sid, n in wus if sid == 0) == len(body)
    # Son DATA stream'i kapatır: yalnız bağlantı kredisi.
    assert [len(_parse(r)) for r in recs] == [2] * (n_data - 1) + [1]


@pytest.mark.parametrize("profile", ["chrome_131", "firefox_133", "safari_18"])
def test_buyuk_pencerede_window_update_toplanir(profile):
    """Tarayıcı profillerinde kredi eşikte toplu verilir: record sayısı frame
    sayısıyla değil, veri/eşik ile orantılı; bağlantı kredisi eksiksiz geri verilir."""
    body = os.urandom(1 << 20)
    n_data, recs, wus = _download(profile, body)
    t_conn, t_stream = h2_wu_thresholds(h2_for_profile(profile))
    assert 1 < t_stream <= WU_BATCH_MAX and 1 < t_conn <= WU_BATCH_MAX
    assert len(recs) <= len(body) // min(t_conn, t_stream) + 1
    assert len(recs) < n_data
    assert sum(n for sid, n in wus if sid == 0) == len(body)


@pytest.mark.parametrize("profile", ["chrome_131", "firefox_133", "safari_18"])
def test_settings_onayindan_sonra_kredi_pencerenin_yarisinda(profile):
    """Eş pencereleri onayladıysa tarayıcı gibi: pencerenin yarısı tüketilmeden WINDOW_UPDATE yok."""
    h2 = h2_for_profile(profile)
    t_conn, t_stream = h2_wu_thresholds(h2, acked=True)
    assert t_stream == h2_setting(h2, 0x4, 65535) // 2 > WU_BATCH_MAX
    _n, recs, _w = _download(profile, os.urandom(min(t_conn, t_stream) - 1), ack=True)
    assert recs == []
    size = t_stream * 2 + 200_000
    _n, _r, wus = _download(profile, os.urandom(size), ack=True)
    stream = [n for sid, n in wus if sid]
    assert 2 <= len(stream) <= size // t_stream and min(stream) >= t_stream


def test_varsayilan_profil_esigi_bir():
    assert h2_wu_thresholds(h2_for_profile(None)) == h2_wu_thresholds(h2_for_profile(None), acked=True) == (1, 1)


# ------------------------------------------------------------------ Headers
def test_headers_listeden_kurulum_dogrusal(monkeypatch):
    """Kurulum her başlık için listeyi baştan kuran __setitem__'ı çağırmaz (O(n^2) idi)."""
    calls = []
    orig = Headers.__setitem__
    monkeypatch.setattr(Headers, "__setitem__", lambda self, k, v: (calls.append(k), orig(self, k, v)))
    items = [(f"X-H{i}", str(i)) for i in range(500)] + [("x-h3", "son")]
    h = Headers(items)
    assert calls == []
    assert len(h) == 500 and h["X-H3"] == "son" and list(h)[3] == "x-h3"
    assert Headers(dict(items[:3]))["x-h1"] == "1"


# ------------------------------------------------------------------ hızlı yollar = genel yol
def test_simple_url_genel_ayristiriciyla_ayni(monkeypatch):
    """Düzenli ifadeli kısa yol, kapatıldığında çalışan genel yolla aynı sonucu verir."""
    rnd = random.Random(7)
    parts = ["http://", "https://", "HTTPS://", "a.b", "A-1.com", "127.0.0.1", "[::1]", "ı.com", "u:p@h", ":80", ":443",
             ":0", ":99999", "/", "/x;p=1", "/a b", "/ç", "?", "?q=1;2", "?a=%20#", "#f", "..", "//", "%zz", "\n", "-"]
    def parse(u):
        try:
            x = URL(u)
        except ValueError as e:
            return type(e), str(e)
        return x.scheme, x.host, x.port, x.path, x.raw_query, x.raw_path, x.username, x.password, x.origin
    urls = [rnd.choice(parts[:3]) + "".join(rnd.choices(parts[3:], k=rnd.randrange(1, 5))) for _ in range(4000)]
    quick = [parse(u) for u in urls]
    assert sum(bool(urls_module._SIMPLE.fullmatch(u)) for u in urls) > 100
    monkeypatch.setattr(urls_module, "_SIMPLE", re.compile(r"(?!)"))
    assert quick == [parse(u) for u in urls]


def test_url_son_parcasindaki_parametre_gider():
    assert URL("https://a.b/sayfa;jsessionid=1?q=2").raw_path == b"/sayfa;jsessionid=1?q=2"


@pytest.mark.parametrize("profile", [None, "default", "chrome_158", "firefox_160", "safari_27"])
def test_hazir_basliklar_genel_yolla_ayni(profile):
    for given in ({}, {"User-Agent": "x"}, {"accept": None, "X-A": "1"}, {"ACCEPT-LANGUAGE": "tr", "b": "ü"},
                  [("X", "1"), ("x", "2")]):
        want = Headers(merge_default_headers(profile, given))
        got = request_headers(profile, given)
        assert got.raw == want.raw
        pairs = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in want.raw]
        h1 = order_h1(profile, drop_h2_only_defaults(profile, pairs))
        assert [(k.decode("latin-1"), v.decode("latin-1")) for k, v in h1_header_list(profile, got)] == h1


def test_huffman_bayt_bayt_bit_bit_ile_ayni():
    rnd = random.Random(5)

    def run(fn, data):
        try:
            return fn(data)
        except HpackDecodingError as e:
            return str(e)
    for i in range(20000):
        data = (hpack_huffman_encode(rnd.randbytes(rnd.randrange(20))) if i % 2 else rnd.randbytes(rnd.randrange(9)))
        if i % 7 == 0:
            data = data[:-1]
        assert run(_hpack_huffman_decode, data) == run(_huffman_decode_bits, data)


def test_hpack_hazir_indeksler_tablo_degisince_yenilenir():
    """Yinelenen başlık blokları, araya giren yeni başlıklar ve tablo küçülmesiyle çözücüde aynı çıkar."""
    rnd = random.Random(11)
    enc, dec = HpackEncoder(), HpackDecoder()
    base = [(":method", "GET"), (":path", "/"), ("user-agent", "u" * 90), ("accept", "*/*")]
    for i in range(600):
        block = base + [(f"x-{rnd.randrange(40)}", str(rnd.randrange(6)) * rnd.randrange(1, 60))
                        for _ in range(rnd.randrange(3))]
        if i % 97 == 50:
            enc.set_peer_table_size(rnd.choice([0, 200, 4096]))
        assert dec.decode(enc.encode(block)) == block


# ------------------------------------------------------------------ async: eş zamanlı yazım
def test_ayni_turda_baslayan_h2_istekleri_tek_gonderimde():
    """Aynı döngü turundaki HEADERS'lar tek writelines'ta çıkar; arkasından gelen yazım öne geçemez."""
    async def main():
        class S:
            def __init__(self):
                self.calls, self.gate = [], asyncio.Event()
            async def read(self, n):
                await self.gate.wait()
                return b""
            def write(self, d):
                self.calls.append([bytes(d)])
            def writelines(self, parts):
                self.calls.append([bytes(p) for p in parts])
            async def drain(self):
                pass
            def close(self):
                self.gate.set()
            async def wait_closed(self):
                pass
        s = S()
        c = AsyncHttp2Connection(s, profile="chrome_158")
        await c.start()
        s.calls.clear()
        tasks = [asyncio.ensure_future(c.request("GET", "a", f"/{i}", [])) for i in range(5)]
        post = asyncio.ensure_future(c.request("POST", "a", "/p", [], b"govde"))
        last = asyncio.ensure_future(c.request("GET", "a", "/son", []))
        await asyncio.sleep(0.01)
        assert [len(x) for x in s.calls] == [5, 1, 1, 1]
        ids = [int.from_bytes(f[5:9], "big") for call in s.calls for f in call]
        assert ids == [1, 3, 5, 7, 9, 11, 13, 11] or ids == [1, 3, 5, 7, 9, 11, 11, 13]
        s.calls.clear()                              # uzun sıra parçalanır, ilk istekler sonuncuyu beklemez
        tasks += [asyncio.ensure_future(c.request("GET", "a", f"/{i}", [])) for i in range(20)]
        await asyncio.sleep(0.01)
        assert [len(x) for x in s.calls] == [8, 8, 4]
        ids = [int.from_bytes(f[5:9], "big") for call in s.calls for f in call]
        assert ids == list(range(15, 55, 2))
        await c.close()
        res = await asyncio.gather(*tasks, post, last, return_exceptions=True)
        assert all(isinstance(r, Http2ConnectionError) for r in res)
    asyncio.run(main())


def test_wait_ready_beklemeyen_ve_bekleyen():
    async def main():
        loop = asyncio.get_running_loop()

        async def ready():
            return 7
        made = []
        orig = loop.call_later
        loop.call_later = lambda *a, **k: (made.append(a), orig(*a, **k))[1]
        assert await B.wait_ready(ready(), 5) == 7 and made == []       # zamanlayıcı kurulmadı
        fut = loop.create_future()

        async def waits():
            try:
                return await fut
            finally:
                made.append("temiz")
        t = asyncio.ensure_future(B.wait_ready(waits(), 5))
        await asyncio.sleep(0)
        fut.set_result(3)
        assert await t == 3 and made[-1] == "temiz"
        fut = loop.create_future()
        with pytest.raises(asyncio.TimeoutError):
            await B.wait_ready(waits(), 0.02)
        assert made[-1] == "temiz"
        fut = loop.create_future()
        t = asyncio.ensure_future(B.wait_ready(waits(), 5))
        await asyncio.sleep(0)
        t.cancel()
        with pytest.raises(asyncio.CancelledError):
            await t
        fut = loop.create_future()
        t = asyncio.ensure_future(B.wait_ready(waits(), None))
        await asyncio.sleep(0)
        fut.set_exception(OSError("x"))
        with pytest.raises(OSError):
            await t
    asyncio.run(main())


def test_bos_tls_kaydi_async_okumada_eof_sayilmaz():
    stream = AsyncTLSStream.__new__(AsyncTLSStream)
    stream._appbuf, stream._eof, stream._inbox = bytearray(), False, None
    stream._records = RecordQueue()
    stream._records.extend([ApplicationData(b""), ApplicationData(b"veri")])
    assert asyncio.run(stream.read(100)) == b"veri"
    stream._records.extend([ApplicationData(b"a" * 10), ApplicationData(b"b" * 10)])
    assert asyncio.run(stream.read(15)) == b"a" * 10 + b"b" * 5 and asyncio.run(stream.read(15)) == b"b" * 5
