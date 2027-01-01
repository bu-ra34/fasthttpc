"""
HTTP/2 testleri — sahte bir soket üzerinden, ağ gerektirmeden.

Odak: gönderim tarafı akış kontrolü. Eski kod _conn_window_send'i güncelliyor
ama HİÇ OKUMUYORDU; 65535 byte'tan büyük bir POST sunucudan FLOW_CONTROL_ERROR
almakla sonuçlanıyordu.
"""
import struct

from fasthttpc.protocol.http2_parser import (
    FrameFlags,
    FrameType,
    HTTP2Frame,
    Http2Connection,
)

from fasthttpc.transport.iotimeout import IOTimeouts


class SahteSoket:
    """send_record/recv_record arayüzünü taklit eden test sahtesi."""

    def __init__(self, gelen_frameler=()):
        self.gonderilen = bytearray()
        self._gelen = bytearray()
        for f in gelen_frameler:
            self._gelen += f.serialize()

    def send_record(self, data, content_type=0x17, use_app_keys=True):
        self.gonderilen += data

    def recv_record(self, skip_post_handshake=False):
        if not self._gelen:
            raise ConnectionError("Sahte soketin verisi bitti")
        veri, self._gelen = bytes(self._gelen), bytearray()
        return veri, 23

    def gonderilen_frameler(self):
        """Gönderilen byte akışını frame'lere ayırır (preface hariç)."""
        buf = bytes(self.gonderilen)
        if buf.startswith(b"PRI * HTTP/2.0"):
            buf = buf[24:]
        frames, pos = [], 0
        while pos + 9 <= len(buf):
            length = struct.unpack("!I", b"\x00" + buf[pos:pos + 3])[0]
            frames.append(HTTP2Frame.parse(buf[pos:pos + 9 + length]))
            pos += 9 + length
        return frames


def _window_update(stream_id, increment):
    return HTTP2Frame(4, FrameType.WINDOW_UPDATE, 0, stream_id,
                      struct.pack("!I", increment))


def test_settings_enable_push_kapali():
    """PUSH_PROMISE işlemiyoruz; açık bırakmak sunucuyu boşuna çalıştırır."""
    sock = SahteSoket()
    Http2Connection(sock).send_preface_and_settings()

    settings = [f for f in sock.gonderilen_frameler() if f.type == FrameType.SETTINGS]
    assert settings, "SETTINGS frame'i gönderilmedi"
    payload = settings[0].payload
    ayarlar = {
        struct.unpack("!H", payload[i:i + 2])[0]: struct.unpack("!I", payload[i + 2:i + 6])[0]
        for i in range(0, len(payload) - 5, 6)
    }
    assert ayarlar.get(0x2) == 0, "ENABLE_PUSH kapalı olmalı"
    assert 0x1 in ayarlar, "HEADER_TABLE_SIZE bildirilmeli"


def test_preface_dogru_gonderiliyor():
    sock = SahteSoket()
    Http2Connection(sock).send_preface_and_settings()
    assert bytes(sock.gonderilen).startswith(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")


def test_pencere_asilmadan_veri_gonderilmiyor():
    """65535 byte'lık pencereye 100KB sığmaz; fazlası WINDOW_UPDATE beklemeli."""
    govde = b"x" * 100_000
    sock = SahteSoket(gelen_frameler=[
        _window_update(0, 100_000),
        _window_update(1, 100_000),
    ])
    conn = Http2Connection(sock)
    conn._send_data(conn._open(IOTimeouts(None, None), True), govde)

    data_frames = [f for f in sock.gonderilen_frameler() if f.type == FrameType.DATA]
    toplam = sum(len(f.payload) for f in data_frames)
    assert toplam == len(govde), "gövdenin tamamı gönderilmeli"

    # WINDOW_UPDATE'ten ÖNCE gönderilebilecek azami miktar başlangıç penceresidir
    ilk_parti = 0
    for f in data_frames:
        ilk_parti += len(f.payload)
        if ilk_parti > Http2Connection.DEFAULT_WINDOW:
            break
    assert ilk_parti <= Http2Connection.DEFAULT_WINDOW + 16384, \
        "pencere aşılarak veri gönderilmiş"


def test_pencere_gonderim_sonrasi_azaliyor():
    sock = SahteSoket()
    conn = Http2Connection(sock)
    st = conn._open(IOTimeouts(None, None), True)
    baslangic = conn._conn_window_send

    conn._send_data(st, b"y" * 1000)
    assert conn._conn_window_send == baslangic - 1000
    assert st.send_window == baslangic - 1000


def test_max_frame_size_a_uyuluyor():
    sock = SahteSoket(gelen_frameler=[_window_update(0, 100_000), _window_update(1, 100_000)])
    conn = Http2Connection(sock)
    conn._peer_max_frame = 1024
    conn._send_data(conn._open(IOTimeouts(None, None), True), b"z" * 5000)

    for f in sock.gonderilen_frameler():
        if f.type == FrameType.DATA:
            assert len(f.payload) <= 1024


def test_bos_govde_end_stream_ile_gonderilir():
    sock = SahteSoket()
    conn = Http2Connection(sock)
    conn._send_data(conn._open(IOTimeouts(None, None), True), b"")
    data = [f for f in sock.gonderilen_frameler() if f.type == FrameType.DATA]
    assert len(data) == 1 and data[0].end_stream


def test_stream_idleri_tek_ve_artan():
    conn = Http2Connection(SahteSoket())
    assert [conn._open(IOTimeouts(None, None), True).stream_id for _ in range(3)] == [1, 3, 5]


def test_padded_headers_frame_ayiklanir():
    """Regresyon: Cloudflare/Google PADDED HEADERS gönderiyor, HPACK çöp çıkıyordu."""
    from fasthttpc.protocol.http2_parser import _strip_headers_frame_fields, FrameFlags

    gercek_blok = b"\x88"  # HPACK: :status 200 (statik tablo index 8)
    # PADDED: [pad_len=3][blok][3 byte padding]
    payload = bytes([3]) + gercek_blok + b"\x00\x00\x00"
    frame = HTTP2Frame(len(payload), FrameType.HEADERS, FrameFlags.PADDED, 1, payload)
    assert _strip_headers_frame_fields(frame) == gercek_blok


def test_priority_headers_frame_ayiklanir():
    from fasthttpc.protocol.http2_parser import _strip_headers_frame_fields, FrameFlags

    gercek_blok = b"\x88"
    # PRIORITY: [5 byte priority][blok]
    payload = b"\x00\x00\x00\x01\x10" + gercek_blok
    frame = HTTP2Frame(len(payload), FrameType.HEADERS, FrameFlags.PRIORITY, 1, payload)
    assert _strip_headers_frame_fields(frame) == gercek_blok


def test_padded_ve_priority_birlikte():
    from fasthttpc.protocol.http2_parser import _strip_headers_frame_fields, FrameFlags

    gercek_blok = b"\x88\x0f\x10\x03abc"
    flags = FrameFlags.PADDED | FrameFlags.PRIORITY
    payload = bytes([2]) + b"\x00\x00\x00\x01\x10" + gercek_blok + b"\x00\x00"
    frame = HTTP2Frame(len(payload), FrameType.HEADERS, flags, 1, payload)
    assert _strip_headers_frame_fields(frame) == gercek_blok


def test_padded_data_frame_ayiklanir():
    from fasthttpc.protocol.http2_parser import _strip_data_frame_padding, FrameFlags

    govde = b"merhaba dunya"
    payload = bytes([4]) + govde + b"\x00\x00\x00\x00"
    frame = HTTP2Frame(len(payload), FrameType.DATA, FrameFlags.PADDED, 1, payload)
    assert _strip_data_frame_padding(frame) == govde


def test_paddingsiz_frame_degismez():
    from fasthttpc.protocol.http2_parser import _strip_headers_frame_fields, _strip_data_frame_padding

    blok = b"\x88\x01\x02"
    h = HTTP2Frame(len(blok), FrameType.HEADERS, FrameFlags.END_HEADERS, 1, blok)
    assert _strip_headers_frame_fields(h) == blok
    d = HTTP2Frame(len(blok), FrameType.DATA, 0, 1, blok)
    assert _strip_data_frame_padding(d) == blok


def test_bozuk_padding_hpack_zehirlemez():
    """pad_len payload'dan büyükse boş dönmeli, exception atmamalı."""
    from fasthttpc.protocol.http2_parser import _strip_headers_frame_fields, FrameFlags

    payload = bytes([200]) + b"\x88"  # pad_len=200 ama payload 2 byte
    frame = HTTP2Frame(len(payload), FrameType.HEADERS, FrameFlags.PADDED, 1, payload)
    assert _strip_headers_frame_fields(frame) == b""


def test_newsessionticket_h2_akisini_bozmuyor():
    """KRİTİK regresyon: TLS 1.3'te handshake sonrası gelen NewSessionTicket
    (content_type=22) HTTP/2 verisi sanılıp 'invalid literal for int' hatası
    veriyordu. Cloudflare/Google bunu handshake biter bitmez gönderir.

    Bu test, skip_post_handshake=True sayesinde TLS katmanının NewSessionTicket'ı
    yutup HTTP/2'ye yalnızca gerçek frame'leri verdiğini doğrular.
    """
    import struct

    def h2f(ftype, flags, sid, payload):
        return (struct.pack("!I", len(payload))[1:] + bytes([ftype, flags]) +
                struct.pack("!I", sid) + payload)

    class MockEsock:
        def __init__(self, records):
            self._records = list(records)
            self.sent = bytearray()

        def send_record(self, data, content_type=0x17, use_app_keys=True):
            self.sent += data

        def recv_record(self, skip_post_handshake=False):
            if not self._records:
                raise ConnectionError("veri bitti")
            ct, data = self._records.pop(0)
            while skip_post_handshake and ct == 22:
                if not self._records:
                    raise ConnectionError("veri bitti")
                ct, data = self._records.pop(0)
            return data, ct

    from fasthttpc.protocol.http2_parser import Http2Connection

    settings = h2f(0x4, 0, 0, b"")
    # HPACK statik tablo index 8 = ":status 200"; END_HEADERS|END_STREAM
    headers = h2f(0x1, 0x4 | 0x1, 1, b"\x88")
    newsessionticket = b"\x04\x00\x00\x02\x00\x00"  # ct=22 handshake

    records = [
        (22, newsessionticket),        # araya giren post-handshake mesajı
        (23, settings),                # gerçek h2: SETTINGS
        (23, headers),                 # gerçek h2: HEADERS :status 200
    ]

    conn = Http2Connection(MockEsock(records))
    status, hdrs, body = conn.request("GET", "example.com", "/", [])
    assert status == 200, f"NewSessionTicket akışı bozdu, status={status}"


# ---- GOAWAY (RFC 9113 §6.8) — canlı soak testinde www.debian.org'da bulundu ----

def _goaway(last_sid, err=0):
    return HTTP2Frame(8, FrameType.GOAWAY, 0, 0, struct.pack("!II", last_sid, err))


def _yanit_200(sid):
    # HPACK statik index 8 = ":status 200"; END_HEADERS | END_STREAM
    return HTTP2Frame(1, FrameType.HEADERS, 0x4 | 0x1, sid, b"\x88")


def test_goaway_no_error_ve_stream_kapsaniyorsa_yanit_tamamlanir():
    """Sunucu bakım/boşta kapatma için NO_ERROR + last_stream_id=2^31-1 GOAWAY
    gönderir; devam eden stream TAMAMLANMALI (eskiden ölümcül hata sayılıyordu)."""
    sok = SahteSoket([_goaway(0x7FFFFFFF, 0), _yanit_200(1)])
    conn = Http2Connection(sok)
    status, _h, _b = conn.request("GET", "example.com", "/", [])
    assert status == 200
    assert conn.goaway == (0x7FFFFFFF, 0)


def test_goaway_sonrasi_yeni_stream_acilmaz():
    import pytest
    from fasthttpc.protocol.http2_parser import Http2RefusedError
    sok = SahteSoket([_goaway(1, 0), _yanit_200(1)])
    conn = Http2Connection(sok)
    assert conn.request("GET", "example.com", "/", [])[0] == 200
    with pytest.raises(Http2RefusedError):
        conn.request("GET", "example.com", "/2", [])


def test_goaway_stream_kapsanmiyorsa_islenmedi_hatasi():
    """last_stream_id < bizim stream: sunucu isteği İŞLEMEDİ -> yeniden denenebilir hata."""
    import pytest
    from fasthttpc.protocol.http2_parser import Http2RefusedError
    sok = SahteSoket([_goaway(0, 0)])
    conn = Http2Connection(sok)
    with pytest.raises(Http2RefusedError):
        conn.request("GET", "example.com", "/", [])


def test_goaway_bozuk_payload_baglanti_hatasi():
    import pytest
    from fasthttpc.protocol.http2_parser import Http2ConnectionError, Http2RefusedError
    sok = SahteSoket([HTTP2Frame(2, FrameType.GOAWAY, 0, 0, b"\x00\x00")])
    conn = Http2Connection(sok)
    with pytest.raises(Http2ConnectionError) as ei:
        conn.request("GET", "example.com", "/", [])
    assert not isinstance(ei.value, Http2RefusedError)


def test_session_goaway_islenmeyen_istegi_yeni_baglantida_tekrarlar(monkeypatch):
    """Session: GOAWAY ile işlenmeyen h2 isteği (POST dahil) yeni bağlantıda bir kez
    yeniden denenir; GOAWAY almış bağlantı havuza geri konmaz."""
    from fasthttpc import Session
    from fasthttpc.protocol.http2_parser import Http2RefusedError

    cagri = []

    class FakeH2:
        def __init__(self, red):
            self.red = red
            self.goaway = (0, 0) if red else None

        def request(self, **kw):
            cagri.append((self.red, kw["method"]))
            if self.red:
                raise Http2RefusedError("stream 1 işlenmedi")
            return 200, [], b"ok"

    class FakeConn:
        def __init__(self, red):
            self.tls_established = True
            self.h2_conn = FakeH2(red)
            self.closed = self.opening = False
            # Session her istekte zaman aşımını bağlantıya uygular (_arm_timeouts)
            self.conn_data = {}
            self.is_closed = False
            self.socket = type("S", (), {"raw_socket": type("R", (), {"settimeout": lambda self, t: None})()})()

        def close(self):
            self.closed = True

    conns = [FakeConn(True), FakeConn(False)]
    verilen, iade = [], []
    s = Session(impersonate="chrome_131")
    monkeypatch.setattr(s.pool, "acquire", lambda url, timeout=None, **kw: verilen.append(conns[len(verilen)]) or verilen[-1])
    monkeypatch.setattr(s.pool, "release", lambda c: iade.append(c))
    r = s.post("https://example.com/", data=b"x")
    assert r.status_code == 200
    assert cagri == [(True, "POST"), (False, "POST")]
    assert conns[0].closed and not conns[1].closed
    assert iade == conns
