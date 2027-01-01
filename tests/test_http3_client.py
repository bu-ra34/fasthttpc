"""Kendi HTTP/3 istemcimiz: sunucu ihlalleri (G/Ç yok) ve Go'nun HTTP/3 sunucusuyla uçtan uca."""
import asyncio
import collections
import hashlib
import json
import socket
import time

import pytest

from fasthttpc import AsyncSession, ConnectError, Session
from fasthttpc.http3 import Http3Options, client, qpack
from fasthttpc.http3 import fingerprint as fp
from fasthttpc.http3.base import Http3ConnectError, Http3Error, Http3RequestRefused
from fasthttpc.http3.client import BrowserH3Core, _frame
from fasthttpc.http3.quic.connection import Closed
from fasthttpc.http3.quic.packet import get_varint, put_varint
from fasthttpc.security.cert_validator import CertificateValidationError

from go_h3_server import HOST, BadNetwork, GoH3Server

PROFILES = ["chrome", "edge", "firefox", "safari"]


# -- HTTP/3 katmanı, sahte QUIC ile ------------------------------------------------------

class FakeQuic:
    def __init__(self):
        self.events = collections.deque()
        self.streams, self.sent, self.cancelled, self.closed = {}, {}, {}, None
        self._next = [0, 2]

    def open_stream(self, unidirectional=False):
        sid = self._next[unidirectional]
        self._next[unidirectional] += 4
        self.streams[sid], self.sent[sid] = True, b""
        return sid

    def send(self, sid, data, fin=False):
        self.sent[sid] += bytes(data)

    def cancel(self, sid, code):
        self.cancelled[sid] = code

    def close(self, code=0, reason="", application=True):
        self.closed = (code, reason)


def fake_core(profile="chrome_158"):
    c = BrowserH3Core("h.example", 443, ca_path=None, impersonate=profile, browser=fp.browser_for(profile),
                      clock=time.monotonic)
    c.quic = FakeQuic()
    event(c, "handshake")
    return c


def event(c, *e):
    c.quic.events.append(e)
    c._pump()


def request(c, method="GET", headers=(), body=b""):
    return c.send_request(method, "h.example", "/", list(headers), body)


def reply(c, st, raw, fin=False):
    event(c, "data", st.stream_id, raw, fin)


def section(*fields, status=b"200"):
    return _frame(client.HEADERS, qpack.encode([(b":status", status), *fields]))


def frames(raw):
    at, out = 0, []
    while at < len(raw):
        kind, at = get_varint(raw, at)
        size, at = get_varint(raw, at)
        out.append((kind, raw[at:at + size]))
        at += size
    return out


def settings_of(c):
    raw = frames(c.quic.sent[2][1:])[0][1]
    at, out = 0, []
    while at < len(raw):
        k, at = get_varint(raw, at)
        v, at = get_varint(raw, at)
        out.append((k, v))
    return out


def test_denetim_akisi_tarayicininki():
    c = fake_core("chrome_158")
    assert c.quic.sent[2][:1] == b"\0"
    s = settings_of(c)
    assert s[:4] == [(1, 65536), (6, 262144), (7, 100), (0x33, 1)] and len(s) == 5 and s[4][0] % 31 == 2
    kind, body = frames(c.quic.sent[2][1:])[1]
    assert kind % 31 == 2 and len(body) <= 3
    assert list(c.quic.sent) == [2]                                # çözücü akışı gerekene dek açılmaz
    c = fake_core("firefox_160")
    assert settings_of(c) == [(1, 65536), (7, 20), (0x2B603742, 0), (0xFFD277, 1), (0x33, 1), (8, 1)]
    assert c.quic.sent[6] == b"\x02" and c.quic.sent[10] == b"\x03"
    c = fake_core("safari_27")
    s = settings_of(c)
    assert s[:2] == [(1, 16383), (7, 100)] and s[2][0] % 31 == 2 and len(frames(c.quic.sent[2][1:])) == 1


@pytest.mark.parametrize("profile,pseudo", [("chrome_158", b"masp"), ("edge_159", b"masp"),
                                            ("safari_27", b"msap"), ("firefox_160", b"msap")])
def test_istek_basliklari(profile, pseudo):
    c = fake_core(profile)
    st = request(c, headers=[("x-ozel", "1"), ("cookie", "a=1; b=2"), ("priority", "u=0, i"), ("user-agent", "ua")])
    (kind, raw), = frames(c.quic.sent[st.stream_id])
    fields = qpack.Decoder(0, 0, 65536).decode(0, raw)
    assert kind == client.HEADERS and b"".join(n[1:2] for n, _ in fields[:4]) == pseudo
    names = [n for n, _ in fields[4:]]
    assert names[-1] == b"x-ozel" and names.index(b"user-agent") < names.index(b"priority")
    chromium = profile in ("chrome_158", "edge_159")
    assert [v for n, v in fields if n == b"cookie"] == ([b"a=1", b"b=2"] if chromium else [b"a=1; b=2"])
    update = [body for kind, body in frames(c.quic.sent[2][1:]) if kind == client.PRIORITY_UPDATE]
    assert update == ([put_varint(st.stream_id) + b"u=0, i"] if chromium else [])


def test_govde_tek_data_cercevesi():
    c = fake_core()
    st = request(c, "POST", body=b"x" * 100000)
    got = frames(c.quic.sent[st.stream_id])
    assert [k for k, _ in got] == [client.HEADERS, client.DATA] and got[1][1] == b"x" * 100000


def test_yanit_her_bolunmede_ayni():
    raw = (section((b"x", b"y"), status=b"103") + _frame(0x1F * 5 + 0x21, b"grease") + section((b"content-length", b"6"))
           + _frame(0, b"abc") + _frame(0, b"") + _frame(0x1F * 9 + 0x21, b"") + _frame(0, b"def")
           + _frame(client.HEADERS, qpack.encode([(b"x-trailer", b"1")])))
    for size in (1, 2, 3, 7, len(raw)):
        c = fake_core()
        st = request(c)
        for at in range(0, len(raw), size):
            reply(c, st, raw[at:at + size])
        assert not st.ended
        reply(c, st, b"", fin=True)
        assert st.ended and st.error is None and b"".join(st.chunks) == b"abcdef"
        assert dict(st.headers)[b":status"] == b"200" and c.quic.closed is None


@pytest.mark.parametrize("raw,fin,code", [
    (_frame(0, b"x"), False, client.H3_FRAME_UNEXPECTED),
    (_frame(4, b""), False, client.H3_FRAME_UNEXPECTED),
    (_frame(7, b"\0"), False, client.H3_FRAME_UNEXPECTED),
    (_frame(5, b"\0\0\0"), False, client.H3_ID_ERROR),
    (b"\x02", True, client.H3_FRAME_ERROR),
    (b"\x02\x05", False, client.H3_FRAME_UNEXPECTED),
    (_frame(1, b"\xff"), False, client.QPACK_DECOMPRESSION_FAILED),
    (b"\x01" + put_varint(1 << 20), False, client.H3_EXCESSIVE_LOAD),
    (section() + b"\x00\x05ab", True, client.H3_FRAME_ERROR),
    (section() + section() + section(), False, None),
    (section() + 2 * _frame(1, qpack.encode([(b"t", b"1")])), False, client.H3_FRAME_UNEXPECTED),
    (section() + _frame(1, qpack.encode([(b"t", b"1")])) + _frame(0, b"x"), False, client.H3_FRAME_UNEXPECTED),
])
def test_baglantiyi_bitiren_yanitlar(raw, fin, code):
    c = fake_core()
    st = request(c)
    reply(c, st, raw, fin)
    assert st.ended and isinstance(st.error, Http3Error)
    if code is None:                                               # yinelenen :status: yalnız akış bozuk
        assert c.quic.closed is None and c.quic.cancelled == {st.stream_id: client.H3_MESSAGE_ERROR}
    else:
        assert c.quic.closed[0] == code and c.closed and not c.usable


@pytest.mark.parametrize("fields", [
    [], [(b":status", b"20")], [(b":status", b"abc")], [(b":status", b"200"), (b":status", b"200")],
    [(b"a", b"b"), (b":status", b"200")], [(b":status", b"200"), (b":path", b"/")],
    [(b":status", b"200"), (b"Buyuk", b"1")], [(b":status", b"200"), (b"connection", b"close")],
    [(b":status", b"200"), (b"transfer-encoding", b"chunked")], [(b":status", b"200"), (b"x", b"a\r\nb: c")],
    [(b":status", b"200"), (b"content-length", b"1"), (b"content-length", b"2")],
    [(b":status", b"200"), (b"content-length", b"-1")], [(b":status", b"200"), (b"", b"x")]])
def test_bozuk_basliklar_yalniz_akisi_bitirir(fields):
    c = fake_core()
    st, other = request(c), request(c)
    reply(c, st, _frame(1, qpack.encode(fields)))
    assert st.ended and "malformed" in str(st.error) and not other.ended and c.usable


@pytest.mark.parametrize("length,body,ok", [(b"3", b"abc", True), (b"3", b"ab", False), (b"3", b"abcd", False)])
def test_content_length(length, body, ok):
    c = fake_core()
    st = request(c)
    reply(c, st, section((b"content-length", length)) + _frame(0, body), fin=True)
    assert (st.error is None) == ok
    st = request(c, "HEAD")
    reply(c, st, section((b"content-length", b"999")), fin=True)
    assert st.ended and st.error is None


def control(c, raw, fin=False, sid=3):
    event(c, "data", sid, raw, fin)


@pytest.mark.parametrize("raw,fin,code", [
    (b"\0" + _frame(7, b"\0"), False, client.H3_MISSING_SETTINGS),
    (b"\0" + _frame(4, b"") + _frame(4, b""), False, client.H3_FRAME_UNEXPECTED),
    (b"\0" + _frame(4, b"\x01\x01\x01\x01"), False, client.H3_SETTINGS_ERROR),
    (b"\0" + _frame(4, b"\x02\x01"), False, client.H3_SETTINGS_ERROR),
    (b"\0" + _frame(4, b"\x01"), False, client.H3_FRAME_ERROR),
    (b"\0" + _frame(4, b"") + _frame(7, b"\x01"), False, client.H3_ID_ERROR),
    (b"\0" + _frame(4, b"") + _frame(7, b""), False, client.H3_FRAME_ERROR),
    (b"\0" + _frame(4, b"") + _frame(7, b"\x04") + _frame(7, b"\x08"), False, client.H3_ID_ERROR),
    (b"\0" + _frame(4, b"") + _frame(0, b""), False, client.H3_FRAME_UNEXPECTED),
    (b"\0" + _frame(4, b"") + _frame(1, b""), False, client.H3_FRAME_UNEXPECTED),
    (b"\0" + _frame(4, b"") + _frame(6, b""), False, client.H3_FRAME_UNEXPECTED),
    (b"\0" + _frame(4, b"") + _frame(13, b"\0"), False, client.H3_FRAME_UNEXPECTED),
    (b"\0" + _frame(4, b"") + _frame(3, b"\0"), False, client.H3_ID_ERROR),
    (b"\0" + _frame(4, b""), True, client.H3_CLOSED_CRITICAL_STREAM),
    (b"\0\x04" + put_varint(1 << 20), False, client.H3_EXCESSIVE_LOAD),
    (b"\x01\x00", False, client.H3_ID_ERROR),
    (b"\x02\xff\x24\x00", False, client.QPACK_ENCODER_STREAM_ERROR),
    (b"\x03\x80", False, client.QPACK_DECODER_STREAM_ERROR),
    (b"\x03\x01", False, client.QPACK_DECODER_STREAM_ERROR),
])
def test_denetim_akisi_ihlalleri(raw, fin, code):
    for size in (1, len(raw)):
        c = fake_core()
        for at in range(0, len(raw), size):
            control(c, raw[at:at + size], fin and at + size >= len(raw))
        assert c.quic.closed and c.quic.closed[0] == code


def test_denetim_akisinin_ikincisi_ve_bilinmeyen_tur():
    c = fake_core()
    control(c, b"\0" + _frame(4, b""))
    control(c, put_varint(0x21) + b"cop", sid=7)
    control(c, b"cop", sid=7)
    assert c.quic.cancelled == {7: client.H3_STREAM_CREATION_ERROR} and c.usable
    control(c, b"\x03\x44", sid=15)                               # akış iptali: geçerli
    assert c.usable
    control(c, b"\0", sid=11)
    assert c.quic.closed[0] == client.H3_STREAM_CREATION_ERROR
    for e in (("reset", 3, 0), ("stop", 2, 0), ("data", 1, b"x", False)):
        c = fake_core()
        control(c, b"\0" + _frame(4, b""))
        event(c, *e)
        assert c.quic.closed
    c = fake_core("firefox_160")
    event(c, "stop", 6, 0)                                        # Go'nun sunucusu böyle yapar
    assert c.usable


def test_goaway():
    c = fake_core()
    a, b = request(c), request(c)
    control(c, b"\0" + _frame(4, b"") + _frame(7, b"\x04"))
    assert not a.ended and isinstance(b.error, Http3RequestRefused) and b.refused and not c.usable
    reply(c, a, section() + _frame(0, b"ok"), fin=True)
    assert a.error is None
    with pytest.raises(Http3RequestRefused):
        request(c)


def test_reddedilen_ve_kesilen_akis():
    c = fake_core()
    a, b = request(c), request(c)
    event(c, "reset", b.stream_id, client.H3_REQUEST_CANCELLED)
    assert not isinstance(b.error, Http3RequestRefused) and c.usable
    event(c, "reset", a.stream_id, client.H3_REQUEST_REJECTED)
    assert isinstance(a.error, Http3RequestRefused) and c.draining
    c = fake_core()
    a = request(c)
    reply(c, a, section())
    event(c, "reset", a.stream_id, client.H3_REQUEST_REJECTED)     # başlık geldiyse işlenmiştir
    assert not isinstance(a.error, Http3RequestRefused)


def test_qpack_bekleyen_akis():
    c = fake_core()
    a, b = request(c), request(c)
    raw = _frame(1, b"\x02\x00\xd9\x80") + _frame(0, b"govde")     # statik :status 200 + ilk dinamik giriş
    reply(c, a, raw, fin=True)
    reply(c, b, section() + _frame(0, b"b"), fin=True)
    assert not a.ended and b.ended                                # öteki akış beklemez
    event(c, "data", 7, b"\x02\x3f\xe1\x1f\x43x-a\x01", False)
    assert not a.ended
    event(c, "data", 7, b"1", False)
    assert a.ended and a.error is None and dict(a.headers)[b"x-a"] == b"1" and b"".join(a.chunks) == b"govde"
    assert c.quic.sent[6] == b"\x03" + b"\x80"                    # çözücü akışı şimdi açıldı; bölüm onayı


def test_birakilan_akis_iptal_edilir():
    c = fake_core()
    st = request(c)
    c.release(st)
    assert c.quic.cancelled == {0: client.H3_REQUEST_CANCELLED} and c.quic.sent[6] == b"\x03\x40"
    reply(c, st, section())                                       # geç gelen: yok sayılır
    done = request(c)
    reply(c, done, section(), fin=True)
    c.release(done)
    assert done.stream_id not in c.quic.cancelled


@pytest.mark.parametrize("remote", [True, False])
def test_baglanti_kapanmasi(remote):
    c = fake_core()
    st = request(c)
    event(c, "closed", Closed(0x100, "", True, remote))
    assert c.closed and isinstance(st.error, Http3Error) and not isinstance(st.error, Http3ConnectError)


# -- Go'nun HTTP/3 sunucusu --------------------------------------------------------------

@pytest.fixture(autouse=True)
def _adlar(monkeypatch):
    real = socket.getaddrinfo
    monkeypatch.setattr(socket, "getaddrinfo",
                        lambda host, *a, **k: real("127.0.0.1" if host == HOST else host, *a, **k))


@pytest.fixture(scope="module")
def server():
    with GoH3Server() as s:
        yield s


def session(s, profile="chrome", http3="force", **kw):
    return Session(impersonate=profile, http3=http3, verify=s.ca_path, trust_env=False, **kw)


def pattern(n):
    block = bytes(i % 251 for i in range(65536))
    return block * (n // 65536) + block[:n % 65536]


@pytest.mark.parametrize("profile", PROFILES)
def test_go_uctan_uca(server, profile):
    url = f"https://{HOST}:{server.port}"
    with session(server, profile) as s:
        r = s.get(url + "/a?b=1")
        d = r.json()
        assert (r.status_code, r.http_version, d["proto"], d["path"]) == (200, "HTTP/3", "HTTP/3.0", "/a?b=1")
        expected = dict(fp.BROWSERS)[{"chrome": "chrome_158", "edge": "edge_159", "firefox": "firefox_160",
                                      "safari": "safari_27"}[profile]]
        assert d["hello"]["alpn"] == ["h3"] and 57 in d["hello"]["extensions"]
        assert ("trust_anchors" in expected.tls["extensions_order"]) == (0xCA34 in d["hello"]["extensions"])
        assert s.get(url + "/bytes?n=3000000").content == pattern(3000000)
        body = pattern(1500000)
        j = s.post(url + "/p", data=body).json()
        assert j["method"] == "POST" and j["sha256"] == hashlib.sha256(body).hexdigest()
        assert j["conns"] == d["conns"]                            # tek bağlantı
        r = s.get(url + "/headers?n=40&size=300")
        assert all(r.headers[f"x-h{i}"] == "v" * 300 for i in range(40))
        assert s.head(url + "/bytes?n=500").headers["content-length"] == "500"
        assert s.get(url + "/status?code=204").content == b""
        assert s.get(url + "/bytes?n=0").content == b""


@pytest.mark.parametrize("profile", ["chrome", "firefox", "safari"])
@pytest.mark.parametrize("flags", [("-retry",), ("-hrr",), ("-window", "20000"), ("-streams", "1")])
def test_go_sunucu_ayarlari(profile, flags):
    with GoH3Server(*flags) as srv, session(srv, profile) as s:
        url = f"https://{HOST}:{srv.port}"
        body = pattern(300000)
        for _ in range(3):
            assert s.post(url + "/p", data=body).json()["sha256"] == hashlib.sha256(body).hexdigest()
        assert s.get(url + "/bytes?n=300000").content == body
        conn = next(iter(s._h3._conns.values()))
        out = conn.request_many([("GET", f"/m{i}", [], b"") for i in range(8)], 20)
        assert [json.loads(b)["path"] for _, b in out] == [f"/m{i}" for i in range(8)]


@pytest.mark.parametrize("profile", ["chrome", "firefox", "safari"])
@pytest.mark.parametrize("trouble", [dict(drop=.05), dict(duplicate=.2), dict(reorder=.2),
                                     dict(drop=.03, duplicate=.05, reorder=.05)])
def test_go_bozuk_ag(server, profile, trouble):
    with BadNetwork(server.port, seed=7, **trouble) as net:
        with session(server, profile, timeout=40, ) as s:
            s._h3.state.opts.connect_timeout = 15
            url = f"https://{HOST}:{net.port}"
            body = pattern(400000)
            assert s.post(url + "/p", data=body).json()["sha256"] == hashlib.sha256(body).hexdigest()
            assert s.get(url + "/bytes?n=400000").content == body
        assert net.dropped or not trouble.get("drop")


@pytest.mark.parametrize("lost", [1, 2, 3, 4, 5])
def test_go_ilk_datagramlar_kaybolur(server, lost):
    with BadNetwork(server.port, drop_first=lost) as net, session(server) as s:
        s._h3.state.opts.connect_timeout = 15
        assert s.get(f"https://{HOST}:{net.port}/x").json()["path"] == "/x"
        assert net.dropped == lost


def test_go_async_cogullama_ve_akis(server):
    async def go():
        url = f"https://{HOST}:{server.port}"
        async with AsyncSession(impersonate="chrome", http3="force", verify=server.ca_path, trust_env=False) as s:
            first = (await s.get(url + "/x")).json()["conns"]
            t = time.monotonic()
            rs = await asyncio.gather(*(s.get(f"{url}/m{i}?sleep=300") for i in range(30)))
            assert time.monotonic() - t < 3
            assert [r.json()["path"] for r in rs] == [f"/m{i}?sleep=300" for i in range(30)]
            assert {r.json()["conns"] for r in rs} == {first}
            conn = next(iter(s._h3._conns.values()))
            _, chunks = await conn.stream("GET", "/stream?n=5", [], b"", 10)
            assert [c async for c in chunks] == [b"%d\n" % i for i in range(5)]
            big = pattern(2000000)
            got = await asyncio.gather(*(s.get(url + "/bytes?n=2000000") for _ in range(5)))
            assert all(r.content == big for r in got)
    asyncio.run(go())


def test_go_async_iptal_baglantiyi_bozmaz(server):
    async def go():
        url = f"https://{HOST}:{server.port}"
        async with AsyncSession(impersonate="chrome", http3="force", verify=server.ca_path, trust_env=False) as s:
            await s.get(url + "/x")
            core = next(iter(s._h3._conns.values())).core
            for _ in range(5):
                with pytest.raises(asyncio.TimeoutError):
                    await asyncio.wait_for(s.get(url + "/y?sleep=5000"), 0.05)
            with pytest.raises(TimeoutError):
                await s.get(url + "/y?sleep=5000", timeout=0.1)
            assert (await s.get(url + "/z")).json()["path"] == "/z"
            assert next(iter(s._h3._conns.values())).core is core and not core.streams
            await asyncio.sleep(0.2)
            assert not [sid for sid in core.quic.streams if not sid & 3]
    asyncio.run(go())


def test_go_zaman_asimi_ve_kesilen_govde(server):
    with session(server) as s:
        url = f"https://{HOST}:{server.port}"
        with pytest.raises(TimeoutError):
            s.get(url + "/x?sleep=3000", timeout=0.2)
        with pytest.raises(Http3Error):
            s.get(url + "/short")
        assert s.get(url + "/ok").json()["path"] == "/ok"


def test_go_sertifika_hatalari(server, tmp_path):
    url = f"https://{HOST}:{server.port}/"
    with Session(impersonate="chrome", http3="force", trust_env=False) as s:
        with pytest.raises(CertificateValidationError):
            s.get(url)
    with session(server) as s:
        with pytest.raises(CertificateValidationError):
            s.get(f"https://localhost:{server.port}/")


def test_go_duzgun_kapanis():
    """GOAWAY'den önceki istek biter. (Go 1.27 son işlediği isteğin numarasını gönderir, bir
    sonrakininkini değil; o yüzden süren isteğin ardından kısa bir istek daha yapılır.)"""
    async def go():
        with GoH3Server() as srv:
            url = f"https://{HOST}:{srv.port}"
            async with AsyncSession(impersonate="chrome", http3="force", verify=srv.ca_path, trust_env=False) as s:
                await s.get(url + "/a")
                conn = next(iter(s._h3._conns.values()))
                slow = asyncio.ensure_future(s.get(url + "/slow?sleep=600"))
                await asyncio.sleep(0.1)
                await s.get(url + "/b")
                await asyncio.to_thread(srv.shutdown)
                assert (await slow).json()["path"] == "/slow?sleep=600"
                assert conn.core.goaway_id == 8 and not conn.usable
                with pytest.raises(ConnectError):
                    await s.get(url + "/c")
    asyncio.run(go())


def test_go_altsvc_ile_bulunur():
    with GoH3Server("-altsvc") as srv, session(srv, http3=True) as s:
        url = f"https://{HOST}:{srv.port}/x"
        assert [s.get(url).http_version for _ in range(3)] == ["HTTP/2", "HTTP/3", "HTTP/3"]


def test_udp_kapaliysa_h2ye_duser(server):
    with session(server, http3=Http3Options(connect_timeout=0.5)) as s:
        dead = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)   # dinliyor ama yanıtlamıyor
        dead.bind(("127.0.0.1", 0))
        s._h3.state.altsvc.update((HOST, server.port), [f'h3=":{dead.getsockname()[1]}"; ma=60'])
        r = s.get(f"https://{HOST}:{server.port}/x")
        assert r.http_version == "HTTP/2" and r.status_code == 200
        dead.close()


def test_aioquic_gerekmez_ve_eski_profil_soyler():
    with Session(impersonate="chrome", http3=True):
        pass
    try:
        import aioquic  # noqa: F401
    except ImportError:
        with pytest.raises(ImportError, match="aioquic"):
            Session(impersonate="chrome_131", http3=True)
