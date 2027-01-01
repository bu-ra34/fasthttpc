"""Senkron Session: birden çok iş parçacığı TEK HTTP/2 bağlantısını aynı anda kullanır.

Her test bir üst süreyle koşar: kilitlenme asılı kalma değil, başarısızlık olarak görünür.
"""
from __future__ import annotations

import gc
import hashlib
import random
import socket
import threading
import time

import pytest

import fasthttpc as fh
from fasthttpc import Session, Timeout
from fasthttpc.protocol.http2_parser import FrameType, HTTP2Frame
from mux_server import MuxServer, pattern
from netutil import refused_port

LIMIT = 40.0


@pytest.fixture(params=["chrome_158", None], ids=["kendi-tls", "openssl"])
def imp(request):
    return request.param


def _session(srv, impersonate="chrome_158", **kw):
    kw.setdefault("timeout", 15)
    return Session(verify=srv.ca_path, impersonate=impersonate, **kw)


def _base(srv):
    return f"https://localhost:{srv.port}"


def _all(fns, workers=None):
    """Hepsini aynı anda başlatır; LIMIT içinde bitmeyen iş kilitlenme sayılır."""
    gate = threading.Barrier(len(fns))
    out: list = [None] * len(fns)

    def run(i, fn):
        gate.wait(10)
        try:
            out[i] = fn()
        except BaseException as e:  # noqa: BLE001 - testte incelenir
            out[i] = e
    ts = [threading.Thread(target=run, args=(i, f), daemon=True) for i, f in enumerate(fns)]
    for t in ts:
        t.start()
    end = time.monotonic() + LIMIT
    for t in ts:
        t.join(max(0.0, end - time.monotonic()))
    assert not any(t.is_alive() for t in ts), "deadlock"
    return out


def _clean(s, *conns):
    """Havuzda kira, bağlantıda açık stream ya da uyuyan kalmadı."""
    assert all(v["in_use"] == 0 for v in s.pool_stats().values()), s.pool_stats()
    for pool in s.pool._pools.values():
        for c in pool:
            assert not c.h2_conn._streams and not c.h2_conn._waiting and not c.h2_conn._reading


def test_ayni_anda_tek_baglantidan(imp):
    with MuxServer() as srv, _session(srv, imp, max_connections=1) as s:
        t = time.monotonic()
        out = _all([lambda i=i: s.get(f"{_base(srv)}/sleep?d=0.4&i={i}").text for i in range(20)])
        assert out == [str(i) for i in range(20)]
        assert time.monotonic() - t < 4              # sırayla 8 sn sürerdi
        assert len(srv.conns) == 1 and srv.conns[0].peak > 10
        _clean(s)


def test_akis_kontrolu_altinda_iki_yonlu_veri(imp):
    """Büyük yükleme ve indirmeler aynı bağlantıda: veri karışmaz, pencere kilitlenmez."""
    with MuxServer() as srv, _session(srv, imp, max_connections=1) as s:
        def up(i):
            body = pattern(700_000 + i, i)
            r = s.post(f"{_base(srv)}/hash", data=body if i % 2 else iter([body[:9], body[9:]]))
            return r.text == f"{len(body)}:{hashlib.sha256(body).hexdigest()}"

        def down(i):
            return s.get(f"{_base(srv)}/bytes?n={900_000 + i}&s={i}").content == pattern(900_000 + i, i)
        out = _all([lambda i=i: (up if i % 2 else down)(i) for i in range(12)])
        assert out == [True] * 12
        assert len(srv.conns) == 1
        _clean(s)


def test_okunmayan_akis_oburlerini_ac_birakmaz(imp):
    """Başlıkları alınıp okunmayan 3 büyük akış açıkken öbür istekler biter."""
    n = 8_000_000                                    # stream penceresinden büyük
    with MuxServer() as srv, _session(srv, imp, max_connections=1) as s:
        open_ = [s.get(f"{_base(srv)}/bytes?n={n}&s={i}", stream=True) for i in range(3)]
        out = _all([lambda i=i: len(s.get(f"{_base(srv)}/bytes?n=2000000&s={i}").content) for i in range(6)])
        assert out == [2_000_000] * 6
        for i, r in enumerate(open_):
            assert hashlib.sha256(r.read()).digest() == hashlib.sha256(pattern(n, i)).digest()
        _clean(s)


def test_birinin_zaman_asimi_oburunu_etkilemez(imp):
    with MuxServer() as srv, _session(srv, imp, max_connections=1) as s:
        s.get(f"{_base(srv)}/id?i=1")
        out = _all([lambda i=i: (s.get(f"{_base(srv)}/sleep?d=1&i={i}", timeout=0.3) if i % 2 else
                                 s.get(f"{_base(srv)}/sleep?d=1&i={i}").text) for i in range(10)])
        assert [type(o).__name__ if i % 2 else o for i, o in enumerate(out)] == [
            "ReadTimeout" if i % 2 else str(i) for i in range(10)]
        assert s.get(f"{_base(srv)}/id?i=son").text == "son"
        assert len(srv.conns) == 1 and len(srv.conns[0].reset) == 5     # iptaller sunucuya bildirildi
        _clean(s)


def test_total_suresi_paylasilan_baglantida(imp):
    with MuxServer() as srv, _session(srv, imp, max_connections=1) as s:
        out = _all([lambda: s.get(f"{_base(srv)}/trickle?n=200", timeout=Timeout(5, total=0.5)),
                    lambda: len(s.get(f"{_base(srv)}/trickle?n=60").content)])
        assert isinstance(out[0], fh.TotalTimeout) and out[1] == 60
        _clean(s)


@pytest.mark.parametrize("limit,conns", [(1, 1), (3, 3)])
def test_sunucunun_stream_siniri(limit, conns):
    """MAX_CONCURRENT_STREAMS=2: aşılmaz; yer yoksa ``max_connections``'a kadar yeni bağlantı."""
    with MuxServer(max_streams=2) as srv, _session(srv, max_connections=limit) as s:
        s.get(f"{_base(srv)}/id?i=isit")             # SETTINGS öğrenildi
        out = _all([lambda i=i: s.get(f"{_base(srv)}/sleep?d=0.1&i={i}").text for i in range(12)])
        assert out == [str(i) for i in range(12)]
        assert 1 <= len(srv.conns) <= conns and max(c.peak for c in srv.conns) <= 2
        assert not any(c.reset for c in srv.conns)
        _clean(s)


def test_goaway_kapsanani_bitirir_kalani_tasir():
    """last_stream_id'den sonrakiler (POST dahil) yeni bağlantıda yinelenir, öncekiler biter."""
    def fault(c, sid, n, req):
        if c.no == 0 and sid == 7:
            with c.cv:
                c.sock.sendall(HTTP2Frame(8, FrameType.GOAWAY, 0, 0, (5).to_bytes(4, "big") + bytes(4)).serialize())
                for k in [k for k in c.open if k > 5]:
                    c.open.pop(k)
            return True
        return c.no == 0 and sid > 5
    with MuxServer(fault=fault) as srv, _session(srv) as s:
        out = _all([lambda i=i: s.post(f"{_base(srv)}/hash", data=b"x" * i).text.split(":")[0] for i in range(8)])
        assert sorted(out) == sorted(str(i) for i in range(8))
        assert len(srv.conns) == 2
        assert srv.conns[0].seen[:3] == [1, 3, 5]
        _clean(s)


def test_baglanti_koparsa_hepsi_hata_alir():
    def cut(c, sid, n, req):
        if n == 10:
            socket.socket.shutdown(c.sock, socket.SHUT_RDWR)
        return n <= 10
    with MuxServer(fault=cut) as srv, _session(srv) as s:
        out = _all([lambda i=i: s.post(f"{_base(srv)}/hash", data=b"x") for i in range(10)])
        assert all(isinstance(o, fh.NetworkError) for o in out), out
        assert srv.requests == 10                    # işlenmiş olabilecek POST ikinci kez gitmedi
        assert s.get(f"{_base(srv)}/id?i=son").text == "son"
        _clean(s)


@pytest.mark.parametrize("code,retried", [(7, True), (2, False)])
def test_yalniz_reddedilen_stream_yinelenir(code, retried):
    """REFUSED_STREAM: işlenmedi, POST bile yinelenir. INTERNAL_ERROR: yinelenmez."""
    def fault(c, sid, n, req):
        if n != 2:
            return False
        with c.cv:
            c.open.pop(sid)
            c.c.reset_stream(sid, error_code=code)
            c.flush()
        return True
    with MuxServer(fault=fault) as srv, _session(srv) as s:
        s.get(f"{_base(srv)}/id?i=1")
        if retried:
            assert s.post(f"{_base(srv)}/hash", data=b"abc").text.startswith("3:")
        else:
            with pytest.raises(fh.ProtocolError, match="INTERNAL_ERROR"):
                s.post(f"{_base(srv)}/hash", data=b"abc")
        assert srv.requests == (3 if retried else 2)
        assert s.get(f"{_base(srv)}/id?i=son").text == "son" and len(srv.conns) == 1
        _clean(s)


def test_olu_baglanti_zaman_asimindan_sonra_kullanilmaz():
    """Bağlantıdan hiç bayt gelmeden süre dolduysa sonraki istek yeni bağlantı açar."""
    with MuxServer() as srv, _session(srv) as s:
        s.get(f"{_base(srv)}/id?i=1")
        srv.frozen.set()
        with pytest.raises(fh.ReadTimeout):
            s.get(f"{_base(srv)}/id?i=2", timeout=0.3)
        assert s.get(f"{_base(srv)}/id?i=3").text == "3" and len(srv.conns) == 2


def test_birakilan_akis_yerini_geri_verir(imp):
    """Kapatılmadan unutulan (çöpe giden) akış bağlantıyı ve stream'i sızdırmaz."""
    with MuxServer(max_streams=2) as srv, _session(srv, imp, max_connections=1) as s:
        for i in range(8):
            r = s.get(f"{_base(srv)}/bytes?n=9000000", stream=True)
            r.self_ref = r                           # yalnız döngüsel çöp toplayıcı bulabilir
            del r
            gc.collect()
        assert s.get(f"{_base(srv)}/id?i=son").text == "son"
        assert len(srv.conns) == 1 and len(srv.conns[0].reset) == 8
        _clean(s)


def test_erken_yanit_yuklemeyi_keser():
    """Sunucu gövdeyi beklemeden yanıtı tamamlarsa kalan gövde gönderilmez, yanıt verilir."""
    from test_streaming_h2 import _data, _hdr
    from test_http2 import SahteSoket
    from fasthttpc.protocol.sync_h2 import Http2Connection
    sock = SahteSoket([_hdr(1, 413), _data(1, b"cok buyuk", end=True)])
    conn = Http2Connection(sock)
    status, _, body = conn.request("POST", "x", "/", [], b"x" * 200_000)
    assert (status, body) == (413, b"cok buyuk")
    f = sock.gonderilen_frameler()
    assert sum(len(x.payload) for x in f if x.type == FrameType.DATA) == 65535
    assert f[-1].type == FrameType.RST_STREAM and conn.usable


def test_ilk_dalga_h1_sunucuda_paralel():
    """Protokol HTTP/1.1 çıkarsa bekleyenler sırayla değil aynı anda bağlanır."""
    from app_server import AppServer

    def slow(r):
        time.sleep(0.3)
        return 200, [], b"ok"
    srv = AppServer(slow, "h1")
    try:
        with Session(verify=srv.ca_path, max_connections=8, timeout=10) as s:
            t = time.monotonic()
            assert _all([lambda: s.get(f"https://localhost:{srv.port}/").text] * 8) == ["ok"] * 8
            assert time.monotonic() - t < 2
    finally:
        srv.close()


def test_ilk_dalga_baglanilamazsa_hepsi_hemen_hata():
    with Session(timeout=5) as s:
        t = time.monotonic()
        out = _all([lambda: s.get(f"https://127.0.0.1:{refused_port()}/")] * 8)
        assert all(isinstance(o, fh.ConnectError) for o in out) and time.monotonic() - t < 4


def test_close_suren_istekleri_kesmez(imp):
    with MuxServer() as srv:
        s = _session(srv, imp, max_connections=1)
        s.get(f"{_base(srv)}/id?i=1")
        box: list = []
        ts = [threading.Thread(target=lambda i=i: box.append(s.get(f"{_base(srv)}/sleep?d=0.8&i={i}").text))
              for i in range(5)]
        for t in ts:
            t.start()
        while srv.requests < 6:
            time.sleep(0.01)
        s.close()
        for t in ts:
            t.join(LIMIT)
        assert sorted(box) == list("01234") and s.pool.stats() == {}
        with pytest.raises(RuntimeError):
            s.get(f"{_base(srv)}/id?i=x")


@pytest.mark.parametrize("seed", range(3))
def test_rastgele_yuk_altinda_kilitlenmez(imp, seed):
    """24 iş parçacığı, tek bağlantı: küçük/büyük istek, yükleme, yarıda bırakılan akış, kısa
    süre. Her yanıt isteğine ait, sonunda hiçbir şey açık kalmaz."""
    with MuxServer() as srv, _session(srv, imp, max_connections=1) as s:
        b = _base(srv)

        def worker(t):
            rnd = random.Random(seed * 1000 + t)
            for k in range(12):
                kind, n = rnd.randrange(6), rnd.choice([0, 1, 5000, 70_000, 400_000])
                if kind == 0:
                    assert s.get(f"{b}/id?i={t}-{k}").text == f"{t}-{k}"
                elif kind == 1:
                    assert s.get(f"{b}/bytes?n={n}&s={t}").content == pattern(n, t)
                elif kind == 2:
                    body = pattern(n, k)
                    assert s.post(f"{b}/hash", data=body).text == f"{n}:{hashlib.sha256(body).hexdigest()}"
                elif kind == 3:
                    with s.stream("GET", f"{b}/bytes?n={n}&s={k}") as r:
                        it = r.iter_bytes()
                        got = b"".join(c for _, c in zip(range(rnd.randrange(4)), it))
                        assert pattern(n, k).startswith(got)
                elif kind == 4:
                    with pytest.raises(fh.TimeoutException):
                        s.get(f"{b}/sleep?d=3&i=x", timeout=rnd.choice([0.01, 0.05, 0.1]))
                else:
                    r = s.get(f"{b}/bytes?n={n}&s={k}", stream=True)
                    assert r.read() == pattern(n, k)
            return "ok"
        s.get(f"{b}/id?i=isit")
        out = _all([lambda t=t: worker(t) for t in range(24)])
        assert srv.errors == []
        # Hiç bayt gelmeden süresi dolan istek boştaki bağlantıyı şüpheli yapar; yenisi açılabilir.
        assert out == ["ok"] * 24, [o for o in out if o != "ok"][:3]
        _clean(s)


def test_key_update_ve_tls12_cekirdegi_yazanla_yarismaz():
    """Okurken doğan TLS gönderimi (KeyUpdate yanıtı) yazma sırasına girer, araya kayıt girmez."""
    from fasthttpc.protocol.sync_h2 import Http2Connection
    log = []

    class Sock:
        defer = None

        def send_record(self, data, content_type=0x17, use_app_keys=True):
            log.append(bytes(data))
    sock = Sock()
    conn = Http2Connection(sock)
    with conn._send_lock:                            # başka iş parçacığı yazıyor
        sock.defer(lambda: log.append("key-update"))
        conn._control.append(b"ack")
        conn._flush(fh.protocol.sync_h2._CONTROL_IO)
        assert log == []
    conn._flush(fh.protocol.sync_h2._CONTROL_IO)
    assert log == ["key-update", b"ack"]




def test_gonderim_suresi_dolan_istek_baglantiyi_bozmaz(imp):
    """Sunucu okumayı bırakmışken bir yüklemenin süresi dolar; sunucu okumaya dönünce aynı
    bağlantı öbür istekle sürer (yarım TLS kaydı kalmaz)."""
    with MuxServer(window=100_000_000) as srv, _session(srv, imp, max_connections=1) as s:
        s.get(f"{_base(srv)}/id?i=1")
        c = srv.conns[0]
        with c.cv:                                   # sunucunun okuyan iş parçacığı bekler
            with pytest.raises(fh.TimeoutException):
                s.post(f"{_base(srv)}/hash", data=b"x" * 30_000_000, timeout=Timeout(5, write=0.3))
        assert s.get(f"{_base(srv)}/id?i=son").text == "son"
        assert len(srv.conns) == 1 and len(c.reset) == 1
        _clean(s)


def test_emekli_baglantidaki_akis_yeni_istegi_bekletmez(imp):
    """GOAWAY almış bağlantıda uzun akış sürerken ``max_connections=1`` yeni isteği kilitlemez."""
    def fault(c, sid, n, req):
        if n == 2:
            with c.cv:
                c.sock.sendall(HTTP2Frame(8, FrameType.GOAWAY, 0, 0, (sid).to_bytes(4, "big") + bytes(4)).serialize())
        return False
    with MuxServer(fault=fault) as srv, _session(srv, imp, max_connections=1) as s:
        long = s.get(f"{_base(srv)}/bytes?n=9000000", stream=True)
        assert s.get(f"{_base(srv)}/id?i=1").text == "1"            # GOAWAY bununla geldi
        assert s.get(f"{_base(srv)}/id?i=2", timeout=5).text == "2"
        assert len(srv.conns) == 2
        assert long.read() == pattern(9_000_000)
        _clean(s)


def test_kopan_baglantinin_birakilan_akislari_yer_tutmaz():
    def cut(c, sid, n, req):
        if n == 2:
            socket.socket.shutdown(c.sock, socket.SHUT_RDWR)
        return n == 2
    with MuxServer(fault=cut) as srv, _session(srv, max_connections=1) as s:
        held = s.get(f"{_base(srv)}/bytes?n=9000000", stream=True)   # okunmadan elde tutuluyor
        with pytest.raises(fh.NetworkError):
            s.post(f"{_base(srv)}/hash", data=b"x")
        assert s.get(f"{_base(srv)}/id?i=2", timeout=5).text == "2"
        with pytest.raises(fh.RequestError):
            held.read()
        _clean(s)


def test_hata_nesnesi_kullanicinin_degiskenlerini_tutmaz():
    """Kopan bağlantının sakladığı hata, çağıranın yerel değişkenlerini canlı tutmaz."""
    import weakref

    class Mark:
        pass

    def cut(c, sid, n, req):
        socket.socket.shutdown(c.sock, socket.SHUT_RDWR)
        return True
    with MuxServer(fault=cut) as srv, _session(srv) as s:
        keep: list = []

        def call():
            mark = Mark()
            keep.append(weakref.ref(mark))
            conn = s.pool.acquire
            s.pool.acquire = lambda *a, **k: keep.append(conn(*a, **k)) or keep[-1]
            try:
                s.post(f"{_base(srv)}/hash", data=b"x")
            except fh.NetworkError:
                pass
            finally:
                s.pool.acquire = conn
        call()
        gc.collect()
        assert len(keep) > 1 and keep[0]() is None
