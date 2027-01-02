"""DuplexSocket: okuyan ve yazanın süreleri ayrı, süresi dolan gönderim kaydı yarım bırakmaz."""
from __future__ import annotations

import hashlib
import socket
import ssl
import threading
import time

import pytest

import fasthttpc as fh
from fasthttpc.transport.duplex import DuplexSocket
from fasthttpc.transport.iotimeout import IOTimeouts


@pytest.fixture(params=["duz", "openssl", "openssl-tls12", "select"])
def pair(request, monkeypatch, tmp_path):
    import fasthttpc.transport.duplex as d
    if request.param == "select":                    # Windows yolu: poll() yok
        monkeypatch.setattr(d, "_POLL", False)
        monkeypatch.setattr(d, "_IN", 1)
        monkeypatch.setattr(d, "_OUT", 4)
    a, b = socket.socketpair()
    for s in (a, b):
        s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 16384)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16384)
    if request.param.startswith("openssl"):
        from saha.yerel_sunucu import pki_uret
        ca, cert, key = pki_uret(str(tmp_path), "localhost")
        sc = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        sc.load_cert_chain(cert, key)
        cc = ssl.create_default_context(cafile=ca)
        if request.param.endswith("12"):
            cc.maximum_version = ssl.TLSVersion.TLSv1_2
        box = []
        t = threading.Thread(target=lambda: box.append(sc.wrap_socket(b, server_side=True)))
        t.start()
        a = cc.wrap_socket(a, server_hostname="localhost")
        t.join(10)
        b = box[0]
    b.settimeout(10)
    dup = DuplexSocket(a)
    yield dup, b
    dup.close()
    b.close()


def _recv(sock, n):
    out = bytearray()
    while len(out) < n:
        chunk = sock.recv(65536)
        assert chunk
        out += chunk
    return bytes(out)


def test_suresi_dolan_gonderimin_kalani_sonra_gider(pair):
    dup, peer = pair
    one, two = b"a" * 900_000, b"b" * 500_000
    dup.send_io(one)
    t = time.perf_counter()
    with pytest.raises(fh.WriteTimeout):
        dup.drain(IOTimeouts(5, 0.2))
    assert 0.15 < time.perf_counter() - t < 2
    dup.send_io(two)                                 # ikinci istek kuyruğun arkasına girer
    got: list = []
    r = threading.Thread(target=lambda: got.append(_recv(peer, len(one) + len(two))))
    r.start()
    dup.drain(IOTimeouts(5, 5))
    r.join(10)
    assert got == [one + two]


def test_total_suresi_ayri_hata(pair):
    dup, _ = pair
    dup.send_io(b"x" * 2_000_000)
    with pytest.raises(fh.TotalTimeout):
        dup.drain(IOTimeouts(5, 5, deadline=time.perf_counter() + 0.1))


def test_bekleyen_okuyan_kuyrugu_da_bosaltir(pair):
    """Yazan beklemeden çıktı: veri bekleyen okuyan kalan baytları gönderir (kilitlenme yok)."""
    dup, peer = pair
    data = b"c" * 1_000_000
    dup.send_io(data)
    dup.settimeout(10)
    got: list = []
    r = threading.Thread(target=lambda: got.append(dup.recv(100)))
    r.start()
    assert _recv(peer, len(data)) == data
    peer.sendall(b"yanit")
    r.join(10)
    assert got == [b"yanit"]


def test_okuma_ve_yazma_sureleri_ayri(pair):
    dup, peer = pair
    dup.settimeout(0.2)
    with pytest.raises(TimeoutError):
        dup.recv(10)
    dup.sendall(b"merhaba")
    assert peer.recv(10) == b"merhaba"


def test_iki_yonde_ayni_anda(pair):
    dup, peer = pair
    n = 3_000_000
    data = hashlib.sha256(b"x").digest() * (n // 32)
    dup.settimeout(10)
    got: dict = {}
    ts = [threading.Thread(target=f) for f in (
        lambda: got.update(down=_recv(dup, len(data))),
        lambda: [dup.send_io(data[i:i + 16384]) or dup.drain(IOTimeouts(10, 10))
                 for i in range(0, len(data), 16384)])]
    if isinstance(peer, ssl.SSLSocket):              # karşı taraf da iki yönlü çalışsın
        other = DuplexSocket(peer)
        other.settimeout(10)
    else:
        other = peer
    ts += [threading.Thread(target=lambda: got.update(up=_recv(other, len(data)))),
           threading.Thread(target=lambda: other.sendall(data))]
    for t in ts:
        t.start()
    for t in ts:
        t.join(30)
    assert got == {"down": data, "up": data}


def test_wake_bekleyeni_uyandirir(pair):
    dup, _ = pair
    box: list = []

    def read():
        try:
            box.append(dup.recv(1))
        except OSError as e:
            box.append(e)
    t = threading.Thread(target=read)
    t.start()
    time.sleep(0.05)
    dup.wake()
    t.join(5)
    assert not t.is_alive() and (box == [b""] or isinstance(box[0], OSError))


def test_wake_select_ile_kapanisi_bildirmeyen_sistemde(pair, monkeypatch):
    """Windows: select() başka iş parçacığının shutdown()'ıyla uyanmaz; okuyan yine de bırakılır."""
    import fasthttpc.transport.duplex as d
    dup, _ = pair
    monkeypatch.setattr(d, "_POLL", False)
    monkeypatch.setattr(d, "_wait", lambda sock, mask, t: time.sleep(max(0, t)) or 0)
    start = time.perf_counter()
    assert dup._wait_readable(1, start + 0.25) == 0             # dilimler toplam süreyi değiştirmez
    assert 0.2 <= time.perf_counter() - start < 2
    box: list = []
    t = threading.Thread(target=lambda: box.append(dup.recv(1)))
    t.start()
    time.sleep(0.05)
    start = time.perf_counter()
    dup.wake()
    t.join(5)
    assert not t.is_alive() and time.perf_counter() - start < 2 and box == [b""]
