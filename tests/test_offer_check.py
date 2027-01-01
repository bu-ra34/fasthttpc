"""FHC-10 (seçilen TLS 1.3 suite'i ve ALPN teklif edilmiş olmalı) ve FHC-16 (DoH sorgusu)."""
from __future__ import annotations

import ssl
import struct

import pytest

from fasthttpc.protocol import dns_over_https as doh
from fasthttpc.security import cert_validator as cv
from fasthttpc.security import tls_adapter as ta
from fasthttpc.tls13 import TLSClientConnection
from fasthttpc.tls13.connection import TLSError
from tls_fakes import FakeSocket, FakeTLSServer, ext, hs


def _ee(body: bytes) -> bytes:
    return hs(8, struct.pack("!H", len(body)) + body)


def _alpn(*names: bytes) -> bytes:
    lst = b"".join(bytes([len(n)]) + n for n in names)
    return ext(16, struct.pack("!H", len(lst)) + lst)


def _flight(ee: bytes):
    return [("msg", ee), ("hs", 11), ("hs", 15), ("hs", 20)]


@pytest.fixture(autouse=True)
def no_pki(monkeypatch):
    for m in (ta, cv):
        monkeypatch.setattr(m, "validate_server_certificate", lambda payload, host, *a, **kw: "LEAF")
        monkeypatch.setattr(m, "verify_certificate_verify", lambda payload, leaf, th, *a, **kw: 0x0804)


def _sync(srv, suites=None, monkeypatch=None, **kw):
    return ta.TLSAdapter.negotiate(FakeSocket(on_send=srv), "example.com", "chrome_158", **kw).state["alpn"]


def _sansio(srv, **kw):
    c = TLSClientConnection("example.com", "chrome_158", **kw)
    c.receive_data(srv(c.initiate()))
    return c.alpn


both = pytest.mark.parametrize("go,err", [(_sync, ConnectionError), (_sansio, TLSError)],
                               ids=["senkron", "sansio"])


@both
def test_teklif_edilen_alpn_kabul(go, err):
    assert go(FakeTLSServer(flight=_flight(_ee(_alpn(b"h2"))))) == "h2"
    assert go(FakeTLSServer(flight=_flight(_ee(b"")))) == ""


@both
@pytest.mark.parametrize("ee,needle", [
    (_alpn(b"h3"), "illegal_parameter"),
    (_alpn(b"h2", b"http/1.1"), "decode_error"),
    (ext(16, b"\x00\x00"), "decode_error"),
    (ext(16, b"\x00\x03\x09h2"), "decode_error"),
])
def test_teklif_edilmeyen_ya_da_bozuk_alpn_reddedilir(go, err, ee, needle):
    with pytest.raises(err, match=needle):
        go(FakeTLSServer(flight=_flight(_ee(ee))))


@both
def test_yalniz_http11_teklif_edildiyse_h2_reddedilir(go, err):
    with pytest.raises(err, match="illegal_parameter"):
        go(FakeTLSServer(flight=_flight(_ee(_alpn(b"h2")))), alpn=["http/1.1"])


@both
def test_teklif_edilmeyen_suite_reddedilir(go, err, monkeypatch):
    from fasthttpc.fingerprint import PROFILES
    prof = dict(PROFILES["chrome_158"])
    prof["cipher_suites"] = [c for c in prof["cipher_suites"] if c != 0x1303]
    monkeypatch.setitem(PROFILES, "chrome_158", prof)
    go(FakeTLSServer(cipher_suite=0x1301))
    with pytest.raises(err, match="0x1303"):
        go(FakeTLSServer(cipher_suite=0x1303))


# --- FHC-16 -------------------------------------------------------------------

def test_doh_sorgusu_kodlanir(monkeypatch):
    sent = []

    class Sock:
        def __init__(self):
            self.out = [b"HTTP/1.1 200 OK\r\n\r\n"
                        b'{"Answer":[{"type":1,"data":"192.0.2.7","TTL":60}]}', b""]

        def sendall(self, b):
            sent.append(b)

        def recv(self, n):
            return self.out.pop(0)

        def close(self):
            pass

    class Ctx:
        def wrap_socket(self, raw, server_hostname):
            return Sock()
    monkeypatch.setattr("fasthttpc.security.openssl.client_context", lambda *a, **k: Ctx())
    monkeypatch.setattr(doh, "create_connection", lambda *a, **k: None)
    r = doh.DoHResolver(cache=False, fallback=False)
    assert r.resolve("a.test&type=TXT#x y\r\nX: 1") == ["192.0.2.7"]
    line, *rest = sent[0].split(b"\r\n")
    assert line == b"GET /dns-query?name=a.test%26type%3DTXT%23x+y%0D%0AX%3A+1&type=A HTTP/1.1"
    assert not any(h.startswith(b"X:") for h in rest)
