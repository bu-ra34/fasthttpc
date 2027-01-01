"""Encrypted Client Hello (RFC 9849): HPKE vektörleri, yapılandırma ayrıştırma, bağımsız bir
sunucuyla (Go crypto/tls) kabul / HelloRetryRequest / ret, ve adın hiçbir hata yolunda açık
gitmediği."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import socket
import struct
import threading

import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

import fasthttpc as fh
from ech_server import HIDDEN, PUBLIC, FakeResolver, GoECHServer, config_list, ech_config, wrong_list
from fasthttpc import ECH, AsyncSession, DoHResolver, ECHError, Session
from fasthttpc.protocol import dns_over_https as doh
from fasthttpc.security import ech
from fasthttpc.tls13.connection import TLSClientConnection
from fasthttpc.tls13.errors import TLSError as CoreError
from fasthttpc.tls_crafter import TLSImpersonator

PUB = X25519PrivateKey.generate().public_key().public_bytes_raw()
GOOD = ech_config(PUB)


# ------------------------------------------------------------------ HPKE, yapılandırma

def _vectors():
    with open(os.path.join(os.path.dirname(__file__), "hpke_vectors.json"), encoding="ascii") as f:
        return json.load(f)


@pytest.mark.parametrize("v", _vectors(), ids=lambda v: f"aead{v['aead_id']}")
def test_hpke_rfc9180_vektorleri(v):
    b = bytes.fromhex
    h = ech.HpkeSender(b(v["pkRm"]), b(v["info"]), v["aead_id"],
                       X25519PrivateKey.from_private_bytes(b(v["skEm"])))
    assert h.enc == b(v["enc"])
    for e in v["encryptions"]:
        assert h.seal(b(e["aad"]), b(e["pt"])) == b(e["ct"])


def test_yapilandirma_listesi():
    other = [ech_config(PUB, version=0xFE0A), ech_config(PUB, name="1.2.3.4"), ech_config(PUB, name="a..b"),
             ech_config(PUB, name="x.0x1F"), ech_config(PUB, exts=struct.pack("!HH", 0x8001, 0))]
    unsupported = [ech_config(PUB, kem=0x10), ech_config(PUB, suites=((2, 1), (1, 9)))]
    got = ech.select_config(config_list(*other, *unsupported, GOOD))
    assert got is not None and (got.raw, got.public_name, got.aead_id) == (GOOD, PUBLIC, 1)
    assert ech.select_config(config_list(*other, *unsupported)) is None
    # Zorunlu olmayan bilinmeyen uzantı yok sayılır.
    assert ech.select_config(config_list(ech_config(PUB, exts=struct.pack("!HH", 0x1234, 1) + b"x")))


@pytest.mark.parametrize("bad", [b"", b"\x00\x00", config_list(GOOD)[:-1], config_list(GOOD) + b"x",
                                 config_list(GOOD[:30]), config_list(ech_config(PUB, suites=())),
                                 config_list(ech_config(b""))])
def test_bozuk_yapilandirma_listesi(bad):
    with pytest.raises(ValueError):
        ech.parse_config_list(bad)


# ------------------------------------------------------------------ ClientHello

def _exts(hello: bytes) -> "list[tuple[int, bytes]]":
    at = 4 + 34
    at += 1 + hello[at]
    at += 2 + int.from_bytes(hello[at:at + 2], "big")
    at += 1 + hello[at]
    end, at, out = len(hello), at + 2, []
    while at < end:
        t, n = struct.unpack_from("!HH", hello, at)
        out.append((t, hello[at + 4:at + 4 + n]))
        at += 4 + n
    return out


@pytest.mark.parametrize("profile", fh.available_profiles())
def test_gercek_ad_dis_clienthelloda_yok(profile):
    imp = TLSImpersonator(HIDDEN, profile=profile)
    imp.ech = ech.ECHOffer(ech.select_config(config_list(GOOD)))
    outer = imp.build_client_hello()[0][5:]
    inner = imp.inner_hello
    assert HIDDEN.encode() not in outer and PUBLIC.encode() in outer
    assert HIDDEN.encode() in inner and PUBLIC.encode() not in inner
    assert outer[6:38] != inner[6:38] and outer[38:71] == inner[38:71]      # random ayrı, session_id aynı
    o, i = _exts(outer), _exts(inner)
    assert dict(i)[0xFE0D] == b"\x01" and dict(o)[0xFE0D][0] == 0
    assert not {0x0017, 0xFF01, 0x000B, 0x0023} & set(dict(i))              # TLS 1.2 uzantısı yok
    versions = struct.unpack(f"!{dict(i)[43][0] // 2}H", dict(i)[43][1:])
    assert all(v == 0x0304 or v & 0x0F0F == 0x0A0A for v in versions)
    # Ortak uzantılar içte ardışık, dışla aynı sırada ve aynı içerikte.
    shared = [x for x in i if x[0] not in (0, 43, 0xFE0D)]
    assert i[-len(shared):] == shared and [x for x in o if x in shared] == shared


def test_dolgu_ad_uzunlugunu_gizler():
    def payload_len(host):
        imp = TLSImpersonator(host, profile="chrome_158")
        imp.ech = ech.ECHOffer(ech.select_config(config_list(ech_config(PUB, max_name=64))))
        return len(dict(_exts(imp.build_client_hello()[0][5:]))[0xFE0D])
    assert len({payload_len("a" * n + ".example") for n in range(1, 50, 7)}) == 1


def test_grease_hrr_sonrasi_aynen_tekrarlanir():
    """RFC 9849 §6.2.1; ayrıca ikinci ClientHello'nun kayıt sürümü 0x0303 (RFC 8446 §5.1)."""
    imp = TLSImpersonator("example.com", profile="chrome_158")
    first = imp.build_client_hello()[0]
    second = imp.build_retry_client_hello(0x17)
    assert dict(_exts(first[5:]))[0xFE0D] == dict(_exts(second[5:]))[0xFE0D]
    assert (first[1:3], second[1:3]) == (b"\x03\x01", b"\x03\x03")


# ------------------------------------------------------------------ Go sunucusuyla

@pytest.fixture(scope="module")
def go():
    with GoECHServer() as srv:
        yield srv


def _get(srv, kind, **kw):
    kw.setdefault("verify", srv.ca_path)
    kw.setdefault("timeout", 10)
    if kind == "sync":
        with Session(**kw) as s:
            return s.get(srv.url())

    async def run():
        async with AsyncSession(**kw) as s:
            return await s.get(srv.url())
    return asyncio.run(run())


both = pytest.mark.parametrize("kind", ["sync", "async"])


@both
@pytest.mark.parametrize("profile", ["chrome_158", "firefox_160", "safari_27", "default"])
def test_kabul(go, kind, profile):
    r = _get(go, kind, impersonate=profile, ech="require", resolver=FakeResolver(go.configs))
    j = r.json()
    assert j["ech"] is True and j["sni"] == HIDDEN and r.tls_info["ech"] is True
    assert j["proto"] == ("HTTP/1.1" if profile == "default" else "HTTP/2.0")


@both
def test_hello_retry_request(kind):
    with GoECHServer("-p256") as srv:
        j = _get(srv, kind, ech=True, resolver=FakeResolver(srv.configs)).json()
        assert (j["ech"], j["hrr"], j["curve"]) == (True, True, "CurveP256")
        # Eskimiş yapılandırma + HRR: ret, yeni yapılandırma, ikinci bağlantıda kabul.
        j = _get(srv, kind, ech=True, resolver=FakeResolver(wrong_list())).json()
        assert j["ech"] is True and j["sni"] == HIDDEN


@both
def test_eski_yapilandirma_sunucununkiyle_yenilenir(go, kind):
    j = _get(go, kind, ech="require", resolver=FakeResolver(wrong_list())).json()
    assert j["ech"] is True and j["sni"] == HIDDEN


@both
@pytest.mark.parametrize("flags", [("-retry=false",), ("-tls12",), None], ids=["retry-yok", "tls12", "ech-kapali"])
def test_sunucu_ech_kapatmissa(kind, flags):
    with GoECHServer(*(flags or ()), ech=flags is not None) as srv:
        with pytest.raises(ECHError, match="turned ECH off") as e:
            _get(srv, kind, ech="require", resolver=FakeResolver(wrong_list()))
        assert isinstance(e.value, fh.TLSError)
        r = _get(srv, kind, ech="prefer", resolver=FakeResolver(wrong_list()))
        assert r.json()["sni"] == HIDDEN and r.json()["ech"] is False and r.tls_info["ech"] is False


@both
def test_ret_genel_adla_dogrulanmazsa_yapilandirma_kullanilmaz(go, kind):
    """Araya giren biri kendi retry_configs'ini veremez: genel adın sertifikası doğrulanmalı."""
    for mode in ("require", "prefer"):
        with pytest.raises(fh.CertificateError):
            _get(go, kind, ech=mode, resolver=FakeResolver(wrong_list()), verify=go.hidden_only_ca)


@both
def test_istemci_sertifikasi_genel_ada_verilmez(kind, tmp_path):
    from saha.yerel_sunucu import pki_uret
    ca, cert, key = pki_uret(str(tmp_path), "client.example")
    with GoECHServer("-clientca", ca) as srv:
        seen = []
        real = TLSClientConnection._finish_handshake

        def spy(self, events):
            try:
                real(self, events)
            finally:
                seen.append((self.ech_accepted, self.client_cert_sent))
        TLSClientConnection._finish_handshake = spy
        try:
            _get(srv, kind, ech=True, resolver=FakeResolver(wrong_list()), cert=(cert, key))
        except fh.RequestError:
            pass                                 # Go, sunucu sertifikası türündeki istemci sertifikasını reddedebilir
        finally:
            TLSClientConnection._finish_handshake = real
    # Go sertifikayı reddedince istek yeni bağlantıda bir kez daha denenebilir (zamanlamaya bağlı):
    # her denemede önce genel ad (sertifika yok), sonra gerçek site (sertifika var)
    assert seen and seen == [(False, False), (True, True)] * (len(seen) // 2)


def test_websocket_ve_on_isitma(go):
    with Session(verify=go.ca_path, ech=True, resolver=FakeResolver(go.configs), timeout=5) as s:
        with pytest.raises(fh.RequestError) as e:       # sunucu WebSocket bilmiyor: ECH kuruldu, 200 geldi
            s.websocket(f"wss://{HIDDEN}:{go.port}/")
        assert not isinstance(e.value, ECHError)
    with Session(ech=True, resolver=FakeResolver(None)) as s:
        assert s.pre_warm(["127.0.0.1"], count=1) == {"127.0.0.1": 0}
        for url in ("http://a.example/", "ws://a.example/"):
            with pytest.raises(ECHError, match="unencrypted"):
                s.get(url) if url[0] == "h" else s.websocket(url)


# ------------------------------------------------------------------ ad hiçbir yolda açık gitmez

class Recorder:
    """Gelen her baytı saklayan, hiç yanıt vermeyen TCP sunucusu."""

    def __enter__(self):
        self.data, self.ls = [], socket.create_server(("127.0.0.1", 0))
        self.port = self.ls.getsockname()[1]
        threading.Thread(target=self._run, daemon=True).start()
        return self

    def _run(self):
        while True:
            try:
                c, _ = self.ls.accept()
            except OSError:
                return
            c.settimeout(2)
            try:
                self.data.append(c.recv(65536))
            except OSError:
                self.data.append(b"")
            c.close()

    def url(self, host=HIDDEN):
        return f"https://{host}:{self.port}/"

    def __exit__(self, *a):
        self.ls.close()


@both
@pytest.mark.parametrize("found", [None, OSError("no answer"), ValueError("bad"), b"\x00\x01\x02",
                                   config_list(ech_config(PUB, kem=0x10))],
                         ids=["kayit-yok", "dns-hatasi", "bozuk-dns", "bozuk-liste", "desteklenmeyen"])
def test_yapilandirma_yoksa_ad_gonderilmez(kind, found, caplog):
    with Recorder() as srv:
        srv.ca_path = True
        with pytest.raises(ECHError, match="required but not available"):
            _get(srv, kind, ech="require", resolver=FakeResolver(found))
        assert HIDDEN.encode() not in b"".join(srv.data)
        with caplog.at_level("WARNING", "fasthttpc"), pytest.raises(fh.RequestError) as e:
            _get(srv, kind, ech="prefer", resolver=FakeResolver(found))
        assert not isinstance(e.value, ECHError)
        assert HIDDEN.encode() in b"".join(srv.data)            # "prefer" açıkça buna izin verir
        assert "sent in the clear" in caplog.text


@both
def test_ip_adresi_ve_proxy(kind):
    with Recorder() as srv:
        srv.ca_path = True
        real = srv.url
        srv.url = lambda: real("127.0.0.1")
        with pytest.raises(ECHError, match="IP address"):
            _get(srv, kind, ech=True, resolver=FakeResolver(config_list(GOOD)))


@both
def test_sifresiz_dnse_dusulmez(kind, monkeypatch):
    """DoH yanıt vermezse "require" işletim sisteminin DNS'ine adı sormaz."""
    asked = []
    real = socket.getaddrinfo
    monkeypatch.setattr(socket, "getaddrinfo", lambda h, *a, **k: asked.append(h) or real(h, *a, **k))

    class Broken(DoHResolver):
        def _query_https(self, name, qtype="A"):
            raise OSError("down")

        def _exchange(self, query):
            raise OSError("down")
    with Recorder() as srv:
        srv.ca_path = True
        with pytest.raises(ECHError, match="DNS"):
            _get(srv, kind, ech="require", resolver=Broken())
    assert HIDDEN not in asked and HIDDEN.encode() not in asked


# ------------------------------------------------------------------ ayarlar

@pytest.mark.parametrize("cls", [Session, AsyncSession])
def test_gecersiz_ayarlar(cls):
    r = FakeResolver()
    for kw, msg in (({"ech": "maybe"}, "must be"), ({"ech": True}, "source for the configuration"),
                    ({"ech": True, "resolver": r, "impersonate": None}, "browser profile"),
                    ({"ech": True, "resolver": r, "http3": True}, "http3"),
                    ({"ech": ECH(configs={"a.example": "###"})}, "Invalid ECH"),
                    ({"ech": ECH(configs={"a.example": config_list(ech_config(PUB, kem=1))})}, "no supported")):
        with pytest.raises(ValueError, match=msg):
            cls(**kw)


def test_elle_verilen_yapilandirma(go, monkeypatch):
    real = socket.getaddrinfo
    monkeypatch.setattr(socket, "getaddrinfo", lambda h, *a, **k: real("127.0.0.1", *a, **k))
    opt = ECH(configs={HIDDEN.upper(): base64.b64encode(go.configs).decode()})
    with Session(verify=go.ca_path, ech=opt) as s:
        assert s.get(go.url()).json()["ech"] is True
        with pytest.raises(ECHError, match="no configuration was given"):
            s.get(go.url(PUBLIC))


# ------------------------------------------------------------------ protokol ihlalleri

def _conn():
    c = TLSClientConnection(HIDDEN, "chrome_158", ech=ech.select_config(config_list(GOOD)),
                            cert_validator=lambda m, h: None)
    c.initiate()
    return c


def _server_hello(c, random, exts):
    body = b"\x03\x03" + random + bytes([32]) + c._session_id + b"\x13\x01\x00" + struct.pack("!H", len(exts)) + exts
    msg = b"\x02" + len(body).to_bytes(3, "big") + body
    return msg


def _feed(c, msg):
    return c.receive_data(struct.pack("!BHH", 22, 0x0303, len(msg)) + msg)


HRR = hashlib.sha256(b"HelloRetryRequest").digest()
HRR_EXTS = b"\x00\x2b\x00\x02\x03\x04" + b"\x00\x33\x00\x02\x00\x17"


def test_hrr_kabulu_serverhelloda_dogrulanmali():
    c = _conn()
    inner = c._imp.inner_hello
    blank = _server_hello(c, HRR, HRR_EXTS + b"\xfe\x0d\x00\x08" + bytes(8))
    base = b"\xfe\x00\x00\x20" + hashlib.sha256(inner).digest()
    conf = c._ech.confirmation("hrr ech accept confirmation", base + blank, hashlib.sha256)
    _feed(c, blank[:-8] + conf)
    second = c.data_to_send()
    assert HIDDEN.encode() not in second and c._ech_hrr
    sh = _server_hello(c, os.urandom(32), b"\x00\x2b\x00\x02\x03\x04" + b"\x00\x33\x00\x45\x00\x17\x00\x41\x04" + bytes(64))
    with pytest.raises(CoreError, match="accepted ECH in HelloRetryRequest"):
        _feed(c, sh)


def test_hrr_bozuk_uzanti():
    c = _conn()
    with pytest.raises(CoreError, match="decode_error"):
        _feed(c, _server_hello(c, HRR, HRR_EXTS + b"\xfe\x0d\x00\x07" + bytes(7)))


def test_hrr_reddinde_ikinci_clienthello_ayni_uzantiyi_tasir():
    c = _conn()
    first = dict(_exts(c._ch1))
    _feed(c, _server_hello(c, HRR, HRR_EXTS))
    second = dict(_exts(c.data_to_send()[6 + 5:]))
    assert c.ech_accepted is False and second[0xFE0D] == first[0xFE0D]
    assert PUBLIC.encode() in second[0] and c.host == PUBLIC


def test_bozuk_retry_configs():
    ok = config_list(GOOD)

    def ee(data):
        ext = struct.pack("!HH", 0xFE0D, len(data)) + data
        body = struct.pack("!H", len(ext)) + ext
        return b"\x08" + len(body).to_bytes(3, "big") + body
    assert ech.retry_configs(ee(ok)) == ok
    with pytest.raises(ValueError):
        ech.retry_configs(ee(ok[:-2]))


# ------------------------------------------------------------------ DNS HTTPS kaydı

def _answer(records, rcode=0, qname="a.example"):
    """``records``: (ad, tür, ttl, rdata)."""
    def name(n):
        return b"".join(bytes([len(x)]) + x.encode() for x in n.split(".") if x) + b"\x00"
    msg = struct.pack("!6H", 0, 0x8180 | rcode, 1, len(records), 0, 0) + name(qname) + struct.pack("!HH", 65, 1)
    for n, t, ttl, data in records:
        msg += (b"\xc0\x0c" if n is None else name(n)) + struct.pack("!HHIH", t, 1, ttl, len(data)) + data
    return msg


def _svc(priority, params, target=b"\x00"):
    return struct.pack("!H", priority) + target + b"".join(
        struct.pack("!HH", k, len(v)) + v for k, v in sorted(params.items()))


def _resolver(answer):
    class R(DoHResolver):
        calls = 0

        def _exchange(self, query):
            self.query, self.calls = query, self.calls + 1
            if isinstance(answer, Exception):
                raise answer
            return answer
    return R()


def test_https_kaydindan_ech():
    r = _resolver(_answer([(None, 5, 60, b"\x01b\xc0\x0c"), ("b.a.example", 65, 300, _svc(2, {1: b"\x02h2"})),
                           ("b.a.example", 65, 300, _svc(3, {5: b"ikinci"})),
                           ("b.a.example", 65, 300, _svc(1, {3: b"\x00\x50", 5: b"baska-kapi"}))]))
    # 2. kayıtta ECH yok, 1. başka kapıya yönlendiriyor: sıradaki kullanılır.
    assert r.resolve_ech("a.example") == b"ikinci"
    r = _resolver(_answer([(None, 65, 300, _svc(2, {5: b"ikinci"})), (None, 65, 300, _svc(1, {1: b"\x02h2", 5: b"ilk"}))]))
    assert r.resolve_ech("a.example") == b"ilk" and r.resolve_ech("a.example") == b"ilk" and r.calls == 1
    assert r.query.endswith(b"\x01a\x07example\x00\x00\x41\x00\x01")


@pytest.mark.parametrize("rdata", [_svc(0, {}, b"\x01c\x00"), _svc(1, {5: b"x"}, b"\x05other\x00"),
                                   _svc(1, {0: b"\xff\x00", 0xFF00: b"", 5: b"x"}), _svc(1, {1: b"\x02h2"})],
                         ids=["alias", "baska-hedef", "zorunlu-bilinmeyen", "ech-yok"])
def test_kullanilamayan_https_kaydi(rdata):
    assert _resolver(_answer([(None, 65, 300, rdata)])).resolve_ech("a.example") is None


def test_dns_kapi_hata_ve_bozuk_yanit():
    r = _resolver(_answer([], rcode=3))
    assert r.resolve_ech("a.example", 8443) is None
    assert b"\x05_8443\x06_https\x01a\x07example\x00" in r.query
    for bad in (_answer([], rcode=2), b"", b"\x00" * 12, _answer([(None, 65, 1, _svc(1, {5: b"x"}))])[:-1],
                _answer([(None, 65, 1, b"\x00\x01\xc0")]), _answer([(None, 65, 1, b"\x00\x01\x00\x00\x05\x00\x09x")]),
                OSError("down")):
        with pytest.raises((ValueError, OSError)):
            _resolver(bad).resolve_ech("a.example")
    loop = struct.pack("!6H", 0, 0x8180, 1, 0, 0, 0) + b"\xc0\x0c" + bytes(4)
    with pytest.raises(ValueError):
        doh._https_records(loop)
