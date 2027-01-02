"""Windows ve macOS güven deposu (``security/os_trust.py``).

İşletim sistemi çağrıları taklit edilir: CI ve geliştirme makinesi Linux'tur. Gerçek
Windows/macOS deposu ``test_gercek_depo`` ile yalnız o sistemlerde sınanır."""
from __future__ import annotations

import ssl
import subprocess
import sys
import warnings

import pytest
from cryptography.hazmat.primitives.serialization import Encoding

from fasthttpc.security import cert_validator as cv
from fasthttpc.security import os_trust
from test_trust_store_cache import _make_ca, _make_leaf, _cert_msg

SERVER_AUTH = "1.3.6.1.5.5.7.3.1"
CODE_SIGN = "1.3.6.1.5.5.7.3.3"


@pytest.fixture(autouse=True)
def _temiz():
    cv.clear_trust_store_cache()
    yield
    cv.clear_trust_store_cache()


def _der(cert):
    return cert.public_bytes(Encoding.DER)


def test_windows_yalniz_guvenilen_kokler(monkeypatch):
    a, b, c, d = (_make_ca(n)[1] for n in "abcd")
    stores = {
        "ROOT": [(_der(a), "x509_asn", True), (_der(b), "x509_asn", {SERVER_AUTH}),
                 (_der(c), "x509_asn", {CODE_SIGN}), (_der(d), "x509_asn", True),
                 (b"pkcs7", "pkcs_7_asn", True), (_der(a), "x509_asn", True)],
        "Disallowed": [(_der(d), "x509_asn", True)],
    }
    asked = []

    def enum(name):
        asked.append(name)
        return stores[name]
    monkeypatch.setattr(ssl, "enum_certificates", enum, raising=False)
    assert os_trust.load_os_roots("win32") == [_der(a), _der(b)]
    assert "CA" not in asked                       # ara sertifika deposu kök sayılmaz


def test_windows_disallowed_okunamazsa_devam(monkeypatch):
    a = _der(_make_ca()[1])

    def enum(name):
        if name == "Disallowed":
            raise OSError("yok")
        return [(a, "x509_asn", True)]
    monkeypatch.setattr(ssl, "enum_certificates", enum, raising=False)
    assert os_trust.load_os_roots("win32") == [a]


def test_macos_guvenilmeyen_ve_ca_olmayan_alinmaz(monkeypatch):
    key, trusted = _make_ca("guvenilen")
    _, untrusted = _make_ca("guvenilmeyen")
    leaf = _make_leaf(key, trusted, "yaprak.test")
    chain = b"".join(x.public_bytes(Encoding.PEM) for x in (trusted, untrusted, leaf, trusted))
    calls = []

    def run(args, **kw):
        calls.append(args[1:])
        assert args[0] == "/usr/bin/security" and kw["timeout"] and not kw.get("shell")
        if args[1] == "find-certificate":
            return subprocess.CompletedProcess(args, 0, chain)
        with open(args[args.index("-c") + 1], "rb") as f:
            good = f.read().strip() == trusted.public_bytes(Encoding.PEM).strip()
        return subprocess.CompletedProcess(args, 0 if good else 1, b"")
    monkeypatch.setattr(os_trust.subprocess, "run", run)
    assert os_trust.load_os_roots("darwin") == [_der(trusted)]
    checks = [c for c in calls if c[0] == "verify-cert"]
    assert len(checks) == 2                        # yaprak sorulmadı, yineleme bir kez
    assert all(c[c.index("-p") + 1] == "ssl" and c[c.index("-R") + 1] == "offline" for c in checks)


@pytest.mark.parametrize("boom", [FileNotFoundError("security"),
                                  subprocess.TimeoutExpired("security", 10)])
def test_depo_okunamazsa_certifi_ile_devam(monkeypatch, boom, caplog):
    def run(*a, **k):
        raise boom
    monkeypatch.setattr(os_trust.subprocess, "run", run)
    with caplog.at_level("WARNING", "fasthttpc"):
        assert os_trust.load_os_roots("darwin") == []
    assert "certifi" in caplog.text


def test_linuxta_bos():
    assert os_trust.load_os_roots("linux") == []


def test_depodaki_kok_dogrulamada_kullanilir(monkeypatch):
    key, ca = _make_ca("Sirket Koku")
    msg = _cert_msg(_make_leaf(key, ca, "ic.sirket.test"))
    with pytest.raises(cv.CertificateValidationError):
        cv.validate_server_certificate(msg, "ic.sirket.test")
    reads = []

    def roots():
        reads.append(1)
        return [b"bozuk der", _der(ca)]            # bozuk tek kayıt ötekileri düşürmez
    monkeypatch.setattr(os_trust, "load_os_roots", roots)
    cv.clear_trust_store_cache()
    for _ in range(3):
        assert cv.validate_server_certificate(msg, "ic.sirket.test").subject
    assert reads == [1]
    with pytest.raises(cv.CertificateValidationError):      # ad uyuşmazlığı yine reddedilir
        cv.validate_server_certificate(msg, "baska.test")


def test_acik_ca_yolu_isletim_sistemini_kullanmaz(monkeypatch, tmp_path):
    key, ca = _make_ca("Sirket Koku")
    _, other = _make_ca("Baska")
    monkeypatch.setattr(os_trust, "load_os_roots", lambda: [_der(ca)])
    p = tmp_path / "ca.pem"
    p.write_bytes(other.public_bytes(Encoding.PEM))
    with pytest.raises(cv.CertificateValidationError):
        cv.validate_server_certificate(_cert_msg(_make_leaf(key, ca, "a.test")), "a.test", str(p))


@pytest.mark.skipif(sys.platform not in ("win32", "darwin"), reason="yalnız Windows/macOS")
def test_gercek_depo():
    from cryptography import x509
    roots = os_trust.load_os_roots()
    if sys.platform == "win32":
        assert roots
    # Gerçek depoda seri numarası pozitif olmayan eski kökler var: cryptography uyarır, kütüphane susturur.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        for der in roots:
            x509.load_der_x509_certificate(der)
    cv.clear_trust_store_cache()
    assert cv.load_trust_store() is not None                 # uyarı da hata da vermeden
