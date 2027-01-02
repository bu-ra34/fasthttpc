"""İşletim sisteminin güven deposu (Windows ve macOS), yalnızca standart kütüphaneyle.

``certifi`` herkese açık kökleri zaten taşır; buradan gelenler makineye sonradan eklenen
köklerdir (şirket vekili, ``mkcert`` gibi yerel CA'lar). Linux'ta aynı işi dağıtımın PEM
dosyası görür (bkz. ``cert_validator._SYSTEM_CA_PATHS``).

- **Windows:** ``ROOT`` deposu (``ssl.enum_certificates``; grup ilkesi ve kullanıcı kökleri
  dahil). Yalnız sunucu kimliği için güvenilenler alınır, ``Disallowed`` deposundakiler
  çıkarılır. Ara sertifikaların durduğu ``CA`` deposu güven kökü SAYILMAZ.
- **macOS:** ``/Library/Keychains/System.keychain``. Anahtarlıkta bulunmak güvenilmek demek
  değildir: her CA sertifikası ``security verify-cert -p ssl`` ile tek tek sınanır, geçmeyen
  alınmaz (Homebrew'un ``ca-certificates`` formülüyle aynı yöntem).

Depo okunamazsa bağlantı yine çalışır: yalnız certifi kökleriyle devam edilir ve neden
``fasthttpc`` günlüğüne yazılır. Hiçbir hata doğrulamayı gevşetmez.
"""
from __future__ import annotations

import os
import re
import ssl
import subprocess
import sys
import tempfile
import warnings

from .._log import get_logger

logger = get_logger("trust")

_SERVER_AUTH = "1.3.6.1.5.5.7.3.1"
_ANY_EKU = "2.5.29.37.0"
_MAC_SECURITY = "/usr/bin/security"
_MAC_KEYCHAIN = "/Library/Keychains/System.keychain"
_MAC_TIMEOUT = 10.0
_PEM_RE = re.compile(
    rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.DOTALL)


def load_os_roots(platform: "str | None" = None) -> "list[bytes]":
    """Makinenin güvendiği kök sertifikalar (DER). Desteklenmeyen sistemde boş liste."""
    platform = sys.platform if platform is None else platform
    try:
        if platform == "win32":
            return _windows_roots()
        if platform == "darwin":
            return _macos_roots()
    except Exception as e:  # noqa: BLE001 - depo okunamıyorsa certifi ile devam
        logger.warning("could not read the operating system certificate store, using only certifi: "
                       "%s: %s", type(e).__name__, e)
    return []


def _windows_roots() -> "list[bytes]":
    enum = getattr(ssl, "enum_certificates")      # yalnızca Windows'ta vardır
    try:
        banned = {der for der, _enc, _trust in enum("Disallowed")}
    except OSError:
        banned = set()
    out: "dict[bytes, None]" = {}
    for der, encoding, trust in enum("ROOT"):
        if encoding != "x509_asn" or der in banned:
            continue
        if trust is True or _SERVER_AUTH in trust or _ANY_EKU in trust:
            out[der] = None
    return list(out)


def _run(*args: str) -> "subprocess.CompletedProcess[bytes]":
    return subprocess.run([_MAC_SECURITY, *args], stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          timeout=_MAC_TIMEOUT, check=False)


def _macos_roots() -> "list[bytes]":
    found = _run("find-certificate", "-a", "-p", _MAC_KEYCHAIN)
    if found.returncode != 0:
        return []
    out: "dict[bytes, None]" = {}
    with tempfile.TemporaryDirectory(prefix="fasthttpc-") as tmp:
        path = os.path.join(tmp, "c.pem")
        for pem in _PEM_RE.findall(found.stdout):
            der = ssl.PEM_cert_to_DER_cert(pem.decode("ascii"))
            if der in out or not _is_ca(der):
                continue
            with open(path, "wb") as f:
                f.write(pem + b"\n")
            # -l: CA olabilir, -L: ağa çıkma, -R offline: iptal denetimi için de çıkma.
            ok = _run("verify-cert", "-l", "-L", "-c", path, "-p", "ssl", "-R", "offline")
            if ok.returncode == 0:
                out[der] = None
    return list(out)


def _is_ca(der: bytes) -> bool:
    from cryptography import x509
    try:
        with warnings.catch_warnings():         # seri numarası pozitif olmayan eski kökler
            warnings.simplefilter("ignore")
            bc = x509.load_der_x509_certificate(der).extensions.get_extension_for_class(
                x509.BasicConstraints)
    except (x509.ExtensionNotFound, ValueError):
        return False
    return bool(bc.value.ca)
