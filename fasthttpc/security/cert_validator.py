"""
TLS 1.3 sunucu sertifikası doğrulama.

Bu modül, tls_adapter.py tarafından alınan ham Certificate handshake
mesajını parse eder ve sertifika zincirini + hostname eşleşmesini
`cryptography` kütüphanesinin denetlenmiş (Rust tabanlı) x509.verification
API'si ile doğrular. Güven kökü olarak `certifi` paketinin CA bundle'ı
kullanılır (aynı sistem requests/httpx/curl'ün kullandığı kaynak).

Pure-Python imza doğrulama / ASN.1 parser YAZILMAMIŞTIR — bu kasıtlıdır.
Sertifika doğrulama, hata payı en düşük olması gereken güvenlik
kritik bir işlemdir; bu yüzden mevcut, denetlenmiş kütüphaneye devredilir.
"""
from __future__ import annotations

import os
import struct
import functools
import datetime
import ipaddress
import warnings

from . import os_trust
from ..streaming import DecodeError, DecompressedSizeError, MissingDecoderError, decode_body

# cryptography import'undan ÖNCE (bkz. __init__.py'deki açıklama).
os.environ.setdefault("CRYPTOGRAPHY_OPENSSL_NO_LEGACY", "1")

try:
    import certifi
    from cryptography import x509
    from cryptography.x509.verification import PolicyBuilder, Store, VerificationError
    _CERT_VALIDATION_AVAILABLE = True
except ImportError as _e:
    _CERT_VALIDATION_AVAILABLE = False
    _IMPORT_ERROR = _e


class CertificateValidationError(Exception):
    """Sunucu sertifikası doğrulanamadığında fırlatılır (MITM şüphesi dahil).

    İstekten :class:`~fasthttpc.exceptions.CertificateError` olarak çıkar."""
    _certificate_failure = True


#: TLS alert kodları (RFC 8446 §6).
ALERT_BAD_CERTIFICATE = 42
ALERT_ILLEGAL_PARAMETER = 47
ALERT_DECODE_ERROR = 50


class CertificateDecompressionError(CertificateValidationError):
    """CompressedCertificate (RFC 8879) açılamadı ya da reddedildi.

    ``alert``: istemcinin bağlantıyı sonlandırırken göndereceği TLS alert kodu.
    RFC 8879 §4: açılamayan mesaj ve ``uncompressed_length`` uyuşmazlığı
    ``bad_certificate`` (42); bozuk mesaj yapısı ``decode_error`` (50); sınırı aşan
    ``uncompressed_length`` ve desteklenmeyen algoritma ``illegal_parameter`` (47,
    BoringSSL ile aynı).
    """

    def __init__(self, msg: str, alert: int = ALERT_BAD_CERTIFICATE):
        super().__init__(msg)
        self.alert = alert


#: ``uncompressed_length`` için üst sınır. Alan 3 bayttır (2^24-1 = 16 MiB); açmadan
#: ÖNCE bununla reddedilir. BoringSSL (Chrome) aynı denetimi ``max_cert_list`` ile
#: yapar (``tls13_both.cc``: ``uncompressed_len > ssl->max_cert_list`` ->
#: illegal_parameter); varsayılanı ``SSL_MAX_CERT_LIST_DEFAULT`` = 100 KiB.
MAX_UNCOMPRESSED_CERTIFICATE = 100 * 1024


def _length_mismatch(expected: int, got: str) -> CertificateDecompressionError:
    # RFC 8879 §4: uyuşmazlık -> bad_certificate.
    return CertificateDecompressionError(
        f"Decompressed certificate size does not match (expected={expected}, got={got}); "
        f"data may be corrupted or modified.")


def _decompress_bounded(algorithm: int, data: bytes, limit: int) -> bytes:
    """``data``'yı ARTIMLI açar; ``limit`` baytı aşan çıktı üretilmeden (en çok
    ``limit + 1`` bayt) uzunluk uyuşmazlığı olarak reddedilir."""
    if algorithm == 1:  # zlib (RFC 1950)
        import zlib
        d = zlib.decompressobj()
        try:
            out = d.decompress(data, limit + 1)
        except zlib.error as e:
            raise CertificateDecompressionError(f"could not decompress the certificate with zlib: {e}") from e
        if len(out) > limit:
            raise _length_mismatch(limit, f"> {limit}")
        if not d.eof or d.unused_data:
            raise CertificateDecompressionError(
                "could not decompress the certificate with zlib: the stream is incomplete or has trailing data.")
        return out
    # brotli / zstd: Content-Encoding ile aynı, çıktısı sınırlı artımlı açıcı (FHC-07).
    enc = "br" if algorithm == 2 else "zstd"
    try:
        return decode_body(data, enc, limit, strict=True)
    except DecompressedSizeError as e:
        raise _length_mismatch(limit, f"> {limit}") from e
    except MissingDecoderError as e:
        raise CertificateDecompressionError(
            f"Server sent a {enc}-compressed certificate but the '{e.package}' package "
            f"is not installed. To install it: pip install {e.package}") from e
    except DecodeError as e:
        raise CertificateDecompressionError(f"could not decompress the certificate with {enc}: {e}") from e


def decompress_certificate_message(hs_payload: bytes) -> bytes:
    """
    TLS 1.3 CompressedCertificate handshake mesajını (RFC 8879, hs_type=25) açar
    ve normal bir Certificate handshake mesajı (hs_type=11) formatında döner.

    Format (hs_type/hs_len 4 byte'lık header'dan sonraki body, RFC 8879 §4):
        algorithm                      (2 byte)  — 1=zlib, 2=brotli, 3=zstd
        uncompressed_length             (3 byte)
        compressed_certificate_message  (3 byte uzunluk prefix'i + o kadar byte veri)

    Bu mesaj sertifika doğrulanmadan ÖNCE işlenir: herhangi bir ara düğüm sıkıştırma
    bombası gönderebilir. Bu yüzden ``uncompressed_length`` önce
    :data:`MAX_UNCOMPRESSED_CERTIFICATE` ile sınırlanır, açma artımlıdır ve en çok
    ``uncompressed_length + 1`` bayt üretir; çıktı tam olarak ``uncompressed_length``
    olmalıdır. Hata: :class:`CertificateDecompressionError` (``alert`` alanıyla).
    """
    body = hs_payload[4:]
    if len(body) < 8:
        raise CertificateDecompressionError("CompressedCertificate message is too short.",
                                            ALERT_DECODE_ERROR)

    algorithm = struct.unpack("!H", body[0:2])[0]
    uncompressed_length = struct.unpack("!I", b"\x00" + body[2:5])[0]

    # compressed_certificate_message alanının kendi 3-byte uzunluk prefix'i var (RFC 8879 §4,
    # opaque<1..2^24-1>). Bu prefix'i sıkıştırılmış veriye dahil etmemek gerekiyor —
    # aksi halde decoder'lar (özellikle brotli) bozuk stream görüp hata verir.
    comp_len = struct.unpack("!I", b"\x00" + body[5:8])[0]
    compressed_data = body[8:8 + comp_len]

    if len(compressed_data) != comp_len or len(body) != 8 + comp_len or comp_len == 0:
        raise CertificateDecompressionError(
            f"CompressedCertificate message is truncated or has an inconsistent length (expected={comp_len} "
            f"bytes, got={len(body) - 8} bytes).", ALERT_DECODE_ERROR)
    if algorithm not in (1, 2, 3):
        raise CertificateDecompressionError(
            f"Unsupported certificate compression algorithm: {algorithm} "
            f"(only zlib=1, brotli=2 and zstd=3 are supported).", ALERT_ILLEGAL_PARAMETER)
    if uncompressed_length > MAX_UNCOMPRESSED_CERTIFICATE:
        raise CertificateDecompressionError(
            f"CompressedCertificate uncompressed_length={uncompressed_length} exceeds the limit "
            f"({MAX_UNCOMPRESSED_CERTIFICATE} bytes); not decompressed.", ALERT_ILLEGAL_PARAMETER)

    decompressed = _decompress_bounded(algorithm, compressed_data, uncompressed_length)

    if len(decompressed) != uncompressed_length:
        raise _length_mismatch(uncompressed_length, str(len(decompressed)))

    # Normal bir Certificate handshake mesajı gibi paketle: hs_type=11 + 3-byte uzunluk + body
    return b"\x0b" + struct.pack("!I", len(decompressed))[1:] + decompressed


def _parse_tls13_certificate_message(hs_payload: bytes) -> list[bytes]:
    """
    TLS 1.3 Certificate handshake mesajını (RFC 8446 §4.4.2) parse eder.
    hs_payload: hs_type (1 byte) + hs_len (3 byte) dahil ham handshake mesajı.
    Döner: DER-encoded sertifikaların listesi (ilk eleman leaf/end-entity sertifikadır).
    """
    body = hs_payload[4:]  # hs_type + hs_len'i atla

    if len(body) < 1:
        raise CertificateValidationError("Certificate message is empty.")

    cert_request_ctx_len = body[0]
    if cert_request_ctx_len != 0:
        # RFC 8446 §4.4.2: sunucu kimlik doğrulamasında certificate_request_context BOŞ olmalı.
        raise CertificateValidationError("Certificate message has a non-empty certificate_request_context.")
    offset = 1 + cert_request_ctx_len

    if len(body) < offset + 3:
        raise CertificateValidationError("Malformed Certificate message (could not read cert_list_len).")

    cert_list_len = struct.unpack("!I", b"\x00" + body[offset:offset + 3])[0]
    offset += 3
    cert_list_end = offset + cert_list_len
    if cert_list_end != len(body):
        raise CertificateValidationError("Certificate list length does not match the message.")

    certs: list[bytes] = []
    while offset < cert_list_end:
        if offset + 3 > len(body):
            raise CertificateValidationError("Malformed Certificate list.")
        cert_len = struct.unpack("!I", b"\x00" + body[offset:offset + 3])[0]
        offset += 3
        cert_der = body[offset:offset + cert_len]
        if len(cert_der) != cert_len:
            raise CertificateValidationError("Certificate length mismatch (truncated message).")
        certs.append(cert_der)
        offset += cert_len

        if offset + 2 > len(body):
            raise CertificateValidationError("Could not read the Certificate extensions length.")
        ext_len = struct.unpack("!H", body[offset:offset + 2])[0]
        offset += 2 + ext_len
        if offset > cert_list_end:
            raise CertificateValidationError("Certificate extensions overflow the list.")

    if not certs:
        raise CertificateValidationError("Server did not send a certificate.")

    return certs


# ---------------------------------------------------------------------------
# Güven deposu (trust store) önbelleği
#
# certifi + sistem bundle'ı (~200 kök CA) okumak, PEM'i parse etmek ve Store
# kurmak handshake başına onlarca ms tutuyordu. Store değiştirilemez (immutable)
# ve thread-safe olduğundan modül düzeyinde bir kez kurulup paylaşılabilir.
# Önbellek anahtarı (dosya yolu, mtime_ns, boyut) üçlüleridir: aynı yoldaki
# dosya değişirse (ör. testlerde yeniden yazılan ca.pem) yeniden yüklenir.
# ---------------------------------------------------------------------------

_SYSTEM_CA_PATHS = (
    "/etc/ssl/certs/ca-certificates.crt",                 # Debian/Ubuntu, Arch, Alpine
    "/etc/pki/tls/certs/ca-bundle.crt",                   # Fedora/RHEL
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/ca-bundle.pem",                             # SUSE
)


def _default_ca_paths() -> tuple:
    """certifi bundle'ı + bulunan ilk sistem bundle'ı (curl/requests benzeri birleşim)."""
    paths = [certifi.where()]
    for sys_ca_path in _SYSTEM_CA_PATHS:
        if os.path.isfile(sys_ca_path):
            paths.append(sys_ca_path)
            break
    return tuple(paths)


def _file_fingerprint(path: str) -> tuple:
    try:
        st = os.stat(path)
        return (os.path.abspath(path), st.st_mtime_ns, st.st_size)
    except OSError:
        # Dosya yoksa da anahtar üret; yükleme sırasında anlamlı hata fırlatılır.
        return (os.path.abspath(path), None, None)


@functools.lru_cache(maxsize=1)
def os_roots() -> tuple:
    """Windows/macOS deposundaki kökler (DER); süreç boyunca bir kez okunur."""
    return tuple(os_trust.load_os_roots())


def _load_os_certs(ders: tuple) -> list:
    out = []
    for der in ders:
        try:
            out.append(x509.load_der_x509_certificate(der))
        except ValueError:            # cryptography'nin ayrıştıramadığı tek kök hepsini düşürmesin
            continue
    return out


@functools.lru_cache(maxsize=16)
def _build_store(file_keys: tuple, os_ders: tuple = ()):
    """(yol, mtime, boyut) üçlülerinden Store kurar. lru_cache kendi içinde thread-safe'tir;
    yarış durumunda en kötü ihtimalle aynı Store iki kez kurulur (doğruluk etkilenmez)."""
    pem = b""
    for path, _mtime, _size in file_keys:
        with open(path, "rb") as f:
            pem += f.read() + b"\n"
    with warnings.catch_warnings():
        # Bazı eski (ama hâlâ geçerli ve yaygın kullanılan) kök CA sertifikaları
        # RFC 5280'in serial-number pozitiflik kuralına tam uymuyor; bu sadece
        # bir uyarı, güvenlik açığı değil — CA'nın kendisi hâlâ geçerli.
        warnings.simplefilter("ignore")
        certs = x509.load_pem_x509_certificates(pem)
        certs += _load_os_certs(os_ders)
    return Store(certs)


def load_trust_store(ca_path: str | None = None):
    """Güven deposunu (önbellekli) döner.

    ca_path=None -> certifi + sistem CA'ları (Linux'ta dağıtımın PEM dosyası, Windows ve
    macOS'ta işletim sisteminin deposu; bkz. os_trust).
    ca_path="ca.pem" -> YALNIZCA o PEM dosyası (requests'in verify="ca.pem" semantiği).
    """
    if not _CERT_VALIDATION_AVAILABLE:
        raise CertificateValidationError(
            f"Libraries required for certificate verification are missing "
            f"('cryptography' and 'certifi' are needed): {_IMPORT_ERROR}"
        )
    paths = _default_ca_paths() if ca_path is None else (os.fspath(ca_path),)
    try:
        return _build_store(tuple(_file_fingerprint(p) for p in paths),
                            os_roots() if ca_path is None else ())
    except Exception as e:
        raise CertificateValidationError(f"Could not load the CA bundle ({', '.join(paths)}): {e}") from e


# faz5 dalıyla uyumluluk için takma ad.
_load_trust_store = load_trust_store


def clear_trust_store_cache() -> None:
    """Önbelleğe alınmış tüm güven depolarını atar. Süreç çalışırken makineye yeni bir
    kök eklendiyse (Windows/macOS deposu süreç başına bir kez okunur) bunu çağırın."""
    _build_store.cache_clear()
    os_roots.cache_clear()


def _validity_error(leaf) -> str | None:
    now = datetime.datetime.now(datetime.timezone.utc)
    if now < leaf.not_valid_before_utc:
        return f"Certificate is not valid yet (not_valid_before={leaf.not_valid_before_utc})."
    if now > leaf.not_valid_after_utc:
        return f"Certificate has expired (not_valid_after={leaf.not_valid_after_utc})."
    return None


def _subject_for(hostname: str):
    """Doğrulanacak sunucu kimliği: IP literal'i ise ``IPAddress``, değilse ``DNSName``.

    RFC 9525 §6.2 / RFC 5280 §4.2.1.6: IP adresiyle bağlanılan sunucu, sertifikanın
    iPAddress SAN'ıyla eşleşmelidir. IP'yi DNSName olarak doğrulamak hem doğru IP SAN'lı
    sertifikaları reddeder hem de dNSName="1.2.3.4" içeren (kurallara aykırı) bir
    sertifikayı kabul ederdi.
    """
    host = hostname[1:-1] if hostname.startswith("[") and hostname.endswith("]") else hostname
    try:
        return x509.IPAddress(ipaddress.ip_address(host))
    except ValueError:
        return x509.DNSName(hostname)


def validate_server_certificate(hs_payload: bytes, hostname: str, ca_path: str | None = None):
    """
    Sunucudan gelen TLS 1.3 Certificate mesajını doğrular:
      1. Zincir, güvenilir bir CA'ya (certifi + sistem bundle'ı, ya da ca_path) kadar
         kurulabiliyor mu?
      2. Sertifika süresi geçerli mi (expired/not-yet-valid değil mi)?
      3. Hostname, sertifikanın SAN alanıyla eşleşiyor mu?

    Süre kontrolünü (2) zincirdeki TÜM sertifikalar için cryptography'nin
    verifier'ı yapar; elle yapılan leaf kontrolü yalnızca doğrulama başarısız
    olduğunda daha açıklayıcı bir hata mesajı üretmek için kullanılır.

    Başarısız olursa CertificateValidationError fırlatır — bu durumda
    çağıran taraf bağlantıyı DERHAL kapatmalı, hiçbir veri alışverişine
    devam etmemelidir.

    Döner: doğrulanmış leaf sertifika (cryptography x509.Certificate objesi).
    """
    if not _CERT_VALIDATION_AVAILABLE:
        raise CertificateValidationError(
            f"Libraries required for certificate verification are missing "
            f"('cryptography' and 'certifi' are needed): {_IMPORT_ERROR}"
        )

    der_certs = _parse_tls13_certificate_message(hs_payload)

    try:
        chain = [x509.load_der_x509_certificate(der) for der in der_certs]
    except Exception as e:
        raise CertificateValidationError(f"Could not parse the certificate (malformed DER): {e}") from e

    leaf = chain[0]
    intermediates = chain[1:]

    trust_store = load_trust_store(ca_path)

    try:
        builder = PolicyBuilder().store(trust_store).max_chain_depth(32)
        verifier = builder.build_server_verifier(_subject_for(hostname))
        verifier.verify(leaf, intermediates)
    except VerificationError as e:
        validity = _validity_error(leaf)
        if validity:
            raise CertificateValidationError(validity) from e
        raise CertificateValidationError(
            f"Could not verify the certificate chain for '{hostname}' (possibly an untrusted CA, "
            f"a hostname mismatch or an expired intermediate certificate): {e}"
        ) from e
    except Exception as e:
        raise CertificateValidationError(f"Unexpected error during certificate verification: {e}") from e

    return leaf


# ---------------------------------------------------------------------------
# CertificateVerify doğrulaması (RFC 8446 §4.4.3)
#
# TLS 1.3'te sunucunun sertifikadaki özel anahtara SAHİP OLDUĞUNUN TEK KANITI
# bu imzadır. Sertifika zincirini doğrulamak tek başına YETMEZ: sertifika
# herkese açık veridir, araya giren biri gerçek sunucunun sertifikasını aynen
# iletip kendi key_share'ini gönderebilir. CertificateVerify kontrol edilmezse
# istemci saldırganla anahtar türetir ve bunu asla fark etmez.
# ---------------------------------------------------------------------------

_CV_CONTEXT_STRING = b"TLS 1.3, server CertificateVerify"
_CV_PREFIX = b"\x20" * 64

# SignatureScheme -> (tip, hash) eşlemesi. RFC 8446 §4.2.3.
# TLS 1.3 CertificateVerify'da rsa_pkcs1_* şemaları YASAKTIR (yalnızca
# sertifika imzalarında geçerlidir); bu yüzden kasıtlı olarak listede yok.
_SIG_SCHEMES = {
    0x0403: ("ecdsa", "sha256"),
    0x0503: ("ecdsa", "sha384"),
    0x0603: ("ecdsa", "sha512"),
    0x0804: ("rsa_pss_rsae", "sha256"),
    0x0805: ("rsa_pss_rsae", "sha384"),
    0x0806: ("rsa_pss_rsae", "sha512"),
    0x0809: ("rsa_pss_pss", "sha256"),
    0x080A: ("rsa_pss_pss", "sha384"),
    0x080B: ("rsa_pss_pss", "sha512"),
    0x0807: ("ed25519", None),
    0x0808: ("ed448", None),
    # draft-ietf-tls-mldsa: saf ML-DSA (FIPS 204 Alg. 2/3), ctx = boş dize.
    0x0904: ("mldsa", "MLDSA44"),
    0x0905: ("mldsa", "MLDSA65"),
    0x0906: ("mldsa", "MLDSA87"),
}


_ECDSA_SCHEME_CURVE = {0x0403: "secp256r1", 0x0503: "secp384r1", 0x0603: "secp521r1"}


def build_certificate_verify_content(transcript_hash: bytes) -> bytes:
    """RFC 8446 §4.4.3'teki imzalanan içeriği kurar.

    64 byte 0x20 + context string + 0x00 + Transcript-Hash(... Certificate'a kadar)
    """
    return _CV_PREFIX + _CV_CONTEXT_STRING + b"\x00" + transcript_hash


def verify_certificate_verify(
    hs_payload: bytes,
    leaf_cert,
    transcript_hash: bytes,
    offered_schemes=None,
) -> int:
    """Sunucunun CertificateVerify mesajını doğrular.

    Args:
        hs_payload:      Ham handshake mesajı (hs_type=15 + 3 byte uzunluk dahil).
        leaf_cert:       Doğrulanmış leaf sertifika (x509.Certificate).
        transcript_hash: Certificate mesajı DAHİL, CertificateVerify HARİÇ
                         handshake transcript'inin hash'i.
        offered_schemes: ClientHello.signature_algorithms'ta teklif ettiğimiz şemalar;
                         verilirse dışındaki bir şema reddedilir (RFC 8446 §4.4.3).

    Returns:
        Kullanılan SignatureScheme değeri.

    Raises:
        CertificateValidationError: İmza geçersizse veya şema desteklenmiyorsa.
    """
    if not _CERT_VALIDATION_AVAILABLE:
        raise CertificateValidationError(
            "The 'cryptography' package is needed to verify CertificateVerify."
        )

    from cryptography.hazmat.primitives import hashes as _h
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, ed25519, ed448
    from cryptography.exceptions import InvalidSignature

    body = hs_payload[4:]
    if len(body) < 4:
        raise CertificateValidationError("CertificateVerify message is too short.")

    scheme = struct.unpack("!H", body[0:2])[0]
    sig_len = struct.unpack("!H", body[2:4])[0]
    signature = body[4:4 + sig_len]
    if len(signature) != sig_len:
        raise CertificateValidationError(
            f"CertificateVerify signature is truncated (expected={sig_len}, got={len(signature)})."
        )

    if scheme not in _SIG_SCHEMES:
        raise CertificateValidationError(
            f"SignatureScheme unsupported or forbidden in TLS 1.3: 0x{scheme:04x}. "
            f"(rsa_pkcs1_* schemes cannot be used in a TLS 1.3 CertificateVerify.)"
        )

    if offered_schemes is not None and scheme not in {a for a in offered_schemes if isinstance(a, int)}:
        raise CertificateValidationError(
            f"Server used SignatureScheme 0x{scheme:04x} in CertificateVerify, which we did not offer "
            f"(RFC 8446 §4.4.3)."
        )

    kind, hash_name = _SIG_SCHEMES[scheme]
    content = build_certificate_verify_content(transcript_hash)
    pubkey = leaf_cert.public_key()

    try:
        if kind == "ecdsa":
            if not isinstance(pubkey, ec.EllipticCurvePublicKey):
                raise CertificateValidationError(
                    f"Server announced an ECDSA scheme (0x{scheme:04x}) but the key in the "
                    f"certificate is not EC ({type(pubkey).__name__})."
                )
            # RFC 8446 §4.2.3: TLS 1.3'te ECDSA şeması eğriye bağlıdır.
            want_curve = _ECDSA_SCHEME_CURVE[scheme]
            if pubkey.curve.name != want_curve:
                raise CertificateValidationError(
                    f"ECDSA scheme 0x{scheme:04x} requires the {want_curve} curve but the certificate key is "
                    f"{pubkey.curve.name} (RFC 8446 §4.2.3)."
                )
            pubkey.verify(signature, content, ec.ECDSA(getattr(_h, hash_name.upper())()))

        elif kind in ("rsa_pss_rsae", "rsa_pss_pss"):
            if not isinstance(pubkey, rsa.RSAPublicKey):
                raise CertificateValidationError(
                    f"Server announced an RSA scheme (0x{scheme:04x}) but the key in the "
                    f"certificate is not RSA ({type(pubkey).__name__})."
                )
            algo = getattr(_h, hash_name.upper())()
            pubkey.verify(
                signature,
                content,
                padding.PSS(mgf=padding.MGF1(algo), salt_length=algo.digest_size),
                algo,
            )

        elif kind == "ed25519":
            if not isinstance(pubkey, ed25519.Ed25519PublicKey):
                raise CertificateValidationError("Ed25519 scheme was announced but the key is not Ed25519.")
            pubkey.verify(signature, content)

        elif kind == "ed448":
            if not isinstance(pubkey, ed448.Ed448PublicKey):
                raise CertificateValidationError("Ed448 scheme was announced but the key is not Ed448.")
            pubkey.verify(signature, content)

        elif kind == "mldsa":
            try:
                from cryptography.hazmat.primitives.asymmetric import mldsa
            except ImportError as e:      # cryptography < 48: ML-DSA yok -> reddet
                raise CertificateValidationError(
                    f"ML-DSA scheme 0x{scheme:04x} is not supported by this version of 'cryptography'."
                ) from e
            # Şema anahtarın parametre kümesine bağlıdır (ML-DSA-44/65/87).
            want = getattr(mldsa, f"{hash_name}PublicKey", None)
            if want is None or not isinstance(pubkey, want):
                raise CertificateValidationError(
                    f"Server announced the {hash_name} scheme (0x{scheme:04x}) but the key in the "
                    f"certificate is {type(pubkey).__name__}."
                )
            pubkey.verify(signature, content)      # context=None == boş bağlam

    except InvalidSignature as e:
        raise CertificateValidationError(
            "INVALID CertificateVerify signature: the server could not prove that it owns the "
            "private key of the certificate. This is a strong sign of a MITM; "
            "connection refused."
        ) from e
    except CertificateValidationError:
        raise
    except Exception as e:
        raise CertificateValidationError(
            f"Unexpected error while verifying CertificateVerify: {type(e).__name__}: {e}"
        ) from e

    return scheme
