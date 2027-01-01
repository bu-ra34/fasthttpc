"""Encrypted Client Hello (RFC 9849): bağlanılan site adını ağdan gizler.

İstemci iki ClientHello kurar. İçteki gerçek olandır (gerçek SNI) ve sunucunun DNS'te
yayınladığı HPKE anahtarıyla şifrelenir; dıştaki, içinde sunucunun genel adını
(``public_name``) ve şifreli içi taşır. Sunucu içi açarsa ("kabul") el sıkışma içle sürer.

Burada: ECHConfigList ayrıştırma, HPKE gönderici (RFC 9180, yalnızca base kip), kabul
onayının hesabı ve yapılandırmanın nereden alınacağı (:class:`ECHPolicy`). ClientHello'ların
kurulması ``tls_crafter``'da, el sıkışma ``tls13/connection.py``'dedir.
"""
from __future__ import annotations

import base64
import binascii
import ipaddress
import os
import re
import struct
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable, Mapping, Optional, Union

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .._log import get_logger
from ..crypto_math import PureCryptoEngine as _P
from ..exceptions import ECHError

if TYPE_CHECKING:
    from ..protocol.dns_over_https import DoHResolver

__all__ = ["ECH", "ECHConfig", "ECHOffer", "ECHPolicy", "parse_config_list", "select_config"]

logger = get_logger("tls")

EXT_ECH = 0xFE0D
EXT_OUTER_EXTENSIONS = 0xFD00
ECH_VERSION = 0xFE0D
KEM_X25519 = 0x0020
KDF_SHA256 = 0x0001
# aead_id -> (anahtar boyu, sınıf)
_AEADS: "dict[int, tuple[int, Any]]" = {1: (16, AESGCM), 2: (32, AESGCM), 3: (32, ChaCha20Poly1305)}
TAG_LEN = 16
ALERT_ECH_REQUIRED = 121

_LABEL = re.compile(r"(?!-)[A-Za-z0-9-]{1,63}(?<!-)")
_NUMERIC_LAST = re.compile(r"[0-9]+|0[xX][0-9a-fA-F]*")


# ------------------------------------------------------------------ ECHConfigList

@dataclass(frozen=True)
class ECHConfig:
    raw: bytes                                  # HPKE info'suna aynen girer
    config_id: int
    kem_id: int
    public_key: bytes
    suites: "tuple[tuple[int, int], ...]"       # (kdf_id, aead_id)
    max_name_length: int
    public_name: str

    @property
    def aead_id(self) -> Optional[int]:
        """Sunucunun sıraladıklarından desteklediğimiz ilk AEAD; yoksa ``None``."""
        if self.kem_id != KEM_X25519 or len(self.public_key) != 32:
            return None
        return next((a for k, a in self.suites if k == KDF_SHA256 and a in _AEADS), None)


class _Reader:
    def __init__(self, data: bytes):
        self.d, self.i = data, 0

    def take(self, n: int) -> bytes:
        if self.i + n > len(self.d):
            raise ValueError("truncated ECHConfigList")
        self.i += n
        return self.d[self.i - n:self.i]

    def uint(self, n: int) -> int:
        return int.from_bytes(self.take(n), "big")

    def vec(self, n: int) -> bytes:
        return self.take(self.uint(n))

    @property
    def done(self) -> bool:
        return self.i == len(self.d)


def valid_public_name(name: str) -> bool:
    """RFC 9849 §6.1.7: LDH etiketleri; son etiket IPv4 sanılabilecek bir sayı olamaz."""
    labels = name.split(".")
    return all(_LABEL.fullmatch(x) for x in labels) and not _NUMERIC_LAST.fullmatch(labels[-1])


def parse_config_list(data: bytes) -> "list[ECHConfig]":
    """Kullanılabilir yapılandırmalar (sunucunun tercih sırasıyla). Bilinmeyen sürüm, zorunlu
    ama tanınmayan uzantı ve geçersiz ``public_name`` atlanır; biçim bozuksa ``ValueError``."""
    outer = _Reader(data)
    body = outer.vec(2)
    if not body or not outer.done:
        raise ValueError("malformed ECHConfigList length")
    out: "list[ECHConfig]" = []
    r = _Reader(body)
    while not r.done:
        start = r.i
        version = r.uint(2)
        c = _Reader(r.vec(2))
        if version != ECH_VERSION:
            continue
        config_id, kem_id, public_key, suites = c.uint(1), c.uint(2), c.vec(2), c.vec(2)
        max_name, name, exts = c.uint(1), c.vec(1), _Reader(c.vec(2))
        if not public_key or not suites or len(suites) % 4 or not name or not c.done:
            raise ValueError("malformed ECHConfig")
        mandatory = False
        while not exts.done:
            mandatory |= bool(exts.uint(2) & 0x8000)        # hiçbir uzantı tanımıyoruz
            exts.vec(2)
        public_name = name.decode("latin-1")
        if mandatory or not valid_public_name(public_name):
            continue
        pairs = struct.unpack(f"!{len(suites) // 2}H", suites)
        out.append(ECHConfig(body[start:r.i], config_id, kem_id, public_key,
                             tuple(zip(pairs[::2], pairs[1::2])), max_name, public_name))
    return out


def select_config(data: bytes) -> Optional[ECHConfig]:
    """Desteklediğimiz ilk yapılandırma; yoksa ``None``. Biçim bozuksa ``ValueError``."""
    return next((c for c in parse_config_list(data) if c.aead_id is not None), None)


# ------------------------------------------------------------------ HPKE (RFC 9180, base)

def _extract(suite: bytes, salt: bytes, label: bytes, ikm: bytes) -> bytes:
    return _P.hkdf_extract(salt, b"HPKE-v1" + suite + label + ikm)


def _expand(suite: bytes, prk: bytes, label: bytes, info: bytes, n: int) -> bytes:
    return _P.hkdf_expand(prk, n.to_bytes(2, "big") + b"HPKE-v1" + suite + label + info, n)


class HpkeSender:
    """SetupBaseS: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AEAD 1/2/3."""

    def __init__(self, public_key: bytes, info: bytes, aead_id: int,
                 ephemeral: Optional[X25519PrivateKey] = None):
        sk = ephemeral or X25519PrivateKey.generate()
        self.enc = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        dh = sk.exchange(X25519PublicKey.from_public_bytes(public_key))     # tümü sıfırsa ValueError
        kem = b"KEM" + struct.pack("!H", KEM_X25519)
        shared = _expand(kem, _extract(kem, b"", b"eae_prk", dh), b"shared_secret",
                         self.enc + public_key, 32)
        suite = b"HPKE" + struct.pack("!HHH", KEM_X25519, KDF_SHA256, aead_id)
        ctx = (b"\x00" + _extract(suite, b"", b"psk_id_hash", b"")
               + _extract(suite, b"", b"info_hash", info))
        secret = _extract(suite, shared, b"secret", b"")
        key_len, cls = _AEADS[aead_id]
        self._aead = cls(_expand(suite, secret, b"key", ctx, key_len))
        self._nonce = int.from_bytes(_expand(suite, secret, b"base_nonce", ctx, 12), "big")
        self._seq = 0

    def seal(self, aad: bytes, plaintext: bytes) -> bytes:
        nonce = (self._nonce ^ self._seq).to_bytes(12, "big")
        self._seq += 1
        sealed: bytes = self._aead.encrypt(nonce, plaintext, aad)
        return sealed


# ------------------------------------------------------------------ bir bağlantının teklifi

class ECHOffer:
    """Tek el sıkışmanın ECH durumu. HelloRetryRequest'ten sonra aynı HPKE bağlamı sürer."""

    def __init__(self, config: ECHConfig):
        aead = config.aead_id
        if aead is None:
            raise ValueError("The ECH configuration uses algorithms that are not supported.")
        self.config = config
        self._aead_id = aead
        self._hpke = HpkeSender(config.public_key, b"tls ech\x00" + config.raw, aead)
        self._enc = self._hpke.enc
        self.inner_random = os.urandom(32)

    def padded(self, encoded: bytes, host_len: int) -> bytes:
        """RFC 9849 §6.1.3: ad uzunluğu en uzun ada, hepsi 32'nin katına tamamlanır."""
        pad = max(0, self.config.max_name_length - host_len)
        pad += 31 - (len(encoded) + pad - 1) % 32
        return encoded + bytes(pad)

    def extension_body(self, payload: bytes) -> bytes:
        return (b"\x00" + struct.pack("!HHBH", KDF_SHA256, self._aead_id, self.config.config_id,
                                      len(self._enc)) + self._enc
                + struct.pack("!H", len(payload)) + payload)

    def seal(self, aad: bytes, plaintext: bytes) -> bytes:
        """``extension_body``'nin yükü."""
        return self._hpke.seal(aad, plaintext)

    def sent(self) -> None:
        self._enc = b""                         # 2. ClientHello'da enc boştur (§5)

    def confirmation(self, label: str, transcript: bytes, hash_alg: "Callable[..., Any]") -> bytes:
        """Kabul onayının 8 baytı (RFC 9849 §7.2)."""
        prk = _P.hkdf_extract(bytes(hash_alg().digest_size), self.inner_random, hash_alg=hash_alg)
        return bytes(_P.tls13_hkdf_expand_label(prk, label, hash_alg(transcript).digest(), 8,
                                                hash_alg=hash_alg))


def extension_data(msg: bytes, offset: int, ext_type: int) -> "Optional[tuple[int, bytes]]":
    """``msg[offset:]``'teki uzantı listesinden (başında 2 bayt uzunluk) ``(konum, gövde)``."""
    r = _Reader(msg)
    r.i = offset
    try:
        end = r.uint(2) + r.i
        while r.i < end:
            t, n = r.uint(2), r.uint(2)
            at = r.i
            body = r.take(n)
            if t == ext_type:
                return at, body
    except ValueError:
        pass
    return None


def retry_configs(ee_msg: bytes) -> Optional[bytes]:
    """EncryptedExtensions'taki ``retry_configs``; uzantı yoksa ``None``, bozuksa ``ValueError``.
    (GREASE gönderildiğinde de biçimi denetlenir; RFC 9849 §6.2.1.)"""
    found = extension_data(ee_msg, 4, EXT_ECH)
    if found is None:
        return None
    parse_config_list(found[1])
    return found[1]


# ------------------------------------------------------------------ kullanıcı ayarı

@dataclass(frozen=True)
class ECH:
    """``Session(ech=...)`` ayarının uzun biçimi.

    ``required=True``: gerçek site adı açık gönderilmez; ECH kullanılamıyorsa istek
    :class:`~fasthttpc.ECHError` ile biter. ``False``: ECH varsa kullanılır, yoksa bağlantı
    ECH'siz kurulur (günlüğe uyarı düşer, ``response.tls_info["ech"]`` ``False`` olur).

    ``configs``: ``{"example.com": ECHConfigList}`` (bayt ya da base64). Burada olmayan
    adlar için yapılandırma oturumun ``resolver``'ı ile DNS HTTPS kaydından alınır."""

    required: bool = True
    configs: "Mapping[str, Union[bytes, str]]" = field(default_factory=dict)


class ECHPolicy:
    """Bir oturumun ECH kararları (senkron; async taraf iş parçacığında çağırır)."""

    def __init__(self, option: ECH, resolver: "Optional[DoHResolver]"):
        self.required = option.required
        self._resolver = resolver
        self._configs: "dict[str, ECHConfig]" = {}
        for host, value in option.configs.items():
            try:
                raw = base64.b64decode(value, validate=True) if isinstance(value, str) else bytes(value)
                config = select_config(raw)
            except (ValueError, binascii.Error) as e:
                raise ValueError(f"Invalid ECH configuration for {host!r}: {e}") from e
            if config is None:
                raise ValueError(f"The ECH configuration for {host!r} has no supported version or algorithm.")
            self._configs[host.lower().rstrip(".")] = config

    @classmethod
    def from_option(cls, value: "Union[None, bool, str, ECH]", *, resolver: Any, impersonate: Optional[str],
                    http3: Any) -> "Optional[ECHPolicy]":
        if value is None or value is False:
            return None
        if value is True or value == "require":
            option = ECH()
        elif value == "prefer":
            option = ECH(required=False)
        elif isinstance(value, ECH):
            option = value
        else:
            raise ValueError("ech must be 'require', 'prefer', an ECH object, True or None.")
        if impersonate is None:
            raise ValueError("ech= needs a browser profile: OpenSSL (impersonate=None) has no ECH support here.")
        if http3:
            raise ValueError("ech= cannot be combined with http3=: the QUIC handshake would send the "
                             "site name in the clear.")
        if not option.configs and not hasattr(resolver, "resolve_ech"):
            raise ValueError("ech= needs a source for the configuration: pass resolver=DoHResolver() "
                             "or ECH(configs={host: config}).")
        return cls(option, resolver)

    def dns(self, resolver: Any) -> Any:
        """Adres çözümlemede kullanılacak çözücü."""
        return StrictResolver(resolver) if self.required and resolver is not None else resolver

    def check_scheme(self, scheme: str, host: str) -> None:
        if self.required and scheme in ("http", "ws"):
            raise ECHError(f"ECH is required, but {scheme}:// would send the name {host!r} unencrypted.")

    def config_for(self, host: str, port: int, proxied: bool) -> Optional[ECHConfig]:
        """Bu hedefin yapılandırması. Yoksa: zorunluysa :class:`ECHError`, değilse ``None``."""
        config, reason = self._find(host.lower().rstrip("."), port, proxied)
        if config is None:
            self.unavailable(host, reason)
        return config

    def unavailable(self, host: str, reason: str, cause: Optional[BaseException] = None) -> None:
        """ECH kullanılamıyor: zorunluysa hata, değilse uyarı ve ECH'siz devam."""
        if self.required:
            raise ECHError(f"ECH is required but not available for {host!r}: {reason}. "
                           "Nothing was sent with the real site name.") from cause
        logger.warning("ECH is not available for %s (%s); the site name is sent in the clear.", host, reason)

    def after_rejection(self, host: str, e: ECHError, retried: bool) -> Optional[ECHConfig]:
        """Sunucu ECH'yi reddetti (genel adıyla doğrulandı). Yeni bağlantıda denenecek
        yapılandırma; ``None``: ECH'siz bağlan (yalnızca zorunlu değilken)."""
        fresh = None
        if e.retry_configs is not None:
            fresh = select_config(e.retry_configs)
        if fresh is not None:
            if retried:
                raise ECHError(f"The server for {host!r} rejected the ECH configuration that it "
                               "had just sent itself; its ECH setup is broken.") from e
            return fresh
        self.unavailable(host, "the server has turned ECH off", e)
        return None

    def _find(self, host: str, port: int, proxied: bool) -> "tuple[Optional[ECHConfig], str]":
        config = self._configs.get(host)
        if config is not None:
            return config, ""
        try:
            ipaddress.ip_address(host.strip("[]"))
            return None, "the address is an IP address"
        except ValueError:
            pass
        if not hasattr(self._resolver, "resolve_ech"):
            return None, "no configuration was given for it and there is no resolver"
        if proxied:
            # DoH sorgusu proxy'den geçmez: kullanıcının adresini ve hedefi çözücüye gösterirdi.
            return None, "behind a proxy the configuration must be given with ECH(configs=...)"
        try:
            raw = self._resolver.resolve_ech(host, port)    # type: ignore[union-attr]
        except (OSError, ValueError) as e:
            return None, f"the DNS lookup failed: {e}"
        if raw is None:
            return None, "its DNS HTTPS record has no ECH configuration"
        try:
            config = select_config(raw)
        except ValueError as e:
            return None, f"the configuration in DNS is malformed: {e}"
        return config, "" if config else "the configuration in DNS has no supported version or algorithm"


class StrictResolver:
    """ECH zorunluyken: DoH yanıt vermezse işletim sisteminin (şifresiz) DNS'ine DÜŞÜLMEZ."""

    strict = True

    def __init__(self, resolver: Any):
        self._r = resolver

    def resolve_one(self, host: str) -> str:
        from ..protocol.dns_over_https import DoHResolver
        ips = (self._r.resolve(host, fallback=False) or self._r.resolve(host, "AAAA", fallback=False)
               if isinstance(self._r, DoHResolver) else [self._r.resolve_one(host)])
        if not ips or not ips[0]:
            raise ECHError(f"The encrypted DNS lookup of {host!r} failed. With ech='require' the "
                           "operating system's unencrypted DNS is not used instead.")
        return str(ips[0])
