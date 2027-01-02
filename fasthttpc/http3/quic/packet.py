"""QUIC v1 paketleri: tamsayılar, anahtarlar, başlık koruması (RFC 9000 §16-17, RFC 9001 §5)."""
from __future__ import annotations

import hashlib
import hmac
from typing import Any, NamedTuple, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

from ...crypto_math import PureCryptoEngine as _P

VERSION_1 = 1

INITIAL, ZERO_RTT, HANDSHAKE, RETRY, ONE_RTT = 0, 1, 2, 3, 4

_INITIAL_SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
_RETRY_KEY = bytes.fromhex("be0c690b9f66575a1d766b54e368c84e")
_RETRY_NONCE = bytes.fromhex("461599d35d632bf2239825bb")
VARINT_MAX = (1 << 62) - 1


class PacketError(ValueError):
    """Paket ayrıştırılamadı: datagramın kalanı atılır (RFC 9000 §12.2), bağlantı kapanmaz."""


def put_varint(n: int) -> bytes:
    if n < 0x40:
        return n.to_bytes(1, "big")
    if n < 0x4000:
        return (n | 0x4000).to_bytes(2, "big")
    if n < 0x40000000:
        return (n | 0x80000000).to_bytes(4, "big")
    if n > VARINT_MAX:
        raise ValueError(f"value does not fit in a QUIC variable-length integer: {n}")
    return (n | 0xC000000000000000).to_bytes(8, "big")


def get_varint(buf: bytes, pos: int) -> "tuple[int, int]":
    """``(değer, yeni konum)``; veri bitmişse ``IndexError``."""
    first = buf[pos]
    if first < 0x40:
        return first, pos + 1
    size = 1 << (first >> 6)
    end = pos + size
    if end > len(buf):
        raise IndexError("truncated variable-length integer")
    return int.from_bytes(buf[pos:end], "big") & ((1 << (8 * size - 2)) - 1), end


class Keys:
    """Tek yön, tek dönem paket koruması. ``update`` başlık anahtarını korur (RFC 9001 §6.1)."""

    __slots__ = ("secret", "suite", "hash", "aead", "iv", "_hp", "_hp_key")

    def __init__(self, secret: bytes, suite: int, hp: "Optional[Keys]" = None):
        self.secret, self.suite = secret, suite
        self.hash = hashlib.sha384 if suite == 0x1302 else hashlib.sha256
        size = 16 if suite == 0x1301 else 32
        key = self._expand(secret, "quic key", size)
        self.iv = int.from_bytes(self._expand(secret, "quic iv", 12), "big")
        self.aead = ChaCha20Poly1305(key) if suite == 0x1303 else AESGCM(key)
        self._hp: Any
        self._hp_key: bytes
        if hp is not None:
            self._hp, self._hp_key = hp._hp, hp._hp_key
            return
        self._hp_key = self._expand(secret, "quic hp", size)
        # ECB'de dolgu ve zincir yok: aynı nesne her örnek için yeniden kullanılır.
        self._hp = (None if suite == 0x1303 else
                    Cipher(algorithms.AES(self._hp_key), modes.ECB()).encryptor())

    def _expand(self, secret: bytes, label: str, size: int) -> bytes:
        return _P.tls13_hkdf_expand_label(secret, label, b"", size, hash_alg=self.hash)

    def update(self) -> "Keys":
        return Keys(self._expand(self.secret, "quic ku", len(self.secret)), self.suite, hp=self)

    def mask(self, sample: bytes) -> bytes:
        if self._hp is not None:
            return bytes(self._hp.update(sample))
        return Cipher(algorithms.ChaCha20(self._hp_key, sample), None).encryptor().update(bytes(5))

    def seal(self, number: int, header: bytes, payload: bytes) -> bytes:
        return self.aead.encrypt((self.iv ^ number).to_bytes(12, "big"), payload, header)

    def open(self, number: int, header: bytes, payload: bytes) -> "Optional[bytes]":
        """Doğrulanamayan paket ``None``: sessizce atılır (RFC 9001 §5.5)."""
        try:
            return self.aead.decrypt((self.iv ^ number).to_bytes(12, "big"), payload, header)
        except InvalidTag:
            return None


def initial_keys(dcid: bytes) -> "tuple[Keys, Keys]":
    """``(istemci, sunucu)`` Initial anahtarları (RFC 9001 §5.2)."""
    secret = hmac.new(_INITIAL_SALT, dcid, hashlib.sha256).digest()
    client, server = (_P.tls13_hkdf_expand_label(secret, who, b"", 32, hash_alg=hashlib.sha256)
                      for who in ("client in", "server in"))
    return Keys(client, 0x1301), Keys(server, 0x1301)


def retry_is_valid(original_dcid: bytes, packet: bytes) -> bool:
    """Retry bütünlük etiketi (RFC 9001 §5.8)."""
    pseudo = bytes((len(original_dcid),)) + original_dcid + packet[:-16]
    return hmac.compare_digest(AESGCM(_RETRY_KEY).encrypt(_RETRY_NONCE, b"", pseudo), packet[-16:])


def protect(keys: Keys, header: bytearray, number: int, number_len: int, payload: bytes) -> bytes:
    """``header`` paket numarasıyla biter. Yük, başlık koruması örneği için yeterince uzun olmalı."""
    sealed = keys.seal(number, bytes(header), payload)
    at = 4 - number_len
    mask = keys.mask(sealed[at:at + 16])
    header[0] ^= mask[0] & (0x0F if header[0] & 0x80 else 0x1F)
    start = len(header) - number_len
    for i in range(number_len):
        header[start + i] ^= mask[1 + i]
    return bytes(header) + sealed


def expand_number(truncated: int, size: int, expected: int) -> int:
    """Kısaltılmış paket numarasını tamamlar (RFC 9000 §A.3)."""
    window = 1 << (8 * size)
    half = window // 2
    candidate = (expected & ~(window - 1)) | truncated
    if candidate <= expected - half and candidate < (1 << 62) - window:
        return candidate + window
    if candidate > expected + half and candidate >= window:
        return candidate - window
    return candidate


class Header(NamedTuple):
    kind: int
    version: int              # 0: Version Negotiation
    dcid: bytes
    scid: bytes
    token: bytes
    number_at: int            # paket numarasının datagramdaki yeri
    end: int                  # bu paketin bittiği yer


def parse_header(data: bytes, pos: int, cid_len: int) -> Header:
    """Korumalı başlığın açık alanları. ``cid_len``: kısa başlıktaki kendi kimliğimizin uzunluğu."""
    try:
        first = data[pos]
        if not first & 0x80:
            if not first & 0x40:
                raise PacketError("fixed bit is not set")
            at = pos + 1 + cid_len
            return Header(ONE_RTT, VERSION_1, data[pos + 1:at], b"", b"", at, len(data))
        version = int.from_bytes(data[pos + 1:pos + 5], "big")
        at = pos + 6 + data[pos + 5]
        dcid = data[pos + 6:at]
        end = at + 1 + data[at]
        scid = data[at + 1:end]
        if version != VERSION_1:
            # 0: Version Negotiation; gerisi bilmediğimiz bir sürüm, paketin sonu belirsiz.
            return Header(-1, version, dcid, scid, data[end:] if version == 0 else b"", end, len(data))
        if not first & 0x40:
            raise PacketError("fixed bit is not set")
        kind = (first >> 4) & 3
        if kind == RETRY:
            return Header(RETRY, version, dcid, scid, data[end:-16], end, len(data))
        token = b""
        if kind == INITIAL:
            size, end = get_varint(data, end)
            token = data[end:end + size]
            end += size
        size, at = get_varint(data, end)
    except IndexError:
        raise PacketError("truncated packet header") from None
    if size < 20 or at + size > len(data):
        raise PacketError("packet length is out of range")
    return Header(kind, version, dcid, scid, token, at, at + size)


def unprotect(keys: Keys, data: bytes, pos: int, h: Header, largest: int) -> "tuple[int, int, bytes, bytes]":
    """Başlık korumasını kaldırır: ``(ilk bayt, paket numarası, başlık, şifreli yük)``."""
    at = h.number_at
    if at + 20 > h.end:
        raise PacketError("packet is too short")
    mask = keys.mask(data[at + 4:at + 20])
    first = data[pos] ^ (mask[0] & (0x0F if data[pos] & 0x80 else 0x1F))
    size = (first & 3) + 1
    raw = bytes(a ^ b for a, b in zip(data[at:at + size], mask[1:]))
    header = bytes((first,)) + data[pos + 1:at] + raw
    return first, expand_number(int.from_bytes(raw, "big"), size, largest + 1), header, data[at + size:h.end]
