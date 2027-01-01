"""QPACK (RFC 9204): dinamik tablolu çözücü ve yalnızca statik tabloyu kullanan kodlayıcı.

Kodlayıcı dinamik tabloya yazmaz: tarayıcılar sunucunun SETTINGS'inden sonra yazar, bu fark
docs/features/http3.md'de yazılıdır. Dizeler Huffman yalnızca kısaltıyorsa sıkıştırılır.
"""
from __future__ import annotations

import collections
from typing import Iterable, Optional

from ..protocol.http2_parser import (
    HpackDecodingError, _hpack_huffman_decode, hpack_huffman_encode, hpack_huffman_size,
)

MAX_INT = (1 << 62) - 1


class QpackError(ValueError):
    """Çözülemeyen alan bölümü ya da bozuk komut akışı."""


class Blocked(Exception):
    """Alan bölümü henüz gelmemiş tablo girişlerine dayanıyor."""


# RFC 9204 Ek A
STATIC_TABLE: "tuple[tuple[bytes, bytes], ...]" = (
    (b':authority', b''),
    (b':path', b'/'),
    (b'age', b'0'),
    (b'content-disposition', b''),
    (b'content-length', b'0'),
    (b'cookie', b''),
    (b'date', b''),
    (b'etag', b''),
    (b'if-modified-since', b''),
    (b'if-none-match', b''),
    (b'last-modified', b''),
    (b'link', b''),
    (b'location', b''),
    (b'referer', b''),
    (b'set-cookie', b''),
    (b':method', b'CONNECT'),
    (b':method', b'DELETE'),
    (b':method', b'GET'),
    (b':method', b'HEAD'),
    (b':method', b'OPTIONS'),
    (b':method', b'POST'),
    (b':method', b'PUT'),
    (b':scheme', b'http'),
    (b':scheme', b'https'),
    (b':status', b'103'),
    (b':status', b'200'),
    (b':status', b'304'),
    (b':status', b'404'),
    (b':status', b'503'),
    (b'accept', b'*/*'),
    (b'accept', b'application/dns-message'),
    (b'accept-encoding', b'gzip, deflate, br'),
    (b'accept-ranges', b'bytes'),
    (b'access-control-allow-headers', b'cache-control'),
    (b'access-control-allow-headers', b'content-type'),
    (b'access-control-allow-origin', b'*'),
    (b'cache-control', b'max-age=0'),
    (b'cache-control', b'max-age=2592000'),
    (b'cache-control', b'max-age=604800'),
    (b'cache-control', b'no-cache'),
    (b'cache-control', b'no-store'),
    (b'cache-control', b'public, max-age=31536000'),
    (b'content-encoding', b'br'),
    (b'content-encoding', b'gzip'),
    (b'content-type', b'application/dns-message'),
    (b'content-type', b'application/javascript'),
    (b'content-type', b'application/json'),
    (b'content-type', b'application/x-www-form-urlencoded'),
    (b'content-type', b'image/gif'),
    (b'content-type', b'image/jpeg'),
    (b'content-type', b'image/png'),
    (b'content-type', b'text/css'),
    (b'content-type', b'text/html; charset=utf-8'),
    (b'content-type', b'text/plain'),
    (b'content-type', b'text/plain;charset=utf-8'),
    (b'range', b'bytes=0-'),
    (b'strict-transport-security', b'max-age=31536000'),
    (b'strict-transport-security', b'max-age=31536000; includesubdomains'),
    (b'strict-transport-security', b'max-age=31536000; includesubdomains; preload'),
    (b'vary', b'accept-encoding'),
    (b'vary', b'origin'),
    (b'x-content-type-options', b'nosniff'),
    (b'x-xss-protection', b'1; mode=block'),
    (b':status', b'100'),
    (b':status', b'204'),
    (b':status', b'206'),
    (b':status', b'302'),
    (b':status', b'400'),
    (b':status', b'403'),
    (b':status', b'421'),
    (b':status', b'425'),
    (b':status', b'500'),
    (b'accept-language', b''),
    (b'access-control-allow-credentials', b'FALSE'),
    (b'access-control-allow-credentials', b'TRUE'),
    (b'access-control-allow-headers', b'*'),
    (b'access-control-allow-methods', b'get'),
    (b'access-control-allow-methods', b'get, post, options'),
    (b'access-control-allow-methods', b'options'),
    (b'access-control-expose-headers', b'content-length'),
    (b'access-control-request-headers', b'content-type'),
    (b'access-control-request-method', b'get'),
    (b'access-control-request-method', b'post'),
    (b'alt-svc', b'clear'),
    (b'authorization', b''),
    (b'content-security-policy', b"script-src 'none'; object-src 'none'; base-uri 'none'"),
    (b'early-data', b'1'),
    (b'expect-ct', b''),
    (b'forwarded', b''),
    (b'if-range', b''),
    (b'origin', b''),
    (b'purpose', b'prefetch'),
    (b'server', b''),
    (b'timing-allow-origin', b'*'),
    (b'upgrade-insecure-requests', b'1'),
    (b'user-agent', b''),
    (b'x-forwarded-for', b''),
    (b'x-frame-options', b'deny'),
    (b'x-frame-options', b'sameorigin'),
)

_BY_PAIR = {pair: i for i, pair in reversed(list(enumerate(STATIC_TABLE)))}
_BY_NAME = {name: i for i, (name, _) in reversed(list(enumerate(STATIC_TABLE)))}


def put_int(value: int, prefix: int, first: int) -> bytes:
    """Önekli tamsayı (RFC 7541 §5.1); ``first`` ilk baytın üst bitleri."""
    top = (1 << prefix) - 1
    if value < top:
        return bytes((first | value,))
    out = [first | top]
    value -= top
    while value > 0x7F:
        out.append(value & 0x7F | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def get_int(data: bytes, pos: int, prefix: int) -> "tuple[int, int]":
    """``(değer, yeni konum)``; veri bitmişse ``IndexError``."""
    top = (1 << prefix) - 1
    value = data[pos] & top
    pos += 1
    if value < top:
        return value, pos
    shift = 0
    while True:
        b = data[pos]
        pos += 1
        value += (b & 0x7F) << shift
        shift += 7
        if value > MAX_INT:
            raise QpackError("QPACK integer is too large")
        if not b & 0x80:
            return value, pos


def put_string(text: bytes, prefix: int, first: int) -> bytes:
    if hpack_huffman_size(text) < len(text):
        text = hpack_huffman_encode(text)
        first |= 1 << prefix
    return put_int(len(text), prefix, first) + text


def get_string(data: bytes, pos: int, prefix: int, limit: int) -> "tuple[bytes, int]":
    huffman = data[pos] >> prefix & 1
    size, pos = get_int(data, pos, prefix)
    if size > limit:
        raise QpackError("QPACK string is longer than the announced limit")
    text = data[pos:pos + size]
    if len(text) != size:
        raise IndexError("truncated QPACK string")
    if huffman:
        try:
            text = _hpack_huffman_decode(text)
        except HpackDecodingError as e:
            raise QpackError(str(e)) from None
    return text, pos + size


def encode(headers: "Iterable[tuple[bytes, bytes]]") -> bytes:
    """Alan bölümü; Required Insert Count ve Base sıfırdır."""
    out = [b"\x00\x00"]
    for name, value in headers:
        pair = _BY_PAIR.get((name, value))
        if pair is not None:
            out.append(put_int(pair, 6, 0xC0))
            continue
        index = _BY_NAME.get(name)
        out.append(put_int(index, 4, 0x50) if index is not None else put_string(name, 3, 0x20))
        out.append(put_string(value, 7, 0))
    return b"".join(out)


class Decoder:
    def __init__(self, capacity: int, blocked_streams: int, max_section: int):
        self._max_capacity, self._max_blocked, self._max_section = capacity, blocked_streams, max_section
        self._capacity = 0
        self._entries: "collections.deque[tuple[bytes, bytes]]" = collections.deque()
        self._size = 0
        self.inserted = 0                      # toplam ekleme sayısı
        self._instructions = b""
        self._reported = 0                     # kodlayıcının bildiği ekleme sayısı
        self._ready: "dict[int, int]" = {}     # unblocked()'ın verdiği, henüz çözülmemiş bölümler
        self.blocked: "dict[int, tuple[int, bytes]]" = {}      # akış -> (gereken ekleme, bölüm)
        self.out = bytearray()                 # çözücü akışına yazılacaklar

    # -- kodlayıcı akışı (§4.3)
    def feed(self, data: bytes) -> None:
        buf = self._instructions + data
        pos = 0
        while pos < len(buf):
            try:
                pos = self._instruction(buf, pos)
            except IndexError:
                break
        self._instructions = buf[pos:]
        if len(self._instructions) > self._max_capacity + 64:
            raise QpackError("QPACK encoder instruction is too long")

    def _instruction(self, buf: bytes, pos: int) -> int:
        b = buf[pos]
        if b & 0x80:                                         # ad başvurulu ekleme
            index, pos = get_int(buf, pos, 6)
            if b & 0x40:
                if index >= len(STATIC_TABLE):
                    raise QpackError("invalid QPACK static table index")
                name = STATIC_TABLE[index][0]
            else:
                name = self._relative(index)[0]
            value, pos = get_string(buf, pos, 7, self._max_capacity)
            self._insert(name, value)
        elif b & 0x40:                                       # açık adla ekleme
            name, pos = get_string(buf, pos, 5, self._max_capacity)
            value, pos = get_string(buf, pos, 7, self._max_capacity)
            self._insert(name, value)
        elif b & 0x20:
            capacity, pos = get_int(buf, pos, 5)
            if capacity > self._max_capacity:
                raise QpackError("QPACK table capacity exceeds the announced limit")
            self._capacity = capacity
            self._evict()
        else:
            index, pos = get_int(buf, pos, 5)
            self._insert(*self._relative(index))
        return pos

    def _relative(self, index: int) -> "tuple[bytes, bytes]":
        if index >= len(self._entries):
            raise QpackError("invalid QPACK dynamic table index")
        return self._entries[-1 - index]

    def _insert(self, name: bytes, value: bytes) -> None:
        size = len(name) + len(value) + 32
        if size > self._capacity:
            raise QpackError("QPACK entry is larger than the table")
        self._entries.append((name, value))
        self._size += size
        self.inserted += 1
        self._evict()

    def _evict(self) -> None:
        while self._size > self._capacity:
            name, value = self._entries.popleft()
            self._size -= len(name) + len(value) + 32

    # -- alan bölümleri (§4.5)
    def decode(self, stream: int, section: bytes) -> "list[tuple[bytes, bytes]]":
        """Gerekli girişler gelmediyse bölümü saklar ve ``Blocked`` yükseltir."""
        try:
            return self._decode(stream, section)
        except IndexError:
            raise QpackError("truncated QPACK field section") from None

    def unblocked(self) -> "list[tuple[int, bytes]]":
        """Artık çözülebilen ``(akış, bölüm)``ler; her biri yeniden :meth:`decode` edilir."""
        ready = [(s, section) for s, (need, section) in self.blocked.items() if need <= self.inserted]
        for stream, _ in ready:
            self._ready[stream] = self.blocked.pop(stream)[0]
        return ready

    def cancel(self, stream: int) -> None:
        """Bölümü okunmadan bırakılan akış (§4.4.2)."""
        self.blocked.pop(stream, None)
        self._ready.pop(stream, None)
        if self._max_capacity:
            self.out += put_int(stream, 6, 0x40)

    def report_inserts(self) -> None:
        """Henüz bölüm onayıyla bildirilmemiş eklemeler (§4.4.3)."""
        if self.inserted > self._reported:
            self.out += put_int(self.inserted - self._reported, 6, 0)
            self._reported = self.inserted

    def _required(self, encoded: int) -> int:
        if encoded == 0:
            return 0
        entries = self._max_capacity // 32
        full = 2 * entries
        if encoded > full:
            raise QpackError("invalid QPACK required insert count")
        top = self.inserted + entries
        required = top // full * full + encoded - 1
        if required > top:
            if required <= full:
                raise QpackError("invalid QPACK required insert count")
            required -= full
        if required == 0:
            raise QpackError("invalid QPACK required insert count")
        return required

    def _decode(self, stream: int, p: bytes) -> "list[tuple[bytes, bytes]]":
        encoded, pos = get_int(p, 0, 8)
        # Beklerken gelen eklemeler sayacı ilerletti: gereken sayı yeniden hesaplanmaz.
        need = self._ready.pop(stream, None) or self._required(encoded)
        negative = p[pos] & 0x80
        delta, pos = get_int(p, pos, 7)
        if need > self.inserted:
            if stream not in self.blocked and len(self.blocked) >= self._max_blocked:
                raise QpackError("too many streams are blocked on the QPACK table")
            self.blocked[stream] = (need, p)
            raise Blocked
        base = need - delta - 1 if negative else need + delta
        if base < 0:
            raise QpackError("invalid QPACK base")
        headers: "list[tuple[bytes, bytes]]" = []
        size = 0
        while pos < len(p):
            b = p[pos]
            name: bytes
            value: Optional[bytes] = None
            if b & 0x80:                                     # dizinli alan
                index, pos = get_int(p, pos, 6)
                name, value = self._entry(index if b & 0x40 else base - 1 - index, bool(b & 0x40), need)
            elif b & 0x40:                                   # adı dizinli
                index, pos = get_int(p, pos, 4)
                name = self._entry(index if b & 0x10 else base - 1 - index, bool(b & 0x10), need)[0]
            elif b & 0x20:
                name, pos = get_string(p, pos, 3, self._max_section)
            elif b & 0x10:                                   # Base'ten sonraki giriş
                index, pos = get_int(p, pos, 4)
                name, value = self._entry(base + index, False, need)
            else:
                index, pos = get_int(p, pos, 3)
                name = self._entry(base + index, False, need)[0]
            if value is None:
                value, pos = get_string(p, pos, 7, self._max_section)
            size += len(name) + len(value) + 32
            if size > self._max_section:
                raise QpackError("header section is larger than the announced limit")
            headers.append((name, value))
        if need:
            self.out += put_int(stream, 7, 0x80)
            self._reported = max(self._reported, need)
        return headers

    def _entry(self, index: int, static: bool, need: int) -> "tuple[bytes, bytes]":
        if static:
            if index < len(STATIC_TABLE):
                return STATIC_TABLE[index]
        else:
            at = index - (self.inserted - len(self._entries))
            if 0 <= at < len(self._entries) and index < need:
                return self._entries[at]
        raise QpackError("invalid QPACK table index")
