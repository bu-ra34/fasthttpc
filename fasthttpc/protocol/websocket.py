"""
fasthttpc — WebSocket protokol çekirdeği (RFC 6455 + RFC 7692 permessage-deflate).

Ağ (G/Ç) içermez: senkron :class:`~fasthttpc.protocol.http2_parser.WebSocketConnection` ve
async :class:`~fasthttpc.async_session.AsyncWebSocket` aynı :class:`WebSocketCore` nesnesini
sürer. Böylece parçalı mesajların birleştirilmesi, sıkıştırma, UTF-8 denetimi, boyut sınırı
ve kapanış el sıkışması iki yolda da birebir aynıdır.
"""
from __future__ import annotations

import base64
import codecs
import hashlib
import os
import struct
import zlib
from collections import deque
from typing import Optional

from ..exceptions import ProtocolError

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

#: Tarayıcıların gönderdiği teklif (Chrome, Edge, Safari ve Firefox aynı metni kullanır).
DEFLATE_OFFER = "permessage-deflate; client_max_window_bits"

#: Birleştirilmiş ve açılmış tek mesajın varsayılan üst sınırı.
DEFAULT_MAX_MESSAGE = 64 * 1024 * 1024

CLOSE_NORMAL, CLOSE_PROTOCOL_ERROR, CLOSE_BAD_DATA, CLOSE_TOO_BIG = 1000, 1002, 1007, 1009


def _mask(data: "bytes | bytearray | memoryview", key: bytes) -> bytes:
    """RFC 6455 §5.3: maskeler / maskeyi kaldırır (bayt bayt döngü yerine tek büyük XOR)."""
    n = len(data)
    if not n:
        return b""
    pad = (key * (n // 4 + 1))[:n]
    return (int.from_bytes(data, "little") ^ int.from_bytes(pad, "little")).to_bytes(n, "little")


class WebSocketFrame:
    """RFC 6455 WebSocket frame."""
    OP_CONTINUATION = 0x0
    OP_TEXT         = 0x1
    OP_BINARY       = 0x2
    OP_CLOSE        = 0x8
    OP_PING         = 0x9
    OP_PONG         = 0xA

    def __init__(self, opcode: int, payload: bytes, fin: bool = True, mask: bool = True,
                 rsv1: bool = False):
        self.opcode  = opcode
        self.payload = payload
        self.fin     = fin
        self.mask    = mask
        self.rsv1    = rsv1          # permessage-deflate: mesaj sıkıştırılmış

    def serialize(self) -> bytes:
        """Frame'i wire bytes'a çevir (client→server: maskelenmiş)."""
        b0 = (0x80 if self.fin else 0) | (0x40 if self.rsv1 else 0) | (self.opcode & 0x0F)
        n = len(self.payload)
        mask_bit = 0x80 if self.mask else 0
        if n < 126:
            header = bytes([b0, mask_bit | n])
        elif n < 65536:
            header = bytes([b0, mask_bit | 126]) + struct.pack("!H", n)
        else:
            header = bytes([b0, mask_bit | 127]) + struct.pack("!Q", n)
        if not self.mask:
            return header + self.payload
        key = os.urandom(4)
        return header + key + _mask(self.payload, key)

    @classmethod
    def parse(cls, data: "bytes | bytearray") -> "tuple[Optional[WebSocketFrame], int]":
        """
        Wire bytes'tan frame parse et.
        Döner: (frame, consumed_bytes) veya (None, 0) yetersiz veri ise
        """
        head = _parse_header(data)
        if head is None:
            return None, 0
        b0, masked, n, pos = head
        start = pos + (4 if masked else 0)
        if len(data) < start + n:
            return None, 0
        payload = bytes(memoryview(data)[start:start + n])
        if masked:
            payload = _mask(payload, bytes(data[pos:start]))
        return cls(b0 & 0x0F, payload, fin=bool(b0 & 0x80), mask=False, rsv1=bool(b0 & 0x40)), start + n


def _parse_header(data: "bytes | bytearray") -> "tuple[int, bool, int, int] | None":
    """``(ilk bayt, maskeli mi, yük uzunluğu, maske anahtarının konumu)``; eksikse ``None``."""
    if len(data) < 2:
        return None
    b1, n, pos = data[1], data[1] & 0x7F, 2
    if n == 126:
        if len(data) < 4:
            return None
        n, pos = struct.unpack_from("!H", data, 2)[0], 4
    elif n == 127:
        if len(data) < 10:
            return None
        n, pos = struct.unpack_from("!Q", data, 2)[0], 10
    return data[0], bool(b1 & 0x80), n, pos


class PerMessageDeflate:
    """RFC 7692 — pazarlık edilmiş permessage-deflate durumu (istemci tarafı)."""

    def __init__(self, server_no_context_takeover: bool = False, client_no_context_takeover: bool = False,
                 server_max_window_bits: int = 15, client_max_window_bits: int = 15):
        self.server_no_context_takeover = server_no_context_takeover
        self.client_no_context_takeover = client_no_context_takeover
        self.server_max_window_bits = server_max_window_bits
        self.client_max_window_bits = client_max_window_bits
        self._deflate: "zlib._Compress | None" = None
        self._inflate: "zlib._Decompress | None" = None

    @classmethod
    def from_response(cls, values: "list[str]") -> "PerMessageDeflate | None":
        """``Sec-WebSocket-Extensions`` yanıtı; uzantı yoksa ``None``. Teklif edilmeyen uzantı ya
        da geçersiz parametre bağlantıyı düşürür (RFC 6455 §4.1, RFC 7692 §7.1)."""
        exts = [e.strip() for v in values for e in v.split(",") if e.strip()]
        if not exts:
            return None
        name, *params = [p.strip() for p in exts[0].split(";")]
        if len(exts) != 1 or name.lower() != "permessage-deflate":
            raise ProtocolError(f"Server selected WebSocket extensions that were not offered: {', '.join(exts)!r}")
        flags = {"server_no_context_takeover": False, "client_no_context_takeover": False}
        bits = {"server_max_window_bits": 15, "client_max_window_bits": 15}
        seen: "set[str]" = set()
        for p in params:
            k, eq, v = (x.strip() for x in p.partition("="))
            k, v = k.lower(), v.strip('"')
            ok = k not in seen and ((k in flags and not eq) or
                                    (k in bits and v.isascii() and v.isdigit() and 8 <= int(v) <= 15
                                     and not v.startswith("0")))
            if not ok:
                raise ProtocolError(f"Invalid permessage-deflate parameter from the server: {p!r}")
            seen.add(k)
            if k in flags:
                flags[k] = True
            else:
                bits[k] = int(v)
        return cls(flags["server_no_context_takeover"], flags["client_no_context_takeover"],
                   bits["server_max_window_bits"], bits["client_max_window_bits"])

    def compress(self, data: bytes) -> "bytes | None":
        """Sıkıştırılmış mesaj; sıkıştırılmadan gönderilecekse ``None``."""
        # zlib ham deflate'te 256 baytlık pencereyi (8) desteklemez; boş mesajın kazancı yoktur.
        if not data or self.client_max_window_bits == 8:
            return None
        if self._deflate is None or self.client_no_context_takeover:
            self._deflate = zlib.compressobj(wbits=-self.client_max_window_bits)
        out = self._deflate.compress(data) + self._deflate.flush(zlib.Z_SYNC_FLUSH)
        return out[:-4]                       # RFC 7692 §7.2.1: sondaki 00 00 ff ff atılır

    def decompress(self, data: bytes, max_size: "int | None") -> "bytes | None":
        """Açılmış mesaj; ``max_size`` aşılırsa ``None`` (fazlası hiç açılmaz)."""
        if self._inflate is None or self.server_no_context_takeover:
            self._inflate = zlib.decompressobj(wbits=-15)
        rest, out = data + b"\x00\x00\xff\xff", bytearray()
        while rest:
            d = self._inflate
            # Sınırdan bir bayt fazlası istenir: tam sınırdaki mesaj geçer, aşan anlaşılır.
            out += d.decompress(rest, 0 if max_size is None else max_size + 1 - len(out))
            if max_size is not None and len(out) > max_size:
                return None
            rest = d.unconsumed_tail
            if d.eof:                         # BFINAL=1 blok (RFC 7692 §7.2.3.5): yeni akışla sürer
                rest = d.unused_data
                self._inflate = zlib.decompressobj(wbits=-15, zdict=bytes(out[-32768:]))
        return bytes(out)


class WebSocketCore:
    """Tek bir WebSocket bağlantısının istemci tarafı durum makinesi.

    Kullanım: gelen baytlar :meth:`feed` ile verilir, hazır mesajlar :meth:`next_message`
    ile alınır; :attr:`outgoing` içindeki baytlar (pong, kapanış yanıtı) hemen gönderilmelidir.
    """

    def __init__(self, deflate: "PerMessageDeflate | None" = None,
                 max_size: "int | None" = DEFAULT_MAX_MESSAGE):
        self.deflate = deflate
        self.max_size = max_size
        self.outgoing = bytearray()
        self.closed = False              # CLOSE alındı ya da bağlantı hatayla bitti
        self.close_sent = False
        self._buf = bytearray()
        self._opcode: "int | None" = None      # birleştirilmekte olan mesaj
        self._compressed = False
        self._parts: "list[bytes]" = []
        self._size = 0
        self._utf8 = codecs.getincrementaldecoder("utf-8")()
        self._ready: "deque[tuple[int, bytes]]" = deque()
        self._error: "ProtocolError | None" = None

    # ------------------------------------------------------------ gönderme
    def send(self, opcode: int, payload: bytes) -> bytes:
        if self.closed or self.close_sent:
            raise ProtocolError("The WebSocket is closed; no more messages can be sent.")
        packed = self.deflate.compress(payload) if self.deflate is not None else None
        if packed is None:
            return WebSocketFrame(opcode, payload).serialize()
        return WebSocketFrame(opcode, packed, rsv1=True).serialize()

    def close(self, code: int = CLOSE_NORMAL) -> bytes:
        """Kapanış frame'i; daha önce gönderildiyse boş."""
        if self.close_sent:
            return b""
        self.close_sent = True
        return WebSocketFrame(WebSocketFrame.OP_CLOSE, struct.pack("!H", code)).serialize()

    # ------------------------------------------------------------ alma
    def feed(self, data: bytes) -> None:
        if self.closed:
            return
        self._buf += data
        try:
            while not self.closed and self._frame():
                pass
        except ProtocolError as e:
            self._error = e
            self.closed = True

    def next_message(self) -> "tuple[int, bytes] | None":
        """Sıradaki ``(opcode, yük)``; henüz yoksa ``None``. Protokol hatası, ondan önce gelen
        mesajlar verildikten sonra yükselir."""
        if self._ready:
            return self._ready.popleft()
        if self._error is not None:
            e, self._error = self._error, None
            raise e
        if self.closed:
            return WebSocketFrame.OP_CLOSE, b""
        return None

    def eof(self) -> None:
        """Bağlantı CLOSE frame'i gelmeden bitti."""
        self.closed = True

    def _fail(self, code: int, msg: str) -> ProtocolError:
        self.outgoing += self.close(code)
        return ProtocolError(msg)

    def _frame(self) -> bool:
        head = _parse_header(self._buf)
        if head is None:
            return False
        b0, masked, n, pos = head
        op, fin, rsv1 = b0 & 0x0F, bool(b0 & 0x80), bool(b0 & 0x40)
        bad = self._check(op, fin, rsv1, b0, masked, n)
        if bad:
            raise self._fail(CLOSE_PROTOCOL_ERROR, f"WebSocket protocol error: {bad}.")
        if op < 8 and self.max_size is not None and self._size + n > self.max_size:
            # Yük beklenmeden, bildirilen uzunluktan anlaşılır.
            raise self._too_big()
        if len(self._buf) < pos + n:
            return False
        payload = bytes(memoryview(self._buf)[pos:pos + n])
        del self._buf[:pos + n]
        if op >= 8:
            self._control(op, payload)
        else:
            self._data(op, fin, rsv1, payload)
        return True

    def _check(self, op: int, fin: bool, rsv1: bool, b0: int, masked: bool, n: int) -> "str | None":
        if masked:
            return "the server sent a masked frame"
        if b0 & 0x30 or (rsv1 and (self.deflate is None or op not in (1, 2))):
            return "reserved bits are set"
        if op not in (0, 1, 2, 8, 9, 10):
            return f"unknown opcode {op}"
        if op >= 8 and (not fin or n > 125):
            return "fragmented or oversized control frame"
        if n >> 63:
            return "invalid frame length"
        if op == 0 and self._opcode is None:
            return "continuation frame without a message"
        if op in (1, 2) and self._opcode is not None:
            return "a new message started before the previous one was finished"
        return None

    def _too_big(self) -> ProtocolError:
        return self._fail(CLOSE_TOO_BIG, f"WebSocket message exceeds the limit of {self.max_size} bytes (max_size).")

    def _control(self, op: int, payload: bytes) -> None:
        if op == WebSocketFrame.OP_PING:
            if not self.close_sent:
                self.outgoing += WebSocketFrame(WebSocketFrame.OP_PONG, payload).serialize()
        elif op == WebSocketFrame.OP_CLOSE:
            if len(payload) == 1:
                raise self._fail(CLOSE_PROTOCOL_ERROR, "WebSocket protocol error: malformed close frame.")
            code = int.from_bytes(payload[:2], "big") if payload else CLOSE_NORMAL
            self.outgoing += self.close(code if 1000 <= code < 5000 and code not in (1004, 1005, 1006, 1015)
                                        else CLOSE_PROTOCOL_ERROR)
            self.closed = True
            self._ready.append((op, payload))
        # İstenmemiş PONG yalnızca canlılık bilgisidir, yanıtı yoktur (RFC 6455 §5.5.3).

    def _data(self, op: int, fin: bool, rsv1: bool, payload: bytes) -> None:
        if op:
            self._opcode, self._compressed = op, rsv1
        text = self._opcode == WebSocketFrame.OP_TEXT
        self._parts.append(payload)
        self._size += len(payload)
        if text and not self._compressed:
            self._check_utf8(payload, fin)          # bozuk metin, mesajın sonu beklenmeden anlaşılır
        if not fin:
            return
        opcode, body = self._opcode, b"".join(self._parts)
        if self._compressed and self.deflate is not None:
            try:
                plain = self.deflate.decompress(body, self.max_size)
            except zlib.error as e:
                raise self._fail(CLOSE_BAD_DATA, f"Could not decompress the WebSocket message: {e}") from e
            if plain is None:
                raise self._too_big()
            body = plain
            if text:
                self._check_utf8(body, True)
        self._opcode, self._parts, self._size = None, [], 0
        assert opcode is not None
        self._ready.append((opcode, body))

    def _check_utf8(self, data: bytes, final: bool) -> None:
        try:
            self._utf8.decode(data, final)
        except UnicodeDecodeError as e:
            raise self._fail(CLOSE_BAD_DATA, "WebSocket text message is not valid UTF-8.") from e
        if final:
            self._utf8.reset()


# ---------------------------------------------------------------- el sıkışma
def handshake_request(host: str, port: int, default_port: int, target: str,
                      compression: bool) -> "tuple[bytes, str]":
    """Upgrade isteği ve beklenen ``Sec-WebSocket-Accept`` değeri."""
    key = base64.b64encode(os.urandom(16)).decode()
    accept = base64.b64encode(hashlib.sha1((key + GUID).encode()).digest()).decode()
    h = f"[{host}]" if ":" in host else host
    lines = [f"GET {target} HTTP/1.1", f"Host: {h if port == default_port else f'{h}:{port}'}",
             "Upgrade: websocket", "Connection: Upgrade", f"Sec-WebSocket-Key: {key}",
             "Sec-WebSocket-Version: 13"]
    if compression:
        lines.append(f"Sec-WebSocket-Extensions: {DEFLATE_OFFER}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"), accept


def validate_handshake_response(head: bytes, expected_accept: str,
                                compression: bool = False) -> "PerMessageDeflate | None":
    """RFC 6455 §4.1 — sunucunun Upgrade yanıtını doğrular, pazarlık edilen sıkıştırmayı döner.

    head: status satırı + header'lar (\\r\\n\\r\\n hariç). Status kodu TAM
    OLARAK 101 olmalı; Upgrade: websocket, Connection: upgrade ve doğru
    Sec-WebSocket-Accept zorunludur. Aksi hâlde ``ProtocolError`` (bir ``ConnectionError``).
    """
    lines = head.split(b"\r\n")
    status_line = lines[0].decode("latin-1", errors="replace")
    parts = status_line.split(" ", 2)
    if len(parts) < 2 or not parts[0].startswith("HTTP/1.") or not (parts[1].isascii() and parts[1].isdigit()):
        raise ProtocolError(f"Invalid status line in the WebSocket Upgrade response: {status_line[:100]!r}")
    if int(parts[1]) != 101:
        raise ProtocolError(
            f"WebSocket Upgrade failed: server returned {parts[1]} (expected 101): "
            f"{status_line[:100]!r}"
        )
    hdrs: "dict[str, list[str]]" = {}
    for line in lines[1:]:
        if b":" not in line:
            continue
        k, _, v = line.partition(b":")
        hdrs.setdefault(k.strip().lower().decode("latin-1"), []).append(
            v.strip().decode("latin-1")
        )
    if [v.lower() for v in hdrs.get("upgrade", [])] != ["websocket"]:
        raise ProtocolError("WebSocket Upgrade response has no 'Upgrade: websocket'.")
    conn_tokens = {t.strip().lower() for v in hdrs.get("connection", []) for t in v.split(",")}
    if "upgrade" not in conn_tokens:
        raise ProtocolError("WebSocket Upgrade response has no 'Connection: Upgrade'.")
    accepts = hdrs.get("sec-websocket-accept", [])
    if not accepts:
        raise ProtocolError("WebSocket Upgrade response has no Sec-WebSocket-Accept, rejected.")
    if len(accepts) != 1 or accepts[0] != expected_accept:
        raise ProtocolError("Wrong WebSocket Accept key, possible MITM!")
    exts = hdrs.get("sec-websocket-extensions", [])
    if exts and not compression:
        raise ProtocolError(f"Server selected WebSocket extensions that were not offered: {', '.join(exts)!r}")
    return PerMessageDeflate.from_response(exts)
