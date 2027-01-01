"""Tarayıcı profilli HTTP/3 çekirdeği: kendi QUIC istemcimiz üstünde RFC 9114.

``core.H3Core`` (aioquic) ile aynı arabirim; sürücüler ikisini ayırt etmez."""
from __future__ import annotations

import collections
import os
import random
from typing import Any, Callable, Optional

from ..fingerprint import get_profile
from ..protocol.http2_parser import _CRUMBLERS, h2_request_headers
from ..security.cert_validator import CertificateValidationError
from . import qpack
from .base import (
    H3_REQUEST_CANCELLED, H3_REQUEST_REJECTED, Http3ConnectError, Http3Error, Http3RequestRefused, _Stream,
)
from .fingerprint import BrowserQuic
from .quic.connection import Closed, QuicConnection
from .quic.packet import get_varint, put_varint

# RFC 9114 §8.1, RFC 9204 §6
H3_NO_ERROR, H3_GENERAL_PROTOCOL_ERROR, H3_STREAM_CREATION_ERROR = 0x100, 0x101, 0x103
H3_CLOSED_CRITICAL_STREAM, H3_FRAME_UNEXPECTED, H3_FRAME_ERROR = 0x104, 0x105, 0x106
H3_EXCESSIVE_LOAD, H3_ID_ERROR, H3_SETTINGS_ERROR, H3_MISSING_SETTINGS = 0x107, 0x108, 0x109, 0x10A
H3_MESSAGE_ERROR = 0x10E
QPACK_DECOMPRESSION_FAILED, QPACK_ENCODER_STREAM_ERROR, QPACK_DECODER_STREAM_ERROR = 0x200, 0x201, 0x202

DATA, HEADERS, CANCEL_PUSH, SETTINGS, PUSH_PROMISE, GOAWAY, MAX_PUSH_ID = 0, 1, 3, 4, 5, 7, 13
PRIORITY_UPDATE = 0xF0700                        # RFC 9218 §7.2
_H2_FRAMES = frozenset((0x02, 0x06, 0x08, 0x09))  # HTTP/2'den kalan, yasak (§7.2.8)
_H2_SETTINGS = frozenset((0x00, 0x02, 0x03, 0x04, 0x05))
CONTROL_STREAM, PUSH_STREAM, ENCODER_STREAM, DECODER_STREAM = 0, 1, 2, 3
MAX_CONTROL_FRAME = 16384
_RANDOM = random.SystemRandom()


class H3Violation(Exception):
    def __init__(self, code: int, reason: str):
        super().__init__(reason)
        self.code, self.reason = code, reason


class _Frames:
    """Bir akıştaki HTTP/3 çerçeveleri. DATA parça parça, ötekiler bütün olarak verilir."""

    __slots__ = ("_buf", "_kind", "_left")

    def __init__(self) -> None:
        self._buf = b""
        self._kind: Optional[int] = None
        self._left = 0

    @property
    def partial(self) -> bool:
        return bool(self._buf) or self._kind is not None

    def feed(self, data: bytes, limit: int) -> "list[tuple[int, bytes]]":
        out: "list[tuple[int, bytes]]" = []
        buf = self._buf + data if self._buf else data
        pos = 0
        while True:
            if self._kind is None:
                try:
                    kind, at = get_varint(buf, pos)
                    self._left, at = get_varint(buf, at)
                except IndexError:
                    break
                self._kind, pos = kind, at
                if kind in (HEADERS, SETTINGS, GOAWAY, CANCEL_PUSH, MAX_PUSH_ID) and self._left > limit:
                    raise H3Violation(H3_EXCESSIVE_LOAD, "HTTP/3 frame is larger than the announced limit")
                if kind in (DATA, PUSH_PROMISE) or kind in _H2_FRAMES:
                    out.append((kind, b""))           # yasaksa gövdesi beklenmeden anlaşılır
            elif self._kind in (HEADERS, SETTINGS, GOAWAY, CANCEL_PUSH, MAX_PUSH_ID):
                if len(buf) - pos < self._left:
                    break
                out.append((self._kind, buf[pos:pos + self._left]))
                pos += self._left
                self._kind = None
            else:                                     # DATA ya da bilinmeyen: bekletilmez
                part = buf[pos:pos + self._left]
                pos += len(part)
                self._left -= len(part)
                if self._kind == DATA and part:
                    out.append((DATA, part))
                if self._left:
                    break
                self._kind = None
        self._buf = buf[pos:]
        return out


class _Request(_Stream):
    def __init__(self, stream_id: int, method: str):
        super().__init__(stream_id)
        self.method = method
        self.frames = _Frames()
        self.length: Optional[int] = None             # content-length
        self.received = 0
        self.trailers = False
        self.waiting: "collections.deque[tuple[int, bytes]]" = collections.deque()   # QPACK'i bekleyenler
        self.blocked = False
        self.fin = False


class BrowserH3Core:
    def __init__(self, host: str, port: int, *, ca_path: Optional[str], impersonate: str,
                 browser: BrowserQuic, idle_timeout: Optional[float] = None, clock: Callable[[], float],
                 cert_validator: "Optional[Callable[..., Any]]" = None):
        self.host, self.port = host, port
        self.ca_path = ca_path
        self.clock = clock
        self._b = browser
        self._args = (impersonate, idle_timeout, cert_validator)
        h2 = get_profile(impersonate)["h2"]
        self._order = {"pseudo_header_order": list(browser.pseudo_order), "header_order": h2.get("header_order")}
        self._crumbs = _CRUMBLERS["chromium"] if browser.priority_update else None
        self._section_limit = int(dict(browser.settings).get(0x06, 262144))
        self.qpack = qpack.Decoder(browser.qpack_capacity, browser.qpack_blocked, self._section_limit)
        self._decoder_stream: Optional[int] = None
        self._control = -1
        self._uni: "dict[int, list[Any]]" = {}        # sunucunun tek yönlü akışları: [tür, ham, çerçeveler]
        self._seen_types: "set[int]" = set()
        self._peer_settings: "Optional[dict[int, int]]" = None
        self.streams: "dict[int, _Request]" = {}
        self.handshake_done = False
        self.closed = False
        self.error: "Optional[BaseException]" = None
        self.goaway_id: "Optional[int]" = None
        self.draining = False
        self.last_activity = clock()
        self.datagrams_received = 0
        self.on_state_change: "Optional[Callable[[], None]]" = None
        self._addr: "tuple[Any, ...]" = ()
        self.quic: QuicConnection

    # -- bağlantı yaşam döngüsü -------------------------------------------------
    def connect(self, addr: "tuple[Any, ...]") -> None:
        impersonate, idle_timeout, validator = self._args
        self._addr = addr
        self.quic = QuicConnection(self.host, impersonate, self._b, ca_path=self.ca_path,
                                   idle_timeout=idle_timeout, ipv6=len(addr) == 4, cert_validator=validator)
        self.quic.start(self.clock())

    @property
    def usable(self) -> bool:
        return self.handshake_done and not self.closed and self.goaway_id is None and not self.draining

    def receive(self, data: bytes, addr: "tuple[Any, ...]") -> None:
        self.last_activity = self.clock()
        self.datagrams_received += 1
        self.quic.receive(data, self.last_activity)
        self._pump()

    def transmit(self) -> "list[tuple[bytes, tuple[Any, ...]]]":
        return [(d, self._addr) for d in self.quic.transmit(self.clock())]

    def timer(self) -> "Optional[float]":
        return self.quic.deadline()

    def handle_timer(self) -> None:
        t = self.quic.deadline()
        now = self.clock()
        if t is not None and t <= now:
            self.quic.handle_timer(now)
            self._pump()

    def close(self) -> None:
        if not self.closed:
            self.quic.close(H3_NO_ERROR)
            self._fail_all(Http3Error("connection closed"), mark_closed=True)

    # -- olaylar ----------------------------------------------------------------
    def _pump(self) -> None:
        events = self.quic.events
        while events:
            event = events.popleft()
            try:
                self._on_event(event)
            except H3Violation as e:
                self._violation(e.code, e.reason)
            except qpack.QpackError as e:
                self._violation(QPACK_DECOMPRESSION_FAILED, str(e))
        if self.on_state_change is not None:
            self.on_state_change()

    def _violation(self, code: int, reason: str) -> None:
        self.quic.close(code, reason)
        self._fail_all(Http3Error(f"HTTP/3 protocol error from the server: {reason} ({code:#x})"),
                       mark_closed=True)

    def _on_event(self, event: "tuple[Any, ...]") -> None:
        kind = event[0]
        if kind == "data":
            _, sid, data, fin = event
            if sid & 3 == 0:
                self._on_request_data(sid, data, fin)
            elif sid & 3 == 3:
                self._on_uni_data(sid, data, fin)
            else:
                raise H3Violation(H3_STREAM_CREATION_ERROR, "server opened a bidirectional stream")
        elif kind == "handshake":
            self._open_control_streams()
            self.handshake_done = True
        elif kind == "reset":
            self._on_reset(event[1], event[2])
        elif kind == "stop":
            # QPACK akışları da kritiktir ama Go'nun sunucusu hiç kullanmadığı kodlayıcı akışını
            # okumayı bırakır; oraya yazmadığımız için zararsızdır.
            if event[1] == self._control:
                raise H3Violation(H3_CLOSED_CRITICAL_STREAM, "server stopped reading the control stream")
        elif kind == "closed":
            self._on_closed(event[1])

    def _open_control_streams(self) -> None:
        q, b = self.quic, self._b
        self._control = q.open_stream(unidirectional=True)
        settings = list(b.settings)
        if b.grease_setting:
            settings.append((31 * _RANDOM.randrange(1 << 27) + 33, _RANDOM.randrange(1 << 32)))
        body = b"".join(put_varint(k) + put_varint(v) for k, v in settings)
        out = put_varint(CONTROL_STREAM) + _frame(SETTINGS, body)
        if b.grease_frame is not None:
            out += _frame(31 * _RANDOM.randrange(1 << 27) + 33, os.urandom(_RANDOM.randint(0, b.grease_frame)))
        q.send(self._control, out)
        if b.eager_qpack_streams:                     # kodlayıcı önce, çözücü sonra (Firefox)
            q.send(q.open_stream(unidirectional=True), put_varint(ENCODER_STREAM))
            self._decoder_stream = q.open_stream(unidirectional=True)
            q.send(self._decoder_stream, put_varint(DECODER_STREAM))

    def _on_closed(self, c: Closed) -> None:
        if self.closed:
            return
        who = "closed by the server" if c.remote else "closed"
        text = f"QUIC connection {who}: {c.reason or 'no reason given'} ({c.code:#x})"
        err: BaseException = Http3Error(text)
        if not self.handshake_done:
            cause = c.cause.__cause__ if c.cause is not None else None
            if isinstance(cause, CertificateValidationError):
                err = Http3ConnectError(f"HTTP/3 certificate verification failed: {cause}", cause)
            else:
                err = Http3ConnectError(text, c.cause)
            self.error = err
        elif c.remote and c.application and c.code == H3_NO_ERROR:
            self.draining = True
        self._fail_all(err, mark_closed=True)

    # -- sunucunun tek yönlü akışları
    def _on_uni_data(self, sid: int, data: bytes, fin: bool) -> None:
        state = self._uni.setdefault(sid, [None, b"", None])
        if state[0] is None:
            state[1] += data
            try:
                kind, at = get_varint(state[1], 0)
            except IndexError:
                return
            data, state[0], state[1] = state[1][at:], kind, b""
            if kind in (CONTROL_STREAM, ENCODER_STREAM, DECODER_STREAM):
                if kind in self._seen_types:
                    raise H3Violation(H3_STREAM_CREATION_ERROR, "server opened a critical stream twice")
                self._seen_types.add(kind)
                state[2] = _Frames()
            elif kind == PUSH_STREAM:
                raise H3Violation(H3_ID_ERROR, "server push was not enabled")
            else:
                self.quic.cancel(sid, H3_STREAM_CREATION_ERROR)    # bilinmeyen tür: okunmaz (§6.2)
        if state[0] not in (CONTROL_STREAM, ENCODER_STREAM, DECODER_STREAM):
            return
        if state[0] == CONTROL_STREAM:
            for kind, body in state[2].feed(data, MAX_CONTROL_FRAME):
                self._on_control_frame(kind, body)
        elif state[0] == ENCODER_STREAM:
            try:
                self.qpack.feed(data)
            except qpack.QpackError as e:
                raise H3Violation(QPACK_ENCODER_STREAM_ERROR, str(e)) from None
            self._unblock()
        else:
            self._check_decoder_stream(state, data)
        if fin:
            raise H3Violation(H3_CLOSED_CRITICAL_STREAM, "server closed a critical stream")

    @staticmethod
    def _check_decoder_stream(state: "list[Any]", data: bytes) -> None:
        # Dinamik tabloya hiç yazmadığımız için burada onaylanacak bir şey olamaz; yalnızca
        # akış iptali (01xxxxxx) anlamlıdır.
        buf = state[1] + data
        pos = 0
        try:
            while pos < len(buf):
                if not 0x40 <= buf[pos] < 0x80:
                    raise H3Violation(QPACK_DECODER_STREAM_ERROR,
                                      "server acknowledged QPACK entries that were never inserted")
                _, pos = qpack.get_int(buf, pos, 6)
        except IndexError:
            pass
        except qpack.QpackError as e:
            raise H3Violation(QPACK_DECODER_STREAM_ERROR, str(e)) from None
        state[1] = buf[pos:] if pos < len(buf) else b""

    def _on_control_frame(self, kind: int, body: bytes) -> None:
        if self._peer_settings is None and kind != SETTINGS:
            raise H3Violation(H3_MISSING_SETTINGS, "the first control frame is not SETTINGS")
        try:
            if kind == SETTINGS:
                self._on_settings(body)
            elif kind == GOAWAY:
                value, at = get_varint(body, 0)
                if at != len(body):
                    raise H3Violation(H3_FRAME_ERROR, "malformed GOAWAY")
                self._on_goaway(value)
            elif kind == CANCEL_PUSH:
                raise H3Violation(H3_ID_ERROR, "CANCEL_PUSH for a push that was never promised")
            elif kind in (DATA, HEADERS, PUSH_PROMISE, MAX_PUSH_ID) or kind in _H2_FRAMES:
                raise H3Violation(H3_FRAME_UNEXPECTED, f"frame 0x{kind:x} on the control stream")
        except IndexError:
            raise H3Violation(H3_FRAME_ERROR, f"truncated control frame 0x{kind:x}") from None

    def _on_settings(self, body: bytes) -> None:
        if self._peer_settings is not None:
            raise H3Violation(H3_FRAME_UNEXPECTED, "second SETTINGS frame")
        found: "dict[int, int]" = {}
        at = 0
        while at < len(body):
            key, at = get_varint(body, at)
            value, at = get_varint(body, at)
            if key in found or key in _H2_SETTINGS:
                raise H3Violation(H3_SETTINGS_ERROR, f"invalid setting 0x{key:x}")
            found[key] = value
        self._peer_settings = found

    def _on_goaway(self, limit: int) -> None:
        if limit & 3:
            raise H3Violation(H3_ID_ERROR, "GOAWAY does not carry a request stream ID")
        if self.goaway_id is not None and limit > self.goaway_id:
            raise H3Violation(H3_ID_ERROR, "GOAWAY increased the ID of a previous GOAWAY")
        self.goaway_id = limit
        for st in self.streams.values():
            if st.stream_id >= limit and not st.ended:
                st.refused = True
                self._end(st, Http3RequestRefused("server sent GOAWAY: request was not processed"))
                self.quic.cancel(st.stream_id, H3_REQUEST_CANCELLED)

    # -- yanıtlar
    def _on_reset(self, sid: int, code: int) -> None:
        if sid & 3 == 3:
            state = self._uni.get(sid)
            if state is not None and state[0] in (CONTROL_STREAM, ENCODER_STREAM, DECODER_STREAM):
                raise H3Violation(H3_CLOSED_CRITICAL_STREAM, "server reset a critical stream")
            return
        st = self.streams.get(sid)
        if st is None or st.ended:
            return
        self.qpack.cancel(sid)
        self._flush_qpack()
        if code == H3_REQUEST_REJECTED and st.headers is None:
            # İşlenmedi (RFC 9114 §4.1.1): yeni bağlantıda yeniden denenebilir. Başlık geldiyse
            # sunucu isteği işlemiştir: REJECTED'a güvenilmez.
            st.refused = True
            self.draining = True
            self._end(st, Http3RequestRefused(
                "server rejected the request without processing it (H3_REQUEST_REJECTED)"))
        else:
            self._end(st, Http3Error(f"stream was reset: {code:#x}"))

    def _on_request_data(self, sid: int, data: bytes, fin: bool) -> None:
        st = self.streams.get(sid)
        if st is None or st.ended:
            return
        st.fin = st.fin or fin
        st.waiting.extend(st.frames.feed(data, self._section_limit))
        self._advance(st)

    def _advance(self, st: _Request) -> None:
        before = len(st.chunks), st.headers
        try:
            while st.waiting and not st.blocked:
                kind, body = st.waiting.popleft()
                if kind == HEADERS:
                    try:
                        self._on_headers(st, self.qpack.decode(st.stream_id, body))
                    except qpack.Blocked:
                        st.blocked = True
                    self._flush_qpack()
                elif kind == DATA:
                    if st.headers is None or st.trailers:
                        raise H3Violation(H3_FRAME_UNEXPECTED, "DATA frame outside the response body")
                    if body:
                        st.received += len(body)
                        if st.length is not None and st.received > st.length:
                            raise _Malformed("response body is longer than content-length")
                        st.chunks.append(body)
                elif kind == PUSH_PROMISE:
                    raise H3Violation(H3_ID_ERROR, "server push was not enabled")
                else:
                    raise H3Violation(H3_FRAME_UNEXPECTED, f"frame 0x{kind:x} on a request stream")
            if st.fin and not st.blocked and not st.ended:
                if st.frames.partial:
                    raise H3Violation(H3_FRAME_ERROR, "response ended in the middle of a frame")
                if st.headers is None:
                    raise _Malformed("response ended before the headers")
                if st.length is not None and st.received != st.length:
                    raise _Malformed("response body is shorter than content-length")
                self._end(st, None)
                return
        except _Malformed as e:
            self._end(st, Http3Error(f"malformed HTTP/3 response: {e}"))
            self.quic.cancel(st.stream_id, H3_MESSAGE_ERROR)
            return
        if before != (len(st.chunks), st.headers):
            st.wake()

    def _unblock(self) -> None:
        for sid, section in self.qpack.unblocked():
            st = self.streams.get(sid)
            if st is None or st.ended:
                self.qpack.cancel(sid)
                continue
            st.blocked = False
            st.waiting.appendleft((HEADERS, section))
            self._advance(st)
        self.qpack.report_inserts()
        self._flush_qpack()

    def _flush_qpack(self) -> None:
        if not self.qpack.out:
            return
        data = bytes(self.qpack.out)
        self.qpack.out.clear()
        if self._decoder_stream is None:              # Chromium: ilk gerektiğinde açılır
            self._decoder_stream = self.quic.open_stream(unidirectional=True)
            data = put_varint(DECODER_STREAM) + data
        self.quic.send(self._decoder_stream, data)

    def _on_headers(self, st: _Request, headers: "list[tuple[bytes, bytes]]") -> None:
        regular = False
        status: Optional[bytes] = None
        for name, value in headers:
            if name[:1] == b":":
                if regular or name != b":status" or status is not None or st.headers is not None:
                    raise _Malformed(f"unexpected pseudo-header {name!r}")
                status = value
                continue
            regular = True
            if name != name.lower() or not name or name in _CONNECTION_HEADERS:
                raise _Malformed(f"invalid header name {name!r}")
            if b"\r" in value or b"\n" in value or b"\0" in value:
                raise _Malformed("header value contains a line break or NUL")
        if st.headers is not None:
            if st.trailers:
                raise H3Violation(H3_FRAME_UNEXPECTED, "HEADERS frame after the trailers")
            st.trailers = True                        # trailer'lar yok sayılır
            return
        if status is None or len(status) != 3 or not status.isdigit():
            raise _Malformed("response has no valid :status")
        if status[:1] == b"1":                        # ara yanıt: son yanıtı bekle
            return
        lengths = {v for n, v in headers if n == b"content-length"}
        if lengths and st.method != "HEAD" and status not in (b"204", b"304"):
            value = lengths.pop()
            if lengths or not value.isdigit():
                raise _Malformed("invalid content-length")
            st.length = int(value)
        st.headers = headers

    def _end(self, st: _Request, error: "Optional[BaseException]") -> None:
        st.error = error
        st.ended = True
        st.waiting.clear()
        st.wake()

    def _fail_all(self, exc: BaseException, *, mark_closed: bool) -> None:
        if mark_closed:
            self.closed = True
        for st in list(self.streams.values()):
            if not st.ended:
                self._end(st, exc)
        if self.on_state_change is not None:
            self.on_state_change()

    # -- istekler ---------------------------------------------------------------
    def send_request(self, method: str, authority: str, path: str,
                     headers: "list[tuple[str, str]]", body: bytes = b"") -> _Stream:
        if not self.usable:
            raise Http3RequestRefused("connection is not usable (closed/GOAWAY)")
        fields: "list[tuple[bytes, bytes]]" = []
        for name, value in h2_request_headers(self._order, method, authority, "https", path, headers):
            raw = name.lower().encode("latin-1"), value.encode("latin-1")
            if raw[0] == b"cookie" and self._crumbs is not None:
                fields += [(b"cookie", c) for c in self._crumbs(raw[1])]
            else:
                fields.append(raw)
        sid = self.quic.open_stream()
        st = _Request(sid, method.upper())
        self.streams[sid] = st
        priority = next((v for n, v in fields if n == b"priority"), None)
        if self._b.priority_update and priority is not None:
            self.quic.send(self._control, _frame(PRIORITY_UPDATE, put_varint(sid) + priority))
        out = _frame(HEADERS, qpack.encode(fields))
        if body:
            out += put_varint(DATA) + put_varint(len(body))
        self.quic.send(sid, out, fin=not body)
        if body:
            self.quic.send(sid, body, fin=True)
        self.last_activity = self.clock()
        return st

    def release(self, st: _Stream) -> None:
        """Yanıt okundu ya da vazgeçildi. Bitmemiş istek sunucuya da bildirilir."""
        self.streams.pop(st.stream_id, None)
        if not self.closed and not (st.ended and st.error is None):
            if st.stream_id in self.quic.streams:
                self.qpack.cancel(st.stream_id)
                self._flush_qpack()
            self.quic.cancel(st.stream_id, H3_REQUEST_CANCELLED)


class _Malformed(Exception):
    """Yanıt bozuk: yalnız bu akış biter (RFC 9114 §4.1.2)."""


_CONNECTION_HEADERS = frozenset((b"connection", b"keep-alive", b"proxy-connection", b"transfer-encoding",
                                 b"upgrade"))


def _frame(kind: int, body: bytes) -> bytes:
    return put_varint(kind) + put_varint(len(body)) + body
