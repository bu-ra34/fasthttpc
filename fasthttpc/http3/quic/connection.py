"""QUIC v1 istemci bağlantısı (RFC 9000): paketler, akışlar, akış denetimi, kimlikler, zamanlayıcılar.

G/Ç yoktur: ``receive`` / ``transmit`` / ``deadline`` / ``handle_timer`` ile sürülür. 0-RTT, oturum
sürdürme ve yol değiştirme yoktur. Olaylar (``events``) şunlardır::

    ("handshake",)                 TLS bitti, sertifika doğrulandı
    ("data", akış, bayt, bitti)    sıralı akış verisi
    ("reset", akış, kod)           eş akışın kendi yarısını kesti
    ("stop", akış, kod)            eş bizim yarımızı okumayı bıraktı
    ("closed", hata)               bağlantı bitti (Closed)
"""
from __future__ import annotations

import collections
import os
import random
from typing import Any, Callable, NamedTuple, Optional

from ...security.alerts import ALERT_NAMES
from ...tls13.errors import TLSError
from ..fingerprint import GREASE, BrowserQuic
from . import packet as pk
from .packet import HANDSHAKE, INITIAL, ONE_RTT, get_varint, put_varint
from .recovery import PACKET_THRESHOLD, Congestion, Rtt, Sent
from .tls import QuicTLS

# RFC 9000 §20.1
NO_ERROR, INTERNAL_ERROR, FLOW_CONTROL_ERROR, STREAM_LIMIT_ERROR = 0, 1, 3, 4
STREAM_STATE_ERROR, FINAL_SIZE_ERROR, FRAME_ENCODING_ERROR = 5, 6, 7
TRANSPORT_PARAMETER_ERROR, CONNECTION_ID_LIMIT_ERROR, PROTOCOL_VIOLATION = 8, 9, 10
APPLICATION_ERROR, CRYPTO_BUFFER_EXCEEDED = 12, 13

MAX_CRYPTO_BUFFER = 1 << 18        # sıra bekleyen el sıkışma verisi
MAX_ACK_RANGES = 32
MAX_ACK_DELAY = 0.025
MAX_UNDECRYPTABLE = 10
KEEP_ALIVE = 15.0                  # açık istek varken, tarayıcılardaki gibi
KEY_LIMIT = 1 << 22                # AEAD sınırından (2^23) önce anahtar yenilenir (RFC 9001 §6.6)
WARMUP_PACKETS = 100
_RANDOM = random.SystemRandom()


class QuicError(Exception):
    def __init__(self, code: int, reason: str, cause: "Optional[BaseException]" = None):
        super().__init__(reason)
        self.code, self.reason, self.cause = code, reason, cause


class Closed(NamedTuple):
    code: int
    reason: str
    application: bool              # kod uygulamaya (HTTP/3) ait
    remote: bool
    cause: "Optional[BaseException]" = None


class Ranges:
    """Alınan paket numaraları: artan, ayrık ``[ilk, son]`` aralıkları."""

    __slots__ = ("items",)

    def __init__(self) -> None:
        self.items: "list[list[int]]" = []

    def add(self, n: int) -> bool:
        """Yeniyse ``True``. Sıradaki paket (olağan durum) O(1)'dir."""
        items = self.items
        i = len(items)
        while i and items[i - 1][0] > n:
            i -= 1
        if i and n <= items[i - 1][1]:
            return False
        joins_left = i > 0 and items[i - 1][1] == n - 1
        joins_right = i < len(items) and items[i][0] == n + 1
        if joins_left and joins_right:
            items[i - 1][1] = items[i][1]
            del items[i]
        elif joins_left:
            items[i - 1][1] = n
        elif joins_right:
            items[i][0] = n
        elif i == 0 and len(items) >= MAX_ACK_RANGES:
            return False                       # unutulmuş kadar eski: yinelenmiş olabilir
        else:
            items.insert(i, [n, n])
            if len(items) > MAX_ACK_RANGES:
                del items[0]
        return True


class Inbox:
    """Sırasız gelen baytları sıraya koyar."""

    __slots__ = ("offset", "_parts", "buffered")

    def __init__(self) -> None:
        self.offset = 0
        self._parts: "dict[int, bytes]" = {}
        self.buffered = 0

    def push(self, offset: int, data: bytes) -> bytes:
        """Artık sırada olan baytlar (yoksa boş)."""
        if offset > self.offset:
            old = self._parts.get(offset)
            if old is None or len(old) < len(data):
                self._parts[offset] = data
                self.buffered += len(data) - len(old or b"")
            return b""
        data = data[self.offset - offset:]
        if not data:
            return b""
        self.offset += len(data)
        if not self._parts:
            return data
        out = [data]
        for at in sorted(self._parts):
            if at > self.offset:
                break
            part = self._parts.pop(at)
            self.buffered -= len(part)
            part = part[self.offset - at:]
            self.offset += len(part)
            out.append(part)
        return b"".join(out)


class Stream:
    __slots__ = ("id", "inbox", "highest", "final", "window", "limit", "credit_due", "ignore",
                 "pending", "sent", "fin", "fin_sent", "send_limit", "send_done", "queued", "recv_done")

    def __init__(self, sid: int, window: int, send_limit: int):
        self.id = sid
        self.inbox = Inbox()
        self.highest = 0                       # görülen en büyük uzaklık (akış denetimi)
        self.final: Optional[int] = None
        self.window = self.limit = window
        self.credit_due = False
        self.ignore = False                    # veri artık istenmiyor; yalnız sayılır
        self.recv_done = False
        self.pending: "collections.deque[memoryview]" = collections.deque()
        self.sent = 0
        self.fin = self.fin_sent = False
        self.send_limit = send_limit
        self.send_done = False                 # RESET_STREAM gönderildi
        self.queued = False


class Space:
    """Bir paket numarası alanı (Initial, Handshake, uygulama)."""

    def __init__(self, level: int):
        self.level = level
        self.seal: "Optional[pk.Keys]" = None
        self.open: "Optional[pk.Keys]" = None
        self.received = Ranges()
        self.largest_time = 0.0
        self.unacked = 0                       # onay bekleyen ack-eliciting paket sayısı
        self.ack_at: Optional[float] = None
        self.sent: "dict[int, Sent]" = {}
        self.largest_acked = -1
        self.last_number = -1
        self.loss_at: Optional[float] = None
        self.last_eliciting = 0.0
        self.inbox = Inbox()
        self.crypto_sent = 0
        # İlk uçuş: her öğe bir paketin CRYPTO parçaları.
        self.flight: "collections.deque[list[tuple[int, bytes]]]" = collections.deque()
        self.resend: "collections.deque[tuple[Any, ...]]" = collections.deque()
        self.probes = 0

    @property
    def largest(self) -> int:
        return self.received.items[-1][1] if self.received.items else -1

    def wants_to_send(self) -> bool:
        return bool(self.flight or self.resend or self.probes)


def _grease_id() -> int:
    return 31 * _RANDOM.randrange(1 << 27) + 27


def grease_version() -> int:
    return int.from_bytes(os.urandom(4), "big") & 0xF0F0F0F0 | 0x0A0A0A0A


class QuicConnection:
    def __init__(self, host: str, profile: str, browser: BrowserQuic, *, ca_path: Optional[str] = None,
                 idle_timeout: Optional[float] = None, ipv6: bool = False,
                 cert_validator: "Optional[Callable[..., Any]]" = None):
        self._b = browser
        self.size = browser.datagram_size_v6 or browser.datagram_size if ipv6 else browser.datagram_size
        self.events: "collections.deque[tuple[Any, ...]]" = collections.deque()
        self.scid = os.urandom(browser.scid_length)
        self._scids = {self.scid}
        nibble = os.urandom(1)[0]
        self._original_dcid = os.urandom(
            max(8, 5 + (nibble & nibble >> 4)) if browser.biased_dcid else 8)
        self.dcid = self._original_dcid
        self._peer_cids: "dict[int, tuple[bytes, bytes]]" = {}     # sıra -> (kimlik, sıfırlama belirteci)
        self._peer_cid_seq = 0
        self._retired_below = 0
        self._server_cid: Optional[bytes] = None
        self._retry_cid: Optional[bytes] = None
        self._token = b""
        self.spaces = {level: Space(level) for level in (INITIAL, HANDSHAKE, ONE_RTT)}
        first = (1 if browser.packet_numbers == "shared" else
                 1 + _RANDOM.randrange(32 if _RANDOM.randrange(8) else 1024)
                 if browser.packet_numbers == "random" else 0)
        self._next = {INITIAL: first, HANDSHAKE: 0, ONE_RTT: 0}
        self._shared_numbers = browser.packet_numbers == "shared"
        self.rtt = Rtt()
        self.cc = Congestion(self.size)
        self._pto_count = 0
        self._undecryptable: "list[bytes]" = []

        self._parameters = self._local_parameters()
        self.local = {k: v for k, v in self._b.parameters if isinstance(v, int)}
        # İlan edilen süre tarayıcınınkidir; daha kısası istenirse kapanış bildirilir (RFC 9000 §10.1).
        self.idle_timeout = self.local[0x01] / 1000
        self._early_idle = idle_timeout is not None and idle_timeout < self.idle_timeout
        if idle_timeout is not None:
            self.idle_timeout = min(self.idle_timeout, idle_timeout)
        self._idle_at: Optional[float] = None
        self._sent_since_receive = False
        self._keep_alive_at: Optional[float] = None
        self._peer_ack_delay = MAX_ACK_DELAY
        self._peer_ack_exponent = 3
        self._peer_cid_limit = 2
        self._peer_size = 65527

        self.streams: "dict[int, Stream]" = {}
        self._sendable: "collections.deque[Stream]" = collections.deque()
        self._next_stream = [0, 2]             # [iki yönlü, tek yönlü]
        self._peer_streams = [0, 0]            # eşin açtığı en büyük sıra + 1
        self._peer_stream_limit = [self.local.get(0x08, 0), self.local.get(0x09, 0)]
        self._stream_limit = [0, 0]            # eşin bize tanıdığı
        self._data_limit = self.local[0x04]
        self._data_received = 0
        self._send_limit = 0
        self._data_sent = 0
        self._was_reset: "set[int]" = set()
        self._peer_stream_data = [0, 0]        # bizim açtığımız (iki yönlü, tek yönlü) akışlar için

        self._phase = 0
        self._phase_first = 0                  # bu dönemin en küçük paket numarası
        self._old_open: "Optional[tuple[pk.Keys, float]]" = None
        self._next_open: "Optional[pk.Keys]" = None
        self._sealed = 0
        self._update_acked = True              # son anahtar değişiminden sonra onay geldi
        self._update_number = 0

        self.handshake_complete = False
        self.confirmed = False
        self.closed: Optional[Closed] = None
        self._close_frame: "Optional[tuple[int, str, bool]]" = None
        self.packets_received = 0
        self._sent_handshake = False
        self.tls = QuicTLS(host, profile=profile, overrides=browser.tls, parameters=self._parameters,
                           ca_path=ca_path, on_keys=self._on_keys, cert_validator=cert_validator)

    # ------------------------------------------------------------------ el sıkışma
    def _local_parameters(self) -> bytes:
        items: "list[tuple[int, bytes]]" = []
        for key, value in self._b.parameters:
            if key == GREASE:
                items.append((_grease_id(), os.urandom(_RANDOM.randrange(value + 1))))
            elif value == "scid":
                items.append((key, self.scid))
            elif value == "versions":
                others = [grease_version() if v == GREASE else v for v in self._b.extra_versions]
                if self._b.order == "shuffled":
                    _RANDOM.shuffle(others)
                items.append((key, b"".join(v.to_bytes(4, "big") for v in [pk.VERSION_1] + others)))
            elif isinstance(value, bytes):
                items.append((key, value))
            else:
                items.append((key, put_varint(value)))
        if self._b.order == "shuffled":
            _RANDOM.shuffle(items)
        elif self._b.order == "rotated":
            at = _RANDOM.randrange(len(items))
            items = items[at:] + items[:at]
        return b"".join(put_varint(k) + put_varint(len(v)) + v for k, v in items)

    def start(self, now: float) -> None:
        self._set_initial_keys(self.dcid)
        self._idle_at = now + self.idle_timeout
        self.tls.start()
        self._take_crypto()

    def _set_initial_keys(self, dcid: bytes) -> None:
        space = self.spaces[INITIAL]
        space.seal, space.open = pk.initial_keys(dcid)

    def _on_keys(self, level: int, client: bytes, server: bytes, suite: int) -> None:
        space = self.spaces[level]
        space.seal, space.open = pk.Keys(client, suite), pk.Keys(server, suite)

    def _take_crypto(self) -> None:
        for level, out in self.tls.out.items():
            if not out:
                continue
            space, data = self.spaces[level], bytes(out)
            out.clear()
            base, space.crypto_sent = space.crypto_sent, space.crypto_sent + len(data)
            if level == INITIAL:
                space.flight.extend(self._split_hello(data, base))
            else:
                space.resend.append(("crypto", base, data))

    def _split_hello(self, hello: bytes, base: int) -> "list[list[tuple[int, bytes]]]":
        """ClientHello'nun ilk uçuştaki paketlere dağılımı; her paket bir ``(uzaklık, bayt)`` listesi."""
        size, fits = len(hello), self.size - 90
        packets = -(-size // fits)
        cuts: "list[list[tuple[int, int]]]"
        if self._b.split == "chaos" and packets == 2:
            head = _RANDOM.randint(55, 86)
            tail = size - ((size - 4) // 2 - head)
            cuts = [[(0, head), (tail, size)], [(head, tail)]]
        elif self._b.split == "sni" and packets == 2:
            # Adın ortasından sonrası, ardından öncesi; iki pakete yarı yarıya.
            middle, half = _sni_middle(hello), size // 2
            if size - middle >= half:
                cuts = [[(middle, middle + half)], [(middle + half, size), (0, middle)]]
            else:
                rest = half - (size - middle)
                cuts = [[(middle, size), (0, rest)], [(rest, middle)]]
        elif self._b.split == "ordered" and 999 < size <= 999 + fits:
            cuts = [[(0, 999)], [(999, size)]]
        else:
            cuts = [[(i, min(i + fits, size))] for i in range(0, size, fits)]
        return [[(base + a, hello[a:b]) for a, b in cut if a < b] for cut in cuts]

    def _on_crypto(self, space: Space, offset: int, data: bytes) -> None:
        if offset + len(data) - space.inbox.offset > MAX_CRYPTO_BUFFER:
            raise QuicError(CRYPTO_BUFFER_EXCEEDED, "too much out-of-order handshake data")
        ready = space.inbox.push(offset, data)
        if not ready:
            return
        complete = self.tls.handshake_complete
        try:
            self.tls.receive(space.level, ready)
        except TLSError as e:
            raise QuicError(0x100 + _alert_for(str(e)), str(e), e) from e
        self._take_crypto()
        if self.tls.handshake_complete and not complete:
            self._on_peer_parameters(self.tls.peer_parameters or b"")
            self.handshake_complete = True
            for _ in range(min(self._b.extra_cids, self._peer_cid_limit - 1)):
                cid = os.urandom(self._b.scid_length)
                while cid in self._scids:
                    cid = os.urandom(self._b.scid_length)
                self._scids.add(cid)
                self._control(b"\x18" + put_varint(len(self._scids) - 1) + b"\x00"
                              + bytes((len(cid),)) + cid + os.urandom(16))
            self.events.append(("handshake",))

    def _on_peer_parameters(self, raw: bytes) -> None:
        found: "dict[int, bytes]" = {}
        at = 0
        try:
            while at < len(raw):
                key, at = get_varint(raw, at)
                size, at = get_varint(raw, at)
                if key in found or at + size > len(raw):
                    raise QuicError(TRANSPORT_PARAMETER_ERROR, "malformed transport parameters")
                found[key] = raw[at:at + size]
                at += size

            def number(key: int, default: int = 0) -> int:
                value = found.get(key)
                if value is None:
                    return default
                n, end = get_varint(value, 0)
                if end != len(value):
                    raise IndexError
                return n
            idle, size = number(0x01), number(0x03, 65527)
            self._send_limit = number(0x04)
            # Eşin "bidi_remote" sınırı, bizim açtığımız iki yönlü akışlar içindir.
            self._peer_stream_data = [number(0x06), number(0x07)]
            self._stream_limit = [number(0x08), number(0x09)]
            self._peer_ack_exponent = number(0x0A, 3)
            delay, cids = number(0x0B, 25), number(0x0E, 2)
        except IndexError:
            raise QuicError(TRANSPORT_PARAMETER_ERROR, "malformed transport parameters") from None
        if (size < 1200 or self._peer_ack_exponent > 20 or delay >= 1 << 14 or cids < 2
                or max(self._stream_limit) > 1 << 60):
            raise QuicError(TRANSPORT_PARAMETER_ERROR, "transport parameter is out of range")
        if (found.get(0x00) != self._original_dcid or found.get(0x0F) != self._server_cid
                or found.get(0x10) != self._retry_cid):
            raise QuicError(TRANSPORT_PARAMETER_ERROR,
                            "connection IDs in the transport parameters do not match the handshake")
        if len(found.get(0x02, bytes(16))) != 16:
            raise QuicError(TRANSPORT_PARAMETER_ERROR, "malformed stateless reset token")
        self._peer_cids[0] = (self.dcid, found.get(0x02, b""))
        self._peer_ack_delay = delay / 1000
        self._peer_cid_limit = cids
        self._peer_size = size
        if idle:
            self.idle_timeout = min(self.idle_timeout, idle / 1000)
        for s in self.streams.values():
            s.send_limit = self._peer_stream_data[s.id >> 1 & 1]

    def _confirm(self) -> None:
        if not self.confirmed:
            self.confirmed = True
            self._drop(HANDSHAKE)
            self._drop(INITIAL)

    def _drop(self, level: int) -> None:
        space = self.spaces[level]
        if space.seal is None:
            return
        space.seal = space.open = None
        self.cc.discard(list(space.sent.values()))
        space.sent.clear()
        space.flight.clear()
        space.resend.clear()
        space.ack_at = space.loss_at = None
        space.probes = 0
        self._pto_count = 0

    # ------------------------------------------------------------------ alma
    def receive(self, data: bytes, now: float) -> None:
        if self.closed is not None:
            return
        pos = 0
        try:
            while pos < len(data):
                pos = self._receive_packet(data, pos, now)
        except pk.PacketError:
            return                             # datagramın kalanı okunamıyor
        except QuicError as e:
            self._fail(e)
        except IndexError:
            self._fail(QuicError(FRAME_ENCODING_ERROR, "truncated frame"))

    def _receive_packet(self, data: bytes, pos: int, now: float) -> int:
        h = pk.parse_header(data, pos, len(self.scid))
        if h.dcid not in self._scids:
            return self._maybe_reset(data, pos, h, now)
        if h.kind == -1:
            self._on_version_negotiation(h)
            return h.end
        if h.kind == pk.RETRY:
            self._on_retry(data[pos:], h)
            return h.end
        if h.kind == pk.ZERO_RTT or (h.kind == INITIAL and h.token):
            return h.end
        if h.kind != ONE_RTT and self._server_cid is not None and h.scid != self._server_cid:
            return h.end
        space = self.spaces[h.kind]
        if space.open is None:
            if not self.confirmed and len(self._undecryptable) < MAX_UNDECRYPTABLE and not (
                    h.kind == HANDSHAKE and self.handshake_complete) and h.kind != INITIAL:
                self._undecryptable.append(data[pos:h.end])       # anahtarı henüz gelmedi
            return h.end
        first, number, header, sealed = pk.unprotect(space.open, data, pos, h, space.largest)
        payload = (self._open_short(space, first, number, header, sealed, now) if h.kind == ONE_RTT
                   else space.open.open(number, header, sealed))
        if payload is None:
            return self._maybe_reset(data, pos, h, now)
        if first & (0x0C if h.kind != ONE_RTT else 0x18):
            raise QuicError(PROTOCOL_VIOLATION, "reserved header bits are set")
        if not payload:
            raise QuicError(PROTOCOL_VIOLATION, "packet without frames")
        if self._server_cid is None:
            self._server_cid = self.dcid = h.scid
        self.packets_received += 1
        self._idle_at = now + self.idle_timeout
        self._sent_since_receive = False
        if not space.received.add(number):
            return h.end
        newest = number == space.largest
        if newest:
            space.largest_time = now
        had_keys = self.spaces[HANDSHAKE].open is not None, self.spaces[ONE_RTT].open is not None
        eliciting = self._on_frames(space, payload, now)
        if eliciting and space.seal is not None:
            self._schedule_ack(space, now, in_order=newest and space.received.items[-1][0] < number)
        if had_keys != (self.spaces[HANDSHAKE].open is not None, self.spaces[ONE_RTT].open is not None):
            waiting, self._undecryptable = self._undecryptable, []
            for part in waiting:
                if self.closed is None:
                    self._receive_packet(part, 0, now)
        return h.end

    def _open_short(self, space: Space, first: int, number: int, header: bytes, sealed: bytes,
                    now: float) -> Optional[bytes]:
        keys = space.open
        assert keys is not None and space.seal is not None
        if (first >> 2 & 1) == self._phase:
            return keys.open(number, header, sealed)
        if number < self._phase_first and self._old_open is not None:
            old, until = self._old_open
            return old.open(number, header, sealed) if now < until else None
        if self._next_open is None:
            self._next_open = keys.update()
        payload = self._next_open.open(number, header, sealed)
        if payload is not None:
            self._rotate(now, number)
        return payload

    def _rotate(self, now: float, first_number: int) -> None:
        space = self.spaces[ONE_RTT]
        assert space.open is not None and space.seal is not None
        self._old_open = (space.open, now + 3 * self.rtt.pto(self._peer_ack_delay))
        space.open, self._next_open = self._next_open or space.open.update(), None
        space.seal = space.seal.update()
        self._phase ^= 1
        self._phase_first = first_number
        self._sealed = 0
        self._update_acked = False
        self._update_number = self._next[self._counter(ONE_RTT)]

    def _maybe_reset(self, data: bytes, pos: int, h: pk.Header, now: float) -> int:
        """Çözülemeyen paket: durumsuz sıfırlama olabilir (RFC 9000 §10.3)."""
        if h.kind == ONE_RTT and pos == 0 and len(data) >= 21:
            tail = data[-16:]
            if any(token and tail == token for _, token in self._peer_cids.values()):
                self._finish(Closed(NO_ERROR, "the server lost the connection state (stateless reset)",
                                    False, True))
        return h.end

    def _on_version_negotiation(self, h: pk.Header) -> None:
        if self._server_cid is not None or self._retry_cid is not None or h.scid != self.dcid:
            return
        versions = {h.token[i:i + 4] for i in range(0, len(h.token) - 3, 4)}
        if versions and pk.VERSION_1.to_bytes(4, "big") not in versions:
            self._finish(Closed(NO_ERROR, "the server does not support QUIC version 1", False, True))

    def _on_retry(self, packet: bytes, h: pk.Header) -> None:
        if (self._server_cid is not None or self._retry_cid is not None or not h.token
                or h.scid == self.dcid or not pk.retry_is_valid(self._original_dcid, packet)):
            return
        self._retry_cid = self.dcid = h.scid
        self._token = h.token
        self._set_initial_keys(h.scid)
        self._requeue(self.spaces[INITIAL], list(self.spaces[INITIAL].sent.values()))
        self.cc.discard(list(self.spaces[INITIAL].sent.values()))
        self.spaces[INITIAL].sent.clear()
        self._pto_count = 0

    def _schedule_ack(self, space: Space, now: float, in_order: bool) -> None:
        space.unacked += 1
        every = self._b.ack_every if self.packets_received > WARMUP_PACKETS else 2
        if space.level != ONE_RTT or not in_order or space.unacked >= every:
            space.ack_at = now
        elif space.ack_at is None:
            delay = min(MAX_ACK_DELAY, max(self.rtt.smoothed / 4, 0.001)) if every > 2 else MAX_ACK_DELAY
            space.ack_at = now + delay

    # -- çerçeveler
    def _on_frames(self, space: Space, p: bytes, now: float) -> bool:
        at, end, eliciting = 0, len(p), False
        app = space.level == ONE_RTT
        while at < end and self.closed is None:
            kind, at = get_varint(p, at)
            if kind == 0x00:
                while at < end and p[at] == 0:
                    at += 1
                continue
            if kind in (0x02, 0x03):
                at = self._on_ack(space, p, at, kind == 0x03, now)
                continue
            if kind in (0x1C, 0x1D):
                if kind == 0x1D and not app:
                    raise QuicError(PROTOCOL_VIOLATION, "application close outside 1-RTT")
                code, at = get_varint(p, at)
                if kind == 0x1C:
                    _, at = get_varint(p, at)
                text, at = self._bytes(p, at)
                self._finish(Closed(code, text.decode("utf-8", "replace"), kind == 0x1D, True))
                return False
            eliciting = True
            if app and 0x08 <= kind <= 0x0F:
                sid, at = get_varint(p, at)
                offset = 0
                if kind & 4:
                    offset, at = get_varint(p, at)
                if kind & 2:
                    data, at = self._bytes(p, at)
                else:
                    data, at = p[at:], end
                self._on_stream(sid, offset, data, bool(kind & 1))
            elif kind == 0x01:
                pass
            elif kind == 0x06:
                offset, at = get_varint(p, at)
                data, at = self._bytes(p, at)
                self._on_crypto(space, offset, data)
            elif not app:
                raise QuicError(PROTOCOL_VIOLATION, f"frame 0x{kind:x} is not allowed during the handshake")
            else:
                at = self._on_control(kind, p, at, now)
        return eliciting

    @staticmethod
    def _bytes(p: bytes, at: int) -> "tuple[bytes, int]":
        size, at = get_varint(p, at)
        if at + size > len(p):
            raise QuicError(FRAME_ENCODING_ERROR, "frame runs past the end of the packet")
        return p[at:at + size], at + size

    def _on_control(self, kind: int, p: bytes, at: int, now: float) -> int:
        if kind == 0x04:                                                  # RESET_STREAM
            sid, at = get_varint(p, at)
            code, at = get_varint(p, at)
            size, at = get_varint(p, at)
            s = self._receiving(sid)
            if s is not None:
                self._account(s, size, size)
                if not s.recv_done:
                    s.recv_done = True
                    if not s.ignore:
                        self.events.append(("reset", sid, code))
                    self._forget(s)
        elif kind == 0x05:                                                # STOP_SENDING
            sid, at = get_varint(p, at)
            code, at = get_varint(p, at)
            if sid & 2 and not sid & 1 or not sid & 2:
                s = self._known(sid)
                if s is not None and not s.send_done:
                    if not (s.fin_sent and not s.pending):
                        self._reset(s, code)
                    self.events.append(("stop", sid, code))
            else:
                raise QuicError(STREAM_STATE_ERROR, "STOP_SENDING for a receive-only stream")
        elif kind == 0x07:                                                # NEW_TOKEN
            token, at = self._bytes(p, at)
            if not token:
                raise QuicError(FRAME_ENCODING_ERROR, "empty NEW_TOKEN")
        elif kind == 0x10:                                                # MAX_DATA
            limit, at = get_varint(p, at)
            self._send_limit = max(self._send_limit, limit)
        elif kind == 0x11:                                                # MAX_STREAM_DATA
            sid, at = get_varint(p, at)
            limit, at = get_varint(p, at)
            s = self._known(sid)
            if s is not None and limit > s.send_limit:
                s.send_limit = limit
                self._queue(s)
        elif kind in (0x12, 0x13):                                        # MAX_STREAMS
            limit, at = get_varint(p, at)
            if limit > 1 << 60:
                raise QuicError(FRAME_ENCODING_ERROR, "MAX_STREAMS is out of range")
            i = kind & 1
            if limit > self._stream_limit[i]:
                self._stream_limit[i] = limit
                for s in self.streams.values():
                    self._queue(s)
        elif kind in (0x14, 0x16, 0x17):                                  # DATA_BLOCKED, STREAMS_BLOCKED
            _, at = get_varint(p, at)
        elif kind == 0x15:                                                # STREAM_DATA_BLOCKED
            sid, at = get_varint(p, at)
            _, at = get_varint(p, at)
            self._receiving(sid)
        elif kind == 0x18:                                                # NEW_CONNECTION_ID
            at = self._on_new_cid(p, at)
        elif kind == 0x19:                                                # RETIRE_CONNECTION_ID
            seq, at = get_varint(p, at)
            if seq >= len(self._scids):
                raise QuicError(PROTOCOL_VIOLATION, "peer retired a connection ID we never issued")
        elif kind == 0x1A:                                                # PATH_CHALLENGE
            if at + 8 > len(p):
                raise IndexError
            self._control(b"\x1b" + p[at:at + 8])
            at += 8
        elif kind == 0x1E:                                                # HANDSHAKE_DONE
            self._confirm()
        elif kind in (0x30, 0x31) and self.local.get(0x20):               # DATAGRAM (RFC 9221)
            at = self._bytes(p, at)[1] if kind & 1 else len(p)
        else:
            raise QuicError(FRAME_ENCODING_ERROR, f"unexpected frame type 0x{kind:x}")
        return at

    def _on_new_cid(self, p: bytes, at: int) -> int:
        seq, at = get_varint(p, at)
        below, at = get_varint(p, at)
        size = p[at]
        cid, token = p[at + 1:at + 1 + size], p[at + 1 + size:at + 17 + size]
        if len(token) != 16:
            raise IndexError
        if below > seq or not 1 <= size <= 20:
            raise QuicError(FRAME_ENCODING_ERROR, "malformed NEW_CONNECTION_ID")
        if not self.dcid:
            raise QuicError(PROTOCOL_VIOLATION, "NEW_CONNECTION_ID from a peer that uses empty connection IDs")
        known = self._peer_cids.get(seq)
        if known is not None and known != (cid, token):
            raise QuicError(PROTOCOL_VIOLATION, "connection ID was issued twice with different values")
        if seq < self._retired_below:
            self._control(b"\x19" + put_varint(seq))
        else:
            self._peer_cids[seq] = (cid, token)
        if below > self._retired_below:
            self._retired_below = below
            for old in [s for s in self._peer_cids if s < below]:
                del self._peer_cids[old]
                self._control(b"\x19" + put_varint(old))
            if self._peer_cid_seq < below:
                self._peer_cid_seq = min(self._peer_cids)
                self.dcid = self._peer_cids[self._peer_cid_seq][0]
        if len(self._peer_cids) > max(2, self.local.get(0x0E, 2)):
            raise QuicError(CONNECTION_ID_LIMIT_ERROR, "too many connection IDs")
        return at + 17 + size

    # -- gelen akışlar
    def _known(self, sid: int) -> Optional[Stream]:
        """Bizim açtığımız ya da eşin açabileceği akış; bitmiş (unutulmuş) ise ``None``."""
        s = self.streams.get(sid)
        if s is not None:
            return s
        i = sid >> 1 & 1
        if not sid & 1:
            if sid >= self._next_stream[i]:
                raise QuicError(STREAM_STATE_ERROR, f"frame for stream {sid}, which was never opened")
            return None
        seq = sid >> 2
        if seq < self._peer_streams[i]:
            return None
        if seq >= self._peer_stream_limit[i]:
            raise QuicError(STREAM_LIMIT_ERROR, "peer opened too many streams")
        for n in range(self._peer_streams[i], seq + 1):
            new = sid & 3 | n << 2
            self.streams[new] = Stream(new, self.local.get(0x07 if i else 0x06, 0), 0)
        self._peer_streams[i] = seq + 1
        if seq + 1 > self._peer_stream_limit[i] - (self.local.get(0x09 if i else 0x08, 0) + 1) // 2:
            self._peer_stream_limit[i] = seq + 1 + self.local.get(0x09 if i else 0x08, 0)
            self._control(bytes((0x12 | i,)) + put_varint(self._peer_stream_limit[i]))
        return self.streams[sid]

    def _receiving(self, sid: int) -> Optional[Stream]:
        if sid & 3 == 2:
            raise QuicError(STREAM_STATE_ERROR, "data on a send-only stream")
        return self._known(sid)

    def _account(self, s: Stream, end: int, final: Optional[int]) -> None:
        """Akış denetimi ve son boyut kuralları (RFC 9000 §4)."""
        if s.final is not None and (end > s.final or final not in (None, s.final)) or (
                final is not None and final < s.highest):
            raise QuicError(FINAL_SIZE_ERROR, f"final size of stream {s.id} changed")
        if final is not None:
            s.final = final
        if end > s.highest:
            self._data_received += end - s.highest
            s.highest = end
            if end > s.limit or self._data_received > self._data_limit:
                raise QuicError(FLOW_CONTROL_ERROR, "peer sent more data than we allowed")
            window = self.local[0x04]
            if self._data_received > self._data_limit - window // 2:
                self._data_limit = self._data_received + window
                self._want("max_data")
            if s.final is None and s.highest > s.limit - s.window // 2:
                s.limit = s.highest + s.window
                self._want("max_stream_data", s.id)

    def _want(self, *frame: object) -> None:
        resend = self.spaces[ONE_RTT].resend
        if frame not in resend:
            resend.append(frame)

    def _on_stream(self, sid: int, offset: int, data: bytes, fin: bool) -> None:
        s = self._receiving(sid)
        if s is None:
            return
        end = offset + len(data)
        self._account(s, end, end if fin else None)
        if s.recv_done:
            return
        ready = s.inbox.push(offset, data)
        done = s.final is not None and s.inbox.offset == s.final
        if (ready or done) and not s.ignore:
            self.events.append(("data", sid, ready, done))
        if done:
            s.recv_done = True
            self._forget(s)

    def _forget(self, s: Stream) -> None:
        if s.recv_done and (s.send_done or s.fin_sent or s.id & 3 == 3):
            self.streams.pop(s.id, None)

    # ------------------------------------------------------------------ onay ve kayıp
    def _on_ack(self, space: Space, p: bytes, at: int, ecn: bool, now: float) -> int:
        largest, at = get_varint(p, at)
        raw_delay, at = get_varint(p, at)
        count, at = get_varint(p, at)
        first, at = get_varint(p, at)
        if largest > space.last_number or first > largest:
            raise QuicError(PROTOCOL_VIOLATION, "peer acknowledged a packet that was never sent")
        low = largest - first
        ranges = [(low, largest)]
        for _ in range(count):
            gap, at = get_varint(p, at)
            size, at = get_varint(p, at)
            high = low - gap - 2
            low = high - size
            if low < 0:
                raise QuicError(FRAME_ENCODING_ERROR, "malformed ACK ranges")
            ranges.append((low, high))
        if ecn:
            for _ in range(3):
                _, at = get_varint(p, at)
        sent = space.sent
        acked = []
        for lo, hi in ranges:
            if hi - lo < len(sent):
                acked += [sent.pop(n) for n in range(lo, hi + 1) if n in sent]
            else:
                acked += [sent.pop(n) for n in [n for n in sent if lo <= n <= hi]]
            if not sent:
                break
        if not acked:
            return at
        space.largest_acked = max(space.largest_acked, largest)
        newest = max(acked, key=lambda s: s.number)
        if newest.number == largest and any(s.eliciting for s in acked):
            delay = min(raw_delay * 2 ** self._peer_ack_exponent / 1e6, self._peer_ack_delay)
            self.rtt.update(now - newest.time, delay if space.level == ONE_RTT else 0.0)
        limited = self.cc.room() < 2 * self.size
        for s in acked:
            self.cc.on_ack(s, limited)
        if space.level == ONE_RTT:
            self._confirm()                    # 1-RTT onayı da el sıkışmayı onaylar (RFC 9001 §4.1.2)
            if newest.number >= self._update_number:
                self._update_acked = True
        self._detect_loss(space, now)
        self._pto_count = 0
        return at

    def _detect_loss(self, space: Space, now: float) -> None:
        space.loss_at = None
        delay = self.rtt.loss_delay()
        lost = []
        for n, s in space.sent.items():
            if n > space.largest_acked:
                break
            if space.largest_acked - n >= PACKET_THRESHOLD or s.time <= now - delay:
                lost.append(s)
            elif space.loss_at is None or s.time + delay < space.loss_at:
                space.loss_at = s.time + delay
        if not lost:
            return
        for s in lost:
            del space.sent[s.number]
        self._requeue(space, lost)
        self.cc.on_lost(lost, now)
        flying = [s for s in lost if s.eliciting]
        if self.rtt.sampled and len(flying) > 1 and (
                flying[-1].time - flying[0].time > 3 * self.rtt.pto(self._peer_ack_delay)):
            self.cc.collapse()

    def _requeue(self, space: Space, packets: "list[Sent]") -> None:
        for s in packets:
            for frame in s.frames:
                if frame[0] == "flight":
                    space.flight.append(frame[1])
                elif frame[0] == "stream":
                    if frame[1] not in self._was_reset:
                        space.resend.append(frame)
                elif frame[0] == "crypto" or frame not in space.resend:
                    space.resend.append(frame)

    def _pto(self) -> "tuple[float, Space] | None":
        best: "tuple[float, Space] | None" = None
        backoff = 1 << min(self._pto_count, 16)
        for space in self.spaces.values():
            if space.seal is None:
                continue
            app = space.level == ONE_RTT
            if app and not self.handshake_complete:
                continue
            if any(s.eliciting for s in space.sent.values()):
                at = space.last_eliciting + self.rtt.pto(self._peer_ack_delay if app else 0.0) * backoff
                if best is None or at < best[0]:
                    best = at, space
        if best is None and not self.confirmed and self.spaces[INITIAL].last_eliciting:
            # Sunucu büyütme sınırına takılmış olabilir: istemci yine de yoklar (RFC 9002 §6.2.2.1).
            space = self.spaces[HANDSHAKE if self.spaces[HANDSHAKE].seal is not None else INITIAL]
            if space.seal is not None:
                last = max(s.last_eliciting for s in self.spaces.values())
                best = last + self.rtt.pto(0.0) * backoff, space
        return best

    def deadline(self) -> Optional[float]:
        if self.closed is not None:
            return None
        times = [t for s in self.spaces.values() for t in (s.ack_at, s.loss_at) if t is not None]
        pto = self._pto()
        if pto is not None:
            times.append(pto[0])
        if self._idle_at is not None:
            times.append(self._idle_at)
        if self._keep_alive_at is not None and self._open_requests():
            times.append(self._keep_alive_at)
        return min(times) if times else None

    def _open_requests(self) -> bool:
        return any(not sid & 3 for sid in self.streams)

    def handle_timer(self, now: float) -> None:
        if self.closed is not None:
            return
        if self._idle_at is not None and now >= self._idle_at:
            if self._early_idle:
                self._close_frame = (NO_ERROR, "", False)
            self._finish(Closed(NO_ERROR, "idle timeout", False, False))
            return
        for space in self.spaces.values():
            if space.loss_at is not None and now >= space.loss_at:
                self._detect_loss(space, now)
        pto = self._pto()
        if pto is not None and now >= pto[0]:
            space = pto[1]
            self._pto_count += 1
            space.probes = 1 if self._b.split == "chaos" else 2
            oldest = [s for s in space.sent.values() if s.frames][:space.probes]
            self._requeue(space, oldest)
            for s in oldest:                   # veri yeni pakette gidiyor; eskisi yalnız onay bekler
                s.frames = []
        if self._keep_alive_at is not None and now >= self._keep_alive_at:
            self._keep_alive_at = None
            if self._open_requests():
                self._want("ping")

    # ------------------------------------------------------------------ uygulama arabirimi
    def open_stream(self, unidirectional: bool = False) -> int:
        """Yeni akış. Sunucunun akış sınırı doluysa verisi sınır yükselince gider."""
        i = int(unidirectional)
        sid = self._next_stream[i]
        self._next_stream[i] += 4
        s = Stream(sid, self.local.get(0x05, 0), self._peer_stream_data[i])
        if unidirectional:
            s.recv_done = True
        self.streams[sid] = s
        return sid

    def send(self, sid: int, data: bytes, fin: bool = False) -> None:
        s = self.streams.get(sid)
        if s is None or s.send_done or s.fin:
            return
        if data:
            s.pending.append(memoryview(data))
        s.fin = fin
        self._queue(s)

    def cancel(self, sid: int, code: int) -> None:
        """Akıştan vazgeçer: iki yön de kesilir; gelmekte olan veri yalnızca sayılır."""
        s = self.streams.get(sid)
        if s is None:
            return
        if not s.recv_done and not s.ignore:
            s.ignore = True
            self._control(b"\x05" + put_varint(sid) + put_varint(code))
        if not s.send_done and not s.fin_sent:
            self._reset(s, code)
        self._forget(s)

    def close(self, code: int = NO_ERROR, reason: str = "", application: bool = True) -> None:
        if self.closed is None:
            self._close_frame = (code, reason, application)
            self._finish(Closed(code, reason, application, False))

    def _reset(self, s: Stream, code: int) -> None:
        s.send_done = True
        self._was_reset.add(s.id)
        s.pending.clear()
        self._control(b"\x04" + put_varint(s.id) + put_varint(code) + put_varint(s.sent))
        resend = self.spaces[ONE_RTT].resend
        for frame in [f for f in resend if f[0] == "stream" and f[1] == s.id]:
            resend.remove(frame)
        self._forget(s)

    def _control(self, frame: bytes) -> None:
        self.spaces[ONE_RTT].resend.append(("raw", frame))

    def _queue(self, s: Stream) -> None:
        if not s.queued and (s.pending or s.fin and not s.fin_sent) and not s.send_done:
            s.queued = True
            self._sendable.append(s)

    def _fail(self, e: QuicError) -> None:
        if self.closed is None:
            self._close_frame = (e.code, e.reason, False)
            self._finish(Closed(e.code, e.reason, False, False, e.cause))

    def _finish(self, closed: Closed) -> None:
        if self.closed is None:
            self.closed = closed
            self.events.append(("closed", closed))

    # ------------------------------------------------------------------ gönderme
    def transmit(self, now: float) -> "list[bytes]":
        if self.closed is not None:
            return self._transmit_close()
        out: "list[bytes]" = []
        while True:
            datagram = self._build_datagram(now)
            if datagram is None:
                return out
            out.append(datagram)

    def _transmit_close(self) -> "list[bytes]":
        if self._close_frame is None:
            return []
        (code, reason, application), self._close_frame = self._close_frame, None
        datagram = b""
        for level in (INITIAL, HANDSHAKE, ONE_RTT):
            space = self.spaces[level]
            if space.seal is None or level == ONE_RTT and not self.handshake_complete:
                continue
            text = reason.encode()[:200]
            if level == ONE_RTT and application:
                frame = b"\x1d" + put_varint(code) + put_varint(len(text)) + text
            elif application:                  # uygulama ayrıntısı el sıkışma paketinde sızmaz (§10.2.3)
                frame = b"\x1c" + put_varint(APPLICATION_ERROR) + b"\x00\x00"
            else:
                frame = b"\x1c" + put_varint(code) + b"\x00" + put_varint(len(text)) + text
            if level == INITIAL:
                frame = frame.ljust(self.size - 60 - len(self._token), b"\x00")
            datagram += self._packet(space, frame)[0]
        return [datagram] if datagram else []

    def _build_datagram(self, now: float) -> "bytes | None":
        size = min(self.size, self._peer_size)
        parts = b""
        padded = False
        for level in (INITIAL, HANDSHAKE, ONE_RTT):
            space = self.spaces[level]
            room = size - len(parts) - self._overhead(space)
            if space.seal is None or room < 64 or level == ONE_RTT and not self.handshake_complete:
                continue
            payload, frames, eliciting = self._collect(space, room, now)
            if not payload:
                continue
            if level == INITIAL:
                padded = True
            later = level != ONE_RTT and any(
                s.seal is not None and (s.wants_to_send() or s.ack_at is not None)
                for s in self.spaces.values() if s.level > level)
            if padded and not later and not (self._b.split == "sni" and frames[:1]
                                             and frames[0][0] == "flight"):
                payload = payload.ljust(room, b"\x00")
            packet, number = self._packet(space, payload)
            in_flight = eliciting or padded
            if in_flight:                      # yalnız ACK taşıyan paket ne onay bekler ne yinelenir
                space.sent[number] = Sent(number, now, len(packet), eliciting, frames)
                self.cc.in_flight += len(packet)
            if eliciting:
                space.last_eliciting = now
                self._keep_alive_at = now + KEEP_ALIVE
                if not self._sent_since_receive:
                    self._sent_since_receive = True
                    self._idle_at = now + max(self.idle_timeout, 3 * self.rtt.pto(self._peer_ack_delay))
            parts += packet
            if level == HANDSHAKE and not self._sent_handshake:
                self._sent_handshake = True
                self._drop(INITIAL)            # RFC 9001 §4.9.1
            if level == ONE_RTT:
                break
        if not parts:
            return None
        return parts.ljust(size, b"\x00") if padded else parts

    def _overhead(self, space: Space) -> int:
        level = space.level
        number = self._number_length(level, self._next[self._counter(level)], space.largest_acked)
        if level == ONE_RTT:
            return 1 + len(self.dcid) + number + 16
        token = len(put_varint(len(self._token))) + len(self._token) if level == INITIAL else 0
        return 7 + len(self.dcid) + len(self.scid) + token + 2 + number + 16

    def _counter(self, level: int) -> int:
        return INITIAL if self._shared_numbers else level

    def _packet(self, space: Space, payload: bytes) -> "tuple[bytes, int]":
        keys = space.seal
        assert keys is not None
        level = space.level
        counter = self._counter(level)
        number = self._next[counter]
        self._next[counter] += 1
        space.last_number = number
        size = self._number_length(level, number, space.largest_acked)
        raw = (number & (1 << 8 * size) - 1).to_bytes(size, "big")
        if len(payload) + size < 4:
            payload = payload.ljust(4 - size, b"\x00")
        if level == ONE_RTT:
            header = bytearray((0x40 | self._phase << 2 | size - 1,)) + self.dcid + raw
            self._sealed += 1
        else:
            header = bytearray((0xC0 | level << 4 | size - 1,)) + pk.VERSION_1.to_bytes(4, "big")
            header += bytes((len(self.dcid),)) + self.dcid + bytes((len(self.scid),)) + self.scid
            if level == INITIAL:
                header += put_varint(len(self._token)) + self._token
            # Tarayıcılar uzunluğu hep 2 baytlık yazar: paket boyu doldurulmadan önce belli değildir.
            header += (len(payload) + size + 16 | 0x4000).to_bytes(2, "big") + raw
        return pk.protect(keys, header, number, size, payload), number

    def _number_length(self, level: int, number: int, acked: int) -> int:
        if acked < 0 and self._b.packet_numbers == "random":
            return 1 if number < 255 else 2
        if self._shared_numbers and level == INITIAL and number == 2 and not self._token:
            return 2
        span = 2 * (number - acked) if acked >= 0 else 2 * number
        return 1 if span < 1 << 8 else 2 if span < 1 << 16 else 3 if span < 1 << 24 else 4

    def _collect(self, space: Space, room: int, now: float) -> "tuple[bytes, list[tuple[Any, ...]], bool]":
        """Bir paketin çerçeveleri: ``(yük, kaybolursa yinelenecekler, ack-eliciting mi)``."""
        level = space.level
        probing = space.probes > 0
        allowed = probing or self.cc.room() > 0
        if level == ONE_RTT and self._sealed > KEY_LIMIT and self.confirmed and self._update_acked:
            self._rotate(now, space.largest + 1)
        out: "list[bytes]" = []
        frames: "list[tuple[Any, ...]]" = []
        eliciting = False
        has_data = allowed and (space.wants_to_send() or level == ONE_RTT and bool(self._sendable))
        if space.ack_at is not None and (has_data or now >= space.ack_at) or (
                has_data and space.unacked and level == ONE_RTT):
            ack = self._ack_frame(space, now)
            out.append(ack)
            room -= len(ack)
            space.ack_at = None
            space.unacked = 0
        if allowed:
            if level == INITIAL and space.flight:
                segments, rest = _fit(space.flight.popleft(), room - 20)
                if rest:                       # Retry belirteci yer kapladı: kalanı sonraki pakete
                    space.flight.appendleft(rest)
                body = self._flight_frames(segments, room)
                return b"".join(out) + body, [("flight", segments)], self._used_probe(space)
            while space.resend and room > 40:
                frame, size = self._encode(space, space.resend[0], room)
                if frame is None:
                    break
                out.append(frame)
                room -= len(frame)
                eliciting = True
                if size is not None:
                    frames.append(size)
            while level == ONE_RTT and self._sendable and room > 40:
                item = self._stream_frame(room)
                if item is None:
                    break
                out.append(item[0])
                frames.append(item[1])
                room -= len(item[0])
                eliciting = True
            if probing and not eliciting:
                out.append(b"\x01")
                eliciting = True
        if eliciting:
            self._used_probe(space)
        return b"".join(out), frames, eliciting

    @staticmethod
    def _used_probe(space: Space) -> bool:
        if space.probes:
            space.probes -= 1
        return True

    def _ack_frame(self, space: Space, now: float) -> bytes:
        items = space.received.items
        largest, low = items[-1][1], items[-1][0]
        delay = int(max(0.0, now - space.largest_time) * 1e6) >> 3 if space.level == ONE_RTT else 0
        out = [b"\x02", put_varint(largest), put_varint(delay), put_varint(len(items) - 1),
               put_varint(largest - low)]
        for lo, hi in reversed(items[:-1]):
            out += (put_varint(low - hi - 2), put_varint(hi - lo))
            low = lo
        return b"".join(out)

    def _encode(self, space: Space, item: "tuple[Any, ...]",
                room: int) -> "tuple[bytes | None, tuple[Any, ...] | None]":
        """Kuyruğun başındaki öğe: ``(telde, kaybolursa yinelenecek)``. Sığmazsa bölünür."""
        kind = item[0]
        queue = space.resend
        if kind in ("crypto", "stream"):
            base, data = item[-2:] if kind == "crypto" else item[2:4]
            take = min(len(data), room - 20)
            part, rest = data[:take], data[take:]
            if kind == "crypto":
                sent: "tuple[Any, ...]" = ("crypto", base, part)
                wire = b"\x06" + put_varint(base) + put_varint(len(part)) + part
                left: "tuple[Any, ...]" = ("crypto", base + take, rest)
            else:
                sid, fin = item[1], item[4] and not len(rest)
                sent = ("stream", sid, base, part, fin)
                wire = _stream_bytes(sid, base, part, fin)
                left = ("stream", sid, base + take, rest, item[4])
            queue.popleft()
            if len(rest):
                queue.appendleft(left)
            return wire, sent
        if kind == "raw":
            if len(item[1]) > room:
                return None, None
            queue.popleft()
            return item[1], item
        queue.popleft()
        if kind == "max_data":
            return b"\x10" + put_varint(self._data_limit), item
        if kind == "max_stream_data":
            s = self.streams.get(item[1])
            if s is None or s.final is not None:
                return b"", None
            return b"\x11" + put_varint(s.id) + put_varint(s.limit), item
        return b"\x01", None                                              # ping

    def _stream_frame(self, room: int) -> "tuple[bytes, tuple[Any, ...]] | None":
        """Sıradaki akıştan yeni veri; akışlar paket paket dönüşümlü gider."""
        for _ in range(len(self._sendable)):
            s = self._sendable.popleft()
            s.queued = False
            if s.send_done or s.id >> 2 >= self._stream_limit[s.id >> 1 & 1]:
                continue                                  # MAX_STREAMS gelince yeniden sıraya girer
            credit = min(s.send_limit - s.sent, self._send_limit - self._data_sent, room - 20)
            if not s.pending:
                if s.fin and not s.fin_sent:
                    s.fin_sent = True
                    frame = ("stream", s.id, s.sent, memoryview(b""), True)
                    self._forget(s)
                    return _stream_bytes(s.id, s.sent, b"", True), frame
                continue
            if credit <= 0:
                if s.send_limit > s.sent:                 # bağlantı sınırı: MAX_DATA'yı bekler
                    s.queued = True
                    self._sendable.append(s)
                continue
            head = s.pending[0]
            part = head[:credit]
            if len(part) == len(head):
                s.pending.popleft()
            else:
                s.pending[0] = head[credit:]
            base, s.sent = s.sent, s.sent + len(part)
            self._data_sent += len(part)
            fin = s.fin and not s.pending
            s.fin_sent = fin
            self._queue(s)
            if fin:
                self._forget(s)
            return _stream_bytes(s.id, base, part, fin), ("stream", s.id, base, part, fin)
        return None

    def _flight_frames(self, segments: "list[tuple[int, bytes]]", room: int) -> bytes:
        """Initial paketinin CRYPTO çerçeveleri; Chromium gibi karıştırılmış ya da sırayla."""
        pieces = [(at, data) for at, data in segments]
        spare = room - sum(len(d) + 5 for _, d in pieces)
        if self._b.split != "chaos":
            return b"".join(_crypto_bytes(at, d) for at, d in pieces)
        # quiche QuicChaosProtector: böl, PING ekle, karıştır, dolguyu aralara dağıt.
        for _ in range(_RANDOM.randint(2, 10)):
            i = _RANDOM.randrange(len(pieces))
            at, data = pieces[i]
            if spare < 5 or len(data) < 2:
                continue
            cut = _RANDOM.randrange(1, len(data))
            pieces[i:i + 1] = [(at, data[:cut]), (at + cut, data[cut:])]
            spare -= 5
        frames = [_crypto_bytes(at, d) for at, d in pieces]
        frames += [b"\x01"] * min(_RANDOM.randint(2, 10), max(0, spare))
        _RANDOM.shuffle(frames)
        padding = room - sum(map(len, frames))
        out: "list[bytes]" = []
        for frame in frames:
            amount = _RANDOM.randint(0, padding)
            padding -= amount
            out += (bytes(amount), frame)
        out.append(bytes(padding))
        return b"".join(out)


def _fit(segments: "list[tuple[int, bytes]]", room: int) -> "tuple[list[tuple[int, bytes]], list[tuple[int, bytes]]]":
    """Parçaları ``room`` bayta sığan ve kalan diye ikiye ayırır."""
    now: "list[tuple[int, bytes]]" = []
    later: "list[tuple[int, bytes]]" = []
    for at, data in segments:
        take = max(0, min(len(data), room - 5))
        if take:
            now.append((at, data[:take]))
        if take < len(data):
            later.append((at + take, data[take:]))
        room -= take + 5
    return now, later


def _crypto_bytes(at: int, data: bytes) -> bytes:
    return b"\x06" + put_varint(at) + put_varint(len(data)) + data


def _stream_bytes(sid: int, offset: int, data: "bytes | memoryview", fin: bool) -> bytes:
    return b"".join((bytes((0x0A | (4 if offset else 0) | fin,)), put_varint(sid),
                     put_varint(offset) if offset else b"", put_varint(len(data)), data))


def _sni_middle(hello: bytes) -> int:
    """SNI'daki adın ortası (neqo'nun böldüğü yer); SNI yoksa ClientHello'nun ortası."""
    at = 4 + 2 + 32
    at += 1 + hello[at]
    at += 2 + int.from_bytes(hello[at:at + 2], "big")
    at += 1 + hello[at] + 2
    while at + 4 <= len(hello):
        kind, size = int.from_bytes(hello[at:at + 2], "big"), int.from_bytes(hello[at + 2:at + 4], "big")
        if kind == 0:
            return at + 4 + 5 + (size - 5) // 2
        at += 4 + size
    return len(hello) // 2


def _alert_for(message: str) -> int:
    """TLS hatasının alert kodu: mesajlar ``ad: ...`` biçiminde başlar."""
    if "certificate verification failed" in message:
        return 42
    return _ALERT_CODES.get(message.split(":", 1)[0], 40)


_ALERT_CODES = {name: code for code, name in ALERT_NAMES.items()}
