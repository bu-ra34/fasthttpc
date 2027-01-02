"""Senkron HTTP/2 bağlantısı: birden çok iş parçacığı, TEK bağlantı, eşzamanlı stream'ler.

Ayrı bir okuyucu iş parçacığı yoktur. Yanıt bekleyenlerden biri (lider) soketi okur ve gelen
frame'leri sahiplerine dağıtır; öbürleri kendi koşullarında uyur. Lider kendi beklediğini
alınca görevi bir başkasına devreder. Tek iş parçacığı kullanımında hiç devir olmaz.

Kilitler (sırayla; tersi yönde asla alınmaz):

- ``_send_lock``: soketi yazma hakkı. HEADERS için stream numarası, HPACK kodlaması ve
  gönderim tek parçadır (numaralar telde artan sıradadır, dinamik tablo sunucuyla uyumludur).
- ``_lock``: durum (stream'ler, pencereler, hata). Tutulurken G/Ç YAPILMAZ.

Lider ne yazma hakkını ne de soketin yazmaya açılmasını BEKLER: PONG, SETTINGS ACK,
WINDOW_UPDATE gibi denetim frame'leri kuyruğa konur, yazma hakkı boşsa hemen, değilse o anki
yazan işi bitince gönderir. Beklese, sunucu bizi okumadan önce kendi verisinin okunmasını
istediğinde iki taraf da kilitlenirdi.

Akış kontrolü: bağlantı penceresi veri ALININCA, stream penceresi TÜKETİLİNCE geri verilir.
Okunmayan bir akış böylece yalnız kendi penceresini doldurur, öbür istekleri aç bırakmaz.
"""
from __future__ import annotations

import collections
import os
import struct
import threading
import time
from io import BytesIO
from typing import Any, Callable, Iterable, Optional, Union

from .._log import get_logger
from ..exceptions import ReadTimeout
from ..transport.iotimeout import IOTimeouts, bare_copy, total_timeout_error, write_timeout_error
from .http2_parser import (
    HPACK_DEFAULT_TABLE_SIZE, HPACK_MAX_HEADER_LIST_SIZE, FrameFlags, FrameType, HpackDecoder,
    HpackDecodingError, HpackEncoder, HTTP2Frame, Http2ConnectionError, Http2RefusedError,
    Http2StreamError, _frame_bytes, _strip_data_frame_padding, _strip_headers_frame_fields,
    _window_update_frame, build_client_preface, h2_for_profile, h2_headers_priority_field,
    h2_body_length, h2_length_error, h2_request_headers, h2_setting, h2_wu_thresholds,
)

__all__ = ["H2ClientStream", "Http2Connection"]

logger = get_logger("h2")

_MAX_STREAM_ID = 2 ** 31 - 1
_SAFE_METHODS = frozenset(("GET", "HEAD", "OPTIONS", "TRACE"))
_MAX_WINDOW = 2 ** 31 - 1
_MAX_FRAME = 16384              # SETTINGS_MAX_FRAME_SIZE'ı hiçbir profil büyütmez
_IN_SIZE = 65536               # çözülmüş veri tamponu; en az bir frame + bir kayıt
# Sunucu SETTINGS'i gelene kadar (ya da hiç söylemezse) varsayılan; Chromium da 100 alır.
_DEFAULT_MAX_STREAMS = 100

_ERR_NAMES = {
    0: "NO_ERROR", 1: "PROTOCOL_ERROR", 2: "INTERNAL_ERROR",
    3: "FLOW_CONTROL_ERROR", 4: "SETTINGS_TIMEOUT", 5: "STREAM_CLOSED",
    6: "FRAME_SIZE_ERROR", 7: "REFUSED_STREAM", 8: "CANCEL",
    9: "COMPRESSION_ERROR", 10: "CONNECT_ERROR", 11: "ENHANCE_YOUR_CALM",
    12: "INADEQUATE_SECURITY", 13: "HTTP_1_1_REQUIRED",
}

_Body = Union[bytes, bytearray, memoryview, Iterable[bytes]]
_NO_LIMITS = IOTimeouts(None, None)


class H2ClientStream:
    """Tek istek/yanıt. ``read_chunk()`` gövdeyi parça parça verir (``b""``: bitti).

    ``close()`` bitmemiş akışı RST_STREAM(CANCEL) ile iptal eder; bağlantı ve üzerindeki
    öbür istekler yaşamaya devam eder."""

    __slots__ = ("_conn", "stream_id", "status", "headers", "headers_done", "ended", "cancelled",
                 "error", "io", "streaming", "send_window", "cond", "progress", "sent_at",
                 "first_byte_time", "_chunks", "_body", "method", "_expect", "_got", "_unacked", "__weakref__")

    def __init__(self, conn: "Http2Connection", stream_id: int, window: int, io: IOTimeouts,
                 streaming: bool):
        self._conn = conn
        self.stream_id = stream_id
        self.status = 0
        self.headers: "list[tuple[str, str]]" = []
        self.headers_done = False
        self.ended = False                      # END_STREAM alındı
        self.cancelled = False
        self.error: "Optional[Callable[[], BaseException]]" = None
        self.io = io
        self.streaming = streaming
        self.send_window = window
        self.cond = threading.Condition(conn._lock)
        self.progress = time.perf_counter()     # bu stream için son ilerleme (read süresi buradan)
        self.sent_at = self.progress
        self.first_byte_time = 0.0
        self._chunks: "collections.deque[bytes]" = collections.deque()
        self.method = ""
        self._expect: Optional[int] = None      # content-length (h2_body_length)
        self._got = 0                           # gelen gövde baytı
        self._body = BytesIO()                  # streaming=False: getvalue() kopyasızdır
        self._unacked = 0                       # tüketilmiş, WINDOW_UPDATE ile verilmemiş bayt

    @property
    def broken(self) -> bool:
        """Stream hatayla bitti (bağlantı sağlam olabilir; bkz. ``Http2Connection.usable``)."""
        return self.error is not None

    def read_chunk(self) -> bytes:
        return self._conn._read_chunk(self)

    def close(self, nowait: bool = False) -> None:
        self._conn._cancel(self, nowait)


class Http2Connection:
    """Bir TLS bağlantısı üzerinde eşzamanlı HTTP/2 istekleri (bkz. modül açıklaması).

    ``encrypted_socket``: ``send_record(bytes)`` / ``recv_record()`` sunan TLS soketi. Birden
    çok iş parçacığı kullanacaksa altındaki ham soket ``transport.duplex.DuplexSocket``
    olmalıdır (``Session`` böyle kurar)."""

    DEFAULT_WINDOW = 65535

    def __init__(self, encrypted_socket: Any, initial_settings: "Optional[dict[int, int]]" = None,
                 debug: bool = False, profile: Any = None):
        """``profile``: profil adı ya da sözlüğü (SETTINGS, WINDOW_UPDATE, öncelik, başlık sırası
        ve HPACK davranışı ondan gelir); ``None``: ``default`` profili."""
        self.sock = encrypted_socket
        raw = getattr(encrypted_socket, "raw_socket", None)
        self._record_ready = getattr(encrypted_socket, "record_ready", None)
        self._open_ready = getattr(encrypted_socket, "open_ready", None)
        self._duplex: Any = raw if hasattr(raw, "drain") else None
        self._h2 = h2_for_profile(profile)
        self._decoder = HpackDecoder(max_table_size=h2_setting(self._h2, 0x1, HPACK_DEFAULT_TABLE_SIZE),
                                     max_header_list_size=HPACK_MAX_HEADER_LIST_SIZE)
        self._encoder = HpackEncoder(self._h2.get("hpack"))
        self._wu_conn_threshold, self._wu_stream_threshold = h2_wu_thresholds(self._h2)
        self.debug = debug or os.environ.get("FASTHTTPC_H2_DEBUG") == "1"

        self._send_lock = threading.Lock()
        self._lock = threading.Lock()           # RLock DEĞİL: __del__ aynı iş parçacığından giremesin
        self._control: "collections.deque[Union[bytes, Callable[[], None]]]" = collections.deque()

        self._streams: "dict[int, H2ClientStream]" = {}
        self._waiting: "dict[int, H2ClientStream]" = {}     # uyuyanlar (sıra: bekleme sırası)
        self._reading = False                   # bir lider soketi okuyor
        self._next_stream_id = 1
        self._conn_window_send = self.DEFAULT_WINDOW
        self._conn_unacked = 0
        self._peer_initial_window = self.DEFAULT_WINDOW
        self._peer_max_frame = 16384
        self.max_streams = _DEFAULT_MAX_STREAMS
        self.settings_received = False
        # Yalnız liderin dokunduğu çözümleme durumu.
        # Çözülmüş, henüz dağıtılmamış baytlar [0, _in_end): en çok yarım bir frame + yeni kayıtlar.
        self._in = memoryview(bytearray(_IN_SIZE))
        self._in_end = 0
        self._hblock = bytearray()
        self._hblock_sid = 0
        self._hblock_end = False

        self.goaway: "Optional[tuple[int, int]]" = None
        self._suspect_at: "Optional[float]" = None      # bkz. suspect
        self._error: "Optional[BaseException]" = None
        self.last_recv = 0.0
        self._woke: "Optional[float]" = None    # boşta bekleyen bağlantıda ilk yeni stream'in anı
        # KeyUpdate yanıtı gibi, okurken doğan TLS gönderimleri de yazma sırasına girer.
        if hasattr(encrypted_socket, "defer"):
            encrypted_socket.defer = self._defer

    # ------------------------------------------------------------- durum
    @property
    def usable(self) -> bool:
        """Yeni stream açılabilir mi (eşzamanlılık sınırı hariç)?"""
        return (self._error is None and self.goaway is None
                and self._next_stream_id <= _MAX_STREAM_ID)

    @property
    def suspect(self) -> bool:
        """Bir istek, bağlantıdan HİÇ bayt gelmeden zaman aşımına uğradı: bağlantı sessizce
        ölmüş olabilir. O anda PING gönderilir; herhangi bir bayt gelince şüphe kalkar."""
        return self._suspect_at is not None and self.last_recv <= self._suspect_at

    def probe(self) -> None:
        """Gelmiş veriyi beklemeden okur (PING yanıtı okuyan yokken çekirdekte durur)."""
        with self._lock:
            if self._reading:
                return
            self._reading = True
        try:
            seen = -1.0
            while seen != self.last_recv and self._error is None:
                seen = self.last_recv
                self._read_some(0.0)
        finally:
            with self._lock:
                self._reading = False
                self._hand_over()

    @property
    def active_streams(self) -> int:
        return len(self._streams)

    def send_preface_and_settings(self, io: "Optional[IOTimeouts]" = None) -> None:
        """Ön ek + SETTINGS + (profildeyse) WINDOW_UPDATE / PRIORITY: HTTP/2 parmak izinin ilk
        baytları, profilden ve tek yazımda."""
        with self._send_lock:
            self._set_io(io or _NO_LIMITS)
            self.sock.send_record(build_client_preface(self._h2), content_type=0x17)
            self._drain(io or _NO_LIMITS)

    # ------------------------------------------------------------- gönderim
    def _set_io(self, io: IOTimeouts) -> None:
        if self._duplex is not None:            # süre _drain'de
            return
        try:
            self.sock.io = io
        except AttributeError:                  # sahte soketler
            pass

    def _defer(self, send: "Callable[[], None]") -> None:
        self._control.append(send)

    def _acquire_send(self, io: IOTimeouts) -> None:
        if self._send_lock.acquire(False):
            return
        t, by_total = io.limit(io.write)
        if not self._send_lock.acquire(timeout=-1 if t is None else t):
            raise io.timeout_error(by_total)

    def _release_send(self, io: IOTimeouts) -> None:
        """Yazma hakkını bırakır; bu arada biriken denetim frame'lerini de gönderir."""
        self._send_lock.release()
        self._flush(io)

    def _flush(self, io: IOTimeouts) -> None:
        """Kuyruktaki denetim frame'leri; yazan biri varsa o gönderir (beklenmez). Soketin
        almadığını, okuyan (:meth:`DuplexSocket.recv`) ya da sonraki yazan gönderir."""
        while self._control and self._send_lock.acquire(False):
            try:
                self._send_control(io)
            finally:
                self._send_lock.release()

    def _send_control(self, io: IOTimeouts) -> None:
        """Kuyruğu boşaltır. Çağıran yazma hakkını tutar."""
        self._set_io(io)
        out = bytearray()
        try:
            if len(self._control) == 1 and isinstance(self._control[0], bytes) and self._error is None:
                self.sock.send_record(self._control.popleft())      # olağan durum
                return
            while self._control:
                item = self._control.popleft()
                if callable(item):
                    if out and self._error is None:
                        self.sock.send_record(bytes(out))
                    out.clear()
                    item()
                else:
                    out += item
            if out and self._error is None:
                self.sock.send_record(bytes(out))
        except BaseException as e:
            self._fail(e)                       # yarım kalmış kayıt: bağlantı kullanılamaz
            raise

    def _transmit(self, data: bytes, io: IOTimeouts) -> None:
        """``data``'yı gönderir. Çağıran yazma hakkını tutar."""
        self._set_io(io)
        try:
            self.sock.send_record(data)
            self._drain(io)
        except BaseException as e:
            if self._duplex is None or not isinstance(e, TimeoutError):
                self._fail(e)
            raise

    def _drain(self, io: IOTimeouts) -> None:
        """Soketin almadığını bekler. Süresi dolarsa yalnız bu istek biter: kalan baytlar
        sokette kuyruktadır, bağlantı ve öbür istekler sağlamdır."""
        if self._duplex is not None:
            self._duplex.drain(io)

    # ------------------------------------------------------------- hata
    def _fail(self, e: BaseException) -> None:
        """Bağlantı düzeyi hata: açık bütün stream'ler hata alır, soket uyandırılır."""
        with self._lock:
            self._fail_locked(e)

    def _fail_locked(self, e: BaseException) -> None:
        if self._error is not None:
            return
        self._error = e = bare_copy(e)
        for st in list(self._streams.values()):
            self._end(st, lambda e=e: self._conn_exception(e))      # type: ignore[misc]
        shutdown = getattr(getattr(self.sock, "raw_socket", None), "wake", None)
        if shutdown is not None:
            shutdown()                          # okuyan/yazan iş parçacığı beklemesin

    def _conn_exception(self, e: BaseException) -> BaseException:
        """Her stream kendi istisna nesnesini alır (iz kayıtları karışmasın)."""
        new: BaseException
        if isinstance(e, TimeoutError) or not isinstance(e, Exception):
            # Zaman aşımı/kesinti başka bir isteğe aitti; bu stream için bağlantı koptu.
            new = Http2ConnectionError("Connection closed: another request on it was interrupted while sending.")
        else:
            new = bare_copy(e)
        new.__cause__ = e
        return new

    def _protocol_error(self, code: int, msg: str) -> Http2ConnectionError:
        """Sunucu protokolü çiğnedi: en iyi çabayla GOAWAY, sonra bağlantı hatası."""
        self._control.append(_frame_bytes(FrameType.GOAWAY, 0, 0, struct.pack("!II", 0, code)))
        try:
            self._flush(IOTimeouts(1.0, 1.0))
        except Exception as e:  # noqa: BLE001 - zaten hata yolundayız
            logger.debug("could not send GOAWAY: %s", e)
        return Http2ConnectionError(f"{_ERR_NAMES.get(code, code)}: {msg}")

    def close(self, e: "Optional[BaseException]" = None) -> None:
        self._fail(e or Http2ConnectionError("HTTP/2 connection was closed."))

    # ------------------------------------------------------------- bekleme ve okuma
    def _wait(self, st: H2ClientStream, ready: "Callable[[], bool]", sending: bool = False) -> None:
        """``ready()`` (``_lock`` altında çağrılır) doğru olana ya da stream hata alana kadar
        bekler; soketi okuyan yoksa kendisi okur. ``sending``: gövde gönderilirken akış
        kontrolü bekleniyor (süre ``write``'tır)."""
        io = st.io
        base = io.write if sending else io.read
        sid = st.stream_id
        with self._lock:
            st.progress = time.perf_counter()
            try:
                while True:
                    if ready():                 # önce: hatadan önce gelen başlık/gövde verilir
                        return
                    if st.error is not None:
                        raise st.error()
                    if not self._reading:
                        self._reading = True
                        self._lock.release()
                        interrupted: "Optional[BaseException]" = None
                        try:
                            self._read_some(self._limit(st, base, sending))
                        except BaseException as e:
                            if not isinstance(e, Exception):    # Ctrl+C: kayıt yarım kalmış olabilir
                                interrupted = e
                            raise
                        finally:
                            self._lock.acquire()
                            self._reading = False
                            if interrupted is not None:
                                self._fail_locked(interrupted)
                    else:
                        left = self._limit(st, base, sending)
                        self._waiting[sid] = st
                        try:
                            st.cond.wait(left)
                        finally:
                            self._waiting.pop(sid, None)
            finally:
                self._hand_over()

    def _hand_over(self) -> None:
        """Ayrılan herkes, okuyan yoksa bekleyenlerden birini uyandırır: liderlik hiçbir zaman
        sahipsiz kalmaz (``_lock`` altında)."""
        if not self._reading and self._waiting:
            next(iter(self._waiting.values())).cond.notify()

    def _limit(self, st: H2ClientStream, base: "Optional[float]", sending: bool) -> "Optional[float]":
        """Bu bekleme için kalan süre; dolduysa nedenine göre hata."""
        io, now = st.io, time.perf_counter()
        left = None if base is None else st.progress + base - now
        if io.deadline is not None:
            total = io.deadline - now
            if total <= 0:
                raise total_timeout_error()
            if left is None or total < left:
                return total
        if left is not None and left <= 0:
            if sending:
                raise write_timeout_error(
                    io.write, "the body, because the HTTP/2 flow control window (WINDOW_UPDATE) never opened")
            if self.last_recv <= st.sent_at and not self.suspect:
                self._suspect_at = now
                self._control.append(_frame_bytes(FrameType.PING, 0, 0, b"fasthttp"))
            raise ReadTimeout("No data received from the server within the read timeout.")
        return left

    def _read_some(self, timeout: "Optional[float]") -> None:
        """Lider: bir TLS kaydı (ve onunla birlikte gelmiş öbürlerini) okur, tamamlanan bütün
        frame'leri dağıtır. Süre dolduysa sessizce
        döner (kararı :meth:`_limit` verir)."""
        raw = getattr(self.sock, "raw_socket", None)
        if raw is not None:
            raw.settimeout(timeout)
        try:
            while True:
                start, end = self._in_end, self._in_end
                if self._open_ready is not None:
                    self.sock.wait_record()
                    end = self._open_ready(self._in, start, len(self._in) - 1)   # hazır kayıtlar doğrudan yerine
                if end == start:
                    data, kind = self.sock.recv_record(skip_post_handshake=True)
                    if kind == 21:
                        data = b""              # close_notify / alert: bağlantı bitti
                    elif kind != 23:
                        break
                    if not data:
                        raise Http2ConnectionError("Connection closed unexpectedly.")
                    end += len(data)
                    if end > len(self._in):     # OpenSSL yolu: tek okumada büyük parça
                        grown = memoryview(bytearray(end))
                        grown[:start] = self._in[:start]
                        self._in = grown
                    self._in[start:end] = data
                self.last_recv = time.perf_counter()
                self._in_end = end
                self._dispatch_buffer()
                if self._record_ready is None or not self._record_ready():
                    break
        except TimeoutError:
            return
        except Exception as e:  # noqa: BLE001 - bütün stream'lere iletilir
            try:
                self._flush(_CONTROL_IO)        # TLS çekirdeğinin kuyruğa aldığı alert
            except Exception as e2:  # noqa: BLE001
                logger.debug("could not send the alert: %s", e2)
            self._fail(e)
            return
        if self._control:
            try:
                self._flush(_CONTROL_IO)
            except Exception as e:  # noqa: BLE001
                self._fail(e)

    def _dispatch_buffer(self) -> None:
        buf, n = self._in, self._in_end
        off = 0
        try:
            while n - off >= 9:
                length = (buf[off] << 16) | (buf[off + 1] << 8) | buf[off + 2]
                if length > _MAX_FRAME:
                    raise self._protocol_error(6, f"frame too large ({length})")
                end = off + 9 + length
                if end > n:
                    break
                sid = int.from_bytes(buf[off + 5:off + 9], "big") & 0x7FFFFFFF
                kind, flags = buf[off + 3], buf[off + 4]
                payload, off = buf[off + 9:end], end
                if kind == 0 and not flags & 0x8 and not self._hblock_sid and not self.debug:
                    # DATA, dolgusuz: gövde tampondan doğrudan yerine yazılır, araya kopya girmez.
                    self._on_data(sid, length, payload, bool(flags & 0x1))
                    continue
                frame = HTTP2Frame(length, kind, flags, sid, payload.tobytes())
                if self.debug:
                    logger.debug("h2 frame received: %r", frame)
                self._dispatch(frame)
        finally:
            if off:
                buf[:n - off] = buf[off:n]
                self._in_end = n - off

    # ------------------------------------------------------------- dağıtım (lider)
    def _dispatch(self, f: HTTP2Frame) -> None:
        t = f.type
        if self._hblock_sid and (t != FrameType.CONTINUATION or f.stream_id != self._hblock_sid):
            raise self._protocol_error(1, "CONTINUATION sequence was interrupted")
        if t == FrameType.DATA:             # pencere, padding dahil HAM uzunlukla açılır
            self._on_data(f.stream_id, len(f.payload), _strip_data_frame_padding(f), f.end_stream)
        elif t in (FrameType.HEADERS, FrameType.CONTINUATION):
            self._on_headers(f)
        elif t == FrameType.WINDOW_UPDATE:
            self._on_window_update(f)
        elif t == FrameType.SETTINGS:
            self._on_settings(f)
        elif t == FrameType.PING:
            if len(f.payload) != 8:
                raise self._protocol_error(6, "PING length")
            if not f.flags & 0x1:
                self._control.append(_frame_bytes(FrameType.PING, 0x1, 0, f.payload))
        elif t == FrameType.RST_STREAM:
            self._on_rst(f)
        elif t == FrameType.GOAWAY:
            self._on_goaway(f)
        elif t == FrameType.PUSH_PROMISE:
            # ENABLE_PUSH=0 ilan ettik (RFC 9113 §6.6, §8.4).
            raise self._protocol_error(1, "PUSH_PROMISE received with ENABLE_PUSH=0")
        # PRIORITY ve bilinmeyen türler yok sayılır (RFC 9113 §4.1)

    def _end(self, st: H2ClientStream, error: "Optional[Callable[[], BaseException]]" = None) -> None:
        """Stream bitti (``_lock`` altında)."""
        self._streams.pop(st.stream_id, None)
        if error is not None and st.error is None:
            st.error = error
        st.cond.notify_all()

    def _on_data(self, sid: int, n: int, data: "Union[bytes, memoryview]", end_stream: bool) -> None:
        """``n``: dolgu dahil ham uzunluk (akış kontrolü onunla işler); ``data``: içerik."""
        if sid == 0:
            raise self._protocol_error(1, "DATA on stream 0")
        with self._lock:
            out = b""
            self._conn_unacked += n
            if self._conn_unacked >= self._wu_conn_threshold:       # stream sonu ayrıca yollatmaz
                out = _window_update_frame(0, self._conn_unacked)
                self._conn_unacked = 0
            st = self._streams.get(sid)
            if st is not None:
                st.progress = self.last_recv
                size = len(data)
                if size:
                    st._got += size
                    if st.streaming:
                        st._chunks.append(bytes(data))
                    else:
                        st._body.write(data)
                if st._expect is not None and (st._got > st._expect or (end_stream and st._got != st._expect)):
                    self._bad_length(st, end_stream)
                elif end_stream:
                    st.ended = True
                    self._end(st)
                elif st.streaming:
                    st._unacked += n - size         # padding'i kimse tüketmez
                    st.cond.notify()
                else:
                    out += self._stream_credit(st, n)
            if out:
                self._control.append(out)

    def _bad_length(self, st: H2ClientStream, closed: bool) -> None:
        """Gövde ``content-length``'e uymuyor: eksik ya da fazla içerik sessizce verilmez."""
        err = h2_length_error(st.stream_id, st._got, st._expect or 0)
        if not closed:
            self._control.append(_frame_bytes(FrameType.RST_STREAM, 0, st.stream_id, struct.pack("!I", 1)))
        self._end(st, lambda: bare_copy(err))

    def _stream_credit(self, st: H2ClientStream, n: int) -> bytes:
        st._unacked += n
        if st._unacked < self._wu_stream_threshold or st.ended or not st._unacked:
            return b""
        n, st._unacked = st._unacked, 0
        return _window_update_frame(st.stream_id, n)

    def _on_headers(self, f: HTTP2Frame) -> None:
        if f.type == FrameType.HEADERS:
            if f.stream_id == 0:
                raise self._protocol_error(1, "HEADERS on stream 0")
            self._hblock = bytearray(_strip_headers_frame_fields(f))
            self._hblock_sid, self._hblock_end = f.stream_id, f.end_stream
        else:
            if not self._hblock_sid:
                raise self._protocol_error(1, "unexpected CONTINUATION")
            self._hblock += f.payload
        if len(self._hblock) > HPACK_MAX_HEADER_LIST_SIZE:
            raise self._protocol_error(
                11, "Compressed header block limit exceeded (HEADERS/CONTINUATION flood).")
        if not f.end_headers:
            return
        sid, block = self._hblock_sid, bytes(self._hblock)
        self._hblock_sid, self._hblock = 0, bytearray()
        try:
            # HPACK durumu bağlantı geneli: iptal edilmiş stream'in bloğu da çözülmeli.
            decoded = self._decoder.decode(block)
        except HpackDecodingError as e:
            raise self._protocol_error(HpackDecodingError.error_code, str(e)) from e
        status, headers, bad = 0, [], None
        for k, v in decoded:
            if k == ":status":
                try:
                    status = int(v)
                except ValueError:
                    bad = v
            else:
                headers.append((k, v))
        with self._lock:
            st = self._streams.get(sid)
            if st is None:
                return
            st.progress = now = time.perf_counter()
            if bad is not None or (not status and not st.headers_done):
                self._control.append(_frame_bytes(FrameType.RST_STREAM, 0, sid, struct.pack("!I", 1)))
                self._end(st, lambda: Http2StreamError(f"Stream {sid}: invalid :status {bad!r}"))
                return
            if st.headers_done:
                st.headers.extend(headers)      # trailer
            elif not 100 <= status < 200:       # 1xx ara yanıt: nihai yanıt bekleniyor
                st.headers_done, st.status, st.first_byte_time = True, status, now
                st.headers.extend(headers)
                try:
                    st._expect = h2_body_length(st.method, status, headers)
                except Http2StreamError as e:
                    err = e
                    self._control.append(_frame_bytes(FrameType.RST_STREAM, 0, sid, struct.pack("!I", 1)))
                    self._end(st, lambda: bare_copy(err))
                    return
            if self._hblock_end and st._expect is not None and st._got != st._expect:
                self._bad_length(st, True)
            elif self._hblock_end:
                st.ended = True
                self._end(st)
            else:
                st.cond.notify()

    def _on_rst(self, f: HTTP2Frame) -> None:
        if f.stream_id == 0 or len(f.payload) != 4:
            raise self._protocol_error(1 if f.stream_id == 0 else 6, "invalid RST_STREAM")
        code = struct.unpack("!I", f.payload)[0]
        msg = (f"Stream {f.stream_id} was reset (RST_STREAM), error_code={code} "
               f"[{_ERR_NAMES.get(code, f'UNKNOWN({code})')}].")
        cls: "type[Exception]" = Http2RefusedError if code == 7 else Http2StreamError
        with self._lock:
            st = self._streams.get(f.stream_id)
            if st is not None:
                self._end(st, lambda: cls(msg))

    def _on_settings(self, f: HTTP2Frame) -> None:
        if f.stream_id != 0:
            raise self._protocol_error(1, "SETTINGS must be on stream 0")
        if f.flags & 0x1:               # ACK: eş ilan ettiğimiz pencereleri biliyor
            self._wu_conn_threshold, self._wu_stream_threshold = h2_wu_thresholds(self._h2, acked=True)
            return
        p = f.payload
        if len(p) % 6:
            raise self._protocol_error(6, "SETTINGS length is not a multiple of 6")
        for i in range(0, len(p), 6):
            ident, value = struct.unpack_from("!HI", p, i)
            if ident == 0x1:
                # Kodlayıcı yazma hakkını tutanındır: sınır onun sırasında, ACK'ten önce uygulanır;
                # size update sonraki HEADERS'ın başındadır (RFC 7541 §4.2).
                self._control.append(lambda size=value: self._encoder.set_peer_table_size(size))  # type: ignore[misc]
            elif ident == 0x3:
                self.max_streams = value
            elif ident == 0x4:
                if value > _MAX_WINDOW:
                    raise self._protocol_error(3, "INITIAL_WINDOW_SIZE too large")
                with self._lock:
                    delta = value - self._peer_initial_window
                    self._peer_initial_window = value
                    for st in self._streams.values():       # RFC 9113 §6.9.2
                        st.send_window += delta
                        st.cond.notify()
            elif ident == 0x5:
                if not 16384 <= value <= 16777215:
                    raise self._protocol_error(1, "invalid MAX_FRAME_SIZE")
                self._peer_max_frame = value
        self.settings_received = True
        self._control.append(_frame_bytes(FrameType.SETTINGS, 0x1, 0, b""))

    def _on_window_update(self, f: HTTP2Frame) -> None:
        if len(f.payload) != 4:
            raise self._protocol_error(6, "WINDOW_UPDATE length")
        inc = struct.unpack("!I", f.payload)[0] & 0x7FFFFFFF
        sid = f.stream_id
        if sid == 0:
            if inc == 0 or self._conn_window_send + inc > _MAX_WINDOW:
                raise self._protocol_error(1 if inc == 0 else 3, "invalid connection WINDOW_UPDATE")
            with self._lock:
                self._conn_window_send += inc
                for st in self._waiting.values():
                    st.cond.notify()
            return
        with self._lock:
            st2 = self._streams.get(sid)
            if st2 is None:
                return
            if inc == 0 or st2.send_window + inc > _MAX_WINDOW:
                code = 1 if inc == 0 else 3
                self._control.append(_frame_bytes(FrameType.RST_STREAM, 0, sid, struct.pack("!I", code)))
                self._end(st2, lambda: Http2StreamError(f"Stream {sid}: invalid WINDOW_UPDATE"))
                return
            st2.send_window += inc
            st2.cond.notify()

    def _on_goaway(self, f: HTTP2Frame) -> None:
        """RFC 9113 §6.8: ``last_stream_id``'den büyükler İŞLENMEDİ (güvenle yeniden denenir),
        öbürlerinin yanıtı okunmaya devam edilir; bağlantıya yeni istek verilmez."""
        if len(f.payload) < 8:
            raise Http2ConnectionError(f"Malformed GOAWAY frame: {f.payload!r}")
        last, code = struct.unpack("!II", f.payload[:8])
        last &= 0x7FFFFFFF
        with self._lock:
            if self.goaway is None or last < self.goaway[0]:
                self.goaway = (last, code)
            for sid in [s for s in self._streams if s > last]:
                msg = (f"Server is closing the connection with GOAWAY (last_stream_id={last}, "
                       f"error_code={code}); stream {sid} was not processed.")
                self._end(self._streams[sid], lambda msg=msg: Http2RefusedError(msg))  # type: ignore[misc]

    # ------------------------------------------------------------- istek
    def _open(self, io: IOTimeouts, streaming: bool) -> H2ClientStream:
        """Yeni stream. Yazma hakkı altında çağrılır: numaralar telde artan sırada gider."""
        with self._lock:
            if self._error is not None:
                raise Http2RefusedError(f"Connection is already closed: {self._error}")
            if self.goaway is not None:
                raise Http2RefusedError(
                    f"Connection received GOAWAY (last_stream_id={self.goaway[0]}); no new stream can be opened.")
            sid = self._next_stream_id
            if sid > _MAX_STREAM_ID:
                raise Http2RefusedError("The connection has used all stream identifiers.")
            if not self._streams:
                self._woke = time.perf_counter() if sid > 1 else None
            self._next_stream_id += 2
            st = self._streams[sid] = H2ClientStream(self, sid, self._peer_initial_window, io, streaming)
            return st

    def _headers_bytes(self, sid: int, headers: "list[tuple[str, str]]", end_stream: bool) -> bytes:
        """HEADERS (+ CONTINUATION). Yazma hakkı altında: blok kodlandığı sırada gönderilir."""
        block = self._encoder.encode(headers)
        prio = h2_headers_priority_field(self._h2)
        out = bytearray()
        offset, first = 0, True
        while first or offset < len(block):
            chunk = block[offset:offset + self._peer_max_frame - (len(prio) if first else 0)]
            offset += len(chunk)
            last = offset >= len(block)
            flags = ((FrameFlags.END_STREAM if end_stream and first else 0)
                     | (FrameFlags.END_HEADERS if last else 0)
                     | (FrameFlags.PRIORITY if first and prio else 0))
            out += _frame_bytes(FrameType.HEADERS if first else FrameType.CONTINUATION, flags, sid,
                                (prio + chunk) if first else chunk)
            first = False
        return bytes(out)

    def _send_headers(self, stream_id: int, headers: "list[tuple[str, str]]", end_stream: bool) -> None:
        self.sock.send_record(self._headers_bytes(stream_id, headers, end_stream))

    def request_stream(self, method: str, authority: str, path: str, headers: "list[tuple[str, str]]",
                       body: _Body = b"", scheme: str = "https", io: "Optional[IOTimeouts]" = None,
                       streaming: bool = True) -> H2ClientStream:
        """İsteği gönderir, yanıt başlıkları gelince döner. Birden çok iş parçacığından aynı
        anda çağrılabilir. ``body`` bayt ya da bayt parçaları üreten iterable'dır."""
        io = io or _NO_LIMITS
        full = h2_request_headers(self._h2, method, authority, scheme, path, headers)
        in_memory = isinstance(body, (bytes, bytearray, memoryview))
        end = in_memory and not body
        self._acquire_send(io)
        try:
            if self._control:                   # önce bekleyenler (tablo sınırı, SETTINGS ACK)
                self._send_control(io)
            st = self._open(io, streaming)
            st.method = method
            self._transmit(self._headers_bytes(st.stream_id, full, end), io)
            st.sent_at = time.perf_counter()
        finally:
            self._release_send(io)
        try:
            if not end:
                self._send_data(st, body)
            if streaming:
                self._wait(st, lambda: st.headers_done or st.ended)
            else:
                self._wait(st, lambda: st.ended)
            if not st.headers_done:
                raise Http2StreamError(f"Stream {st.stream_id} ended without response headers.")
        except BaseException as e:
            self._cancel(st)
            # Yeniden deneme güvenli mi: bağlantı boşta beklerken sunucu kapatmış (uyandığından
            # beri hiç bayt gelmedi) ya da yöntem yinelenebilir ve istekten beri bayt gelmedi.
            # Yaşayan bağlantı koparsa POST işlenmiş olabilir, ikinci kez gönderilmez.
            since = st.sent_at if method in _SAFE_METHODS else self._woke
            if since is not None and self.last_recv <= since and not isinstance(e, TimeoutError):
                e.__dict__["_h2_silent"] = True
            raise
        return st

    def request(self, method: str, authority: str, path: str, headers: "list[tuple[str, str]]",
                body: _Body = b"", scheme: str = "https",
                io: "Optional[IOTimeouts]" = None) -> "tuple[int, list[tuple[str, str]], bytes]":
        """Tam yanıt: ``(durum, başlıklar, gövde)``."""
        st = self.request_stream(method, authority, path, headers, body, scheme, io, streaming=False)
        return st.status, st.headers, st._body.getvalue()

    def _send_data(self, st: H2ClientStream, body: _Body) -> None:
        """Gövde DATA frame'leriyle; END_STREAM SON frame'dedir (kaynak bitince bilindiğinden
        bir parça geride tutulur). Sunucu yanıtı gövde bitmeden tamamlarsa kalanı gönderilmez."""
        parts: "Iterable[Any]" = (body,) if isinstance(body, (bytes, bytearray, memoryview)) else body
        pending: "Optional[memoryview]" = None
        for chunk in parts:
            if not chunk:
                continue
            mv = memoryview(chunk)
            step = self._peer_max_frame
            for off in range(0, len(mv), step):
                if pending is not None and not self._send_piece(st, pending, False):
                    return self._stop_upload(st)
                pending = mv[off:off + step]
        if not self._send_piece(st, pending if pending is not None else memoryview(b""), True):
            self._stop_upload(st)

    def _stop_upload(self, st: H2ClientStream) -> None:
        """Yanıt tamam, gövdenin kalanı istenmiyor: stream sunucuda yarı açık kalmasın."""
        self._control.append(_frame_bytes(FrameType.RST_STREAM, 0, st.stream_id, struct.pack("!I", 8)))
        self._flush(st.io)

    def _send_piece(self, st: H2ClientStream, data: memoryview, end_stream: bool) -> bool:
        """En çok bir frame'lik veri; pencere yetmiyorsa sığan parçalara bölünür. Yanıt erken
        tamamlandıysa ``False``."""
        off, n, io = 0, len(data), st.io
        while True:
            take = 0
            if n:
                def reserve() -> bool:
                    nonlocal take
                    if st.ended:
                        return True
                    take = min(n - off, self._conn_window_send, st.send_window)
                    if take <= 0:
                        take = 0
                        return False
                    self._conn_window_send -= take
                    st.send_window -= take
                    return True
                self._wait(st, reserve, sending=True)
            if st.error is not None:
                raise st.error()
            if st.ended:
                return False
            last = off + take >= n
            frame = _frame_bytes(FrameType.DATA, FrameFlags.END_STREAM if (end_stream and last) else 0,
                                 st.stream_id, data[off:off + take].tobytes())
            self._acquire_send(io)
            try:
                self._transmit(frame, io)
                st.sent_at = time.perf_counter()
            finally:
                self._release_send(io)
            off += take
            if last:
                return True

    # ------------------------------------------------------------- akış gövdesi
    def _read_chunk(self, st: H2ClientStream) -> bytes:
        if not st._chunks and not st.ended and not st.cancelled:
            self._wait(st, lambda: bool(st._chunks) or st.ended)
        if not st._chunks:
            return b""
        data = st._chunks.popleft()
        if not st.ended:
            with self._lock:
                out = self._stream_credit(st, len(data))
            if out:
                self._control.append(out)
                self._flush(st.io)
        return data

    def _cancel(self, st: H2ClientStream, nowait: bool = False) -> None:
        """Bitmemiş stream'i iptal eder. ``nowait`` (``__del__``): kilit boş değilse yalnız
        kuyruğa yazar; çöp toplayıcı, kilidi tutan iş parçacığının içinde çalışıyor olabilir."""
        if st.ended or st.cancelled or st.stream_id not in self._streams:
            return
        if not self._lock.acquire(not nowait):
            # Açık kalan kayıt sonraki frame'inde bilinmeyen sayılmaz ama veri tutmaz.
            st.streaming = False
            self._control.append(lambda: self._cancel(st))
            return
        try:
            if self._streams.pop(st.stream_id, None) is None:
                return
            st.cancelled = True
            self._control.append(_frame_bytes(FrameType.RST_STREAM, 0, st.stream_id, struct.pack("!I", 8)))
        finally:
            self._lock.release()
        try:
            self._flush(_CONTROL_IO)
        except Exception as e:  # noqa: BLE001 - iptal en iyi çabadır, hata bağlantıya yazıldı
            logger.debug("could not send RST_STREAM: %s", e)


# Denetim frame'leri bir isteğe ait değildir; sunucu okumuyorsa sonsuza dek beklenmez.
_CONTROL_IO = IOTimeouts(10.0, 10.0)
