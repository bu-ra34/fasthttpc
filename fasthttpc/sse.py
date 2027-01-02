"""
fasthttpc — Server-Sent Events okuyucusu (WHATWG HTML, "event stream interpretation").

``Response.iter_sse()`` ve ``Response.aiter_sse()`` bu ayrıştırıcıyı akış gövdesi üzerinde
sürer; olaylar, gövdenin kalanı beklenmeden geldikleri anda verilir.
"""
from __future__ import annotations

import json as _json
import re
from dataclasses import dataclass
from typing import Any

from .exceptions import DecodeError

#: Tek bir olayın (boş satırla bitmeden biriken verinin) üst sınırı.
MAX_EVENT_BYTES = 16 * 1024 * 1024

_EOL = re.compile(rb"\r\n|\n|\r")


@dataclass(frozen=True)
class ServerSentEvent:
    """Akıştan gelen tek olay. ``id``, akışta o ana dek görülen son kimliktir (yeniden
    bağlanırken ``Last-Event-ID`` başlığında gönderilir); ``retry`` milisaniyedir."""
    event: str = "message"
    data: str = ""
    id: str = ""
    retry: "int | None" = None

    def json(self) -> Any:
        """``data``'yı JSON olarak çözer."""
        return _json.loads(self.data)


class EventStreamParser:
    """Artımlı ayrıştırıcı: :meth:`feed` her parça için tamamlanan olayları döner."""

    def __init__(self, max_event_bytes: int = MAX_EVENT_BYTES) -> None:
        self._max = max_event_bytes
        self._buf = bytearray()
        self._scan = 0                     # bu konuma dek satır sonu olmadığı biliniyor
        self._start = True                 # BOM yalnızca akışın başında atılır
        self._skip_lf = False              # önceki satır '\r' ile bitti; hemen gelen '\n' ona aittir
        self._data: "list[str]" = []
        self._size = 0
        self._event = ""
        self._id = ""
        self._retry: "int | None" = None

    def feed(self, chunk: bytes) -> "list[ServerSentEvent]":
        out: "list[ServerSentEvent]" = []
        buf = self._buf
        buf += chunk
        if self._start:
            if len(buf) < 3 and b"\xef\xbb\xbf".startswith(bytes(buf)):
                return out                 # BOM olabilir; devamı beklenir
            if buf.startswith(b"\xef\xbb\xbf"):
                del buf[:3]
            self._start = False
        if self._skip_lf and buf:
            if buf[0] == 0x0A:
                del buf[:1]
            self._skip_lf = False
        pos = 0
        while True:
            m = _EOL.search(buf, max(pos, self._scan))
            if m is None:
                break
            self._check(m.start() - pos)
            line = bytes(buf[pos:m.start()])
            pos = m.end()
            if m.group() == b"\r" and pos == len(buf):
                self._skip_lf = True       # satır burada biter; olay '\n' beklenmeden verilir
            ev = self._line(line)
            if ev is not None:
                out.append(ev)
        del buf[:pos]
        self._scan = len(buf)
        self._check(len(buf))
        return out

    def _check(self, pending: int) -> None:
        if self._size + pending > self._max:
            raise DecodeError(f"Server-sent event exceeds the limit of {self._max} bytes.")

    def _line(self, line: bytes) -> "ServerSentEvent | None":
        if not line:
            return self._dispatch()
        if line[:1] == b":":               # yorum (canlı tutma)
            return None
        text = line.decode("utf-8", errors="replace")
        name, _, value = text.partition(":")
        if value[:1] == " ":
            value = value[1:]
        if name == "data":
            self._data.append(value)
            self._size += len(line)
            self._check(0)
        elif name == "event":
            self._event = value
        elif name == "id":
            if "\0" not in value:
                self._id = value
        elif name == "retry" and value.isascii() and value.isdigit():
            self._retry = int(value[:18])
        return None

    def _dispatch(self) -> "ServerSentEvent | None":
        event, data, retry = self._event, self._data, self._retry
        self._event, self._data, self._size, self._retry = "", [], 0, None
        if not data:                       # veri satırı olmayan blok olay sayılmaz
            return None
        return ServerSentEvent(event or "message", "\n".join(data), self._id, retry)


def check_content_type(value: "str | None") -> None:
    """Hata sayfası gibi olay akışı olmayan bir gövde sessizce "olay yok" sayılmasın."""
    kind = (value or "").partition(";")[0].strip().lower()
    if kind != "text/event-stream":
        raise DecodeError(f"Expected a 'text/event-stream' response, got {value or 'no Content-Type'!r}.")
