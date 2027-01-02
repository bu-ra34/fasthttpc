"""Programlanabilir yerel sunucu: aynı işleyici düz HTTP/1.1, TLS HTTP/1.1 ve HTTP/2'de.

``handler(req) -> (durum, [(ad, değer)], gövde)``; ``req`` bir :class:`Seen`'dir ve
``server.requests`` listesine de eklenir. Gövde ``list`` ise parçalar arasında kısa
bekleme ile gönderilir (SSE testleri).
"""
from __future__ import annotations

import socket
import time
from dataclasses import dataclass, field
from typing import Callable, Optional, Union

from thread_servers import _Base

KINDS = ("plain", "h1", "h2")


@dataclass
class Seen:
    method: str
    path: str
    headers: "dict[str, str]"
    body: bytes = b""
    conn: int = 0
    pairs: "list[tuple[str, str]]" = field(default_factory=list)


Handler = Callable[[Seen], "tuple[int, list[tuple[str, str]], Union[bytes, list[bytes]]]"]


class AppServer(_Base):
    def __init__(self, handler: Handler, kind: str = "h1", piece_delay: float = 0.0):
        self.handler, self.kind, self.piece_delay = handler, kind, piece_delay
        self.requests: "list[Seen]" = []
        self._n = 0
        super().__init__({"h1": ["http/1.1"], "h2": ["h2"]}.get(kind), tls=kind != "plain")

    @property
    def verify(self) -> "bool | str":
        return True if self.ctx is None else self.ca_path

    def _serve(self, s: socket.socket) -> None:
        with self.lock:
            self._n += 1
            no = self._n
        (self._h2 if self.kind == "h2" else self._h1)(s, no)

    def _run(self, req: Seen):
        with self.lock:
            self.requests.append(req)
        return self.handler(req)

    def _h1(self, s: socket.socket, no: int) -> None:
        buf = b""
        while not self._stop.is_set():
            while b"\r\n\r\n" not in buf:
                d = s.recv(65536)
                if not d:
                    return
                buf += d
            head, _, buf = buf.partition(b"\r\n\r\n")
            lines = head.decode("latin-1").split("\r\n")
            method, path, _ = lines[0].split(" ")
            pairs = [(k.strip(), v.strip()) for k, _, v in (ln.partition(":") for ln in lines[1:])]
            hd = {k.lower(): v for k, v in pairs}
            n = int(hd.get("content-length", 0))
            while len(buf) < n:
                buf += s.recv(65536)
            body, buf = buf[:n], buf[n:]
            status, hdrs, out = self._run(Seen(method, path, hd, body, no, pairs))
            pieces = out if isinstance(out, list) else None
            length = None if pieces is not None else len(out)
            if length is not None and status not in (204, 304):
                hdrs = [*hdrs, ("Content-Length", str(length))]
            elif pieces is not None:
                hdrs = [*hdrs, ("Transfer-Encoding", "chunked")]
            raw = f"HTTP/1.1 {status} X\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs) + "\r\n"
            s.sendall(raw.encode("latin-1"))
            if pieces is None:
                if method != "HEAD" and status not in (204, 304):
                    s.sendall(out)
            else:
                for p in pieces:
                    s.sendall(b"%x\r\n%s\r\n" % (len(p), p))
                    time.sleep(self.piece_delay)
                s.sendall(b"0\r\n\r\n")
            if any(k.lower() == "connection" and v.lower() == "close" for k, v in hdrs):
                return

    def _h2(self, s: socket.socket, no: int) -> None:
        import h2.config
        import h2.connection
        import h2.events
        c = h2.connection.H2Connection(
            h2.config.H2Configuration(client_side=False, validate_inbound_headers=False))
        c.initiate_connection()
        s.sendall(c.data_to_send())
        open_: "dict[int, Seen]" = {}
        while not self._stop.is_set():
            data = s.recv(65536)
            if not data:
                return
            for ev in c.receive_data(data):
                if isinstance(ev, h2.events.RequestReceived):
                    prs = [(k.decode() if isinstance(k, bytes) else k,
                            v.decode() if isinstance(v, bytes) else v) for k, v in ev.headers]
                    hd = dict(prs)
                    open_[ev.stream_id] = Seen(hd[":method"], hd[":path"], hd, b"", no, prs)
                elif isinstance(ev, h2.events.DataReceived):
                    if ev.stream_id in open_:
                        open_[ev.stream_id].body += ev.data
                    if ev.flow_controlled_length:
                        c.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                elif isinstance(ev, h2.events.StreamEnded):
                    req = open_.pop(ev.stream_id)
                    status, hdrs, out = self._run(req)
                    pieces = out if isinstance(out, list) else [out] if out else []
                    if req.method == "HEAD" or status in (204, 304):
                        pieces = []
                    c.send_headers(ev.stream_id, [(":status", str(status))] + [
                        (k.lower(), v) for k, v in hdrs if k.lower() != "connection"],
                        end_stream=not pieces)
                    for i, p in enumerate(pieces):
                        c.send_data(ev.stream_id, p, end_stream=i == len(pieces) - 1)
                        s.sendall(c.data_to_send())
                        time.sleep(self.piece_delay)
                elif isinstance(ev, h2.events.StreamReset):
                    open_.pop(ev.stream_id, None)
                elif isinstance(ev, h2.events.ConnectionTerminated):
                    return
            out = c.data_to_send()
            if out:
                s.sendall(out)


class Client:
    """Aynı testin senkron ve async oturumla koşması için ince sarmalayıcı:
    ``async with Client("sync"|"async", srv, **kw) as c: r = await c("GET", "/yol")``."""

    def __init__(self, mode: str, srv: Optional[AppServer] = None, **kw):
        from fasthttpc import AsyncSession, Session
        self.mode, self.srv = mode, srv
        if srv is not None:
            kw.setdefault("verify", srv.verify)
        self.s = (Session if mode == "sync" else AsyncSession)(**kw)

    async def __call__(self, method: str, path: str, **kw):
        url = path if self.srv is None or "://" in path else self.srv.base + path
        r = self.s.request(method, url, **kw)
        return r if self.mode == "sync" else await r

    async def __aenter__(self) -> "Client":
        return self

    async def __aexit__(self, *a: object) -> None:
        r = self.s.close()
        if r is not None:
            await r
