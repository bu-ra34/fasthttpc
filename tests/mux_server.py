"""HTTP/2 sunucusu (``h2`` kütüphanesi): her stream kendi iş parçacığında yanıtlanır, akış
kontrolüne uyulur. Senkron çoklama testleri için; hata davranışları ``fault`` ile seçilir.

Yollar: ``/id?i=X`` (X döner), ``/bytes?n=N``, ``/sleep?d=S&i=X``, ``POST /hash`` (gövdenin uzunluğu
ve sha256'sı), ``/trickle?n=N`` (N kez 1 bayt, arada 20 ms).
"""
from __future__ import annotations

import hashlib
import select
import socket
import threading
import time
from typing import Callable, Optional
from urllib.parse import parse_qs, urlsplit

from thread_servers import _Base


def pattern(n: int, seed: int = 0) -> bytes:
    return (hashlib.sha256(str(seed).encode()).digest() * (n // 32 + 1))[:n]


class Conn:
    def __init__(self, srv: "MuxServer", sock: socket.socket, no: int):
        import h2.config
        import h2.connection
        import h2.settings
        self.srv, self.sock, self.no = srv, sock, no
        self.c = h2.connection.H2Connection(
            h2.config.H2Configuration(client_side=False, validate_inbound_headers=False))
        self.cv = threading.Condition()
        self.open: "dict[int, dict]" = {}
        self.reset: "dict[int, int]" = {}
        self.peak = 0
        self.seen: "list[int]" = []
        if srv.max_streams is not None:
            self.c.local_settings = h2.settings.Settings(client=False, initial_values={
                h2.settings.SettingCodes.MAX_CONCURRENT_STREAMS: srv.max_streams,
                h2.settings.SettingCodes.ENABLE_CONNECT_PROTOCOL: 0})
        if srv.window is not None:
            self.c.local_settings = h2.settings.Settings(client=False, initial_values={
                h2.settings.SettingCodes.INITIAL_WINDOW_SIZE: srv.window})
        self.c.initiate_connection()
        if srv.window is not None:
            self.c.increment_flow_control_window(srv.window)
        self.flush()

    def flush(self) -> None:
        out = self.c.data_to_send()
        if out:
            self.sock.sendall(out)

    def run(self) -> None:
        import h2.events as E
        import h2.exceptions
        while not self.srv._stop.is_set():
            # OpenSSL nesnesi iki iş parçacığında aynı anda kullanılamaz: okuma da cv altında.
            if not self.sock.pending():
                select.select([self.sock], [], [])
            with self.cv:
                data = self.sock.recv(65536)
            if self.srv.frozen.is_set() and self.no == 0:
                self.srv._stop.wait(60)      # bağlantı açık ama sunucu artık hiçbir şeye yanıt vermiyor
                return
            with self.cv:
                if not data:
                    self.cv.notify_all()
                    return
                for ev in self.c.receive_data(data):
                    if isinstance(ev, E.RequestReceived):
                        h = {(k.decode() if isinstance(k, bytes) else k):
                             (v.decode() if isinstance(v, bytes) else v) for k, v in ev.headers}
                        self.open[ev.stream_id] = {"h": h, "body": bytearray()}
                        self.seen.append(ev.stream_id)
                        self.peak = max(self.peak, len(self.open))
                    elif isinstance(ev, E.DataReceived):
                        if ev.stream_id in self.open:
                            self.open[ev.stream_id]["body"] += ev.data
                        try:
                            self.c.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                        except h2.exceptions.ProtocolError:
                            pass
                    elif isinstance(ev, E.StreamEnded):
                        threading.Thread(target=self.answer, args=(ev.stream_id,), daemon=True).start()
                    elif isinstance(ev, E.StreamReset):
                        self.reset[ev.stream_id] = ev.error_code
                        self.open.pop(ev.stream_id, None)
                self.flush()
                self.cv.notify_all()

    def answer(self, sid: int) -> None:
        try:
            with self.cv:
                req = self.open.get(sid)
            if req is None:
                return
            with self.srv.lock:
                self.srv.requests += 1
                n = self.srv.requests
            fault = self.srv.fault
            if fault is not None and fault(self, sid, n, req):
                return
            u = urlsplit(req["h"][":path"])
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            i = q.get("i", "")
            if u.path == "/hash":
                body = f"{len(req['body'])}:{hashlib.sha256(req['body']).hexdigest()}".encode()
            elif u.path == "/bytes":
                body = pattern(int(q["n"]), int(q.get("s", "0")))
            elif u.path == "/sleep":
                time.sleep(float(q["d"]))
                body = i.encode()
            elif u.path == "/trickle":
                self.respond(sid, None, [b"x"] * int(q["n"]))
                return
            else:
                body = i.encode()
            self.respond(sid, len(body), [body])
        except Exception:  # noqa: BLE001 - istemci iptal etmiş ya da bağlantı kapanmış
            pass

    def respond(self, sid: int, length: Optional[int], parts: "list[bytes]") -> None:
        head = [(":status", "200")] + ([] if length is None else [("content-length", str(length))])
        with self.cv:
            if sid not in self.open:
                return
            self.c.send_headers(sid, head)
            self.flush()
        for k, part in enumerate(parts):
            if k:
                time.sleep(0.02)
            self.send(sid, part)
        with self.cv:
            if sid in self.open:
                self.c.end_stream(sid)
                self.open.pop(sid)
                self.flush()

    def send(self, sid: int, data: bytes) -> None:
        off = 0
        with self.cv:
            while off < len(data):
                if sid not in self.open:
                    raise ConnectionError("stream closed")
                room = min(self.c.local_flow_control_window(sid), self.c.max_outbound_frame_size)
                if room <= 0:
                    if not self.cv.wait(20):
                        raise ConnectionError("window never opened")
                    continue
                self.c.send_data(sid, data[off:off + room])
                off += room
                self.flush()


class MuxServer(_Base):
    def __init__(self, max_streams: Optional[int] = None,
                 fault: "Optional[Callable[[Conn, int, int, dict], bool]]" = None,
                 window: Optional[int] = None):
        self.max_streams, self.fault, self.window = max_streams, fault, window
        self.requests = 0
        self.errors: "list[str]" = []
        self.frozen = threading.Event()
        self.conns: "list[Conn]" = []
        super().__init__(["h2"])

    def _serve(self, s: socket.socket) -> None:
        with self.lock:
            c = Conn(self, s, len(self.conns))
            self.conns.append(c)
        try:
            c.run()
        except OSError:
            pass
        except Exception as e:  # noqa: BLE001 - istemci protokolü çiğnedi: test görsün
            self.errors.append(repr(e))
