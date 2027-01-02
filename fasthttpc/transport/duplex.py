"""Bir iş parçacığı okurken ötekinin yazabildiği soket (senkron HTTP/2 çoklaması için).

``socket.settimeout`` sokete aittir: okuyan ve yazan iş parçacıkları farklı süreler isterse
birbirlerinin süresini ezer. Burada soket engellemesizdir, her taraf kendi süresiyle ``poll``
eder. ``ssl.SSLSocket`` ayrıca aynı anda iki çağrıyı kaldırmaz (OpenSSL'de tek bir ``SSL``
nesnesi vardır): engellemesiz çağrılar kısa bir kilit altında yapılır, bekleme kilitsizdir.
"""
from __future__ import annotations

import select
import socket
import ssl
import threading
import time
from typing import Any, Callable, Optional, Union

from .iotimeout import SEND_CHUNK, IOTimeouts, bare_copy

__all__ = ["DuplexSocket"]


_POLL = hasattr(select, "poll")                 # select()'in 1024 dosya sınırı yok (Windows'ta poll yok)
_IN, _OUT = (select.POLLIN, select.POLLOUT) if _POLL else (1, 4)
_BULK = 32768                                   # bu kadar geldiyse çekirdekte büyük olasılıkla daha var
_SLICE = 0.1                                    # Windows: wake() denetimi için bekleme dilimi (sn)


def _wait(sock: socket.socket, mask: int, timeout: Optional[float]) -> int:
    """``mask`` (``_IN``/``_OUT``) hazır olana kadar bekler; hazır olanlar, süre dolarsa 0.
    Kapanmış ya da hatalı soket hazır sayılır (sonraki çağrı hatayı verir)."""
    try:
        if _POLL:
            p = select.poll()
            p.register(sock, mask)
            got = p.poll(None if timeout is None else max(0.0, timeout) * 1000)
            return got[0][1] if got else 0
        r, w, x = select.select([sock] if mask & _IN else [], [sock] if mask & _OUT else [], [sock],
                                None if timeout is None else max(0.0, timeout))
        return (_IN if r or x else 0) | (_OUT if w or x else 0)
    except ValueError:                          # dosya numarası -1: kapatılmış
        return _IN | _OUT


class DuplexSocket:
    """Aynı anda bir okuyan ve yazanlar. Sokete sahip olur, engellemesiz kipe alır.

    Gönderim iki adımdır: :meth:`send_io` çekirdeğin aldığını gönderir, kalanını kuyruğa koyar
    ve HİÇ beklemez; :meth:`drain` kuyruk boşalana kadar bekler. Süresi dolan istek böylece
    yarım TLS kaydı bırakmaz (kalan, sonraki gönderimle gider) ve okuyan iş parçacığı denetim
    frame'i göndereceğim diye okumayı bırakmaz: kuyruk doluyken :meth:`recv` ikisini de izler."""

    def __init__(self, sock: socket.socket):
        self._sock = sock
        sock.setblocking(False)
        self._is_ssl = hasattr(sock, "pending")     # SSLSocket ya da NestedTLSSocket
        self._io_lock = threading.Lock()        # kuyruk ve (TLS ise) SSL nesnesi
        self._out = bytearray()                 # çekirdeğin henüz almadığı baytlar
        self._again = 0                         # OpenSSL: yinelenen SSL_write aynı uzunlukta olmalı
        self._send_wants_read = False
        self._broken: Optional[BaseException] = None        # gönderimi bozan İLK hata
        self._read_timeout: Optional[float] = None
        self._woken = False
        self._more = False                      # son okuma büyüktü: çekirdekte büyük olasılıkla veri var

    # Yalnızca OKUMA süresi; yazma süresi drain(io) ile gelir.
    def settimeout(self, t: Optional[float]) -> None:
        self._read_timeout = t

    def gettimeout(self) -> Optional[float]:
        return self._read_timeout

    def recv(self, n: int) -> bytes:
        data: bytes = self._receive(self._sock.recv, n)
        return data

    def recv_into(self, view: memoryview) -> int:
        n: int = self._receive(self._sock.recv_into, view)
        return n

    def _receive(self, op: "Callable[[Any], Any]", arg: Any) -> Any:
        """``recv(n)`` ya da ``recv_into(view)``."""
        t = self._read_timeout
        if self._more and not self._is_ssl:     # büyük gövde: veri hazır, süre hesabı gereksiz
            self._more = False
            try:
                data = op(arg)
                self._more = (data if type(data) is int else len(data)) >= _BULK
                return data
            except (BlockingIOError, InterruptedError):
                pass
        end = None if t is None else time.perf_counter() + t
        write, ready = False, self._is_ssl      # OpenSSL'in kendi tamponunda veri olabilir
        while True:
            if not ready:
                mask = _OUT if write else _IN
                if self._out:
                    mask |= _IN if self._send_wants_read else _OUT
                got = self._wait_readable(mask, end)
                if not got:
                    raise TimeoutError("timed out")
                if self._out:
                    self._pump()
                    if not got & ~_OUT and not write:
                        continue                # yalnız yazmaya yer açıldı
            ready = write = False
            try:
                if self._is_ssl:
                    with self._io_lock:
                        data = op(arg)
                else:
                    data = op(arg)
                    self._more = (data if type(data) is int else len(data)) >= _BULK
                return data
            except ssl.SSLWantWriteError:
                write = True
            except (BlockingIOError, InterruptedError, ssl.SSLWantReadError):
                if self._woken:                 # Windows: kapatılan yönde okuma hata vermeyebilir
                    return b"" if type(arg) is int else 0
            except OSError:
                if self._woken:                 # kendi kapattığımız yönde (ör. Python 3.14: EPIPE)
                    return b"" if type(arg) is int else 0
                raise

    def _wait_readable(self, mask: int, end: Optional[float]) -> int:
        """``end``'e kadar bekler. Windows'ta ``select`` başka iş parçacığının ``shutdown``'ı ile
        uyanmaz: orada kısa dilimlerle beklenir ve :meth:`wake` bayrağına bakılır."""
        while True:
            left = None if end is None else end - time.perf_counter()
            if _POLL:
                return _wait(self._sock, mask, left)
            got = _wait(self._sock, mask, _SLICE if left is None else min(left, _SLICE))
            if got or self._woken or (left is not None and left <= _SLICE):
                return got or (_IN if self._woken else 0)

    def _send_some(self, view: memoryview) -> int:
        """Çekirdeğin alacağı kadar (``_io_lock`` altında); gönderilen bayt sayısı."""
        off, n = 0, len(view)
        self._send_wants_read = False
        try:
            while off < n:
                size = self._again or SEND_CHUNK
                k = self._sock.send(view[off:off + size])
                self._again = 0
                off += k
        except ssl.SSLWantReadError:
            self._again, self._send_wants_read = min(size, n - off), True
        except ssl.SSLWantWriteError:
            self._again = min(size, n - off)
        except (BlockingIOError, InterruptedError):
            pass
        except Exception as e:                  # sonraki gönderim asıl nedeni versin
            self._broken = bare_copy(e)
            raise
        return off

    def _pump(self) -> None:
        with self._io_lock:
            if self._broken is not None:
                raise bare_copy(self._broken)
            if self._out:
                with memoryview(self._out) as view:
                    done = self._send_some(view)
                del self._out[:done]

    def send_io(self, data: "Union[bytes, bytearray, memoryview]", io: Optional[IOTimeouts] = None) -> None:
        """Gönderir ya da kuyruğa koyar, beklemez (``io`` kullanılmaz; bkz. :meth:`drain`).
        Çağıranlar sırayla girer (``Http2Connection._send_lock``)."""
        with self._io_lock:
            if self._broken is not None:
                raise bare_copy(self._broken)
            if self._out:
                self._out += data
                return
            if len(data) <= 16384 and not self._is_ssl:     # olağan durum: tek çağrı
                try:
                    done = self._sock.send(data)
                except (BlockingIOError, InterruptedError):
                    done = 0
                if done == len(data):
                    return
                data = memoryview(data)[done:]
            with memoryview(data) as view:
                done = self._send_some(view)
                if done < len(view):
                    self._out += view[done:]

    def drain(self, io: Optional[IOTimeouts]) -> None:
        """Kuyruk boşalana kadar bekler; ``io.write`` (kalan ``total`` ile kısaltılmış) içinde
        boşalmazsa nedenine göre ``WriteTimeout`` ya da ``TotalTimeout``. Kuyruk korunur."""
        if not self._out:
            return
        t, by_total = (None, False) if io is None else io.limit(io.write)
        end = None if t is None else time.perf_counter() + t
        while True:
            self._pump()
            if not self._out:
                return
            left = None if end is None else end - time.perf_counter()
            if (left is not None and left <= 0) or not _wait(
                    self._sock, _IN if self._send_wants_read else _OUT, left):
                assert io is not None
                raise io.timeout_error(by_total)

    def sendall(self, data: bytes) -> None:
        self.send_io(data)
        self.drain(None)

    def wake(self) -> None:
        """Soketi iki yönde de kapatır ama dosya numarasını bırakmaz: ``poll``'da bekleyen
        iş parçacığı uyanır, numara başka bir dosyaya verilip karışmaz."""
        self._woken = True
        try:
            # SSLSocket'inki nesneyi siler; NestedTLSSocket'te gerçek soket dıştakidir.
            socket.socket.shutdown(getattr(self._sock, "outer", self._sock), socket.SHUT_RDWR)
        except OSError:
            pass

    def close(self) -> None:
        self._sock.close()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._sock, name)
