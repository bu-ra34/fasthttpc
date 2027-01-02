"""Asenkron sarmalayıcı: asyncio StreamReader/StreamWriter (ya da trio'da anyio akışı) + sans-IO çekirdek.

İki yüzey sunar:
  * EncryptedSocket'in await'li karşılığı: `await send_record(...)`,
    `await recv_record(skip_post_handshake=...)`, `state`.
  * StreamReader/StreamWriter benzeri: `await read(n)`, `write(b)`,
    `await drain()`, `close()`, `await wait_closed()` — böylece
    asyncio.open_connection(ssl=...) dönüşü kullanan kod
    `reader = writer = stream` ile değişmeden çalışır.
"""
from __future__ import annotations

import asyncio
from collections import deque
from io import BytesIO
from typing import Any, Iterable, Optional

from .. import _backend as B
from ..crypto_math import BodyBuffer
from ..security.alerts import describe_alert
from ..transport.lingering import async_send_and_drain
from .connection import TLSClientConnection
from ._records import RecordQueue


_PAUSE, _RESUME = 524288, 131072         # işlenmemiş şifreli veri bu kadar birikince okuma durur / sürer


class _Inbox:
    """asyncio: soketten gelen şifreli baytlar, kopyalanmadan ve görev uyandırmadan.

    ``StreamReader``'ın yerine geçer: protokolün ``feed_data``/``feed_eof``/``set_exception``
    çağrıları buraya gelir. Parçalar geldikleri gibi durur; kayıtlar yerinde çözülür, yalnız iki
    parçaya bölünmüş kayıt birleştirilir. Bekleme için bağlantı başına en çok bir zamanlayıcı
    vardır: her okumada yenisi kurulmaz, süresi gelince bitiş anı ileri alınmışsa ertelenir."""

    def __init__(self, reader: Any, transport: Any, first: bytes):
        self._loop = asyncio.get_running_loop()
        self._transport = transport
        self._chunks: "deque[memoryview]" = deque()
        self._cur, self._off = memoryview(first), 0
        self._tail = bytearray()                # iki parçaya bölünmüş kaydın eldeki başı
        self._size = len(first)
        self._paused = False
        self.eof = False
        self._exc: Optional[BaseException] = None
        self._waiter: "Optional[asyncio.Future[None]]" = None
        self._timeout = self._deadline = float("inf")
        self._timer: "Optional[asyncio.TimerHandle]" = None
        self.body: "Optional[tuple[Any, BodyBuffer]]" = None     # (çekirdek, gövde): veri gelince hemen çözülür
        for name, hook in (("feed_data", self._data), ("feed_eof", self._end), ("set_exception", self._fail)):
            setattr(reader, name, hook)

    @classmethod
    def take_over(cls, reader: Any, writer: Any, conn: TLSClientConnection) -> "Optional[_Inbox]":
        """TLS 1.3 el sıkışması bitti ve okuyucu düz ``asyncio.StreamReader`` ise akışı devralır."""
        transport = getattr(writer, "transport", None)
        buf = getattr(reader, "_buffer", None)
        if type(reader) is not asyncio.StreamReader or transport is None or buf is None \
                or getattr(reader, "_paused", True) or reader.exception() is not None:
            return None
        rest = conn.release_input()
        if rest is None:
            return None
        self = cls(reader, transport, rest + buf)
        buf.clear()
        self.eof = reader.at_eof()
        return self

    # ------------------------------------------------ protokolden (olay döngüsü geri çağrıları)
    def _data(self, data: bytes) -> None:
        if not data:
            return
        self._size += len(data)
        if self._off == len(self._cur) and not self._chunks:
            self._cur, self._off = memoryview(data), 0
        else:
            self._chunks.append(memoryview(data))
        if self.body is not None:
            conn, body = self.body
            try:
                body.fill(lambda dst, pos, end: self.open_into(conn, dst, pos, end))
            except Exception as e:  # noqa: BLE001 - döngü geri çağrısı: hata bekleyen göreve iletilir
                self._fail(e)
                return
            if body.pos != body.goal and self.peek() is None:
                self._deadline = self._loop.time() + self._timeout
                return                          # kalanı gelince sürer; görev uyandırılmaz
        elif self._size > _PAUSE and not self._paused:
            try:
                self._transport.pause_reading()
                self._paused = True
            except (NotImplementedError, RuntimeError):
                pass
        self._wake()

    def _end(self) -> None:
        self.eof = True
        self._wake()

    def _fail(self, exc: BaseException) -> None:
        self._exc = exc
        self._wake()

    def _wake(self, exc: Optional[BaseException] = None) -> None:
        w, self._waiter = self._waiter, None
        if w is not None and not w.done():
            if exc is None:
                w.set_result(None)
            else:
                w.set_exception(exc)

    # ------------------------------------------------------------------ bekleme
    async def wait(self, timeout: Optional[float]) -> bool:
        """Yeni veri gelene kadar bekler; ``False``: EOF. Süre dolarsa ``asyncio.TimeoutError``."""
        if self._exc is not None:
            raise self._exc
        if self.eof:
            return False
        loop = self._loop
        self._waiter = waiter = loop.create_future()
        self._timeout = float("inf") if timeout is None else timeout
        if timeout is not None:
            self._deadline = end = loop.time() + timeout
            if self._timer is not None and self._timer.when() > end:
                self._timer.cancel()
                self._timer = None
            if self._timer is None:
                self._timer = loop.call_at(end, self._tick)
        else:
            self._deadline = self._timeout
        try:
            await waiter
        finally:
            self._waiter = None
        if self._exc is not None and not self._size:
            raise self._exc
        return True

    def _tick(self) -> None:
        self._timer = None
        if self._waiter is None or self._deadline == float("inf"):
            return
        if self._loop.time() >= self._deadline:
            self._wake(asyncio.TimeoutError())
        else:
            self._timer = self._loop.call_at(self._deadline, self._tick)

    def close(self) -> None:
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None

    # ------------------------------------------------------------------ kayıtlar
    def peek(self) -> "Optional[tuple[memoryview, int, int]]":
        """Sıradaki TAM kaydın yeri ``(parça, baş, son)``; yoksa ``None``. Uzunluk sınırı denetlenmez
        (en çok 65535 bayt): aşan kaydı çekirdek reddeder."""
        while True:
            tail, cur, off = self._tail, self._cur, self._off
            have = len(cur) - off
            if not tail:
                if not have:
                    if self._advance():
                        continue
                    return None
                if have >= 5:
                    end = off + 5 + ((cur[off + 3] << 8) | cur[off + 4])
                    if end <= len(cur):
                        return cur, off, end
                tail += cur[off:]
                self._off = len(cur)
            else:
                need = 5 if len(tail) < 5 else 5 + ((tail[3] << 8) | tail[4])
                if len(tail) >= 5 and len(tail) == need:
                    return memoryview(bytes(tail)), 0, need
                take = cur[off:off + need - len(tail)]
                tail += take
                self._off = off + len(take)
            if self._off == len(self._cur) and not self._advance() and not self._complete():
                return None

    def _complete(self) -> bool:
        tail = self._tail
        return len(tail) >= 5 and len(tail) == 5 + ((tail[3] << 8) | tail[4])

    def _advance(self) -> bool:
        if not self._chunks:
            return False
        self._cur, self._off = self._chunks.popleft(), 0
        return True

    def consume(self, n: int) -> None:
        """``peek``'in verdiği yerden ``n`` bayt (bütün kayıtlar) işlendi."""
        if self._tail:
            self._tail.clear()
        else:
            self._off += n
        self._size -= n
        if self._off == len(self._cur):
            self._advance()
        if self._paused and self._size < _RESUME:
            self._paused = False
            try:
                self._transport.resume_reading()
            except (NotImplementedError, RuntimeError):
                pass

    def open_into(self, conn: TLSClientConnection, dst: memoryview, pos: int, end: int) -> int:
        """Elde hazır uygulama verisi kayıtlarını ``dst``'ye çözer, beklemez; yeni ``pos``."""
        while (at := self.peek()) is not None:
            src, r, stop = at
            new_r, pos = conn.open_records(src, r, len(src), dst, pos, end)
            if new_r == r:
                break
            self.consume(new_r - r)
        return pos


class AsyncTLSStream:
    def __init__(self, reader: Any, writer: Any,
                 conn: TLSClientConnection):
        self.reader = reader
        self.writer = writer
        self.conn = conn
        self._records = RecordQueue()
        self._appbuf = bytearray()
        self._eof = False
        self._inbox: Optional[_Inbox] = None
        self._timeout: Optional[float] = None       # read_within / read_body sürerken okuma süresi

    # --------------------------------------------------------------- kurulum
    @classmethod
    async def connect(
        cls,
        host: str,
        port: int = 443,
        profile_name: Optional[str] = None,
        *,
        server_hostname: Optional[str] = None,
        **conn_kwargs,
    ) -> "AsyncTLSStream":
        """TCP bağlantısı açar ve TLS handshake'ini yapar."""
        reader, writer = await B.open_connection(host, port)
        try:
            conn_kwargs.setdefault("port", port)
            return await cls.negotiate(reader, writer, server_hostname or host,
                                       profile_name, **conn_kwargs)
        except BaseException:
            writer.close()
            raise

    @classmethod
    async def negotiate(
        cls,
        reader: Any,
        writer: Any,
        host: str,
        profile_name: Optional[str] = None,
        **conn_kwargs,
    ) -> "AsyncTLSStream":
        if conn_kwargs.get("port") is None:
            # Port verilmediyse (proxy tüneli) eş adresinden; resumption anahtarı için.
            peer = writer.get_extra_info("peername")
            if peer:
                conn_kwargs["port"] = peer[1]
        conn = TLSClientConnection(host, profile_name, **conn_kwargs)
        self = cls(reader, writer, conn)
        writer.write(conn.initiate())
        await writer.drain()
        try:
            while not conn.handshake_complete:
                data = await reader.read(65536)
                if not data:
                    raise ConnectionResetError("Server closed the connection during the TLS handshake.")
                events = conn.receive_data(data)
                out = conn.data_to_send()
                if out:
                    writer.write(out)
                    await writer.drain()
                self._records.extend(events)
        except Exception:
            # Senkron yolla (tls12.negotiate_tls12) aynı: çekirdeğin kuyruğa aldığı fatal
            # alert best-effort gönderilir, ardından RST yerine FIN + kısa boşaltma
            # (bkz. transport/lingering.py). Gönderim hatası asıl istisnayı maskelemez.
            await async_send_and_drain(reader, writer, conn.data_to_send())
            raise
        self._inbox = _Inbox.take_over(reader, writer, conn)
        return self

    @property
    def state(self) -> dict:
        return self.conn.crypto_state()

    # ------------------------------------------ EncryptedSocket (await'li)
    async def send_record(self, data: bytes, content_type: int = 0x17,
                          use_app_keys: bool = True) -> None:
        self.conn.send_record(data, content_type)
        self.writer.write(self.conn.data_to_send())
        await self.writer.drain()

    async def recv_record(self, skip_post_handshake: bool = False) -> tuple[bytes, int]:
        while True:
            rec = self._records.pop(skip_post_handshake)
            if rec is not None:
                return rec
            if self.conn.closed:
                raise ConnectionResetError("TLS connection is closed.")
            box = self._inbox
            if box is None:
                data = await self.reader.read(65536)
                if not data:
                    raise ConnectionResetError("Connection lost while waiting for an encrypted TLS record!")
            else:
                at = box.peek()
                if at is None:
                    if not await box.wait(self._timeout):
                        raise ConnectionResetError("Connection lost while waiting for an encrypted TLS record!")
                    continue
                src, r, end = at
                content = self.conn.open_record(src, r, end)
                if content is not None:
                    box.consume(end - r)
                    return content, 23
                data = src[r:end].tobytes()
                box.consume(end - r)
            try:
                self._records.extend(self.conn.receive_data(data))
            except Exception:
                # Hata öncesi kuyruğa alınan alert'ler best-effort gönderilir.
                out = self.conn.data_to_send()
                if out and not self.writer.is_closing():
                    self.writer.write(out)
                raise
            out = self.conn.data_to_send()
            if out:
                self.writer.write(out)
                await B.wait_ready(self.writer.drain(), self._timeout)

    def _ready_data(self) -> Optional[bytes]:
        """Beklemeden alınabilecek sıradaki uygulama verisi; yoksa (ya da sırada başka tür varsa) ``None``."""
        more = self._records.pop_data()
        box = self._inbox
        if more is None and box is not None and not self._records:
            at = box.peek()
            if at is not None:
                src, r, end = at
                more = self.conn.open_record(src, r, end)
                if more is not None:
                    box.consume(end - r)
        return more

    # ------------------------------------------- StreamReader/Writer yüzeyi
    async def read(self, n: int = -1) -> bytes:
        """En fazla n byte uygulama verisi; EOF/close_notify'da b"" döner."""
        while not self._appbuf and not self._eof:
            try:
                content, ctype = await self.recv_record(skip_post_handshake=True)
            except ConnectionResetError:
                self._eof = True
                break
            if ctype == 23:
                more = self._ready_data()
                if content and more is None and (n is None or n < 0 or len(content) <= n):
                    return content    # tek record: tampona uğramadan (boş record EOF değildir)
                self._appbuf += content
                if more is not None:
                    self._appbuf += more
            elif ctype == 21:
                self._eof = True
                if content[1:2] != b"\x00":
                    raise ConnectionError(f"TLS alert from the server: {describe_alert(bytes(content))}")
        # Çekirdeğin zaten çözdüğü sıradaki uygulama verisi record'larını da (await
        # etmeden) ekle: tek read() çağrısı record başına bir tur yerine elde ne
        # varsa (en çok n bayt) döner. Alert/kapanış kuyrukta bırakılır.
        unbounded = n is None or n < 0
        while unbounded or len(self._appbuf) < n:
            more = self._ready_data()
            if more is None:
                break
            self._appbuf += more
        if unbounded or n >= len(self._appbuf):
            out = bytes(self._appbuf)
            self._appbuf.clear()
            return out
        out = bytes(self._appbuf[:n])
        del self._appbuf[:n]
        return out

    async def read_within(self, n: int, timeout: Optional[float]) -> bytes:
        """``wait_for(read(n), timeout)``; asyncio'da okuma başına zamanlayıcı ve görev kurmaz."""
        if self._inbox is None:
            data: bytes = await B.wait_for(self.read(n), timeout)
            return data
        self._timeout = timeout
        try:
            return await self.read(n)
        finally:
            self._timeout = None

    async def read_body(self, out: BytesIO, need: int, timeout: Optional[float]) -> int:
        """Büyük gövde: kayıtlar geldikçe doğrudan ``out``'un belleğine çözülür (en çok ``need`` bayt);
        eklenen bayt sayısı. Özel işlem isteyen kayıtta ya da EOF'ta erken döner, çağıran
        :meth:`read_within` ile sürdürür. ``timeout`` iki veri arasındaki en uzun bekleme."""
        box = self._inbox
        if box is None or self._appbuf or self._records or self._eof:
            return 0
        body = BodyBuffer(out, need)
        conn = self.conn
        try:
            body.fill(lambda dst, pos, end: box.open_into(conn, dst, pos, end))
            if body.pos != body.goal and box.peek() is None:
                box.body = (conn, body)
                await box.wait(timeout)
        finally:
            box.body = None
            added = body.finish()
        return added

    async def read_into(self, dst: memoryview, pos: int) -> int:
        """En az bir kayıtlık veri gelene kadar bekler, hazır olanların hepsini ``dst[pos:]``'a çözer
        (``dst``'de bir kayıtlık + 1 bayt yer olmalı); yeni ``pos``. Değişmediyse veri :meth:`read` ile alınır."""
        box = self._inbox
        if box is None or self._appbuf or self._records or self._eof:
            return pos
        while box.peek() is None:
            if not await box.wait(None):
                return pos
        return box.open_into(self.conn, dst, pos, len(dst) - 1)

    def stray_data(self) -> bool:
        """Yanıt bittikten sonra elde kalan uygulama verisi var mı (varsa tüketilir)?"""
        return bool(self._appbuf or self._ready_data())

    def at_eof(self) -> bool:
        if self._inbox is not None and self._inbox.eof and not self._inbox.peek():
            return not self._appbuf and not self._records
        return self._eof and not self._appbuf

    def write(self, data: bytes) -> None:
        self.conn.send_record(data, 0x17)
        self.writer.write(self.conn.data_to_send())

    def writelines(self, parts: "Iterable[bytes]") -> None:
        """Her parça kendi record'unda, hepsi tek gönderimde."""
        for data in parts:
            self.conn.send_record(data, 0x17)
        self.writer.write(self.conn.data_to_send())

    async def drain(self) -> None:
        await self.writer.drain()

    def close(self) -> None:
        if self._inbox is not None:
            self._inbox.close()
        try:
            out = self.conn.close()
            if out and not self.writer.is_closing():
                self.writer.write(out)
        except (OSError, RuntimeError):
            pass
        self.writer.close()

    async def wait_closed(self) -> None:
        await B.wait_closed(self.writer)       # iptal kapanış future'ını iptal etmesin

    def get_extra_info(self, name: str, default=None):
        if name == "alpn":
            return self.conn.alpn
        if name == "peercert":
            return self.conn.peer_certificate
        return self.writer.get_extra_info(name, default)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        self.close()
        try:
            await self.wait_closed()
        except (OSError, ConnectionError):
            pass
