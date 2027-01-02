"""Senkron sarmalayıcı: socket.socket + sans-IO çekirdek.

EncryptedSocket ile aynı yüzey (send_record / recv_record / raw_socket /
state), böylece HTTP/1.1 ve HTTP/2 katmanı değişmeden kullanabilir.
"""
from __future__ import annotations

import socket
import threading
from typing import Callable, Optional

from ..transport.iotimeout import IOTimeouts, send_all
from ..transport.lingering import shutdown_and_drain
from .connection import TLSClientConnection
from ._records import RecordQueue


class SyncTLSSocket:
    def __init__(self, raw_socket: socket.socket, conn: TLSClientConnection):
        self.raw_socket = raw_socket
        self.conn = conn
        self._records = RecordQueue()
        # İsteğin süreleri (Session her istekte ayarlar; bkz. transport.iotimeout).
        self.io: Optional[IOTimeouts] = None
        # Bkz. EncryptedSocket.defer. Çekirdek (sıra numaraları, çıkış tamponu) iş parçacığı
        # güvenli değildir: her çağrı bu kısa kilidin altındadır, soket G/Ç'si dışındadır.
        self.defer: "Optional[Callable[[Callable[[], None]], None]]" = None
        self._core = threading.Lock()

    # --------------------------------------------------------------- kurulum
    @classmethod
    def negotiate(
        cls,
        raw_socket: socket.socket,
        host: str,
        profile_name: Optional[str] = None,
        **conn_kwargs,
    ) -> "SyncTLSSocket":
        """TLSAdapter.negotiate ile aynı imza (+ çekirdek kwargs: alpn, ca_path)."""
        if conn_kwargs.get("port") is None:
            try:
                conn_kwargs["port"] = raw_socket.getpeername()[1]
            except (OSError, IndexError, TypeError):
                pass
        conn = TLSClientConnection(host, profile_name, **conn_kwargs)
        self = cls(raw_socket, conn)
        raw_socket.sendall(conn.initiate())
        while not conn.handshake_complete:
            data = raw_socket.recv(65536)
            if not data:
                raise ConnectionResetError("Server closed the connection during the TLS handshake.")
            try:
                events = conn.receive_data(data)
            except Exception:
                # Async yolla aynı: çekirdeğin kuyruğa aldığı fatal alert (ör. RFC 8879
                # bad_certificate) best-effort gönderilir; gönderim hatası asıl hatayı örtmez.
                try:
                    out = conn.data_to_send()
                    if out:
                        raw_socket.sendall(out)
                        shutdown_and_drain(raw_socket)
                except OSError:
                    pass
                raise
            out = conn.data_to_send()
            if out:
                raw_socket.sendall(out)
            self._records.extend(events)
        return self

    @property
    def state(self) -> dict:
        return self.conn.crypto_state()

    # ------------------------------------------------- EncryptedSocket arayüzü
    def send_record(self, data: bytes, content_type: int = 0x17, use_app_keys: bool = True) -> None:
        # use_app_keys yalnızca imza uyumluluğu için: handshake sonrası çekirdek
        # her zaman güncel application anahtarını kullanır.
        with self._core:
            self.conn.send_record(data, content_type)
            out = self.conn.data_to_send()
        send_all(self.raw_socket, out, self.io)

    def _send_pending(self) -> None:
        with self._core:
            out = self.conn.data_to_send()
        if out:
            send_all(self.raw_socket, out, self.io)

    def stray_data(self) -> bool:
        """Yanıt bittikten sonra elde kalan uygulama verisi var mı (bkz. ``EncryptedSocket``)?"""
        return bool(self._records.pop_data())

    def recv_record(self, skip_post_handshake: bool = False) -> tuple[bytes, int]:
        while True:
            rec = self._records.pop(skip_post_handshake)
            if rec is not None:
                if rec == (b"", 23):
                    continue                    # boş kayıt: veri değil, bağlantının sonu da değil
                return rec
            if self.conn.closed:
                raise ConnectionResetError("TLS connection is closed.")
            data = self.raw_socket.recv(65536)
            if not data:
                raise ConnectionResetError("Connection lost while waiting for an encrypted TLS record!")
            if self.defer is not None:
                # Çıktı (KeyUpdate yanıtı, alert) yazanın sırasını bekler; veri karışmaz.
                try:
                    with self._core:
                        events = self.conn.receive_data(data)
                finally:
                    self.defer(self._send_pending)
                self._records.extend(events)
                continue
            try:
                self._records.extend(self.conn.receive_data(data))
            except Exception:
                # Hata öncesi kuyruğa alınan alert'ler (ör. TLS 1.2 fatal alert /
                # no_renegotiation uyarıları) best-effort gönderilir.
                try:
                    out = self.conn.data_to_send()
                    if out:
                        send_all(self.raw_socket, out, self.io)
                        # RST yerine FIN: okunmamış veriyle close() alert'i eş tarafta siler.
                        shutdown_and_drain(self.raw_socket)
                except OSError:
                    pass
                raise
            out = self.conn.data_to_send()      # ör. KeyUpdate yanıtı
            if out:
                send_all(self.raw_socket, out, self.io)

    # ----------------------------------------------------------- yardımcılar
    def settimeout(self, t) -> None:
        self.raw_socket.settimeout(t)

    def close(self) -> None:
        try:
            out = self.conn.close()
            if out:
                self.raw_socket.sendall(out)
        except OSError:
            pass
        finally:
            self.raw_socket.close()
