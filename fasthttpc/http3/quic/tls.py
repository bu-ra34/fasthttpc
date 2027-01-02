"""QUIC içindeki TLS 1.3 el sıkışması (RFC 9001 §4): kayıt katmanı yok, mesajlar CRYPTO
çerçeveleriyle taşınır. Doğrulama kuralları TCP yolundakiyle aynı sınıftan gelir."""
from __future__ import annotations

import struct
from typing import Any, Callable, Optional

from ...fingerprint import get_profile
from ...tls13.connection import (
    CT_ALERT, CT_HANDSHAKE, HS_ENCRYPTED_EXTENSIONS, HS_KEY_UPDATE, ST_CLOSED, ST_CONNECTED,
    ST_WAIT_ENCRYPTED, ST_WAIT_SH, TLSClientConnection,
)
from ...tls13.errors import TLSError
from ...tls13.events import Event
from ...tls_crafter import TLSImpersonator, encrypted_extensions_types
from .packet import HANDSHAKE, INITIAL, ONE_RTT

EXT_TRANSPORT_PARAMETERS = 0x39

_LEVELS = {ST_WAIT_SH: INITIAL, ST_WAIT_ENCRYPTED: HANDSHAKE, ST_CONNECTED: ONE_RTT}


class QuicImpersonator(TLSImpersonator):
    """Tarayıcının QUIC ClientHello'su: kendi uzantı kümesi, boş ``legacy_session_id``,
    ``quic_transport_parameters``."""

    _EXT_BUILDERS = dict(TLSImpersonator._EXT_BUILDERS, transport_parameters="_pack_transport_parameters")

    def __init__(self, host: str, profile: str, overrides: "dict[str, Any]", parameters: bytes):
        super().__init__(host, profile=profile)  # type: ignore[no-untyped-call]
        self.profile = dict(get_profile(profile), **overrides)
        self.key_shares = type(self.key_shares)(self._key_share_groups())
        self.parameters = parameters

    def _pack_transport_parameters(self) -> bytes:
        return self._ext(EXT_TRANSPORT_PARAMETERS, self.parameters)

    def _effective_order(self) -> "list[str]":
        first = self._ext_order is None
        order = super()._effective_order()
        last = self.profile.get("extensions_last", ())
        if first and last:
            order[:] = [e for e in order if e not in last] + [e for e in last if e in order]
        return order

    def _assemble(self, extra_tail_extensions: "bytes | None" = None, *_: object) -> bytes:
        body = (b"\x03\x03" + (self._client_random or b"") + b"\x00" + self._build_cipher_suites()
                + b"\x01\x00" + self._build_extensions(extra_tail_extensions))
        # Üst sınıfın arabirimi kayıt başlığı bekler; QUIC'te bu 5 bayt telde yoktur.
        self.last_client_hello = bytes(5) + b"\x01" + len(body).to_bytes(3, "big") + body
        return self.last_client_hello


class QuicTLS(TLSClientConnection):
    """``on_keys(düzey, istemci_secret, sunucu_secret, suite)`` yeni anahtarları bildirir.

    ``out[düzey]``: gönderilecek CRYPTO baytları."""

    def __init__(self, host: str, *, profile: str, overrides: "dict[str, Any]", parameters: bytes,
                 ca_path: Optional[str], on_keys: "Callable[[int, bytes, bytes, int], None]",
                 cert_validator: "Optional[Callable[..., Any]]" = None):
        super().__init__(host, profile, ca_path=ca_path, cert_validator=cert_validator,
                         impersonator=QuicImpersonator(host, profile, overrides, parameters))
        self._on_keys = on_keys
        self.out = {INITIAL: bytearray(), HANDSHAKE: bytearray(), ONE_RTT: bytearray()}
        self.peer_parameters: Optional[bytes] = None

    def start(self) -> None:
        self.out[INITIAL] += self.initiate()[5:]

    def receive(self, level: int, data: bytes) -> "list[Event]":
        """Bir düzeyin sıradaki CRYPTO baytları. Hata: TLSError (bağlantı CLOSED olur)."""
        events: "list[Event]" = []
        if self.state == ST_CLOSED:
            return events
        try:
            if _LEVELS.get(self.state) != level:
                raise TLSError("unexpected_message: TLS data arrived at the wrong encryption level")
            self._feed_handshake(data, events, epoch=self._epoch)
        except TLSError:
            self.state = ST_CLOSED
            raise
        return events

    # -- üst sınıfın kayıt katmanına değen yerleri
    def _seal(self, content: bytes, content_type: int) -> None:
        if content_type == CT_HANDSHAKE:
            self.out[HANDSHAKE] += content
        elif content_type != CT_ALERT:       # alert CONNECTION_CLOSE ile gider (RFC 9001 §4.8)
            raise TLSError("QUIC does not carry TLS records")

    def _handle_handshake(self, msg: bytes, events: "list[Event]") -> None:
        if msg[0] == HS_KEY_UPDATE:
            raise TLSError("unexpected_message: TLS KeyUpdate is not allowed in QUIC")
        before = self.state
        super()._handle_handshake(msg, events)
        if self._outbuf:                                   # HelloRetryRequest -> ikinci ClientHello
            self.out[INITIAL] += self._outbuf[-len(self._imp.last_client_hello) + 5:]
            self._outbuf.clear()
        if self.state == before:
            return
        if self.state == ST_WAIT_ENCRYPTED:
            self._on_keys(HANDSHAKE, self._c_hts, self._s_hts, self.cipher_suite or 0)
        elif self.state == ST_CONNECTED:
            if self._write is not None and self._read is not None:
                self._on_keys(ONE_RTT, self._write.secret, self._read.secret, self.cipher_suite or 0)

    def _begin_tls12(self, msg: bytes, events: "list[Event]") -> None:
        raise TLSError("protocol_version: server selected TLS 1.2 inside QUIC")

    def _on_encrypted_handshake(self, msg: bytes, events: "list[Event]") -> None:
        if msg[0] == HS_ENCRYPTED_EXTENSIONS:
            self.peer_parameters = _extension(msg, EXT_TRANSPORT_PARAMETERS)
            if self.peer_parameters is None:
                raise TLSError("missing_extension: server sent no QUIC transport parameters")
        super()._on_encrypted_handshake(msg, events)
        if msg[0] == HS_ENCRYPTED_EXTENSIONS:
            if not self.alpn:
                raise TLSError("no_application_protocol: server did not select an ALPN protocol")
            # Üst sınıf ALPS'i yalnız h2 için kabul eder; QUIC'te aynı kural h3 için geçerlidir.
            self._send_client_ee = (self._imp.alps_advertised
                                    and self._imp.alps_codepoint in encrypted_extensions_types(msg))


def _extension(ee: bytes, wanted: int) -> Optional[bytes]:
    at, found = 6, None
    try:
        while at < len(ee):
            kind, size = struct.unpack("!HH", ee[at:at + 4])
            at += 4 + size
            if kind == wanted:
                if found is not None or at > len(ee):
                    raise TLSError("illegal_parameter: malformed QUIC transport parameters extension")
                found = ee[at - size:at]
    except struct.error as e:
        raise TLSError("decode_error: malformed EncryptedExtensions") from e
    return found


__all__ = ["QuicImpersonator", "QuicTLS"]
