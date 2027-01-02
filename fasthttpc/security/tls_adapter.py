"""
fasthttpc — TLS 1.3 handshake adapter.

Bu modül tam bir TLS 1.3 istemci handshake'i yürütür ve şifreli bir soket döner.

GÜVENLİK NOTU — sunucu kimliği üç ayrı kontrolle doğrulanır ve üçü de zorunludur:

  1. Certificate      : zincir güvenilir bir CA'ya kadar kuruluyor mu, hostname
                        eşleşiyor mu, süresi geçerli mi?  (cert_validator)
  2. CertificateVerify: sunucu sertifikadaki özel anahtara sahip olduğunu
                        imzayla kanıtlıyor mu?  (RFC 8446 §4.4.3)
  3. Finished         : sunucu handshake anahtarlarını gerçekten türetebildi mi,
                        yani transcript üzerinde anlaşıyor muyuz? (§4.4.4)

Yalnızca (1) yapılırsa bağlantı MITM'e AÇIKTIR: sertifika herkese açık veridir,
araya giren biri onu aynen iletip kendi key_share'ini gönderebilir. (2) olmadan
istemci bunu ayırt edemez. Üçünden biri eksikse handshake reddedilir.
"""
from __future__ import annotations

import struct
import socket
import hashlib
import hmac
from io import BytesIO
from typing import Callable, Iterable, Optional

from ..crypto_math import (
    PureCryptoEngine,
    FastChaCha20Poly1305 as PureChaCha20Poly1305,
    FastAESGCM as PureAESGCM,
)
from ..tls_crafter import (
    TLSImpersonator, alps_accepted, build_client_encrypted_extensions,
)
from .._log import get_logger
from ..exceptions import TLSError
from ..transport.iotimeout import IOTimeouts, is_attributed, send_all, total_timeout_error
from .alerts import describe_alert
from .ech import retry_configs
from .keyshare import (
    is_hello_retry_request,
    parse_hrr,
    message_hash,
    group_name,
    is_supported_group,
    supported_group_names,
)
from . import session_tickets
from . import mtls
from .cert_validator import (
    validate_server_certificate,
    verify_certificate_verify,
    decompress_certificate_message,
    CertificateDecompressionError,
    CertificateValidationError,
)

logger = get_logger("tls")

_ZEROS = bytes(262144)

# RFC 8446 §4.1.3 — ServerHello.random bu değere eşitse mesaj aslında bir
# HelloRetryRequest'tir: SHA-256("HelloRetryRequest")
_HELLO_RETRY_REQUEST_RANDOM = bytes.fromhex(
    "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C"
)

# Handshake mesaj tipleri
_HS_SERVER_HELLO = 2
_HS_NEW_SESSION_TICKET = 4
_HS_ENCRYPTED_EXTENSIONS = 8
_HS_CERTIFICATE = 11
_HS_CERTIFICATE_REQUEST = 13
_HS_CERTIFICATE_VERIFY = 15
_HS_FINISHED = 20
_HS_KEY_UPDATE = 24
_HS_COMPRESSED_CERTIFICATE = 25

# RFC 8446 §5.1 / §5.2 — record boyut sınırları
MAX_PLAINTEXT = 2 ** 14
MAX_CIPHERTEXT = 2 ** 14 + 256
# RFC 8446 §5.3 — sequence number 64 bit; taşmadan önce bağlantı kapatılmalı
_MAX_SEQ_NUM = 2 ** 64 - 1
# ServerHello için makul üst sınır (birden fazla record'a bölünmüş olabilir)
_MAX_SERVER_HELLO = 64 * 1024


class TLSProtocolError(TLSError):
    """TLS protokol ihlali (RFC 8446 alert türü mesajın başında yer alır)."""


class BadRecordMac(TLSProtocolError, ValueError):
    """Şifreli kayıt doğrulanamadı (0.8'de çıplak ``ValueError``'dı)."""


def _unexpected(detail: str) -> TLSProtocolError:
    return TLSProtocolError(f"unexpected_message: {detail}")


def check_compat_ccs(payload: bytes, *, seen: bool, handshake_done: bool, buffered: bool) -> None:
    """TLS 1.3 uyumluluk ChangeCipherSpec'i yok sayılabilir mi? Değilse ``unexpected_message``.

    RFC 8446 §5: şifresiz, tek bayt 0x01'lik bir CCS ilk ClientHello'dan sonra ve sunucunun
    Finished'ı alınmadan ÖNCE gelirse atılır; başka içerik ya da el sıkışmadan sonra gelen CCS
    unexpected_message'dır. §5.1: handshake mesajı parçalarının arasına başka record tipi
    giremez. §D.4: sunucu sahte CCS'i ilk handshake mesajından (ServerHello ya da HRR) hemen
    sonra YALNIZCA BİR KEZ gönderir — ikincisi reddedilir. Senkron ve async yol ortak kullanır.
    """
    if handshake_done:
        raise _unexpected("change_cipher_spec record after the end of the handshake (RFC 8446 §5).")
    if seen:
        raise _unexpected("second change_cipher_spec record: a compatibility CCS is ignored only "
                          "once (RFC 8446 §D.4).")
    if buffered:
        raise _unexpected("change_cipher_spec between the fragments of a split handshake message "
                          "(RFC 8446 §5.1).")
    if payload != b"\x01":
        raise _unexpected("invalid change_cipher_spec content (only a single 0x01 byte is ignored).")


def _recv_all(sock: socket.socket, length: int) -> bytes:
    data = bytearray()
    while len(data) < length:
        packet = sock.recv(length - len(data))
        if not packet:
            raise ConnectionResetError(
                f"Server closed the connection abruptly! (Expected: {length}, got: {len(data)})"
            )
        data.extend(packet)
    return bytes(data)


# ---------------------------------------------------------------------------
# Soket bağımsız (sans-IO) yardımcılar — fasthttpc/tls13 de bunları kullanır.
# ---------------------------------------------------------------------------

def suite_params(cipher_suite: int):
    """TLS 1.3 cipher suite -> (cipher_name, key_len, hash_func)."""
    if cipher_suite == 0x1301:
        return "AES", 16, hashlib.sha256
    if cipher_suite == 0x1302:
        return "AES", 32, hashlib.sha384
    if cipher_suite == 0x1303:
        return "CHACHA20-POLY1305", 32, hashlib.sha256
    raise TLSProtocolError(
        f"illegal_parameter: Server selected an unsupported cipher suite: 0x{cipher_suite:04x}. "
        f"This client supports only TLS 1.3 suites."
    )


def check_offered_suite(cipher_suite: int, client_hello: bytes) -> None:
    """Sunucunun seçtiği suite ClientHello'da teklif edilmiş olmalı (RFC 8446 §4.1.3)."""
    sid = client_hello[38]
    off = 39 + sid
    n = struct.unpack("!H", client_hello[off:off + 2])[0]
    offered = struct.unpack(f"!{n // 2}H", client_hello[off + 2:off + 2 + n])
    if cipher_suite not in offered:
        raise TLSProtocolError(
            f"illegal_parameter: Server selected a cipher suite that we did not offer: 0x{cipher_suite:04x}.")


def check_offered_alpn(ee_msg: bytes, offered: "Iterable[str]") -> str:
    """EncryptedExtensions'taki ALPN seçimi; teklif edilenlerden tam olarak biri olmalı
    (RFC 7301 §3.1-3.2). Uzantı yoksa ``""``."""
    total = struct.unpack("!H", ee_msg[4:6])[0] if len(ee_msg) >= 6 else 0
    cur, end = 6, min(6 + total, len(ee_msg))
    while cur + 4 <= end:
        et, el = struct.unpack("!HH", ee_msg[cur:cur + 4])
        data = ee_msg[cur + 4:cur + 4 + el]
        cur += 4 + el
        if et != 16:
            continue
        if len(data) < 4 or struct.unpack("!H", data[:2])[0] != len(data) - 2 \
                or data[2] != len(data) - 3:
            raise TLSProtocolError("decode_error: malformed ALPN extension (a single protocol is expected).")
        proto = data[3:].decode("latin-1")
        if proto not in offered:
            raise TLSProtocolError(
                f"illegal_parameter: Server selected an ALPN protocol that we did not offer: {proto!r}.")
        return proto
    return ""


def parse_server_hello(sh_msg: bytes, sent_session_id: bytes | None = None) -> dict:
    """ServerHello (4 byte handshake başlığı DAHİL) mesajını ayrıştırır ve doğrular.

    Döner: {random, session_id, cipher_suite, selected_version, selected_group,
            server_pub, is_hrr, cookie, selected_identity, extensions}
    selected_identity: pre_shared_key (ext 41) kabul edildiyse u16, yoksa None.
    HRR'de key_share yalnızca grup içerir -> server_pub=None.
    Grup/anahtar uzunluğu kontrolü çağırana bırakılır.
    Hata: TLSProtocolError.
    """
    if len(sh_msg) < 4:
        raise TLSProtocolError("decode_error: incomplete ServerHello header.")
    if sh_msg[0] != _HS_SERVER_HELLO:
        raise _unexpected(f"Got handshake type {sh_msg[0]} while expecting ServerHello (2).")
    hs_len = int.from_bytes(sh_msg[1:4], "big")
    if hs_len != len(sh_msg) - 4:
        raise TLSProtocolError("decode_error: ServerHello length field does not match the message.")
    body = sh_msg[4:]
    if len(body) < 35:
        raise TLSProtocolError("decode_error: malformed ServerHello message (too short).")

    random = body[2:34]
    is_hrr = random == _HELLO_RETRY_REQUEST_RANDOM
    sid_len = body[34]
    if sid_len > 32:
        raise TLSProtocolError("decode_error: legacy_session_id_echo is longer than 32 bytes.")
    offset = 35 + sid_len
    if len(body) < offset + 5:
        raise TLSProtocolError("decode_error: malformed ServerHello message (could not read the cipher suite).")
    session_id = body[35:offset]

    cipher_suite = struct.unpack("!H", body[offset:offset + 2])[0]
    if body[offset + 2] != 0:
        raise TLSProtocolError("illegal_parameter: legacy_compression_method is not zero.")
    ext_total = struct.unpack("!H", body[offset + 3:offset + 5])[0]
    curr = offset + 5
    if curr + ext_total != len(body):
        raise TLSProtocolError("decode_error: ServerHello extension length does not match the message.")

    extensions: list[tuple[int, bytes]] = []
    seen: set[int] = set()
    while curr < len(body):
        if curr + 4 > len(body):
            raise TLSProtocolError("decode_error: truncated ServerHello extension header.")
        ext_type, ext_len = struct.unpack("!HH", body[curr:curr + 4])
        curr += 4
        if curr + ext_len > len(body):
            raise TLSProtocolError("decode_error: truncated ServerHello extension body.")
        if ext_type in seen:
            raise TLSProtocolError(
                f"illegal_parameter: repeated extension 0x{ext_type:04x} in ServerHello."
            )
        seen.add(ext_type)
        extensions.append((ext_type, body[curr:curr + ext_len]))
        curr += ext_len

    selected_version = selected_group = selected_identity = None
    server_pub = cookie = None
    for ext_type, data in extensions:
        if ext_type == 43:
            if len(data) != 2:
                raise TLSProtocolError("decode_error: wrong supported_versions length.")
            selected_version = struct.unpack("!H", data)[0]
        elif ext_type == 51:
            if is_hrr:
                if len(data) != 2:
                    raise TLSProtocolError("decode_error: wrong HRR key_share length.")
                selected_group = struct.unpack("!H", data)[0]
            else:
                if len(data) < 4:
                    raise TLSProtocolError("decode_error: wrong key_share length.")
                selected_group, klen = struct.unpack("!HH", data[:4])
                if klen != len(data) - 4 or klen == 0:
                    raise TLSProtocolError("decode_error: wrong key_share key length.")
                server_pub = data[4:]
        elif ext_type == 41:
            if is_hrr or len(data) != 2:
                raise TLSProtocolError("illegal_parameter: wrong pre_shared_key extension.")
            selected_identity = struct.unpack("!H", data)[0]
        elif ext_type == 44:
            if len(data) < 2 or struct.unpack("!H", data[:2])[0] != len(data) - 2:
                raise TLSProtocolError("decode_error: malformed cookie extension.")
            cookie = data[2:]

    if selected_version != 0x0304:
        hint = ""
        if random[24:32] in (b"DOWNGRD\x01", b"DOWNGRD\x00"):
            hint = " ServerHello.random carries the DOWNGRD marker, possible downgrade attack."
        raise TLSProtocolError(
            "protocol_version: Server negotiated neither TLS 1.3 (supported_versions=0x0304) nor TLS 1.2 "
            "(0x0303). This client supports only TLS 1.3 and the secure TLS 1.2 subset; "
            "TLS 1.1 and below are refused." + hint
        )
    # Sürüm kontrolünden SONRA: TLS 1.2 ServerHello'su session_id'mizi geri
    # göndermek zorunda değildir; önce kontrol edilirse kullanıcı TLS 1.2
    # yerine yanıltıcı bir "session_id eşleşmiyor" hatası görür.
    if sent_session_id is not None and session_id != sent_session_id:
        raise TLSProtocolError(
            "illegal_parameter: ServerHello legacy_session_id_echo does not match the session_id we sent."
        )

    return {
        "random": random,
        "session_id": session_id,
        "cipher_suite": cipher_suite,
        "selected_version": selected_version,
        "selected_group": selected_group,
        "server_pub": server_pub,
        "is_hrr": is_hrr,
        "cookie": cookie,
        "selected_identity": selected_identity,
        "extensions": extensions,
    }


def _client_hello_session_id(record_bytes: bytes) -> bytes | None:
    """ClientHello record'u (5 byte record + 4 byte hs başlığı dahil) içinden session_id."""
    pos = 5 + 4 + 2 + 32
    if len(record_bytes) <= pos:
        return None
    sid_len = record_bytes[pos]
    if sid_len > 32 or len(record_bytes) < pos + 1 + sid_len:
        return None
    return bytes(record_bytes[pos + 1:pos + 1 + sid_len])


def next_traffic_secret(secret: bytes, hash_alg) -> bytes:
    """RFC 8446 §7.2: application_traffic_secret_N+1."""
    return PureCryptoEngine.tls13_hkdf_expand_label(
        secret, "traffic upd", b"", hash_alg().digest_size, hash_alg=hash_alg
    )


def traffic_key_iv(secret: bytes, key_len: int, hash_alg) -> tuple[bytes, bytes]:
    """Trafik secret'ından (write_key, write_iv) türetir (RFC 8446 §7.3)."""
    key = PureCryptoEngine.tls13_hkdf_expand_label(secret, "key", b"", key_len, hash_alg=hash_alg)
    iv = PureCryptoEngine.tls13_hkdf_expand_label(secret, "iv", b"", 12, hash_alg=hash_alg)
    return key, iv


def build_key_update(request_update: bool) -> bytes:
    """KeyUpdate handshake mesajı (4 byte başlık dahil)."""
    return bytes([_HS_KEY_UPDATE, 0, 0, 1, 1 if request_update else 0])


def parse_key_update(msg: bytes) -> bool:
    """KeyUpdate mesajını (başlık dahil) ayrıştırır; update_requested döner."""
    if len(msg) != 5 or msg[0] != _HS_KEY_UPDATE or msg[1:4] != b"\x00\x00\x01":
        raise TLSProtocolError("decode_error: malformed KeyUpdate message.")
    if msg[4] not in (0, 1):
        raise TLSProtocolError("illegal_parameter: invalid KeyUpdate request_update value.")
    return msg[4] == 1


class HandshakeOrderValidator:
    """İstemci tarafı TLS 1.3 handshake mesaj sırası (RFC 8446 §A.1).

    ServerHello -> EncryptedExtensions -> [CertificateRequest] ->
    (Certificate | CompressedCertificate) -> CertificateVerify -> Finished.  Sonrasında yalnızca NewSessionTicket ve
    KeyUpdate kabul edilir. psk_accepted=True ise EE -> Finished.
    Tek bir HelloRetryRequest'e izin verilir:
    expect(2, is_hrr=True) sonrası ikinci bir ServerHello beklenir.
    Sıra dışı/tekrar mesaj -> TLSProtocolError("unexpected_message ...").
    """

    _NAMES = {
        2: "ServerHello", 4: "NewSessionTicket", 8: "EncryptedExtensions",
        11: "Certificate", 13: "CertificateRequest", 15: "CertificateVerify",
        20: "Finished", 24: "KeyUpdate", 25: "CompressedCertificate",
    }
    _TRANSITIONS = {
        "WAIT_SH": {2: "WAIT_EE"},
        "WAIT_EE": {8: "WAIT_CERT"},
        "WAIT_CERT": {11: "WAIT_CV", 25: "WAIT_CV"},
        "WAIT_CV": {15: "WAIT_FIN"},
        "WAIT_FIN": {20: "CONNECTED"},
        "CONNECTED": {4: "CONNECTED", 24: "CONNECTED"},
    }

    def __init__(self, psk_accepted: bool = False):
        self.state = "WAIT_SH"
        self.hrr_seen = False
        # RFC 8446 §4.3.2: EncryptedExtensions ile Certificate arasında EN FAZLA bir
        # CertificateRequest (mTLS). PSK devamında hiç gelmez (WAIT_FIN'de reddedilir).
        self.cert_request_seen = False
        # PSK resumption kabul edildiyse (ServerHello ext 41) sıra:
        # EE -> Finished (Certificate/CertificateVerify gönderilmez).
        # ServerHello işlendikten sonra da set edilebilir.
        self.psk_accepted = psk_accepted

    @property
    def done(self) -> bool:
        return self.state == "CONNECTED"

    def expect(self, hs_type: int, *, is_hrr: bool = False) -> str:
        if is_hrr:
            if self.state != "WAIT_SH" or hs_type != _HS_SERVER_HELLO:
                raise _unexpected("HelloRetryRequest can only come in place of the first ServerHello.")
            if self.hrr_seen:
                raise _unexpected("second HelloRetryRequest received.")
            self.hrr_seen = True
            return self.state
        if self.psk_accepted and self.state == "WAIT_EE" and hs_type == _HS_ENCRYPTED_EXTENSIONS:
            self.state = "WAIT_FIN"
            return self.state
        if hs_type == _HS_CERTIFICATE_REQUEST and self.state == "WAIT_CERT" and not self.cert_request_seen:
            self.cert_request_seen = True     # durum aynı kalır: Certificate hâlâ beklenir
            return self.state
        nxt = self._TRANSITIONS[self.state].get(hs_type)
        if nxt is None:
            name = self._NAMES.get(hs_type, f"tip {hs_type}")
            raise _unexpected(f"unexpected handshake message in state {self.state}: {name}.")
        self.state = nxt
        return nxt


def _nonce(iv: bytes, seq: int) -> bytes:
    """RFC 8446 §5.3: iv XOR (seq, 12 bayta sola sıfır doldurulmuş).

    Tamsayı XOR'u, bayt bayt üreteçten (~13 Python adımı/record) belirgin hızlıdır;
    seq 2^64'ten küçük olduğu için sonuç her zaman 12 bayta sığar."""
    return (int.from_bytes(iv, "big") ^ seq).to_bytes(len(iv), "big")


class EncryptedSocket:
    """TLS 1.3 record katmanı. AEAD şifreleme/çözme ve sequence number yönetimi."""

    def __init__(self, raw_socket: socket.socket, crypto_state: dict):
        self.raw_socket = raw_socket
        self.state = crypto_state
        # Okuma tamponu: sabit boylu, soket doğrudan içine yazar; okunmamış bayt [_r, _w) aralığında.
        # Büyük gövdede _BULK'a büyür, boşalıp küçük okumalara dönülünce eski boyuna iner.
        self._rb = memoryview(bytearray(self._BUF))
        self._r = self._w = 0
        self._full = False                      # son okuma tamponu doldurdu: çekirdekte daha var
        # AEAD nesneleri anahtar başına bir kez kurulur (OpenSSL context kurulumu
        # record başına tekrarlanmaz). Anahtar bytes'ı önbellek anahtarı olduğundan
        # anahtar değişince (handshake->app, KeyUpdate) otomatik olarak yeni nesne oluşur.
        self._cipher_cache: dict = {}
        self._post_hs_buffer = b""
        # İsteğin süreleri (transport.iotimeout.IOTimeouts; Session her istekte ayarlar).
        # None iken gönderim soketin o anki zaman aşımıyla yapılır (el sıkışma: connect).
        self.io: Optional[IOTimeouts] = None
        # HTTP/2 çoklamasında okuyan ve yazan ayrı iş parçacıklarıdır: okurken doğan gönderimler
        # (KeyUpdate yanıtı) hemen yapılmaz, yazma sırasına girer (defer(işlev)).
        self.defer: "Callable[[Callable[[], None]], None] | None" = None

    def _cipher(self, key: bytes):
        is_aes = self.state["cipher_name"].startswith("AES")
        cached = self._cipher_cache.get(key)
        if cached is None or cached[1] != is_aes:
            if len(self._cipher_cache) >= 4:
                self._cipher_cache.clear()
            cached = (PureAESGCM(key) if is_aes else PureChaCha20Poly1305(key), is_aes)
            self._cipher_cache[key] = cached
        return cached

    def _invalidate_cipher_cache(self) -> None:
        """Anahtar değiştiğinde (KeyUpdate) eski AEAD nesnelerini bırakır."""
        self._cipher_cache.clear()

    # Bir kayıt en çok 5 + 2^14 + 256 bayttır; tampon en az iki kaydı alır.
    _BUF = 36864
    _BULK = 262144

    def _recv_more(self) -> int:
        """Soketten tampona BİR okuma; gelen bayt sayısı (0: EOF)."""
        rb, r, w = self._rb, self._r, self._w
        size = self._BULK if self._full else self._BUF if r == w else len(rb)
        if size != len(rb):
            new = memoryview(bytearray(size))
            new[:w - r] = rb[r:w]
            self._rb, rb, r, w = new, new, 0, w - r
        elif r == w:
            r = w = 0
        elif len(rb) - w < 5 + MAX_CIPHERTEXT:
            rb[:w - r] = rb[r:w]
            r, w = 0, w - r
        self._r, self._w = r, w
        raw = self.raw_socket
        into = getattr(raw, "recv_into", None)
        if into is not None:
            n: int = into(rb[w:])
        else:
            data = raw.recv(len(rb) - w)
            n = len(data)
            rb[w:w + n] = data
        self._w = w + n
        self._full = w + n == len(rb)
        return n

    def _fill(self, need: int, eof_msg: str) -> None:
        """Tamponda okunmamış en az `need` bayt olana kadar soketten okur."""
        while self._w - self._r < need:
            if not self._recv_more():
                raise ConnectionResetError(eof_msg)

    def record_ready(self) -> bool:
        """Tamponda tam bir kayıt var mı (``recv_record`` soketi beklemeden döner)?"""
        rb, r = self._rb, self._r
        n = self._w - r
        return n >= 5 and n >= 5 + ((rb[r + 3] << 8) | rb[r + 4])

    def _open_buffered(self) -> Optional[bytes]:
        """Hızlı yol: tamponda hazır, dolgusuz uygulama verisi kaydını kopyalamadan çözer.
        Başka her durumda (eksik, el sıkışma, alert, sınır aşımı) hiçbir şey tüketmeden ``None``."""
        rb, r = self._rb, self._r
        n = self._w - r
        if n < 5 or rb[r] != 23 or self._post_hs_buffer:
            return None
        end = r + 5 + ((rb[r + 3] << 8) | rb[r + 4])
        state = self.state
        if end > self._w or not 17 < end - r - 5 <= MAX_CIPHERTEXT or not state.get("using_app_keys"):
            return None
        seq = state["app_server_seq_num"]
        if seq > _MAX_SEQ_NUM or not state.get("is_tls13"):
            return None
        cipher = self._cipher(state["app_server_write_key"])[0]
        try:
            pt = cipher.open(_nonce(state["app_server_write_iv"], seq), rb[r + 5:end], rb[r:r + 5].tobytes())
        except ValueError:
            return None                         # hatayı yavaş yol verir
        if pt[-1] != 23 or len(pt) > MAX_PLAINTEXT + 1:
            return None
        state["app_server_seq_num"] = seq + 1
        self._r = end
        return pt[:-1]

    def open_ready(self, dst: memoryview, pos: int, end: int) -> int:
        """Tamponda hazır bekleyen uygulama verisi kayıtlarını ``dst[pos:end]``'e art arda çözer;
        yeni ``pos``. Soketi beklemez. Kayıt ``end``'i aşacaksa ya da :meth:`_open_buffered`'ın
        bakmayacağı türdense tüketmeden durur: onu :meth:`recv_record` işler.

        Her kaydın içerik türü baytı da yazılır (sonraki kayıt üstüne yazar): ``dst[end]`` da
        yazılabilir olmalı. ``pos``'tan sonrası çöptür, doğrulanmamış kayıt artığı bile olabilir."""
        state = self.state
        if self._post_hs_buffer or not (state.get("using_app_keys") and state.get("is_tls13")):
            return pos
        open_into = self._cipher(state["app_server_write_key"])[0].open_into
        if open_into is None:                   # cryptography < 47
            return pos
        rb, r, w = self._rb, self._r, self._w
        seq = first = state["app_server_seq_num"]
        iv = int.from_bytes(state["app_server_write_iv"], "big")
        while w - r >= 5:
            size = (rb[r + 3] << 8) | rb[r + 4]
            stop, last = r + 5 + size, pos + size - 17
            if stop > w or rb[r] != 23 or last > end or not 17 < size <= MAX_CIPHERTEXT or seq > _MAX_SEQ_NUM:
                break
            try:
                open_into((iv ^ seq).to_bytes(12, "big"), rb[r + 5:stop], rb[r:r + 5], dst[pos:last + 1])
            except ValueError:
                break
            if dst[last] != 23 or size - 17 > MAX_PLAINTEXT:
                break
            pos, r, seq = last, stop, seq + 1
        if seq != first:
            self._r = r
            state["app_server_seq_num"] = seq
        return pos

    def read_body(self, out: BytesIO, need: int) -> int:
        """``Content-Length``'li büyük gövde: kayıtları doğrudan ``out``'un belleğine çözer.

        En çok ``need`` bayt ekler ve eklediğini döner. Özel işlem isteyen bir kayıtta (alert,
        KeyUpdate, dolgu, gövdeyi aşan veri) ya da EOF'ta erken döner; çağıran olağan yoldan sürdürür."""
        start = pos = cap = out.tell()
        goal = start + need
        io = self.io
        try:
            while pos < goal:
                if cap - pos <= MAX_PLAINTEXT and cap <= goal:
                    # Yer, veri geldikçe açılır: bildirilen uzunluk kadar bellek baştan ayrılmaz.
                    out.seek(cap)
                    cap += out.write(_ZEROS[:goal + 1 - cap])
                with out.getbuffer() as dst:
                    new = self.open_ready(dst, pos, min(goal, cap - 1))
                if new != pos:
                    pos = new
                elif self.record_ready():
                    break
                elif io is None or io.deadline is None:
                    if not self._recv_more():
                        break
                else:
                    t, by_total = io.limit(io.read)
                    self.raw_socket.settimeout(t)
                    try:
                        if not self._recv_more():
                            break
                    except TimeoutError as e:
                        if by_total and not is_attributed(e):
                            raise total_timeout_error() from None
                        raise
        finally:
            out.truncate(pos)
            out.seek(pos)
        return pos - start

    def wait_record(self) -> int:
        """Tamponda baştan sona bir record olana kadar okur; yükünün uzunluğu."""
        self._fill(5, "Connection lost while waiting for an encrypted TLS record!")
        rb, r = self._rb, self._r
        rec_len = (rb[r + 3] << 8) | rb[r + 4]
        if rec_len > MAX_CIPHERTEXT:
            self.close()
            raise TLSProtocolError(
                f"record_overflow: TLS record length {rec_len} > {MAX_CIPHERTEXT} (2^14+256)."
            )
        self._fill(5 + rec_len, "Connection lost while reading a TLS record body.")
        return rec_len

    def _read_raw_record(self) -> tuple[int, bytes, bytes]:
        """Telden bir ham TLS record'u okur: (rec_type, 5 baytlık header, payload)."""
        size = self.wait_record()
        r, rb = self._r, self._rb
        record_header = rb[r:r + 5].tobytes()
        payload = rb[r + 5:r + 5 + size].tobytes()
        self._r = r + 5 + size
        return record_header[0], record_header, payload

    def send_record(self, data: bytes, content_type: int = 0x17, use_app_keys: bool = True) -> None:
        if not self.state.get("is_tls13"):
            raise TLSProtocolError("Only TLS 1.3 is supported.")
        # RFC 8446 §5.1: TLSPlaintext.length <= 2^14 — büyük veriyi böl.
        limit = self.state.get("send_limit", MAX_PLAINTEXT)  # sunucunun record_size_limit'i (RFC 8449)
        if len(data) > limit:
            for i in range(0, len(data), limit):
                self._send_one_record(data[i:i + limit], content_type, use_app_keys)
            return
        self._send_one_record(data, content_type, use_app_keys)

    def _send_one_record(self, data: bytes, content_type: int, use_app_keys: bool) -> None:
        key = self.state["app_client_write_key"] if use_app_keys else self.state["client_write_key"]
        iv = self.state["app_client_write_iv"] if use_app_keys else self.state["client_write_iv"]
        seq_name = "app_client_seq_num" if use_app_keys else "client_seq_num"
        seq = self.state[seq_name]
        if seq > _MAX_SEQ_NUM:
            self.close()
            raise TLSProtocolError(
                "Send sequence number exceeded 2^64-1, connection closed (RFC 8446 §5.3)."
            )

        inner = data + bytes((content_type,))
        nonce = _nonce(iv, seq)
        header = struct.pack("!BHH", 0x17, 0x0303, len(inner) + 16)

        cipher, _is_aes = self._cipher(key)
        sealed = cipher.seal(nonce, inner, header)     # ct || tag

        self.state[seq_name] = seq + 1
        send_all(self.raw_socket, header + sealed, self.io)

    def close(self) -> None:
        try:
            self.raw_socket.close()
        except OSError as e:
            logger.debug("Error ignored while closing the socket: %s", e)

    def recv_record(self, skip_post_handshake: bool = False) -> tuple[bytes, int]:
        """Bir TLS record'u şifresini çözerek döner.

        Args:
            skip_post_handshake: Geriye uyumluluk için korunur. Application
                anahtarları devredeyken gelen handshake-tipi record'lar
                (NewSessionTicket, KeyUpdate) her zaman burada işlenir/yutulur
                ve bir sonraki record döner — KeyUpdate işlenmezse sonraki
                record'lar çözülemez.

        TLS 1.3'te handshake biter bitmez sunucu genelde bir NewSessionTicket
        (hs_type=4) gönderir; bu, application anahtarlarıyla ŞİFRELİ bir
        handshake record'udur (content_type=22). HTTP katmanı bunu bir HTTP/2
        frame ya da HTTP/1.1 yanıtı sanarsa tüm akış bozulur — length alanı
        saçmalar, "invalid literal for int" gibi hatalar çıkar. Bu yüzden
        application verisi beklerken handshake record'ları burada yutulmalıdır.
        """
        while True:
            self.wait_record()
            data = self._open_buffered()
            if data is not None:
                return data, 23
            rec_type, record_header, payload = self._read_raw_record()

            if rec_type == 20:  # change_cipher_spec — TLS 1.3 uyumluluk CCS'i (RFC 8446 §5, §D.4)
                # Yalnızca el sıkışma sırasında, bir kez, handshake parçaları arasında değilken.
                st = self.state
                check_compat_ccs(payload, seen=bool(st.get("ccs_seen")),
                                 handshake_done=bool(st.get("using_app_keys")),
                                 buffered=bool(st.get("hs_buffered")))
                st["ccs_seen"] = True
                continue
            if rec_type == 21:  # açık (şifresiz) alert
                raise TLSProtocolError(f"Plaintext (unencrypted) TLS alert received: {describe_alert(payload)}")
            if rec_type != 23:
                raise _unexpected(f"unexpected record type {rec_type} on an encrypted connection.")

            if not self.state.get("is_tls13"):
                raise TLSProtocolError("Only TLS 1.3 is supported.")

            if len(payload) < 17:
                raise TLSProtocolError("TLS record is too short for the AEAD tag, corrupted data.")

            using_app = self.state.get("using_app_keys")
            key = self.state["app_server_write_key"] if using_app else self.state["server_write_key"]
            iv = self.state["app_server_write_iv"] if using_app else self.state["server_write_iv"]
            seq_name = "app_server_seq_num" if using_app else "server_seq_num"
            seq = self.state[seq_name]
            if seq > _MAX_SEQ_NUM:
                self.close()
                raise TLSProtocolError(
                    "Receive sequence number exceeded 2^64-1, connection closed (RFC 8446 §5.3)."
                )

            nonce = _nonce(iv, seq)

            # AAD, telde GELEN record header'ının birebir kendisidir (RFC 8446 §5.2).
            # Sabit 0x17/0x0303 varsaymak, farklı legacy_record_version gönderen
            # sunucularda tag doğrulamasını hatalı biçimde başarısız kılar.
            # payload = ct || tag; AEAD doğrulaması başarısızsa seq artmaz.
            cipher, _is_aes = self._cipher(key)
            try:
                pt = cipher.open(nonce, payload, record_header)
            except ValueError as e:
                raise BadRecordMac(f"bad_record_mac: could not authenticate the TLS record ({e})") from e

            self.state[seq_name] = seq + 1

            if len(pt) > MAX_PLAINTEXT + 1:
                self.close()
                raise TLSProtocolError("record_overflow: decrypted TLSInnerPlaintext exceeds 2^14+1.")

            # TLSInnerPlaintext: content || content_type || zero-padding
            # (sondaki sıfırlar C hızında atılır; bayt bayt Python döngüsü yerine).
            stripped = pt.rstrip(b"\x00")
            if not stripped:
                raise TLSProtocolError(
                    "TLS record contains only padding and no content_type, protocol error."
                )
            inner = stripped[:-1]
            inner_type = stripped[-1]

            # Application aşamasında gelen post-handshake handshake
            # mesajlarını (NewSessionTicket=4, KeyUpdate=24) işle/yut.
            if using_app and inner_type == 22:
                self._process_post_handshake_record(inner)
                continue
            if using_app and self._post_hs_buffer:
                raise _unexpected("another record arrived before a split handshake message was complete.")

            return inner, inner_type

    def _process_post_handshake_record(self, data: bytes) -> None:
        """Bir handshake record'unu mesajlara böler; KeyUpdate record sınırında bitmeli."""
        buf = self._post_hs_buffer + data
        while len(buf) >= 4:
            hs_len = int.from_bytes(buf[1:4], "big")
            if len(buf) < 4 + hs_len:
                break
            msg, buf = buf[:4 + hs_len], buf[4 + hs_len:]
            if msg[0] == _HS_KEY_UPDATE and buf:
                raise _unexpected("KeyUpdate does not end at a record boundary.")
            self._handle_post_handshake(msg)
        self._post_hs_buffer = buf

    def _handle_post_handshake(self, msg: bytes) -> None:
        """Application aşamasında gelen tek bir handshake mesajını işler."""
        if not msg:
            return
        hs_type = msg[0]
        if hs_type == 4:      # NewSessionTicket
            self._on_new_session_ticket(msg)
            return
        if hs_type == _HS_CERTIFICATE_REQUEST:
            # Post-handshake auth desteklenmiyor; post_handshake_auth extension'ı İLAN EDİLMEZ
            # (RFC 8446 §4.2.6) -> unexpected_message alert'i ile kapat (§4.6.2).
            try:
                self._send_from_reader(lambda: self.send_record(b"\x02\x0a", content_type=0x15, use_app_keys=True))
            except Exception:  # best-effort
                pass
            raise _unexpected("CertificateRequest after the handshake: post_handshake_auth was not announced.")
        if hs_type == _HS_KEY_UPDATE:
            self._handle_key_update(msg)
            return
        raise _unexpected(f"unexpected message after the handshake hs_type={hs_type}.")

    # ---- KeyUpdate (RFC 8446 §4.6.3, §7.2) ---------------------------------
    def _handle_key_update(self, msg: bytes) -> None:
        update_requested = parse_key_update(msg)
        st = self.state
        hash_func, key_len = st["hash_func"], st["key_len"]

        st["server_ats"] = next_traffic_secret(st["server_ats"], hash_func)
        st["app_server_write_key"], st["app_server_write_iv"] = traffic_key_iv(
            st["server_ats"], key_len, hash_func
        )
        st["app_server_seq_num"] = 0
        st["key_updates_received"] = st.get("key_updates_received", 0) + 1
        self._invalidate_cipher_cache()
        logger.debug("Server KeyUpdate processed (update_requested=%s)", update_requested)

        if update_requested:
            self._send_from_reader(lambda: self.send_key_update(request_update=False))

    def _send_from_reader(self, send: "Callable[[], None]") -> None:
        if self.defer is None:
            send()
        else:
            self.defer(send)

    def send_key_update(self, request_update: bool = False) -> None:
        """Kendi KeyUpdate'imizi ESKİ anahtarla gönderir, sonra c_ats'yi yeniler."""
        st = self.state
        self.send_record(build_key_update(request_update), content_type=0x16, use_app_keys=True)
        hash_func, key_len = st["hash_func"], st["key_len"]
        st["client_ats"] = next_traffic_secret(st["client_ats"], hash_func)
        st["app_client_write_key"], st["app_client_write_iv"] = traffic_key_iv(
            st["client_ats"], key_len, hash_func
        )
        st["app_client_seq_num"] = 0
        self._invalidate_cipher_cache()


    def _on_new_session_ticket(self, msg: bytes) -> None:
        """NewSessionTicket'ları PSK resumption önbelleğine yazar (faz4).

        Yalnızca resumption bayrağı açık bir handshake'te resumption_master_secret
        türetilmişse çalışır; aksi halde bilet eskisi gibi yutulur. Bozuk bilet
        bağlantıyı düşürmez (resumption bir optimizasyondur), yalnızca loglanır.
        Bir record'da birden fazla NewSessionTicket art arda gelebilir.
        """
        session_tickets.store_new_session_tickets(
            self.state.get("ticket_cache_key"), msg, self.state.get("resumption_master_secret"),
            self.state.get("cipher_suite", 0), peer_certificate=self.state.get("peer_certificate"),
        )


def _parse_record_size_limit(hs_payload: bytes) -> int:
    """EncryptedExtensions içindeki record_size_limit (ext 28, RFC 8449); yoksa 0."""
    try:
        total = struct.unpack("!H", hs_payload[4:6])[0]
        cur, end = 6, min(6 + total, len(hs_payload))
        while cur + 4 <= end:
            et, el = struct.unpack("!HH", hs_payload[cur:cur + 4])
            cur += 4
            if et == 28:
                if el != 2:
                    raise _unexpected("decode_error: malformed record_size_limit extension.")
                return struct.unpack("!H", hs_payload[cur:cur + 2])[0]
            cur += el
    except (struct.error, IndexError):
        pass
    return 0


def _read_server_hello(raw_socket: socket.socket, allow_ccs: bool = True,
                       state: dict | None = None) -> bytes:
    """Düz (şifresiz) handshake record'larından tam ServerHello mesajını toplar.

    TLS 1.3'te ServerHello sonrasında aynı düz record'da veri kalması protokol
    ihlalidir; bu sarmalayıcı onu reddeder (TLS 1.2 için bkz. ``_read_server_hello_ex``).
    """
    msg, trailing = _read_server_hello_ex(raw_socket, allow_ccs, state)
    if trailing:
        raise _unexpected("unencrypted handshake data after ServerHello.")
    return msg


def _read_server_hello_ex(raw_socket: socket.socket, allow_ccs: bool = True,
                          state: dict | None = None) -> tuple[bytes, bytes]:
    """(ServerHello, aynı record'da onu izleyen handshake baytları). Ayrıntı: ``_read_server_hello``.

    TLS 1.2 sunucuları ServerHello'yu Certificate/ServerKeyExchange ile AYNI record'a
    koyabilir; TLS 1.2 yolu bu artık baytları devralır.

    ServerHello birden fazla record'a bölünebilir (RFC 8446 §5.1). Mesajdan
    sonra aynı düz record'da artık veri kalırsa (şifresiz EE vb.) reddedilir.
    allow_ccs: mesaj başlamadan önce gelen TEK bir uyumluluk CCS'si (0x01)
    yok sayılır (``check_compat_ccs``). ``state`` verilirse CCS görüldüğü
    ``state["ccs_seen"]``'e yazılır: el sıkışmanın geri kalanı ikinci bir CCS'i
    reddeder, TLS 1.2 seçilirse bu erken CCS de reddedilir.
    """
    buf = b""
    st: dict = state if state is not None else {}
    while True:
        header = _recv_all(raw_socket, 5)
        rec_type, _ver, rec_len = struct.unpack("!BHH", header)
        if header[:4] == b"HTTP":
            raise TLSProtocolError("Server answered with plain HTTP instead of TLS (this port may not speak TLS).")
        if rec_len > MAX_PLAINTEXT:
            raise TLSProtocolError(
                f"record_overflow: plaintext record length {rec_len} > {MAX_PLAINTEXT}."
            )
        payload = _recv_all(raw_socket, rec_len)
        if rec_type == 20 and allow_ccs:
            check_compat_ccs(payload, seen=bool(st.get("ccs_seen")), handshake_done=False,
                             buffered=bool(buf))
            st["ccs_seen"] = True
            continue
        if rec_type == 21:
            raise TLSProtocolError(f"Server refused the handshake: {describe_alert(payload)}")
        if rec_type != 22:
            raise _unexpected(f"Unexpected record type while expecting ServerHello: {rec_type}")
        if not payload:
            raise TLSProtocolError("decode_error: empty handshake record.")
        buf += payload
        if len(buf) >= 4:
            if buf[0] != _HS_SERVER_HELLO:
                raise _unexpected(f"Got handshake type {buf[0]} while expecting ServerHello (2).")
            total = 4 + int.from_bytes(buf[1:4], "big")
            if total > _MAX_SERVER_HELLO:
                raise TLSProtocolError("decode_error: ServerHello is unreasonably large.")
            if len(buf) == total:
                return buf, b""
            if len(buf) > total:
                return buf[:total], buf[total:]


_SUITE_HASH = {0x1301: hashlib.sha256, 0x1302: hashlib.sha384, 0x1303: hashlib.sha256}


def _recv_handshake_message(raw_socket: socket.socket, what: str, state: dict | None = None,
                            expect_type: int | None = None) -> bytes:
    """Şifresiz handshake record'larından TEK bir handshake mesajı okur.

    Uyumluluk CCS'ini (TLS 1.3) ``check_compat_ccs`` kurallarıyla — el sıkışma boyunca
    bir kez, ``state["ccs_seen"]`` paylaşılarak — atlar, alert'te hata verir ve birden
    çok record'a bölünmüş mesajı birleştirir. ``expect_type`` verilirse mesaj tipi,
    uzunluk alanına/gövdeye bakılmadan önce denetlenir.
    """
    buf = b""
    st: dict = state if state is not None else {}
    while True:
        header = _recv_all(raw_socket, 5)
        rec_type, _ver, rec_len = struct.unpack("!BHH", header)
        if rec_len > 16384:
            raise TLSProtocolError(f"record_overflow: plaintext record length {rec_len} > 16384.")
        payload = _recv_all(raw_socket, rec_len)
        if rec_type == 20:
            # HRR'den sonra sunucu sahte CCS gönderebilir (RFC 8446 §D.4).
            check_compat_ccs(payload, seen=bool(st.get("ccs_seen")), handshake_done=False,
                             buffered=bool(buf))
            st["ccs_seen"] = True
            continue
        if rec_type == 21:
            raise TLSProtocolError(f"Server refused the handshake: {describe_alert(payload)}")
        if rec_type != 22:
            raise TLSProtocolError(f"Unexpected record type while expecting {what}: {rec_type}")
        if not payload:
            raise TLSProtocolError("decode_error: empty handshake record.")
        buf += payload
        if len(buf) >= 4:
            if expect_type is not None and buf[0] != expect_type:
                raise _unexpected(f"Got handshake type {buf[0]} while expecting {what} ({expect_type}).")
            hs_len = struct.unpack("!I", b"\x00" + buf[1:4])[0]
            if hs_len > _MAX_SERVER_HELLO:
                raise TLSProtocolError(f"decode_error: {what} is unreasonably large ({hs_len} bytes).")
            if len(buf) >= 4 + hs_len:
                if len(buf) > 4 + hs_len:
                    raise TLSProtocolError(f"unexpected extra data in the same record as {what}.")
                return buf


def _handle_hrr(raw_socket: socket.socket, impersonator: TLSImpersonator,
                client_hello1: bytes, hrr_msg: bytes, state: dict | None = None):
    """HelloRetryRequest'i işler (RFC 8446 §4.1.4) ve 2. ServerHello'yu döner.

    Args:
        client_hello1: ilk ClientHello handshake mesajı (record başlığı HARİÇ).
        hrr_msg: HRR handshake mesajı (4 byte başlık DAHİL).

    Döner: (server_hello2_msg, transcript_bytes, hrr_info). transcript_bytes
    = message_hash(CH1) || HRR || CH2 || ServerHello2 — §4.4.1.
    """
    if hrr_msg[0] != 2:
        raise TLSProtocolError("HelloRetryRequest handshake type is not ServerHello (2).")
    try:
        hrr = parse_hrr(hrr_msg[4:])
    except ValueError as e:
        raise TLSProtocolError(f"Malformed HelloRetryRequest: {e}") from e

    if hrr.selected_version != 0x0304:
        raise TLSProtocolError("HelloRetryRequest did not select TLS 1.3 (supported_versions).")
    hash_func = _SUITE_HASH.get(hrr.cipher_suite)
    if hash_func is None:
        raise TLSProtocolError(
            f"HelloRetryRequest selected an unsupported cipher suite: 0x{hrr.cipher_suite:04x}"
        )
    group = hrr.selected_group
    if group is None and hrr.cookie is None:
        # §4.1.4: CH1'de hiçbir değişikliğe yol açmayacak HRR → illegal_parameter
        raise TLSProtocolError("HelloRetryRequest has neither a key_share group nor a cookie.")
    if group is None:
        # Yalnızca cookie istendi: aynı key_share'lerle tekrar dene.
        groups = impersonator.key_shares.groups
        group = groups[0]
        if len(groups) != 1:
            raise TLSProtocolError("A cookie-only HRR is not supported with multiple key_shares.")
    else:
        if group in impersonator.key_shares.groups:
            raise TLSProtocolError(
                f"HelloRetryRequest asked for a group ({group_name(group)}) whose key_share we already "
                f"sent, protocol violation (illegal_parameter)."
            )
        if group not in impersonator.advertised_groups():
            raise TLSProtocolError(
                f"HelloRetryRequest asked for a group that supported_groups did not announce: "
                f"{group_name(group)}, protocol violation (illegal_parameter)."
            )
        if not is_supported_group(group):
            raise TLSProtocolError(
                f"Server asked for group {group_name(group)} with HelloRetryRequest; the profile "
                f"announces it but this client does not implement it "
                f"(supported: {supported_group_names()})."
            )

    ch2_record = impersonator.build_retry_client_hello(group, hrr.cookie)
    # Middlebox uyumluluk modu (RFC 8446 §D.4): Chrome 2. ClientHello'dan hemen
    # önce sahte bir change_cipher_spec gönderir.
    raw_socket.sendall(b"\x14\x03\x03\x00\x01\x01" + ch2_record)

    sh2 = _recv_handshake_message(raw_socket, "second ServerHello", state, expect_type=_HS_SERVER_HELLO)
    if sh2[0] != 2 or len(sh2) < 4 + 35:
        raise TLSProtocolError("Expected a ServerHello after HRR.")
    if is_hello_retry_request(sh2[6:38]):
        raise TLSProtocolError(
            "Server sent a second HelloRetryRequest; handshake ended as RFC 8446 §4.1.4 "
            "requires (unexpected_message)."
        )
    transcript = message_hash(hash_func, client_hello1) + hrr_msg + ch2_record[5:] + sh2
    return sh2, transcript, hrr


class TLSAdapter:
    @staticmethod
    def negotiate(raw_socket: socket.socket, host: str, profile_name: str, *,
                  ca_path: str | None = None, port: int | None = None,
                  legacy_tls: bool = False, client_cert=None,
                  alpn: list[str] | None = None) -> EncryptedSocket:
        """ca_path: None -> certifi + sistem CA'ları; aksi halde YALNIZCA o PEM dosyası.

        legacy_tls: eski sunucu uyumluluk modu (varsayılan False = davranış değişmez);
        bkz. security/tls12_legacy.py.

        client_cert: security.client_cert.ClientCert (mTLS). CertificateRequest gelirse
        Certificate + CertificateVerify gönderilir (uygun şema yoksa boş Certificate).
        Kimliği PSK bilet önbelleği anahtarına girer.

        alpn: profilin ALPN listesini geçersiz kılar (ör. WebSocket için
        ``["http/1.1"]``; h2 üzerinden HTTP/1.1 Upgrade yapılamaz). None = profilinki.
        """
        impersonator = TLSImpersonator(host, profile=profile_name, legacy_tls=legacy_tls)
        if alpn is not None:
            impersonator.profile = dict(impersonator.profile, alpn=list(alpn))

        # PSK resumption (faz4) — VARSAYILAN KAPALI; bkz. session_tickets.enable_resumption.
        ticket_key = None
        if session_tickets.resumption_enabled():
            # Hedef port: proxy tünelinde getpeername() PROXY'nin portunu verir; bu
            # yüzden çağıran hedef portu ``port=`` ile geçirmeli (bilet anahtarı).
            peer_port = port
            if peer_port is None:
                try:
                    peer_port = raw_socket.getpeername()[1]
                except (OSError, IndexError, TypeError):
                    peer_port = None
            ticket_key = session_tickets.resumption_key(
                host, peer_port, ca_path,
                *((client_cert.identity,) if client_cert is not None else ()))
        resumption_on = ticket_key is not None
        record_bytes, priv_key, _c_rand, ticket = session_tickets.begin_resumption(
            impersonator, ticket_key)
        sent_session_id = _client_hello_session_id(record_bytes)

        raw_socket.sendall(record_bytes)

        state = {
            "is_tls13": False,
            "using_app_keys": False,
            "client_seq_num": 0,
            "server_seq_num": 0,
            "app_client_seq_num": 0,
            "app_server_seq_num": 0,
            "handshake_messages": record_bytes[5:],
            "cipher_name": "CHACHA20-POLY1305",
            "key_len": 32,
            "alpn": "",
        }
        esock = EncryptedSocket(raw_socket, state)
        order = HandshakeOrderValidator()

        # ---- ServerHello ---------------------------------------------------
        server_hello_payload, sh_trailing = _read_server_hello_ex(raw_socket, state=state)

        # TLS 1.2 seçildiyse (legacy_version 0x0303, supported_versions ≠ 0x0304)
        # güvenli TLS 1.2 alt kümesine dallan (bkz. security/tls12.py).
        from . import tls12
        if tls12.is_tls12_server_hello(server_hello_payload):
            if state.get("ccs_seen"):
                # Uyumluluk CCS'i yalnızca TLS 1.3'e özgü (RFC 8446 §D.4); TLS 1.2'de CCS ancak
                # istemci uçuşundan sonra geçerlidir (RFC 5246 §7.1).
                raise _unexpected("ChangeCipherSpec received before a TLS 1.2 ServerHello.")
            return tls12.negotiate_tls12(
                raw_socket, host, record_bytes, server_hello_payload, sh_trailing, ca_path=ca_path,
                legacy_tls=legacy_tls,
                client_cert=client_cert,
            )
        if sh_trailing:
            raise _unexpected("unencrypted handshake data after ServerHello.")
        sh = parse_server_hello(server_hello_payload, sent_session_id)

        hrr = None
        if sh["is_hrr"]:
            order.expect(_HS_SERVER_HELLO, is_hrr=True)
            server_hello_payload, transcript, hrr = _handle_hrr(
                raw_socket, impersonator, record_bytes[5:], server_hello_payload, state
            )
            sh = parse_server_hello(server_hello_payload, sent_session_id)
            order.expect(_HS_SERVER_HELLO)
            state["handshake_messages"] = transcript
        else:
            order.expect(_HS_SERVER_HELLO)
            state["handshake_messages"] += server_hello_payload

        cipher_suite = sh["cipher_suite"]
        check_offered_suite(cipher_suite, record_bytes[5:])
        state["cipher_name"], state["key_len"], hash_func = suite_params(cipher_suite)
        state["hash_func"] = hash_func

        if hrr is not None and cipher_suite != hrr.cipher_suite:
            raise TLSProtocolError(
                "ServerHello after HRR selected a different cipher suite, protocol violation."
            )
        psk_selected = sh["selected_identity"]
        selected_group = sh["selected_group"]
        server_pub = sh["server_pub"]
        if not server_pub or selected_group is None:
            raise TLSProtocolError(
                "ServerHello has no valid key_share, the handshake cannot be completed."
            )
        if hrr is not None and hrr.selected_group is not None and selected_group != hrr.selected_group:
            raise TLSProtocolError(
                "ServerHello after HRR selected a group other than the one HRR asked for."
            )

        try:
            psk_accepted = session_tickets.check_psk_selection(
                ticket, psk_selected, cipher_suite, hrr is not None)
        except session_tickets.PskViolation as e:
            raise TLSProtocolError(str(e)) from e
        order.psk_accepted = psk_accepted

        state["is_tls13"] = True
        state["key_share_group"] = selected_group
        state["hello_retry"] = hrr is not None

        # ---- Handshake anahtarları ------------------------------------------
        try:
            shared = impersonator.key_shares.shared_secret(selected_group, server_pub)
        except ValueError as e:
            raise TLSProtocolError(f"could not process the key_share ({group_name(selected_group)}): {e}") from e
        t_hash = hash_func(state["handshake_messages"]).digest()
        if psk_accepted:
            hs, ck, civ, sk, siv, c_hts, s_hts = session_tickets.derive_handshake_keys_psk(
                ticket.psk, shared, t_hash, state["key_len"], hash_alg=hash_func
            )
            state["peer_certificate"] = ticket.peer_certificate
            state["resumed"] = True
            logger.debug("PSK resumption accepted: host=%s", host)
        else:
            hs, ck, civ, sk, siv, c_hts, s_hts = PureCryptoEngine.derive_tls13_keys(
                shared, t_hash, state["key_len"], hash_alg=hash_func
            )
        state.update({
            "client_write_key": ck, "client_write_iv": civ,
            "server_write_key": sk, "server_write_iv": siv,
            "client_hts": c_hts, "server_hts": s_hts,
            "handshake_secret": hs,
        })

        # ---- Şifreli handshake akışı -----------------------------------------
        # Sıra HandshakeOrderValidator ile zorunlu kılınır:
        # EE -> (Certificate | CompressedCertificate) -> CertificateVerify -> Finished
        handshake_buffer = b""
        leaf_cert = None
        send_client_ee = False
        cert_req = None

        while not order.done:
            # recv_record, yarım bir handshake mesajı tamponlanmışken araya giren CCS'i reddeder.
            state["hs_buffered"] = bool(handshake_buffer)
            msg, m_type = esock.recv_record()
            if m_type == 21:
                raise TLSProtocolError(f"Encrypted TLS alert from the server: {describe_alert(bytes(msg))}")
            if m_type != 22:
                raise _unexpected(
                    f"record with content_type={m_type} received before the end of the handshake."
                )

            handshake_buffer += msg
            while len(handshake_buffer) >= 4 and not order.done:
                hs_type = handshake_buffer[0]
                hs_len = struct.unpack("!I", b"\x00" + handshake_buffer[1:4])[0]
                if len(handshake_buffer) < 4 + hs_len:
                    break
                hs_payload = handshake_buffer[:4 + hs_len]
                handshake_buffer = handshake_buffer[4 + hs_len:]

                # Sıra kontrolü — mesaj işlenmeden ÖNCE.
                order.expect(hs_type)

                # ÖNEMLİ: transcript hash'i bu mesaj EKLENMEDEN önce alınmalı.
                # CertificateVerify kendisinden ÖNCEKİ transcript'i imzalar;
                # Finished da kendisinden öncekinin MAC'ini taşır.
                transcript_before = hash_func(state["handshake_messages"]).digest()
                state["handshake_messages"] += hs_payload

                if hs_type == _HS_ENCRYPTED_EXTENSIONS:
                    state["alpn"] = check_offered_alpn(
                        hs_payload, impersonator.profile.get("alpn", ()))
                    send_client_ee = alps_accepted(
                        impersonator.alps_advertised, hs_payload, state["alpn"],
                        impersonator.alps_codepoint)
                    try:
                        retry_configs(hs_payload)       # ECH GREASE yanıtı: yalnızca biçim denetimi
                    except ValueError as e:
                        raise TLSProtocolError(f"decode_error: malformed retry_configs: {e}") from e
                    rsl = _parse_record_size_limit(hs_payload)
                    if rsl:
                        if rsl < 64:  # RFC 8449 §4
                            raise TLSProtocolError(f"illegal_parameter: record_size_limit={rsl} < 64")
                        # TLS 1.3'te sınır içerik tipi baytını da kapsar
                        state["send_limit"] = min(MAX_PLAINTEXT, rsl - 1)

                elif hs_type == _HS_CERTIFICATE_REQUEST:
                    # RFC 8446 §4.3.2 (sıra/tekrar order.expect ile zaten denetlendi)
                    try:
                        cert_req = mtls.parse_certificate_request_13(hs_payload)
                    except mtls.MtlsProtocolError as e:
                        raise TLSProtocolError(str(e)) from e

                elif hs_type in (_HS_CERTIFICATE, _HS_COMPRESSED_CERTIFICATE, _HS_CERTIFICATE_VERIFY) \
                        and psk_accepted:
                    raise TLSProtocolError(
                        "Server sent Certificate/CertificateVerify in a session resumed with a PSK, "
                        "protocol violation (RFC 8446 §4.4.2)."
                    )

                elif hs_type in (_HS_CERTIFICATE, _HS_COMPRESSED_CERTIFICATE):
                    if hs_type == _HS_COMPRESSED_CERTIFICATE:
                        try:
                            effective_payload = decompress_certificate_message(hs_payload)
                        except CertificateDecompressionError as e:
                            # RFC 8879 §4: fatal alert (istemci handshake anahtarıyla), sonra kapat.
                            try:
                                esock.send_record(bytes((2, e.alert)), content_type=0x15,
                                                  use_app_keys=False)
                            except OSError as se:     # best-effort; asıl hata maskelenmez
                                logger.debug("Could not send the certificate decompression alert: %s", se)
                            raise TLSProtocolError(f"Could not decompress the compressed certificate: {e}") from e
                    else:
                        effective_payload = hs_payload

                    try:
                        leaf_cert = validate_server_certificate(effective_payload, host, ca_path=ca_path)
                    except CertificateValidationError as e:
                        raise TLSProtocolError(
                            f"TLS certificate verification failed, the connection is not secure, "
                            f"possible MITM attack: {e}"
                        ) from e
                    state["peer_certificate"] = leaf_cert

                elif hs_type == _HS_CERTIFICATE_VERIFY:
                    try:
                        scheme = verify_certificate_verify(
                            hs_payload, leaf_cert, transcript_before,
                            offered_schemes=impersonator.profile.get("signature_algorithms"))
                    except CertificateValidationError as e:
                        raise TLSProtocolError(f"TLS authentication failed: {e}") from e
                    logger.debug("CertificateVerify verified (scheme=0x%04x)", scheme)

                elif hs_type == _HS_FINISHED:
                    # RFC 8446 §4.4.4 — server Finished doğrulaması
                    hash_len = hash_func().digest_size
                    s_fin_key = PureCryptoEngine.tls13_hkdf_expand_label(
                        state["server_hts"], "finished", b"", hash_len, hash_alg=hash_func
                    )
                    expected = hmac.new(s_fin_key, transcript_before, hash_func).digest()
                    if not hmac.compare_digest(expected, hs_payload[4:]):
                        raise TLSProtocolError(
                            "The server's Finished MAC does not match: we do not agree on the handshake "
                            "transcript. This is a sign of interception or modified data; "
                            "connection refused."
                        )
                    logger.debug("Server Finished verified")

            if order.done and handshake_buffer:
                # Finished anahtar değişiminden önce record sınırında bitmeli (§5.1).
                raise _unexpected("extra handshake data after Finished in the same record.")

        # ---- Client EncryptedExtensions (ALPS) + Client Finished ----------------
        hash_len = hash_func().digest_size
        # Application secret'lar transcript'i SERVER Finished'a kadar kapsar.
        t_hash = hash_func(state["handshake_messages"]).digest()
        if send_client_ee:
            # Sunucu ALPS'i kabul etti: istemci EE'yi Finished'tan önce yollar
            # (transcript'e girer; Finished MAC'i onu da kapsar).
            client_ee = build_client_encrypted_extensions(codepoint=impersonator.alps_codepoint)
            esock.send_record(client_ee, content_type=0x16, use_app_keys=False)
            state["handshake_messages"] += client_ee
        if cert_req is not None:
            # RFC 8446 §4.4.2-4.4.3: Certificate [+ CertificateVerify], Finished'tan ÖNCE.
            # Uygun sertifika/şema yoksa boş Certificate (sunucu karar verir). Mantık saf
            # fonksiyonlarda (security/mtls.py); async çekirdekle ortak.
            auth_msgs, auth_scheme = mtls.client_auth_flight_13(
                client_cert, cert_req, hash_func, state["handshake_messages"])
            for m in auth_msgs:
                esock.send_record(m, content_type=0x16, use_app_keys=False)
                state["handshake_messages"] += m
            state["client_signature_scheme"] = auth_scheme
            state["client_cert_sent"] = auth_scheme is not None
        f_key = PureCryptoEngine.tls13_hkdf_expand_label(
            state["client_hts"], "finished", b"", hash_len, hash_alg=hash_func
        )
        mac = hmac.new(f_key, hash_func(state["handshake_messages"]).digest(), hash_func).digest()
        finished_msg = b"\x14" + struct.pack("!I", len(mac))[1:] + mac

        esock.send_record(finished_msg, content_type=0x16, use_app_keys=False)

        if resumption_on:
            state["resumption_master_secret"] = session_tickets.derive_resumption_master_secret(
                state["handshake_secret"],
                hash_func(state["handshake_messages"] + finished_msg).digest(),
                hash_alg=hash_func,
            )
            state["cipher_suite"] = cipher_suite
            state["ticket_cache_key"] = ticket_key

        # ---- Application anahtarları -------------------------------------------
        ak, aiv, ask_key, asiv, c_ats, s_ats = PureCryptoEngine.derive_application_keys(
            state["handshake_secret"], t_hash, state["key_len"], hash_alg=hash_func
        )
        state.update({
            "app_client_write_key": ak, "app_client_write_iv": aiv,
            "app_server_write_key": ask_key, "app_server_write_iv": asiv,
            "client_ats": c_ats, "server_ats": s_ats,
            "key_updates_received": 0,
            "using_app_keys": True,
        })

        logger.debug(
            "TLS 1.3 handshake complete: host=%s suite=0x%04x alpn=%r",
            host, cipher_suite, state["alpn"],
        )
        return esock
