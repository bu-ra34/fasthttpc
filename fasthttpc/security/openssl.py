"""
fasthttpc — sistem OpenSSL'i ile TLS (``impersonate=None``).

Kütüphanenin kendi TLS yığını yerine Python'un ``ssl`` modülünü (sistem OpenSSL'i)
kullanır: tarayıcı parmak izi yoktur, karşılığında el sıkışmanın ve kayıt katmanının
tamamı OpenSSL'indir. Senkron ``Session``, ``AsyncSession`` ve DoH aynı bağlamı paylaşır.

Güven kökleri kendi yığınınkiyle aynıdır (``verify=True``: certifi + dağıtımın paketi +
Windows/macOS deposu; ``verify="ca.pem"``: yalnızca o dosya).
"""
from __future__ import annotations

import functools
import os
import secrets
import socket
import ssl
import tempfile
from typing import TYPE_CHECKING, Any, Optional, Sequence

from ..exceptions import CertificateError
from ..transport.iotimeout import IOTimeouts, send_all
from . import cert_validator

if TYPE_CHECKING:
    from .client_cert import ClientCert

ALPN_DEFAULT = ("h2", "http/1.1")

# Python'un varsayılan listesi (Modules/_ssl.c). Dağıtımın derlediği Python (ör. Ubuntu'nun 3.12'si)
# onun yerine OpenSSL'in geniş listesini kullanabilir: statik RSA (ileri gizlilik yok) ve SHA-1 MAC
# her derlemede kapalı kalsın diye açıkça verilir. SECLEVEL yazılmaz: sistemin ayarı neyse o kalır.
_CIPHERS = "ECDH+AESGCM:ECDH+CHACHA20:ECDH+AES:DHE+AES:!aNULL:!eNULL:!aDSS:!SHA1:!AESCCM"
# Aynı liste + statik RSA; SECLEVEL 1: 1024 bit/SHA-1 sertifikalar.
_LEGACY_CIPHERS = ("@SECLEVEL=1:ECDH+AESGCM:ECDH+CHACHA20:ECDH+AES:DHE+AES:"
                   "RSA+AESGCM:RSA+AES:!aNULL:!eNULL:!aDSS:!AESCCM")
_OP_LEGACY_SERVER_CONNECT = 0x4            # ssl.OP_LEGACY_SERVER_CONNECT (Python 3.12+)


def _new_context(file_keys: "tuple[Any, ...]", os_ders: "tuple[bytes, ...]", alpn: "tuple[str, ...]",
                 legacy_tls: bool) -> ssl.SSLContext:
    first, *rest = (k[0] for k in file_keys)
    # create_default_context: CERT_REQUIRED, check_hostname, Python'un güvenli varsayılanları.
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=first)
    for path in rest:
        ctx.load_verify_locations(cafile=path)
    for der in os_ders:
        try:
            ctx.load_verify_locations(cadata=der)
        except ssl.SSLError:               # OpenSSL'in ayrıştıramadığı tek kök hepsini düşürmesin
            continue
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if legacy_tls:
        ctx.set_ciphers(_LEGACY_CIPHERS)
        ctx.options |= _OP_LEGACY_SERVER_CONNECT
    else:
        ctx.set_ciphers(_CIPHERS)
    ctx.set_alpn_protocols(list(alpn))
    return ctx


_cached_context = functools.lru_cache(maxsize=16)(_new_context)


def client_context(ca_path: "Optional[str]" = None, alpn: "Sequence[str]" = ALPN_DEFAULT,
                   legacy_tls: bool = False, client_cert: "Optional[ClientCert]" = None) -> ssl.SSLContext:
    """Paylaşılan (önbellekli) istemci bağlamı. CA dosyası değişirse yeniden kurulur."""
    paths = cert_validator._default_ca_paths() if ca_path is None else (os.fspath(ca_path),)
    keys = tuple(cert_validator._file_fingerprint(p) for p in paths)
    key = (keys, cert_validator.os_roots() if ca_path is None else (), tuple(alpn), legacy_tls)
    try:
        base = _cached_context(*key)
    except (OSError, ValueError) as e:
        raise CertificateError(f"Could not load the CA bundle ({', '.join(paths)}): {e}") from e
    if client_cert is None:
        return base
    # Özel anahtar taşıyan bağlam sertifikayla birlikte yaşar; close() onu da bırakır.
    ctx: ssl.SSLContext = client_cert._openssl_context(key, lambda: _with_client_cert(_new_context(*key), client_cert))
    return ctx


def _with_client_cert(ctx: ssl.SSLContext, cert: "ClientCert") -> ssl.SSLContext:
    """``ssl`` istemci anahtarını yalnızca DOSYADAN okur: rastgele parolayla şifrelenmiş anahtar
    0600 izinli geçici dosyaya yazılır, yüklenir ve hemen silinir; parola diske hiç yazılmaz."""
    password = secrets.token_bytes(32).hex()
    pem = cert._export_pem(password.encode())
    fd, path = tempfile.mkstemp(prefix="fasthttpc-")        # mkstemp: 0600
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(pem)
        ctx.load_cert_chain(path, password=password)
    finally:
        os.unlink(path)
    return ctx


class NestedTLSSocket:
    """TLS içinde TLS: ``https://`` proxy'sinin tünelinde hedefle OpenSSL TLS'i.

    ``SSLContext.wrap_socket`` dosya numarasına doğrudan yazar, yani dıştaki TLS'i atlar; burada
    OpenSSL bellek tamponlarıyla çalışır, şifreli baytları ``outer`` taşır. Engellemesiz kipte
    ``ssl.SSLSocket`` gibi davranır: :meth:`send` ``SSLWant*Error`` verdiyse AYNI veriyle
    yinelenmelidir (veri bir kez şifrelenir), bkz. ``DuplexSocket``."""

    def __init__(self, outer: ssl.SSLSocket, ctx: ssl.SSLContext, server_hostname: str):
        self.outer = outer
        self._in, self._out = ssl.MemoryBIO(), ssl.MemoryBIO()
        self._tls = ctx.wrap_bio(self._in, self._out, server_hostname=server_hostname)
        self._unsent = b""                      # şifrelenmiş, dış soketin henüz almadığı baytlar
        self._taken = 0                         # şifrelendi ama tamamı gitmedi: yinelenen send() boyu
        while True:
            try:
                self._tls.do_handshake()
                break
            except ssl.SSLWantReadError:
                self._flush()
                self._fill()
            except ssl.SSLError:
                try:
                    self._flush()               # karşı tarafa alert
                except OSError:
                    pass
                raise
        self._flush()

    def _flush(self) -> None:
        while True:
            if not self._unsent:
                self._unsent = self._out.read()
                if not self._unsent:
                    return
            # Hata olursa aynı baytlar aynı uzunlukta yeniden denenir (OpenSSL'in koşulu).
            self._unsent = self._unsent[self.outer.send(self._unsent):]

    def _fill(self) -> None:
        data = self.outer.recv(65536)
        if data:
            self._in.write(data)
        else:
            self._in.write_eof()

    def recv(self, n: int) -> bytes:
        while True:
            try:
                data = self._tls.read(n)
            except ssl.SSLWantReadError:
                self._flush()
                self._fill()
                continue
            if self._out.pending:               # ör. KeyUpdate yanıtı
                try:
                    self._flush()
                except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
                    pass                        # sonraki çağrı gönderir
            return data

    def send(self, data: "bytes | bytearray | memoryview") -> int:
        if not self._taken:
            self._flush()
            self._taken = self._tls.write(data[:16384])
        self._flush()
        n, self._taken = self._taken, 0
        return n

    def sendall(self, data: "bytes | bytearray | memoryview") -> None:
        view, off = memoryview(data), 0
        while off < len(view):
            off += self.send(view[off:])

    def pending(self) -> int:
        return self._tls.pending() + self._in.pending

    def cipher(self) -> Any:
        return self._tls.cipher()

    def selected_alpn_protocol(self) -> "Optional[str]":
        return self._tls.selected_alpn_protocol()

    def __getattr__(self, name: str) -> Any:    # fileno, settimeout, setblocking, close, ...
        return getattr(self.outer, name)


class OpenSSLSocket:
    """``ssl.SSLSocket`` üzerinde ``EncryptedSocket`` uyumlu ince arayüz."""

    __slots__ = ("raw_socket", "io", "state")

    def __init__(self, sock: "ssl.SSLSocket | NestedTLSSocket", legacy_tls: bool = False):
        self.raw_socket: Any = sock
        # İsteğin süreleri (Session her istekte ayarlar; bkz. transport.iotimeout).
        self.io: "Optional[IOTimeouts]" = None
        self.state: "dict[str, Any]" = connection_state(sock, legacy_tls)

    def send_record(self, data: bytes, content_type: int = 0x17, use_app_keys: bool = True) -> None:
        send_all(self.raw_socket, data, self.io)

    def recv_record(self, skip_post_handshake: bool = False) -> "tuple[bytes, int]":
        """``(veri, 23)``; close_notify geldiyse ``(b"", 23)``. close_notify'sız kapanış
        kendi yığındaki gibi ``ConnectionResetError``'dır (kesilme saldırısı gizlenmez)."""
        try:
            return self.raw_socket.recv(16384), 23          # OpenSSL en çok bir kayıt (16 KB) verir
        except ssl.SSLEOFError as e:
            raise ConnectionResetError("Connection lost while waiting for an encrypted TLS record!") from e

    def stray_data(self) -> bool:
        """Yanıt bittikten sonra elde kalan uygulama verisi var mı (bkz. ``EncryptedSocket``)?"""
        return bool(self.raw_socket.pending())

    def close(self) -> None:
        self.raw_socket.close()


def connection_state(sock: "ssl.SSLSocket | ssl.SSLObject | NestedTLSSocket", legacy_tls: bool = False) -> "dict[str, Any]":
    """``Response.tls_info`` ve ALPN için ortak durum sözlüğü."""
    name, version, _bits = sock.cipher() or ("", "", 0)
    tls13 = version == "TLSv1.3"
    return {
        "is_tls13": tls13, "is_tls12": not tls13, "suite_name": name,
        "cipher_suite": None, "alpn": sock.selected_alpn_protocol() or "",
        "forward_secret": tls13 or name.startswith(("ECDHE-", "DHE-")),
        "legacy_tls": legacy_tls and not tls13,
    }


def negotiate(raw_socket: socket.socket, host: str, profile_name: "Optional[str]" = None, *,
              ca_path: "Optional[str]" = None, port: "Optional[int]" = None, legacy_tls: bool = False,
              client_cert: "Optional[ClientCert]" = None, alpn: "Optional[Sequence[str]]" = None) -> OpenSSLSocket:
    """``TLSAdapter.negotiate`` ile aynı çağrı biçimi; el sıkışmayı OpenSSL yapar."""
    ctx = client_context(ca_path, ALPN_DEFAULT if alpn is None else alpn, legacy_tls, client_cert)
    server = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    if isinstance(raw_socket, ssl.SSLSocket):           # https:// proxy'sinin tüneli
        return OpenSSLSocket(NestedTLSSocket(raw_socket, ctx, server), legacy_tls)
    return OpenSSLSocket(ctx.wrap_socket(raw_socket, server_hostname=server,
                                         suppress_ragged_eofs=False), legacy_tls)
