"""
fasthttpc — proxy tünelleri (HTTP CONNECT ve SOCKS5).

Proxy yalnızca TCP baytlarını taşır; TLS (ve tarayıcı parmak izi) her zaman
tünelin İÇİNDE fasthttpc'nin kendi TLS 1.3 yığınıyla kurulur. Bu yüzden proxy
TLS'i göremez/değiştiremez ve sertifika doğrulaması hedef host'a karşı yapılır.

Desteklenen proxy URL'leri:
  http://[user:pass@]host[:port]     — HTTP CONNECT (Proxy-Authorization: Basic)
  https://[user:pass@]host[:port]    — aynısı, proxy'nin kendisine TLS ile bağlanılır
  socks5://[user:pass@]host[:port]   — SOCKS5 (RFC 1928), no-auth veya
  socks5h://...                        kullanıcı/parola (RFC 1929)

SOCKS5'te hedef adı her zaman DOMAIN (ATYP=3) olarak gönderilir, yani DNS
çözümlemesi proxy tarafında yapılır (yerel DNS sızıntısı olmaz). Hedef bir IP
literal'i ise ATYP=1/4 kullanılır.

``https://`` proxy'sine TLS'i sistem OpenSSL'i kurar (curl'deki gibi tarayıcı parmak izi
yoktur): sertifika ve ad, oturumun ``verify`` kökleriyle PROXY'nin adına karşı doğrulanır,
istemci sertifikası (``cert=``) proxy'ye gönderilmez. Hedefin TLS'i bunun içinde uçtan uca kalır.

Düz ``http://`` hedefler HTTP proxy'si üzerinden CONNECT ile DEĞİL, mutlak biçimli
istek satırıyla (``GET http://host/yol HTTP/1.1``, RFC 9112 §3.2.2) gönderilir
(requests/httpx gibi); SOCKS5'te tünelin içinde düz HTTP konuşulur.

Ortam değişkenleri (``trust_env=True``): ``HTTP_PROXY`` / ``HTTPS_PROXY`` /
``ALL_PROXY`` / ``NO_PROXY`` (küçük harfli biçimleri önceliklidir) — bkz.
:func:`environ_proxies`, :func:`proxy_bypass`, :func:`select_proxy`.
"""
from __future__ import annotations

import functools
import base64
import ipaddress
import os
import socket
import ssl
import struct
from dataclasses import dataclass
from typing import Container, Mapping, Optional, Union
from urllib.parse import unquote, urlsplit

from .._log import get_logger
from ..exceptions import ProxyError
from .happy_eyeballs import CONNECTION_ATTEMPT_DELAY, create_connection
from .iotimeout import IOTimeouts, send_all

logger = get_logger("proxy")

_MAX_CONNECT_RESPONSE = 64 * 1024


@dataclass(frozen=True)
class ProxyConfig:
    scheme: str            # "http" | "https" | "socks5" | "socks5h"
    host: str
    port: int
    username: Optional[str] = None
    password: Optional[str] = None

    def __repr__(self) -> str:  # parolayı loglara sızdırma
        auth = f"{self.username}:***@" if self.username else ""
        return f"ProxyConfig({self.scheme}://{auth}{self.host}:{self.port})"

    @property
    def is_http(self) -> bool:
        """HTTP konuşan proxy (``http://`` ya da ``https://``): CONNECT ve mutlak biçimli istek."""
        return self.scheme in ("http", "https")


_DEFAULT_PORTS = {"http": 8080, "https": 443, "socks5": 1080, "socks5h": 1080}


def parse_proxy_url(url: str) -> ProxyConfig:
    parts = urlsplit(url)
    scheme = (parts.scheme or "").lower()
    if scheme not in _DEFAULT_PORTS:
        raise ValueError(f"Unsupported proxy scheme: {url!r} (http, https, socks5, socks5h)")
    if not parts.hostname:
        raise ValueError(f"No host in the proxy URL: {url!r}")
    return ProxyConfig(
        scheme=scheme,
        host=parts.hostname,
        port=parts.port or _DEFAULT_PORTS[scheme],
        username=unquote(parts.username) if parts.username is not None else None,
        password=unquote(parts.password) if parts.password is not None else None,
    )


ProxySpec = Union[None, str, ProxyConfig, Mapping[str, Optional[str]]]


def resolve_proxy(proxies: ProxySpec, target_scheme: str = "https") -> Optional[ProxyConfig]:
    """``proxy=``/``proxies=`` değerinden hedef şema için ProxyConfig seçer.

    proxies: None, tek URL / ProxyConfig, ya da requests tarzı sözlük
    ({"https": "...", "http": "...", "all": "..."}).
    """
    if proxies is None:
        return None
    if isinstance(proxies, ProxyConfig):
        return proxies
    if isinstance(proxies, str):
        return parse_proxy_url(proxies)
    url = proxies.get(target_scheme) or proxies.get("all")
    return parse_proxy_url(url) if url else None


# ---- ortam değişkenleri (trust_env) ---------------------------------------------

@dataclass(frozen=True)
class EnvProxies:
    """Ortamdan okunan proxy ayarları (bkz. :func:`environ_proxies`).

    ``proxies``: şema (``http`` | ``https`` | ``all``) -> proxy URL'i;
    ``sources``: şema -> değişkenin adı (hata mesajları için); ``no_proxy``: ham değer.
    """
    proxies: Mapping[str, str]
    sources: Mapping[str, str]
    no_proxy: str = ""


def environ_proxies(environ: Optional[Mapping[str, str]] = None) -> Optional[EnvProxies]:
    """``HTTP_PROXY``/``HTTPS_PROXY``/``ALL_PROXY``/``NO_PROXY`` değişkenlerini okur.

    urllib/requests/httpx ile aynı kurallar: küçük harfli ad büyük harfliden
    önceliklidir; boş değer yok sayılır; şemasız değer (``proxy:3128``) ``http://``
    kabul edilir. CGI ortamında (``REQUEST_METHOD`` tanımlı) büyük harfli
    ``HTTP_PROXY`` yok sayılır: istemcinin ``Proxy:`` başlığı oraya düşer (httpoxy).
    Hiçbir proxy ayarı yoksa ``None`` döner. URL'ler burada doğrulanmaz; desteklenmeyen
    şema, proxy gerçekten kullanılacağı zaman :func:`select_proxy` içinde hata verir.
    """
    env = os.environ if environ is None else environ
    # Adlar TAM eşleşmeyle aranır. Windows'ta os.environ büyük/küçük harfe duyarsızdır
    # (anahtarlar büyük harfle saklanır): env.get("http_proxy") orada HTTP_PROXY'yi
    # döndürür ve CGI'daki httpoxy korumasını delerdi. Anahtar kümesine bakmak,
    # yalnızca gerçekten var olan adı (Windows'ta büyük harfli olanı) bulur.
    keys: "Container[str]" = (env if env is os.environ and os.name != "nt"      # her Session'da 200 ad çözülmesin
                              else set(env.keys()))

    def _get(name: str) -> str:
        return (env[name] or "").strip() if name in keys else ""

    cgi = "REQUEST_METHOD" in keys
    proxies: dict[str, str] = {}
    sources: dict[str, str] = {}
    for scheme in ("http", "https", "all"):
        names = [f"{scheme}_proxy"]
        if not (cgi and scheme == "http"):
            names.append(f"{scheme.upper()}_PROXY")
        for name in names:
            val = _get(name)
            if val:
                proxies[scheme] = val if "://" in val else "http://" + val
                sources[scheme] = name
                break
    no_proxy = ""
    for name in ("no_proxy", "NO_PROXY"):
        val = _get(name)
        if val:
            no_proxy = val
            break
    if not proxies:
        return None
    return EnvProxies(proxies=proxies, sources=sources, no_proxy=no_proxy)


def _split_host_port(entry: str) -> "tuple[str, Optional[int]]":
    """``host``, ``host:port``, ``[v6]``, ``[v6]:port`` ya da çıplak IPv6 / CIDR."""
    if entry.startswith("["):
        host, _, rest = entry[1:].partition("]")
        port = rest[1:] if rest.startswith(":") else ""
        return host, int(port) if port.isascii() and port.isdigit() else None
    if entry.count(":") == 1:
        host, _, port = entry.partition(":")
        if port.isascii() and port.isdigit():
            return host, int(port)
    return entry, None


@functools.lru_cache(maxsize=512)
def proxy_bypass(host: str, port: Optional[int], no_proxy: str) -> bool:
    """``NO_PROXY`` değeri bu hedef için proxy'yi devre dışı bırakıyor mu?

    Girdiler virgül (ya da boşluk) ile ayrılır, büyük/küçük harf duyarsızdır:

    * ``*`` — her hedef doğrudan.
    * ``example.com`` — ``example.com`` ve tüm alt alan adları (curl/requests gibi);
      ``.example.com`` ve ``*.example.com`` aynı anlamdadır.
    * ``10.0.0.1``, ``::1`` / ``[::1]`` — tam IP; ``10.0.0.0/8``, ``fd00::/8`` — CIDR
      (yalnızca hedef bir IP literal'i ise; ad çözümlenmez).
    * ``host:8080`` / ``[::1]:8080`` — yalnızca o port.
    """
    if not no_proxy:
        return False
    host = host.strip("[]").lower().rstrip(".")
    host_ip: "Optional[Union[ipaddress.IPv4Address, ipaddress.IPv6Address]]"
    try:
        host_ip = ipaddress.ip_address(host)
    except ValueError:
        host_ip = None
    for raw in no_proxy.replace(" ", ",").split(","):
        entry = raw.strip().lower()
        if not entry:
            continue
        if entry == "*":
            return True
        name, eport = _split_host_port(entry)
        if eport is not None and eport != port:
            continue
        name = name.rstrip(".")
        if "/" in name:
            if host_ip is not None:
                try:
                    if host_ip in ipaddress.ip_network(name, strict=False):
                        return True
                except ValueError:
                    pass
            continue
        try:
            entry_ip: "Optional[Union[ipaddress.IPv4Address, ipaddress.IPv6Address]]" = (
                ipaddress.ip_address(name))
        except ValueError:
            entry_ip = None
        if entry_ip is not None or host_ip is not None:
            if entry_ip is not None and entry_ip == host_ip:
                return True
            continue
        if name.startswith("*."):
            name = name[1:]
        name = name.lstrip(".")
        if name and (host == name or host.endswith("." + name)):
            return True
    return False


# ws/wss bağlantıları ortam değişkenlerinde http/https proxy'sini kullanır.
_ENV_SCHEME = {"ws": "http", "wss": "https"}


def select_proxy(scheme: str, host: str, port: Optional[int], spec: ProxySpec,
                 env: Optional[EnvProxies]) -> Optional[ProxyConfig]:
    """Bir istek için kullanılacak proxy.

    Öncelik: açık ``proxy=``/``proxies=`` (``spec`` ``None`` değilse ortam HİÇ okunmaz;
    ``proxies={}`` "proxy yok" demektir) > ortam değişkenleri (``env``; ``NO_PROXY``
    eşleşirse doğrudan) > doğrudan.
    """
    if spec is not None:
        return resolve_proxy(spec, scheme)
    if env is None or proxy_bypass(host, port, env.no_proxy):
        return None
    key = _ENV_SCHEME.get(scheme, scheme)
    if key not in env.proxies:
        key = "all"
    url = env.proxies.get(key)
    if not url:
        return None
    try:
        return parse_proxy_url(url)
    except ValueError as e:
        raise ValueError(
            f"The proxy in the {env.sources.get(key, 'proxy')} environment variable cannot be used ({e}). "
            f"Pass trust_env=False or proxies={{}} to ignore environment proxies."
        ) from None


def forward_proxy_headers(proxy: ProxyConfig) -> "list[tuple[str, str]]":
    """Mutlak biçimli (proxy'ye düz HTTP) istek için ek başlıklar (Basic kimlik)."""
    if proxy.username is None:
        return []
    cred = f"{proxy.username}:{proxy.password or ''}".encode("utf-8")
    return [("Proxy-Authorization", "Basic " + base64.b64encode(cred).decode("ascii"))]


def authority(host: str, port: int, scheme: str) -> str:
    """``Host`` başlığı / authority: varsayılan port yazılmaz, IPv6 köşeli parantezli."""
    h = f"[{host}]" if ":" in host else host
    default = 443 if scheme in ("https", "wss") else 80
    return h if port == default else f"{h}:{port}"


def absolute_form(host: str, port: int, raw_path: str) -> str:
    """``http://`` hedefin mutlak biçimli istek hedefi (RFC 9112 §3.2.2)."""
    return f"http://{authority(host, port, 'http')}{raw_path}"


# ---- düşük seviye yardımcılar ------------------------------------------------

def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ProxyError("Proxy closed the connection unexpectedly.")
        buf.extend(chunk)
    return bytes(buf)


def _host_header(host: str, port: int) -> str:
    try:
        if ipaddress.ip_address(host).version == 6:
            return f"[{host}]:{port}"
    except ValueError:
        pass
    return f"{host}:{port}"


def http_connect(sock: socket.socket, proxy: ProxyConfig, host: str, port: int,
                 io: Optional[IOTimeouts] = None) -> None:
    """Bağlı soket üzerinde HTTP CONNECT tüneli kurar (RFC 9110 §9.3.6).

    ``io`` verilirse gönderim ``io.write`` (kalan ``total`` ile kısaltılmış) ile sınırlıdır;
    okumalar soketin zaman aşımıyla (connect) yapılır."""
    target = _host_header(host, port)
    lines = [f"CONNECT {target} HTTP/1.1", f"Host: {target}"]
    if proxy.username is not None:
        cred = f"{proxy.username}:{proxy.password or ''}".encode("utf-8")
        lines.append("Proxy-Authorization: Basic " + base64.b64encode(cred).decode("ascii"))
    lines.append("Proxy-Connection: keep-alive")
    send_all(sock, ("\r\n".join(lines) + "\r\n\r\n").encode("ascii"), io)

    # Yanıtı byte byte oku: başlıklardan sonrası tünel verisidir ve TLS
    # katmanına aittir, fazla okunmamalı.
    buf = bytearray()
    while not buf.endswith(b"\r\n\r\n"):
        chunk = sock.recv(1)
        if not chunk:
            raise ProxyError("Proxy closed the connection before the CONNECT response was complete.")
        buf.extend(chunk)
        if len(buf) > _MAX_CONNECT_RESPONSE:
            raise ProxyError("Proxy CONNECT response headers are too large.")

    status_line = bytes(buf).split(b"\r\n", 1)[0].decode("latin-1")
    parts = status_line.split(" ", 2)
    if len(parts) < 2 or not parts[0].startswith("HTTP/") or not (parts[1].isascii() and parts[1].isdigit()):
        raise ProxyError(f"Invalid proxy response: {status_line!r}")
    code = int(parts[1])
    if code == 407:
        raise ProxyError(
            "Proxy authentication required/failed (407). Put user:password "
            "in the proxy URL."
        )
    if not 200 <= code < 300:
        raise ProxyError(f"Proxy CONNECT refused: {status_line}")


_SOCKS5_REPLIES = {
    1: "general SOCKS server failure", 2: "connection not allowed by ruleset",
    3: "network unreachable", 4: "host unreachable", 5: "connection refused",
    6: "TTL expired", 7: "command not supported", 8: "address type not supported",
}


def socks5_connect(sock: socket.socket, proxy: ProxyConfig, host: str, port: int,
                   io: Optional[IOTimeouts] = None) -> None:
    """Bağlı soket üzerinde SOCKS5 CONNECT yapar (RFC 1928 / RFC 1929); ``io``: bkz. http_connect."""
    methods = [0x00]
    if proxy.username is not None:
        methods = [0x02, 0x00]
    send_all(sock, bytes([0x05, len(methods)]) + bytes(methods), io)
    ver, method = _recv_exact(sock, 2)
    if ver != 0x05:
        raise ProxyError(f"Not SOCKS5 (version={ver}).")
    if method == 0xFF:
        raise ProxyError("SOCKS5 proxy accepted none of the offered authentication methods.")
    if method == 0x02:
        if proxy.username is None:
            raise ProxyError("SOCKS5 proxy asked for a user/password but none was given.")
        user = proxy.username.encode("utf-8")
        pwd = (proxy.password or "").encode("utf-8")
        if len(user) > 255 or len(pwd) > 255:
            raise ProxyError("SOCKS5 user name/password cannot exceed 255 bytes.")
        send_all(sock, bytes([0x01, len(user)]) + user + bytes([len(pwd)]) + pwd, io)
        _v, status = _recv_exact(sock, 2)
        if status != 0x00:
            raise ProxyError("SOCKS5 authentication failed (user/password).")
    elif method != 0x00:
        raise ProxyError(f"SOCKS5 proxy selected an unsupported method: {method}")

    try:
        ip = ipaddress.ip_address(host)
        addr = (b"\x01" if ip.version == 4 else b"\x04") + ip.packed
    except ValueError:
        name = host.encode("idna")
        if len(name) > 255:
            raise ProxyError("Host name is too long for SOCKS5.")
        addr = b"\x03" + bytes([len(name)]) + name
    send_all(sock, b"\x05\x01\x00" + addr + struct.pack("!H", port), io)

    ver, rep, _rsv, atyp = _recv_exact(sock, 4)
    if ver != 0x05:
        raise ProxyError("Malformed SOCKS5 reply.")
    if rep != 0x00:
        raise ProxyError(f"SOCKS5 CONNECT refused: {_SOCKS5_REPLIES.get(rep, rep)}")
    # BND.ADDR / BND.PORT'u tüket
    if atyp == 0x01:
        _recv_exact(sock, 4 + 2)
    elif atyp == 0x04:
        _recv_exact(sock, 16 + 2)
    elif atyp == 0x03:
        _recv_exact(sock, _recv_exact(sock, 1)[0] + 2)
    else:
        raise ProxyError(f"Unknown address type in the SOCKS5 reply: {atyp}")


def open_tunnel(sock: socket.socket, proxy: ProxyConfig, host: str, port: int,
                io: Optional[IOTimeouts] = None) -> None:
    """Proxy'ye BAĞLI soket üzerinde hedef host:port'a tünel kurar."""
    logger.debug("Proxy tunnel: %r -> %s:%d", proxy, host, port)
    if proxy.is_http:
        http_connect(sock, proxy, host, port, io)
    else:
        socks5_connect(sock, proxy, host, port, io)


def _tls_context(ca_path: Optional[str]) -> ssl.SSLContext:
    from ..security.openssl import client_context
    return client_context(ca_path, ("http/1.1",))


def _connect_error(proxy: ProxyConfig, e: BaseException) -> ProxyError:
    what = "TLS handshake with the proxy failed" if isinstance(e, ssl.SSLError) else "Could not connect to the proxy"
    return ProxyError(f"{what} ({proxy.host}:{proxy.port}): {str(e) or type(e).__name__}")


def connect_to_proxy(proxy: ProxyConfig, timeout: Optional[float] = 30.0,
                     ca_path: Optional[str] = None) -> socket.socket:
    """Proxy'nin kendisine TCP (``https://`` ise TLS) bağlantısı (tünel YOK). Düz ``http://``
    hedefler HTTP proxy'sine bu soket üzerinden mutlak biçimli istekle gönderilir."""
    try:
        sock = create_connection((proxy.host, proxy.port), timeout=timeout)
    except OSError as e:
        raise _connect_error(proxy, e) from e
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass
    if proxy.scheme == "https":
        try:
            return _tls_context(ca_path).wrap_socket(sock, server_hostname=proxy.host)
        except BaseException as e:
            sock.close()
            if isinstance(e, OSError):
                raise _connect_error(proxy, e) from e
            raise
    return sock


def connect_via_proxy(proxy: ProxyConfig, host: str, port: int,
                      timeout: Optional[float] = 30.0,
                      io: Optional[IOTimeouts] = None,
                      ca_path: Optional[str] = None) -> socket.socket:
    """Proxy'ye TCP bağlanır, tüneli kurar ve ham soketi döner.

    Dönen soket üzerinde doğrudan ``TLSAdapter.negotiate`` çalıştırılabilir. Tünel
    okumaları ``timeout`` (connect) ile, gönderimleri verilmişse ``io.write`` ile sınırlıdır.
    """
    sock = connect_to_proxy(proxy, timeout=timeout, ca_path=ca_path)
    try:
        open_tunnel(sock, proxy, host, port, io)
    except BaseException:
        sock.close()
        raise
    return sock


# ---- asyncio sürümü -------------------------------------------------------------
# Aşağıdaki saf fonksiyonlar (bayt üretimi / yanıt ayrıştırma) ve asyncio
# sarmalayıcıları, yukarıdaki senkron ``http_connect`` / ``socks5_connect`` ile
# AYNI wire formatını üretir ve aynı hata mesajlarını verir (testlerle sabitlenir).

def build_connect_request(proxy: ProxyConfig, host: str, port: int) -> bytes:
    """HTTP CONNECT isteğinin baytlarını üretir (Basic auth dahil)."""
    target = _host_header(host, port)
    lines = [f"CONNECT {target} HTTP/1.1", f"Host: {target}"]
    if proxy.username is not None:
        cred = f"{proxy.username}:{proxy.password or ''}".encode("utf-8")
        lines.append("Proxy-Authorization: Basic " + base64.b64encode(cred).decode("ascii"))
    lines.append("Proxy-Connection: keep-alive")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")


def check_connect_response(head: bytes) -> None:
    """CONNECT yanıt başlıklarını doğrular; başarısızsa :class:`ProxyError`."""
    status_line = bytes(head).split(b"\r\n", 1)[0].decode("latin-1")
    parts = status_line.split(" ", 2)
    if len(parts) < 2 or not parts[0].startswith("HTTP/") or not (parts[1].isascii() and parts[1].isdigit()):
        raise ProxyError(f"Invalid proxy response: {status_line!r}")
    code = int(parts[1])
    if code == 407:
        raise ProxyError(
            "Proxy authentication required/failed (407). Put user:password "
            "in the proxy URL."
        )
    if not 200 <= code < 300:
        raise ProxyError(f"Proxy CONNECT refused: {status_line}")


def socks5_greeting(proxy: ProxyConfig) -> bytes:
    methods = [0x02, 0x00] if proxy.username is not None else [0x00]
    return bytes([0x05, len(methods)]) + bytes(methods)


def socks5_auth_request(proxy: ProxyConfig) -> bytes:
    if proxy.username is None:
        raise ProxyError("SOCKS5 proxy asked for a user/password but none was given.")
    user = proxy.username.encode("utf-8")
    pwd = (proxy.password or "").encode("utf-8")
    if len(user) > 255 or len(pwd) > 255:
        raise ProxyError("SOCKS5 user name/password cannot exceed 255 bytes.")
    return bytes([0x01, len(user)]) + user + bytes([len(pwd)]) + pwd


def socks5_connect_request(host: str, port: int) -> bytes:
    try:
        ip = ipaddress.ip_address(host)
        addr = (b"\x01" if ip.version == 4 else b"\x04") + ip.packed
    except ValueError:
        name = host.encode("idna")
        if len(name) > 255:
            raise ProxyError("Host name is too long for SOCKS5.")
        addr = b"\x03" + bytes([len(name)]) + name
    return b"\x05\x01\x00" + addr + struct.pack("!H", port)


def _socks5_check_method(method_reply: bytes, proxy: ProxyConfig) -> int:
    ver, method = method_reply
    if ver != 0x05:
        raise ProxyError(f"Not SOCKS5 (version={ver}).")
    if method == 0xFF:
        raise ProxyError("SOCKS5 proxy accepted none of the offered authentication methods.")
    if method not in (0x00, 0x02):
        raise ProxyError(f"SOCKS5 proxy selected an unsupported method: {method}")
    return method


async def async_http_connect(reader, writer, proxy: ProxyConfig, host: str, port: int) -> None:
    """asyncio akışı üzerinde HTTP CONNECT tüneli kurar."""
    import asyncio
    writer.write(build_connect_request(proxy, host, port))
    await writer.drain()
    try:
        head = await reader.readuntil(b"\r\n\r\n")
    except asyncio.IncompleteReadError as e:
        raise ProxyError("Proxy closed the connection before the CONNECT response was complete.") from e
    except asyncio.LimitOverrunError as e:
        raise ProxyError("Proxy CONNECT response headers are too large.") from e
    if len(head) > _MAX_CONNECT_RESPONSE:
        raise ProxyError("Proxy CONNECT response headers are too large.")
    check_connect_response(head)


async def _async_recv_exact(reader, n: int) -> bytes:
    import asyncio
    try:
        return await reader.readexactly(n)
    except asyncio.IncompleteReadError as e:
        raise ProxyError("Proxy closed the connection unexpectedly.") from e


async def async_socks5_connect(reader, writer, proxy: ProxyConfig, host: str, port: int) -> None:
    """asyncio akışı üzerinde SOCKS5 CONNECT yapar (RFC 1928 / RFC 1929)."""
    writer.write(socks5_greeting(proxy))
    await writer.drain()
    method = _socks5_check_method(await _async_recv_exact(reader, 2), proxy)
    if method == 0x02:
        writer.write(socks5_auth_request(proxy))
        await writer.drain()
        _v, status = await _async_recv_exact(reader, 2)
        if status != 0x00:
            raise ProxyError("SOCKS5 authentication failed (user/password).")
    writer.write(socks5_connect_request(host, port))
    await writer.drain()

    ver, rep, _rsv, atyp = await _async_recv_exact(reader, 4)
    if ver != 0x05:
        raise ProxyError("Malformed SOCKS5 reply.")
    if rep != 0x00:
        raise ProxyError(f"SOCKS5 CONNECT refused: {_SOCKS5_REPLIES.get(rep, rep)}")
    if atyp == 0x01:
        await _async_recv_exact(reader, 4 + 2)
    elif atyp == 0x04:
        await _async_recv_exact(reader, 16 + 2)
    elif atyp == 0x03:
        await _async_recv_exact(reader, (await _async_recv_exact(reader, 1))[0] + 2)
    else:
        raise ProxyError(f"Unknown address type in the SOCKS5 reply: {atyp}")


async def async_open_tunnel(reader, writer, proxy: ProxyConfig, host: str, port: int) -> None:
    """Proxy'ye BAĞLI asyncio akışı üzerinde hedef host:port'a tünel kurar."""
    logger.debug("Proxy tunnel (async): %r -> %s:%d", proxy, host, port)
    if proxy.is_http:
        await async_http_connect(reader, writer, proxy, host, port)
    else:
        await async_socks5_connect(reader, writer, proxy, host, port)


async def async_connect_via_proxy(proxy: ProxyConfig, host: str, port: int,
                                  timeout: Optional[float] = 30.0,
                                  progress: Optional[dict] = None, ca_path: Optional[str] = None):
    """Proxy'ye bağlanır, tüneli kurar; (reader, writer) döner.

    ``timeout`` TCP bağlantısı + tünel kurulumu için toplam süredir. Dönen akış
    üzerinde ``AsyncTLSStream.negotiate`` veya ``writer.start_tls`` çalıştırılır.
    ``progress`` verilirse proxy'ye TCP bağlantısı kurulunca ``progress["proxy_tcp"] = True``
    yazılır: aynı süreli bir DIŞ zaman aşımı içindeki çağıran, süre bu aşamada dolduysa onu da
    ProxyError'a çevirebilsin (iki zamanlayıcı aynı anda dolunca dışarıdaki kazanır).
    """
    import time

    from .. import _backend as B

    # Senkron ``connect_via_proxy`` ile aynı anlam: proxy'ye TCP bağlantısı kurulamaması —
    # reddedilme de, connect süresinin dolması da (Windows'ta kapalı porta bağlanma reddi ~2 sn
    # sonra bildirilir) — ProxyError'dır. Tünel aşamasının zaman aşımı ham TimeoutError kalır.
    t0 = time.perf_counter()
    reader, writer = await async_connect_to_proxy(proxy, timeout, progress, ca_path)
    left = None if timeout is None else max(0.0, timeout - (time.perf_counter() - t0))

    async def _tunnel():
        try:
            await async_open_tunnel(reader, writer, proxy, host, port)
        except BaseException:
            B.drop(writer)
            raise
        return reader, writer

    return await B.wait_for(_tunnel(), left)


async def async_connect_to_proxy(proxy: ProxyConfig, timeout: Optional[float] = 30.0,
                                 progress: Optional[dict] = None, ca_path: Optional[str] = None):
    """Proxy'nin kendisine TCP (``https://`` ise TLS) bağlantısı (tünel YOK); ``(reader, writer)`` döner.

    Düz ``http://`` hedefler HTTP proxy'sine bu akış üzerinden mutlak biçimli istekle
    gönderilir. Hata/zaman aşımı :func:`async_connect_via_proxy` ile aynı: ProxyError.
    """
    import asyncio

    from .. import _backend as B

    ctx = _tls_context(ca_path) if proxy.scheme == "https" else None
    try:
        reader, writer = await B.wait_for(
            B.open_connection(proxy.host, proxy.port, ssl=ctx, server_hostname=proxy.host if ctx else None),
            timeout)
    except (OSError, asyncio.TimeoutError) as e:
        raise _connect_error(proxy, e) from e
    if progress is not None:
        progress["proxy_tcp"] = True
    return reader, writer
