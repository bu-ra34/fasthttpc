"""Ortak hata sınıfları.

Bir istekten çıkan her hata :class:`HTTPError`'dır; tek ``except`` yeter::

    try:
        r = s.get(url).raise_for_status()
    except fasthttpc.HTTPError as e:
        ...

Ağaç (adlar httpx ile aynı; parantezdekiler aynı zamanda alt sınıfı olduğu yerleşik hata)::

    HTTPError
    ├── HTTPStatusError                 raise_for_status(); ``e.response``
    └── RequestError                    yanıt alınamadı
        ├── TimeoutException            (TimeoutError)
        │   ├── ConnectTimeout          (+ ConnectError)
        │   ├── ReadTimeout
        │   ├── WriteTimeout
        │   ├── PoolTimeout             boş bağlantı beklenirken
        │   └── TotalTimeout            Timeout.total
        ├── NetworkError                (ConnectionError)
        │   ├── ConnectError            DNS, TCP ya da TLS kurulamadı
        │   │   ├── ProxyError
        │   │   └── TLSError
        │   │       └── CertificateError   sunucu sertifikası doğrulanamadı
        │   └── ProtocolError           sunucu kurallara aykırı HTTP konuştu
        ├── TooManyRedirects            (ConnectionError)
        ├── InvalidURL                  (ValueError)
        ├── DecodeError                 (ValueError) gövde açılamadı
        └── UnrewindableBodyError       (RuntimeError) tükenmiş akış yeniden gönderilemez

0.8 ve öncesinde bu hatalar çıplak ``ConnectionError`` / ``TimeoutError`` / ``ValueError``
idi; yeni sınıflar onların ALT sınıfıdır, eski ``except`` blokları aynen çalışır
(``ConnectionResetError`` gibi daha dar olanlar dahil: bkz. :func:`translate`).
"""
from __future__ import annotations

import asyncio
import ssl
import sys
from typing import TYPE_CHECKING, Any, NoReturn

if TYPE_CHECKING:
    from .models.response import Response

__all__ = [
    "HTTPError", "HTTPStatusError", "RequestError", "TimeoutException", "ConnectTimeout",
    "ReadTimeout", "WriteTimeout", "PoolTimeout", "TotalTimeout", "NetworkError", "ConnectError",
    "ProxyError", "TLSError", "CertificateError", "ProtocolError", "TooManyRedirects", "InvalidURL",
    "DecodeError", "UnrewindableBodyError",
]


class HTTPError(Exception):
    """fasthttpc'nin bir istek sırasında fırlattığı bütün hataların ortak tabanı."""

    # translate()'in ürettiği türlerde: karşılık gelen herkese açık sınıf (pickle için).
    _public: "type[HTTPError] | None" = None

    def __reduce__(self) -> Any:
        if self._public is None:
            return super().__reduce__()
        return _rebuild, (self._public, self.args, dict(self.__dict__))


class HTTPStatusError(HTTPError):
    """4xx ya da 5xx yanıt (``raise_for_status``)."""

    def __init__(self, message: str, response: "Response"):
        super().__init__(message)
        self.response = response


class RequestError(HTTPError):
    """Yanıt alınamadı (ağ, zaman aşımı, protokol, geçersiz URL ...)."""


if sys.version_info >= (3, 11):
    class TimeoutException(RequestError, TimeoutError):
        """Bir zaman aşımı doldu."""
else:
    # 3.10'da asyncio.TimeoutError yerleşik TimeoutError değildir: ikisi de yakalasın.
    class TimeoutException(RequestError, TimeoutError, asyncio.TimeoutError):
        """Bir zaman aşımı doldu."""


class NetworkError(RequestError, ConnectionError):
    """Bağlantı kurulamadı, koptu ya da kullanılamaz hâle geldi."""


class ConnectError(NetworkError):
    """Bağlantı kurulamadı (DNS, TCP ya da TLS); istek sunucuya gitmedi."""


class ConnectTimeout(ConnectError, TimeoutException):
    """Bağlantı ``Timeout.connect`` içinde kurulamadı."""


class ReadTimeout(TimeoutException):
    """Sunucu ``Timeout.read`` içinde veri göndermedi."""


class WriteTimeout(TimeoutException):
    """Veri ``Timeout.write`` içinde gönderilemedi."""


class PoolTimeout(TimeoutException):
    """Havuzda ``Timeout.pool`` içinde boş bağlantı açılmadı."""


class TotalTimeout(TimeoutException):
    """İstek ``Timeout.total``'ı aştı."""


class ProxyError(ConnectError):
    """Proxy bağlantısı veya tünel kurulumu başarısız."""


class TLSError(ConnectError):
    """TLS el sıkışması ya da kayıt katmanı hatası."""


class CertificateError(TLSError):
    """Sunucu sertifikası doğrulanamadı; asla yeniden denenmez."""


class ECHError(TLSError):
    """Encrypted Client Hello kullanılamadı ya da sunucu reddetti (``Session(ech=...)``).

    ``retry_configs``: sunucunun kimliği doğrulanmış yanıtında gönderdiği yeni
    yapılandırma; ``None``: göndermedi."""

    retry_configs: "bytes | None" = None


class ProtocolError(NetworkError):
    """Sunucu HTTP kurallarına aykırı davrandı (bozuk çerçeve, RST_STREAM, GOAWAY ...)."""


class TooManyRedirects(RequestError, ConnectionError):
    """``max_redirects`` aşıldı."""


class InvalidURL(RequestError, ValueError):
    """URL ayrıştırılamadı ya da kullanılamaz."""


class DecodeError(RequestError, ValueError):
    """Yanıt gövdesi (Content-Encoding) açılamadı."""


class UnrewindableBodyError(RequestError, RuntimeError):
    """İsteğin gövdesi yeniden gönderilmeliydi ama akış başa sarılamıyor."""


# --- yerleşik hataların çevrilmesi ------------------------------------------------

_DEFAULT_MESSAGE = {
    ConnectTimeout: "Connection could not be established within the connect timeout.",
    ReadTimeout: "No data received from the server within the read timeout.",
}
_types: "dict[tuple[type, type], type[RequestError]]" = {}


def _compatible(cls: "type[RequestError]", original: type) -> "type[RequestError]":
    """``cls`` ve ``original``'ın ikisinden de türeyen sınıf: ``except ConnectionResetError``
    yazan eski kod da çalışsın. Gerekmiyorsa ``cls``'in kendisi."""
    if issubclass(cls, original):
        return cls
    key = (cls, original)
    made = _types.get(key)
    if made is None:
        made = _types[key] = type(cls.__name__, (cls, original), {
            "__module__": cls.__module__, "__qualname__": cls.__qualname__,
            "__doc__": cls.__doc__, "_public": cls})
    return made


def _rebuild(cls: "type[HTTPError]", args: "tuple[Any, ...]", attrs: "dict[str, Any]") -> HTTPError:
    e = cls.__new__(cls, *args)
    e.args = args
    e.__dict__.update(attrs)
    return e


def _certificate_failed(e: "BaseException | None") -> bool:
    for _ in range(8):
        if e is None:
            return False
        if getattr(e, "_certificate_failure", False) or isinstance(e, ssl.SSLCertVerificationError):
            return True
        e = e.__cause__ or getattr(e, "cause", None)
    return False


def translate(e: Exception, connecting: bool = False) -> Exception:
    """Ağ katmanından gelen hatanın ortak sınıftaki karşılığı; zaten ortaksa ya da bir ağ
    hatası değilse ``e``'nin kendisi. ``connecting``: bağlantı henüz kurulmamıştı."""
    cls: "type[RequestError]"
    if not isinstance(e, CertificateError) and _certificate_failed(e):
        cls = CertificateError
    elif isinstance(e, RequestError):
        return e
    elif isinstance(e, (TimeoutError, asyncio.TimeoutError)):
        cls = ConnectTimeout if connecting else ReadTimeout
    elif isinstance(e, ssl.SSLError):           # impersonate=None: sistem OpenSSL'i
        cls = TLSError
    elif isinstance(e, OSError):
        cls = ConnectError if connecting else NetworkError
    else:
        return e
    made = _compatible(cls, type(e))
    args = e.args or ((_DEFAULT_MESSAGE[cls],) if cls in _DEFAULT_MESSAGE else ())
    new = made.__new__(made, *args)          # __init__ değil: imzası farklı olabilir
    new.args = args
    new.__dict__.update(e.__dict__)
    new.__traceback__ = e.__traceback__
    new.__cause__ = e
    return new


def raise_translated(e: BaseException, connecting: bool = False) -> NoReturn:
    """:func:`translate` + ``raise``; iptal / KeyboardInterrupt olduğu gibi geçer."""
    if isinstance(e, Exception):
        raise translate(e, connecting)
    raise e
