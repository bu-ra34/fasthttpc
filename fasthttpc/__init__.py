"""
fasthttpc — Pure-Python HTTP istemcisi (deneysel / alpha)

Kendi TLS 1.3 / TLS 1.2 yığını, Chrome/Firefox/Safari TLS ve HTTP/2 parmak
izi taklidi, HTTP/2, senkron ``Session`` ve async ``AsyncSession`` (asyncio
veya ``fasthttpc[trio]`` ile trio), akış, auth/hook'lar, mTLS, connection pool
ve plugin sistemi içerir. HTTP/3 deneyseldir ve varsayılan
kapalıdır (eski profiller için ``fasthttpc[http3]``). ``verify=False`` desteklenmez.

Hızlı başlangıç::

    import fasthttpc

    r = fasthttpc.get("https://httpbin.org/get")

Oturumla (aynı siteye birden çok istekte çok daha hızlı)::

    from fasthttpc import Session, Timeout

    with Session(impersonate="chrome_131") as s:
        r = s.get("https://httpbin.org/get")
        print(r.status_code, r.elapsed)

Async::

    from fasthttpc import AsyncSession

    async with AsyncSession() as s:
        r = await s.get("https://httpbin.org/get")
"""

# `cryptography` alt modülleri import edilmeden ÖNCE ayarlanmalı. Bazı
# ortamlarda (özellikle Pydroid3/Android'deki OpenSSL 3.0) legacy provider
# yüklenemez ve import ölümcül bir RuntimeError ile patlar. fasthttpc yalnızca
# modern algoritmalar kullanır (AES-GCM, ChaCha20-Poly1305, x25519, ECDSA,
# RSA-PSS, Ed25519) — hiçbiri legacy provider'a ihtiyaç duymaz, dolayısıyla
# onu devre dışı bırakmak güvenli ve gereklidir.
import os as _os
_os.environ.setdefault("CRYPTOGRAPHY_OPENSSL_NO_LEGACY", "1")

from .session       import Session
from .async_session import AsyncSession
from .config        import Timeout, Limits
from .retry         import Retry
from .transport.mock import MockTransport, BaseTransport
from .multipart     import encode_multipart
from .models.response import Response
from .sse import ServerSentEvent
from .profile_check import ProfileStatus, check_profiles
from .exceptions    import (
    CertificateError, ConnectError, ConnectTimeout, DecodeError, ECHError, HTTPError, HTTPStatusError,
    InvalidURL, NetworkError, PoolTimeout, ProtocolError, ProxyError, ReadTimeout, RequestError,
    TimeoutException, TLSError, TooManyRedirects, TotalTimeout, UnrewindableBodyError, WriteTimeout,
)
from .security.ech  import ECH
from .streaming     import DecompressedSizeError, MissingDecoderError
from .models.request  import Request
from .models.headers  import Headers
from .models.urls     import URL
from .cache         import ResponseCache
from .cookies       import CookieJar, Cookie
from ._log          import enable_debug_logging
from .protocol.dns_over_https import DoHResolver
from .fingerprint   import (
    get_profile,
    available_profiles,
    ja3_from_client_hello,
    ja3_for_profile,
)
from .metrics       import RequestMetrics
from .tls_tools     import (
    TLSFragmenter,
    TLSDowngradeDetector,
    ClientHelloEntropyScorer,
)
from .async_session import ProxyRotator
from .plugins import Plugin, RetryPlugin, LoggingPlugin, RateLimitPlugin
from .auth import Auth, BasicAuth, BearerAuth, DigestAuth
from ._api import USE_CLIENT_DEFAULT
from .api import delete, get, head, options, patch, post, put, request, stream

__version__ = "0.9.0"
__author__  = "Buğra"
__all__ = [
    "Session",
    "AsyncSession",
    "Timeout",
    "Limits",
    "Retry",
    "MockTransport",
    "BaseTransport",
    "encode_multipart",
    "Response",
    "ServerSentEvent",
    "HTTPStatusError",
    "HTTPError",
    "RequestError",
    "TimeoutException",
    "ConnectTimeout",
    "ReadTimeout",
    "WriteTimeout",
    "PoolTimeout",
    "TotalTimeout",
    "NetworkError",
    "ConnectError",
    "ProxyError",
    "TLSError",
    "CertificateError",
    "ECH",
    "ECHError",
    "ProtocolError",
    "TooManyRedirects",
    "InvalidURL",
    "DecodeError",
    "MissingDecoderError",
    "DecompressedSizeError",
    "Request",
    "Headers",
    "URL",
    "ResponseCache",
    "CookieJar",
    "Cookie",
    "DoHResolver",
    "enable_debug_logging",
    "get_profile",
    "available_profiles",
    "check_profiles",
    "ProfileStatus",
    "ja3_from_client_hello",
    "ja3_for_profile",
    "RequestMetrics",
    "TLSFragmenter",
    "TLSDowngradeDetector",
    "ClientHelloEntropyScorer",
    "Plugin",
    "RetryPlugin",
    "LoggingPlugin",
    "RateLimitPlugin",
    "ProxyRotator",
    "Auth",
    "BasicAuth",
    "BearerAuth",
    "DigestAuth",
    "USE_CLIENT_DEFAULT",
    "UnrewindableBodyError",
    "request",
    "stream",
    "get",
    "post",
    "put",
    "patch",
    "delete",
    "head",
    "options",
]
