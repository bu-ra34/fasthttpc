"""
FAZ 5 — Özellik 27: AsyncSession (asyncio tabanlı tam async motor)
Özellik 28: Connection pre-warming with ThreadPoolExecutor (session.pre_warm zaten var, async versiyonu)
Özellik 29: Plugin sistemi (session.use(middleware))
Özellik 30: Otomatik proxy rotasyonu
"""
from __future__ import annotations
import asyncio
import functools
import os
import ssl
import warnings

from . import _backend as B
from ._log import get_logger
from .profile_check import warn_if_old
from . import _api
from ._api import (USE_CLIENT_DEFAULT, AuthArg, Body, CookiesArg, HeaderDict, HeadersArg,
                   ParamsArg, ProxyArg, TimeoutArg)
from ._body import StreamingBody
from .exceptions import (ConnectTimeout, ECHError, NetworkError, PoolTimeout, ProtocolError, ProxyError, TLSError,
                         TooManyRedirects, TotalTimeout, UnrewindableBodyError, raise_translated,
                         translate)
from .security.ech import ECH, ECHPolicy
from .auth import resolve_auth, netrc_credentials, BasicAuth

logger = get_logger("async")
import sys
import time
import threading
from dataclasses import dataclass
from io import BytesIO
from typing import TYPE_CHECKING, Any, AsyncGenerator, Awaitable, Callable, Iterable, Optional, Union
from urllib.parse import urlsplit
from .models.urls     import URL, parsed_url
from .models.headers  import Headers, check_headers, check_request_line
from .fingerprint     import PLAIN, default_entries, h1_header_block, request_headers
from .models.response import AsyncBodyStream, Response
from .metrics         import RequestMetrics
from .cache           import CacheEntry, CacheExchange, ResponseCache, serve
from .cookies         import CookieJar
from .multipart       import encode_multipart
from .protocol.http1_parser import (MAX_INTERIM_RESPONSES, MAX_RESPONSE_HEADER_BYTES, BodyFraming,
                                    is_interim, parse_chunk_size, parse_head, response_framing)
from .streaming import DEFAULT_MAX_DECOMPRESSED_SIZE, IncrementalDecoder, decode_body
from .models.request  import Request
from .config          import Limits, Timeout, environ_ca_bundle, resolve_verify
from .retry           import Retry
from .tls13 import AsyncTLSStream
from .protocol.async_h2 import AsyncHttp2Connection, H2StreamRefused
from .protocol.http2_parser import Http2ConnectionError, Http2StreamError
from .protocol.websocket import (CLOSE_NORMAL, DEFAULT_MAX_MESSAGE, GUID, WebSocketCore, WebSocketFrame,
                                 handshake_request, validate_handshake_response)
from .transport.proxy import (ProxyConfig, absolute_form, async_connect_to_proxy,
                              async_connect_via_proxy, authority, forward_proxy_headers,
                              parse_proxy_url, resolve_proxy, select_proxy)
from .transport.happy_eyeballs import CONNECTION_ATTEMPT_DELAY
from .transport.iotimeout import SEND_CHUNK, write_timeout_error

if TYPE_CHECKING:
    from .auth import Auth
    from .http3.manager import AsyncHttp3
    from .protocol.async_h2 import H2StreamHandle
    from .protocol.dns_over_https import DoHResolver
    from .security.client_cert import ClientCert
    from .transport.mock import BaseTransport
    from .transport.proxy import ProxySpec

# Havuz / h2 önbelleği anahtarları: (host, port, proxy[, impersonate-mi][, _PLAIN]
# [, sertifika kimliği]).
_ConnKey = tuple[Any, ...]
# Düz ``http://`` bağlantılarının anahtar işareti (aynı host:port'taki https'ten ayrılır).
_PLAIN = "plain-http"
# ``_exchange`` sonucu: (status, Headers, gövde | async akış, gönderim zamanı, http sürümü).
_ExchangeResult = tuple[int, Headers, "bytes | AsyncBodyStream", float, str]


                                                                               
                                  
                                                                               

def _resolve_location(base: URL, location: str) -> str:
    """Redirect Location'ı mutlak URL'ye çevirir (sync tarafla aynı kurallar)."""
    from .session import _resolve_location as _impl
    return _impl(base, location)


from .plugins import Plugin, RetryPlugin, LoggingPlugin, RateLimitPlugin, call_async  # noqa: E402,F401


async def _maybe(out: Any) -> Any:
    """Hook düz değer ya da coroutine döndürebilir."""
    import inspect
    return await out if inspect.isawaitable(out) else out


_TLS_IN_TLS = sys.version_info >= (3, 11)       # asyncio: TLS taşımasının üstünde start_tls


class _InnerTimeout(Exception):
    """``_timed_exchange``: içteki (read/write) zaman aşımını dıştaki total'dan ayırt etmek
    için taşıyıcı; bilerek ``TimeoutError`` alt sınıfı DEĞİL."""

    def __init__(self, err: BaseException) -> None:
        super().__init__(err)
        self.err = err


class ProxyRotator:
    """
    Proxy listesini round-robin veya TTFB bazlı rotate eder.
    Başarısız proxy'leri otomatik listeden çıkarır.
    """
    def __init__(self, proxies: list[str], strategy: str = "round_robin"):
        """
        proxies: ["http://user:pass@host:port", "socks5://host:port", ...]
        strategy: "round_robin" | "performance"
        """
        self._proxies   = list(proxies)
        self._bad:  set[str]         = set()
        self._perf: dict[str, float] = {}                             
        self._idx   = 0
        self._lock  = threading.Lock()
        self._strategy = strategy

    def next(self) -> Optional[str]:
        """Sıradaki kullanılabilir proxy'yi döner."""
        with self._lock:
            available = [p for p in self._proxies if p not in self._bad]
            if not available:
                return None
            if self._strategy == "performance" and self._perf:
                return min(available, key=lambda p: self._perf.get(p, float("inf")))
                         
            proxy = available[self._idx % len(available)]
            self._idx += 1
            return proxy

    def mark_failed(self, proxy: str) -> None:
        """Proxy'yi başarısız listesine ekle."""
        with self._lock:
            self._bad.add(proxy)
            left = len(self._proxies) - len(self._bad)
        host = urlsplit(proxy).netloc.rpartition("@")[2]      # parola günlüğe yazılmaz
        logger.warning("proxy disabled after a failure: %s (%d left)", host, left)

    def update_perf(self, proxy: str, ttfb_ms: float) -> None:
        """TTFB ölçümü güncelle (EWMA)."""
        with self._lock:
            old = self._perf.get(proxy, ttfb_ms)
            self._perf[proxy] = 0.7 * old + 0.3 * ttfb_ms

    def restore(self, proxy: str) -> None:
        """Başarısız proxy'yi listeye geri ekle."""
        with self._lock:
            self._bad.discard(proxy)

    def stats(self) -> "dict[str, Any]":
        with self._lock:
            return {
                "total":     len(self._proxies),
                "active":    len(self._proxies) - len(self._bad),
                "failed":    list(self._bad),
                "perf_ms":   dict(self._perf),
            }

    def parse_proxy_url(self, proxy_url: str) -> "dict[str, Any]":
        """proxy URL'i bileşenlerine ayırır."""
        from urllib.parse import urlparse
        p = urlparse(proxy_url)
        return {
            "scheme":   p.scheme,
            "host":     p.hostname,
            "port":     p.port or (1080 if p.scheme == "socks5" else 8080),
            "username": p.username or "",
            "password": p.password or "",
        }


                                                                               
                                
                                                                               

@dataclass
class _Opened:
    """Yeni açılmış bağlantı + havuz slotunu geri veren ``release``."""
    reader:  Any
    writer:  Any
    alpn:    str
    release: Callable[[], None]
    key:     _ConnKey = ()
    reused:  bool = False          # havuzdan gelen (bayat olabilir) bağlantı
    last_used: float = 0.0
    loop:    Any = None
    # http:// + HTTP proxy: soket proxy'nin kendisine açık, istek mutlak biçimli gider.
    forward_proxy: Optional[ProxyConfig] = None


class _StaleConn(Exception):
    """Yeniden kullanılan bağlantı, yanıttan tek bayt gelmeden koptu (güvenle yeniden denenir)."""

    def __init__(self, cause: BaseException):
        super().__init__(str(cause))
        self.cause = cause


async def _drain(writer: Any, write: Optional[float]) -> None:
    """``writer.drain()``; ``Timeout.write`` dolarsa :class:`WriteTimeout`."""
    try:
        await B.wait_ready(writer.drain(), write)
    except (TimeoutError, asyncio.TimeoutError):
        raise write_timeout_error(write) from None


async def _write_all(writer: Any, data: bytes, write: Optional[float]) -> None:
    """``data``'yı en çok ``SEND_CHUNK`` baytlık parçalarla yazar: ``Timeout.write`` gövdenin tamamını
    değil, ilerlemesiz geçen süreyi sınırlar. Windows büyük tek gönderimi, karşı taraf okumasa da
    bütün olarak kabul edebilir ve süre hiç işlemezdi."""
    if len(data) <= SEND_CHUNK:
        writer.write(data)
        await _drain(writer, write)
        return
    view = memoryview(data)
    for off in range(0, len(data), SEND_CHUNK):
        writer.write(bytes(view[off:off + SEND_CHUNK]))
        await _drain(writer, write)


async def _read(reader: Any, n: int, timeout: Optional[float]) -> bytes:
    """``wait_for(reader.read(n), timeout)``; TLS akışımız bunu zamanlayıcı kurmadan yapar."""
    within = getattr(reader, "read_within", None)
    data: bytes = await (B.wait_for(reader.read(n), timeout) if within is None else within(n, timeout))
    return data


@functools.lru_cache(maxsize=64)
def _tokens(value: str) -> "frozenset[str]":
    """``Connection`` başlığının belirteçleri."""
    return frozenset(t.strip() for t in value.lower().split(","))


def _total_error(total: float) -> TotalTimeout:
    return TotalTimeout(f"The request exceeded the total time limit (Timeout.total={total} s).")


async def _within_total(aw: "Awaitable[Any]", left: float, total: float) -> Any:
    """``aw``'ı ``left`` saniyeyle sınırlar; süre dolarsa ``TotalTimeout``. İçteki read/write
    zaman aşımı ayrı taşınır: kendi türü ve mesajı korunur."""
    async def inner() -> Any:
        try:
            return await aw
        except (TimeoutError, asyncio.TimeoutError) as e:
            raise _InnerTimeout(e) from None

    try:
        return await B.wait_for(inner(), left)
    except _InnerTimeout as e:
        raise e.err from None
    except asyncio.TimeoutError:
        raise _total_error(total) from None


class _TotalBounded:
    """``Timeout.total``'ı olan isteğin akış gövdesi: her okuma kalan süreyle sınırlıdır."""

    def __init__(self, body: Any, end: float, total: float):
        self._body, self._end, self._total = body, end, total

    async def read_chunk(self) -> bytes:
        try:
            left = self._end - time.perf_counter()
            if left <= 0:
                raise _total_error(self._total)
            chunk: bytes = await _within_total(self._body.read_chunk(), left, self._total)
            return chunk
        except TotalTimeout:
            self._body.close_nowait()           # bağlantı/stream yarıda kaldı
            raise

    def __getattr__(self, name: str) -> Any:    # aclose, close_nowait
        return getattr(self._body, name)


class _BodyState:
    """``_h1_iter_body`` sonucu: gövde sonrası artakalan bayt sayısı."""
    extra = 0


class _AsyncH1Stream:
    """HTTP/1.1 akış gövdesi (async): bağlantının sahibi. Gövde bitince bağlantı
    (yeniden kullanılabilirse) havuza döner; erken ``aclose()``/hata -> kapatılır."""

    def __init__(self, session: "AsyncSession", opened: "_Opened",
                 agen: "AsyncGenerator[bytes, None]", state: _BodyState, reusable: bool):
        self._s, self._o, self._gen, self._state = session, opened, agen, state
        self._reusable = reusable
        self._done = False

    async def read_chunk(self) -> bytes:
        if self._done:
            return b""
        try:
            chunk: bytes = await self._gen.__anext__()
            return chunk
        except StopAsyncIteration:
            self._done = True
            await self._s._h1_finish(self._o, self._reusable and self._state.extra == 0)
            return b""
        except BaseException as e:
            self.close_nowait()
            raise_translated(e)

    def close_nowait(self) -> None:
        """Bağlantıyı eşzamanlı kapatır ve slotu iade eder (iptal güvenli)."""
        if self._done:
            return
        self._done = True
        _AsyncH1Stream._kill(self._o)
        self._s._closing_add(self._o)

    @staticmethod
    def _kill(o: "_Opened") -> None:
        try:
            o.writer.close()
        except (OSError, RuntimeError):
            pass
        o.release()

    async def aclose(self) -> None:
        if self._done:
            return
        self._done = True
        try:
            await self._gen.aclose()
        except Exception:  # noqa: BLE001
            pass
        o = self._o
        try:
            o.writer.close()
            await B.wait_closed(o.writer)
        except (OSError, RuntimeError):
            pass
        except asyncio.CancelledError:
            self._s._closing_add(o)        # kapanışı session.close() bekler
        finally:
            o.release()

    def __del__(self) -> None:
        if self._done:
            return
        self._done = True
        try:
            _AsyncH1Stream._kill(self._o)
        except Exception:  # noqa: BLE001
            pass


class _AsyncH2Stream:
    """HTTP/2 akış gövdesi (async): erken kapanış stream'i CANCEL ile iptal eder."""

    def __init__(self, handle: "H2StreamHandle"):
        self._h = handle

    async def read_chunk(self) -> bytes:
        try:
            chunk: bytes = await self._h.read_chunk()
            return chunk
        except (Http2StreamError, Http2ConnectionError) as e:
            raise ProtocolError(f"HTTP/2 request failed: {e}") from e
        except BaseException as e:
            self._h.close_nowait()
            raise_translated(e)

    def close_nowait(self) -> None:
        self._h.close_nowait()

    async def aclose(self) -> None:
        await self._h.aclose()

    def __del__(self) -> None:
        try:
            self._h.close_nowait()
        except Exception:  # noqa: BLE001
            pass


class _AsyncStreamContext:
    """``AsyncSession.stream(...)``: ``async with s.stream("GET", url) as r:``."""

    def __init__(self, session: "AsyncSession", method: str, url: "str | URL",
                 kwargs: "dict[str, Any]"):
        self._args = (session, method, url, kwargs)
        self._resp: Optional[Response] = None

    async def __aenter__(self) -> Response:
        session, method, url, kwargs = self._args
        self._resp = resp = await session.request(method, url, stream=True, **kwargs)
        return resp

    async def __aexit__(self, *exc: object) -> None:
        if self._resp is not None:
            await self._resp.aclose()


async def _discard_stream(resp: Response) -> None:
    """Yönlendirme gövdesini (küçükse) tüketip bağlantıyı korur; sonra kapatır."""
    try:
        n = 0
        async for c in resp.aiter_raw():
            n += len(c)
            if n > 65536:
                break
    except Exception as e:  # noqa: BLE001
        logger.debug("could not read the redirect body: %s", e)
    await resp.aclose()


class AsyncSession:
    """
    Async HTTP istemcisi: asyncio altında, ``fasthttpc[trio]`` kuruluysa trio
    altında da (anyio üzerinden) çalışır. HTTP/3 (``http3=``) yalnızca asyncio'da.

    Sync Session ile aynı API — await ile kullanılır.

    Özellikler:
    - HTTP/2 multiplexing (aynı bağlantıda eşzamanlı istekler)
    - Plugin sistemi: session.use(plugin)
    - Proxy rotasyonu: session.set_proxies([...])
    - Response cache (ETag/Last-Modified)
    - Metrics (resp.metrics)
    - Akış: ``stream=True`` / ``async with session.stream(...)`` + ``aiter_*``

    Parametreler senkron :class:`~fasthttpc.session.Session` ile aynıdır
    (``resolver`` dahil); sıra farkı: ``timeout`` ve ``max_redirects``
    ``max_connections``'tan önce gelir (isimle çağırın). ``max_connections``
    burada TOPLAM eşzamanlı bağlantıdır (varsayılan 100).

    Kullanım:
        async with AsyncSession(impersonate="chrome_131") as session:
            resp = await session.get("https://example.com")
            print(resp.status_code)

        # Paralel istekler
        tasks = [session.get(url) for url in urls]
        responses = await asyncio.gather(*tasks)
    """

    def __init__(
        self,
        impersonate:     "str | None" = "chrome_158",
        timeout:         "Union[float, int, Timeout]" = 30.0,
        max_redirects:   int   = 10,
        max_connections: int   = 100,
        cache:           "bool | ResponseCache" = False,
        cache_ttl:       "float | None" = None,
        verify:          "bool | str" = True,
        retries:         "int | Retry | None" = None,
        transport:       "BaseTransport | None" = None,
        limits:          "Limits | None" = None,
        proxies:         "ProxySpec"     = None,
        proxy:           "ProxySpec"     = None,
        resolver:        "DoHResolver | None" = None,
        headers:         HeadersArg      = None,
        http3:           "bool | str | object" = False,
        legacy_tls:      bool         = False,
        auth:            AuthArg         = None,
        hooks:           "dict[str, Any] | None" = None,
        event_hooks:     "dict[str, Any] | None" = None,
        trust_env:       bool          = True,
        params:          ParamsArg       = None,
        *,
        cert:            "ClientCert | str | os.PathLike[str] | tuple[Any, ...] | None" = None,
        base_url:        "str | URL"     = "",
        ech:             "bool | str | ECH | None" = None,
    ) -> None:
        # Eski sunucu uyumluluk modu (bkz. Session ve security/tls12_legacy.py); varsayılan False.
        from .security.tls12_legacy import normalize_legacy
        self.legacy_tls    = normalize_legacy(legacy_tls)
        # (host, port, proxy) -> son el sıkışmanın tls_info'su
        self._tls_infos: "dict[tuple[str, int, Optional[ProxyConfig]], Optional[dict[str, Any]]]" = {}
        # impersonate verilirse TLS, fasthttpc.tls13 çekirdeğiyle (tarayıcı
        # ClientHello'su) kurulur ve profilin ALPN'i (h2, http/1.1) kullanılır;
        # sunucu h2 seçerse HTTP/2 (multiplexing) konuşulur.
        # impersonate=None -> sistem OpenSSL'i (security/openssl.py), h2 + HTTP/1.1.
        from .session import _env_proxies, _proxy_spec
        self.impersonate   = impersonate
        warn_if_old(impersonate)
        # requests/httpx uyumu (Session ile aynı): kimlik, hook'lar, varsayılan params.
        self.auth          = auth
        self.hooks         = _api.normalize_hooks(hooks)
        self.event_hooks   = _api.normalize_event_hooks(event_hooks)
        self.trust_env     = trust_env
        # Göreli URL'lerin eklendiği taban (httpx gibi); sonradan değiştirilebilir.
        self.base_url      = _api.check_base_url(base_url)
        self.params        = params
        # mTLS (oturum düzeyi): yol | (cert, key) | (cert, key, parola) | ClientCert
        from .security.client_cert import ClientCert
        self.client_cert   = ClientCert.coerce(cert)
        self._owns_cert    = self.client_cert is not None and not isinstance(cert, ClientCert)
        # Oturum düzeyi varsayılan başlıklar (mutable; Session ile aynı öncelik:
        # profil başlıkları < headers < istek başlıkları; None değer kaldırır).
        self.headers       = Headers(headers)
        self.timeout       = Timeout.from_value(timeout)
        self.verify        = verify
        self._ca_path      = resolve_verify(verify)   # None → varsayılan güven deposu
        if self._ca_path is None and trust_env:
            self._ca_path = environ_ca_bundle()      # REQUESTS_CA_BUNDLE / SSL_CERT_FILE
        self.retries       = Retry.from_value(retries)
        self.transport     = transport
        self.max_redirects = max_redirects
        self.limits        = limits if limits is not None else Limits(max_connections=max_connections)
        self._proxy_spec   = _proxy_spec(proxy, proxies)
        # trust_env: HTTP(S)_PROXY / ALL_PROXY / NO_PROXY (açık proxy verilmemişse; kurulumda okunur)
        self._env_proxies  = _env_proxies(proxy, proxies, trust_env)
        self.resolver      = resolver      # opsiyonel DoHResolver (senkron Session ile aynı)
        self.cookie_jar    = CookieJar()
        self._plugins: list[Plugin]   = []
        self._rotator: Optional[ProxyRotator] = None
        self._sem_obj: Any = None          # bkz. ``_sem`` (arka uca göre geç oluşturulur)
        self._sem_kind: Optional[str] = None
        # HTTP/2: (host, port, proxy) -> canlı bağlantı; kaynak protokol önbelleği
        self._h2:           dict[_ConnKey, AsyncHttp2Connection] = {}
        self._origin_proto: dict[_ConnKey, str] = {}
        self._origin_locks: dict[_ConnKey, Any] = {}    # B.Lock(): asyncio.Lock | anyio.Lock
        self._bg_tasks:     set[Any] = set()             # B.spawn(): asyncio.Task | TrioTask
        # close() edilmiş ama kapanışı beklenemeyen (iptal edilen istek, eşzamanlı kapatma)
        # asyncio bağlantıları: görev -> (yazıcı, döngü). TLS kapanışı birkaç döngü turu
        # sürer; olay döngüsü ondan önce kapanırsa taşıma yarım kalır (ResourceWarning,
        # açık soket). close() bunları da (kısa süre) bekler. Biten kayıt kendini siler.
        self._closing:      dict[Any, tuple[Any, Any]] = {}
        # HTTP/1.1 keep-alive havuzu: (host, port, proxy, impersonate-mi) -> boşta bağlantılar.
        # Boştaki bağlantı semaphore slotu TUTMAZ (slot yalnızca kullanımdayken).
        self._idle: dict[_ConnKey, list[_Opened]] = {}
        self._purged_at = 0.0
        self._header_sets: dict[Any, tuple[Any, list[Any]]] = {}        # bkz. _base_headers
        self._h1_blocks: dict[Any, bytes] = {}      # bkz. fingerprint.h1_header_block
        # HTTP/3 (opsiyonel): True -> Alt-Svc keşfi + h2'ye düşüş, "force" -> doğrudan h3.
        self._h3: "AsyncHttp3 | None" = None
        from .http3.options import Http3Options
        _h3opts = Http3Options.from_value(http3)
        self._ech = ECHPolicy.from_option(ech, resolver=resolver, impersonate=impersonate, http3=http3)
        if _h3opts is not None and self.client_cert is not None:
            # HTTP/3 yolu istemci sertifikası (mTLS) göndermez: cert= varken h3 KULLANILMAZ
            # (aksi halde istek sertifikasız bir QUIC bağlantısıyla gidebilirdi).
            if _h3opts.mode == "force":
                raise ValueError("http3='force' cannot be combined with cert= (mTLS).")
            _h3opts = None
        if _h3opts is not None:
            from .http3.manager import AsyncHttp3
            self._h3 = AsyncHttp3(_h3opts, self._ca_path, impersonate)

        if isinstance(cache, ResponseCache):
            self._cache: Optional[ResponseCache] = cache
        elif cache:
            self._cache = ResponseCache(default_ttl=cache_ttl)
        else:
            self._cache = None

                                                                               

    def _origin_key(self, u: URL, proxy: Optional[ProxyConfig]) -> _ConnKey:
        """h2/protokol önbelleği anahtarı; mTLS'de sertifika kimliği anahtara girer.
        Düz ``http://`` aynı host:port'taki https bağlantısıyla ASLA paylaşılmaz."""
        k: _ConnKey = (u.host, u.port, proxy)
        if u.scheme == "http":
            k += (_PLAIN,)
        return k + (self.client_cert.identity,) if self.client_cert is not None else k

    @property
    def _sem(self) -> Any:      # asyncio.Semaphore | anyio.Semaphore (arka uca göre)
        """Bağlantı semaforu. Çalışan arka uca (asyncio | trio) göre oluşturulur;
        döngü dışında kurulan oturum için geçici asyncio semaforu, trio altında
        ilk kullanımda değiştirilir."""
        kind = B.current_backend(None)
        if self._sem_obj is None or (kind is not None and kind != self._sem_kind):
            self._sem_obj = B.Semaphore(self.limits.max_connections)
            self._sem_kind = kind or "asyncio"
        return self._sem_obj

    @property
    def cookies(self) -> dict[str, str]:
        """İsim->değer sözlüğü (salt okunur görünüm; yazmak için ``cookie_jar``)."""
        return self.cookie_jar.as_dict()

    def _update_cookies(self, response_headers: Headers, url: URL) -> None:
        self.cookie_jar.update_from_headers(
            response_headers.get_list("set-cookie"),
            request_host=url.host, request_path=url.path,
            secure_origin=url.scheme in ("https", "wss"),
        )

    def _base_headers(self, u: URL, given: Any) -> Headers:
        """Profil + kullanıcı başlıkları, ``Host`` ve ``Connection``; aynı girdide hazır listeden."""
        profile = default_entries(self.impersonate)
        key = None
        if type(given) is dict and len(given) <= 32:
            key = (u.host, u.port, u.scheme, *given.items())
            try:
                hit = self._header_sets.get(key)
            except TypeError:                   # str/bytes olmayan, karması alınamayan değer
                key = hit = None
            if hit is not None and hit[0] is profile:
                out = Headers()
                out._list = list(hit[1])
                return out
        out = request_headers(self.impersonate, given)
        if "host" not in out:
            out["Host"] = authority(u.host, u.port, u.scheme)
        if "connection" not in out:
            out["Connection"] = "keep-alive"
        if key is not None:
            if len(self._header_sets) >= 32:
                self._header_sets.clear()
            self._header_sets[key] = (profile, list(out._list))
        return out

    def _cookie_header(self, url: URL) -> str:
        return self.cookie_jar.header_for(
            host=url.host, path=url.path, secure=(url.scheme == "https"))

    def pool_stats(self) -> "dict[str, dict[str, int]]":
        """Kaynak başına boştaki keep-alive bağlantı sayısı (+ canlı h2 bağlantıları)."""
        self._idle_purge()
        stats: dict[str, dict[str, int]] = {}
        # Anahtar: (host, port, proxy, impersonate-mi[, sertifika kimliği]) -> uzunluk değişken.
        for (host, port, *_rest), lst in self._idle.items():
            scheme = "http" if _PLAIN in _rest else "https"
            stats.setdefault(f"{scheme}://{host}:{port}", {"idle": 0, "h2": 0})["idle"] += len(lst)
        for (host, port, *_rest), conn in self._h2.items():
            if conn.usable:
                stats.setdefault(f"https://{host}:{port}", {"idle": 0, "h2": 0})["h2"] += 1
        return stats

    def _tmo(self) -> Timeout:
        """Etkin zaman aşımı: istek düzeyi ``timeout=`` varsa o, yoksa oturumunki."""
        return _api.effective_timeout(self, self.timeout)

    def use(self, plugin: Plugin) -> "AsyncSession":
        """Plugin ekle (``Session.use`` ile aynı arayüz; kancalar düz fonksiyon ya da coroutine).

        Zincir çağrı destekli: ``session.use(p1).use(p2)``.
        """
        self._plugins.append(plugin)
        return self

    async def _run_request_hooks(self, req: "dict[str, Any]") -> "dict[str, Any]":
        for plugin in self._plugins:
            req = await call_async(plugin, "on_request", req)
        return req

    async def _run_response_hooks(self, resp: Response) -> Response:
        for plugin in self._plugins:
            resp = await call_async(plugin, "on_response", resp)
        return resp

    def set_proxies(self, proxies: list[str], strategy: str = "round_robin") -> "AsyncSession":
        """Proxy listesini ayarla ve rotasyonu etkinleştir.

        Rotasyon etkinken her istek için seçilen proxy (``proxy=``/``proxies=``
        yerine) GERÇEKTEN kullanılır; URL'ler burada doğrulanır.
        """
        for url in proxies:
            parse_proxy_url(url)   # hatalı URL'i erken yakala
        self._rotator = ProxyRotator(proxies, strategy=strategy)
        return self

                                                                               

    async def pre_warm(self, hosts: list[str], count: int = 2) -> dict[str, int]:
        """
        Async pre-warming: asyncio.gather ile paralel bağlantı + TLS handshake.

        ``_connect`` ile aynı yol: ``impersonate`` verilmişse tarayıcı
        ClientHello'su (AsyncTLSStream), ``proxy``/``proxies``/rotasyon varsa
        tünel üzerinden. Kurulan HTTP/1.1 bağlantıları keep-alive havuzuna
        konur (``Limits`` uygulanır), h2 ise önbelleğe alınır; sonraki istekler
        bu bağlantıları kullanır. ``{host: başarılı bağlantı sayısı}`` döner.
        """
        results: dict[str, int] = {}

        async def _warm_one(host: str) -> tuple[str, bool]:
            try:
                u = URL(f"https://{host}")
                proxy_cfg, _ = self._select_proxy(u)
                reader, writer, alpn = await self._connect(u.host, u.port, proxy_cfg)
            except (OSError, asyncio.TimeoutError, ValueError) as e:  # ssl.SSLError ⊂ OSError
                logger.debug("Pre-warm failed for %s: %s", host, e)
                return host, False
            o = _Opened(reader, writer, alpn, lambda: None, key=self._h1_key(u, proxy_cfg),
                        loop=B.current_token())
            try:
                key = self._origin_key(u, proxy_cfg)
                if alpn == "h2":
                    if self._h2_get(key) is None:
                        await self._start_h2(key, o)
                        return host, True
                    await self._h1_finish(o, False)      # zaten canlı h2 var
                    return host, True
                if alpn == "http/1.1":
                    self._origin_proto[key] = "h1"
                await self._h1_finish(o, True)
                return host, True
            except (OSError, asyncio.TimeoutError, ConnectionError) as e:
                logger.debug("Pre-warm failed for %s: %s", host, e)
                return host, False

        tasks = [_warm_one(h) for h in hosts for _ in range(count)]
        if B.current_backend() == "asyncio":
            for coro in asyncio.as_completed(tasks):
                host, ok = await coro
                results[host] = results.get(host, 0) + (1 if ok else 0)
        else:
            for host, ok in await B.gather(*tasks):
                results[host] = results.get(host, 0) + (1 if ok else 0)

        return results

                                                                               

    # --- proxy seçimi ve bağlantı kurulumu ---------------------------------

    def _select_proxy(self, u: URL) -> "tuple[Optional[ProxyConfig], Optional[str]]":
        """(ProxyConfig, rotator URL'i). Rotasyon açıksa o, değilse proxy=/proxies=,
        o da yoksa (trust_env) ortam değişkenleri (NO_PROXY dahil). İstek düzeyi ``proxy=``
        hepsini ezer."""
        override = _api.proxy_override(self)
        if override is not USE_CLIENT_DEFAULT:
            return resolve_proxy(override, u.scheme), None
        if self._rotator is not None:
            url = self._rotator.next()
            if url:
                return parse_proxy_url(url), url
        return select_proxy(u.scheme, u.host, u.port, self._proxy_spec, self._env_proxies), None

    def _direct(self) -> bool:
        """Bu istek ``proxy=None`` ile açıkça doğrudan mı gidiyor?"""
        return _api.proxy_override(self) is None

    async def _connect(self, host: str, port: int, proxy: Optional[ProxyConfig], *,
                       alpn: "Optional[list[str]]" = None, tls: bool = True,
                       forward: bool = False) -> "tuple[Any, Any, str]":
        """TCP (+ varsa proxy tüneli) + TLS. ``(reader, writer, alpn)`` döner.

        impersonate: tarayıcı ClientHello'su (ALPN = profilin h2, http/1.1
        listesi; ``alpn=`` ile geçersiz kılınabilir, ör. WebSocket için
        ``["http/1.1"]``); tünel varsa TLS tünelin İÇİNDE, hedef host'a karşı
        kurulur. impersonate=None: sistem OpenSSL'i, aynı ALPN listesiyle.
        ``tls=False``: düz TCP (``ws://``, ``http://``), yine proxy tüneli üzerinden olabilir.
        ``forward=True`` (yalnızca ``tls=False`` ile): HTTP proxy'sine tünelsiz bağlanılır
        (düz ``http://`` istekleri proxy'ye mutlak biçimli gider; SOCKS5'te etkisi yok).
        """
        connect_to = self._tmo().connect
        sni = host
        if self._ech is not None and not tls:
            self._ech.check_scheme("http", host)
        if proxy is None and self.resolver is not None:
            host = await B.wait_for(self._resolve(host), connect_to)   # DoH: TCP IP'ye, TLS/SNI özgün ada

        progress: dict[str, Any] = {}

        async def _go() -> "tuple[Any, Any, str]":
            if not tls:
                if proxy is None:
                    reader, writer = await B.open_connection(host, port)
                elif forward and proxy.is_http:
                    reader, writer = await async_connect_to_proxy(
                        proxy, timeout=connect_to, progress=progress, ca_path=self._ca_path)
                else:
                    reader, writer = await async_connect_via_proxy(
                        proxy, host, port, timeout=connect_to, progress=progress, ca_path=self._ca_path)
                return reader, writer, ""
            if self.impersonate is not None:
                kw: dict[str, Any] = {"alpn": list(alpn)} if alpn is not None else {}

                async def _open(**ech_kw: Any) -> AsyncTLSStream:
                    if proxy is None:
                        return await AsyncTLSStream.connect(
                            host, port, self.impersonate, server_hostname=sni,
                            ca_path=self._ca_path, client_cert=self.client_cert, **kw, **ech_kw)
                    reader, writer = await async_connect_via_proxy(proxy, host, port, timeout=connect_to, progress=progress, ca_path=self._ca_path)
                    try:
                        return await AsyncTLSStream.negotiate(
                            reader, writer, sni, self.impersonate, ca_path=self._ca_path,
                            port=port, client_cert=self.client_cert, **kw, **ech_kw)   # bilet anahtarı: proxy'nin değil hedefin portu
                    except BaseException:
                        B.drop(writer)
                        raise

                if self.legacy_tls:
                    kw["legacy_tls"] = True
                if self._ech is None:
                    stream = await _open()
                else:
                    config = await B.run_in_thread(self._ech.config_for, sni, port, proxy is not None)
                    retried = False
                    while True:
                        try:
                            stream = await _open(ech=config)
                            break
                        except ECHError as e:       # yeni bağlantıda sunucunun yapılandırmasıyla
                            config, retried = self._ech.after_rejection(sni, e, retried), True
                from .security.tls12_legacy import tls_info as _tls_info
                self._tls_infos[(sni, port, proxy)] = _tls_info(stream.conn.crypto_state())
                return stream, stream, stream.conn.alpn
            from .security.openssl import ALPN_DEFAULT, client_context, connection_state
            ctx = client_context(self._ca_path, ALPN_DEFAULT if alpn is None else alpn,
                                 self.legacy_tls, self.client_cert)
            if proxy is None:
                reader, writer = await B.open_connection(
                    host, port, ssl=ctx, server_hostname=sni)
            else:
                if proxy.scheme == "https" and not (_TLS_IN_TLS or B._is_trio()):
                    raise ProxyError("impersonate=None through an https:// proxy needs Python 3.11+ in "
                                     "AsyncSession (asyncio cannot run TLS inside TLS before that).")
                reader, writer = await async_connect_via_proxy(proxy, host, port, timeout=connect_to, progress=progress, ca_path=self._ca_path)
                tcp = B.tcp_under_tls(writer)
                try:
                    if hasattr(writer, "start_tls"):   # Python 3.11+
                        await writer.start_tls(ctx, server_hostname=sni)
                    else:
                        writer = await _start_tls_py310(reader, writer, ctx, sni)
                except BaseException:
                    B.drop(writer, tcp)
                    raise
            from .security.tls12_legacy import tls_info as _tls_info
            state = connection_state(writer.get_extra_info("ssl_object"), self.legacy_tls)
            self._tls_infos[(sni, port, proxy)] = _tls_info(state)
            return reader, writer, state["alpn"] or "http/1.1"

        try:
            opened: "tuple[Any, Any, str]" = await B.wait_for(_go(), connect_to)
            return opened
        except asyncio.TimeoutError as e:
            if proxy is not None and not progress.get("proxy_tcp"):
                # Süre proxy'ye TCP bağlanırken doldu (iç zamanlayıcıyla yarışı dıştaki kazandı):
                # senkron yol ve async_connect_via_proxy ile aynı anlam -> ProxyError.
                raise ProxyError(f"Could not connect to the proxy ({proxy.host}:{proxy.port}): "
                                 f"timed out") from e
            raise ConnectTimeout(f"Could not connect to '{sni}:{port}' within {connect_to} s.") from e
        except Exception as e:
            raise_translated(e, connecting=True)

    async def _resolve(self, host: str) -> str:
        """DoH çözücüyle (senkron, thread'de) IP'ye çevirir; hata olursa özgün ad."""
        resolver = self.resolver if self._ech is None else self._ech.dns(self.resolver)
        assert resolver is not None    # yalnızca resolver verilmişse çağrılır
        try:
            ip: Optional[str] = await B.run_in_thread(resolver.resolve_one, host)
        except ECHError:               # ech="require": şifresiz DNS'e düşülmez
            raise
        except Exception as e:
            logger.debug("DoH lookup failed (%s), falling back to the OS resolver: %s", host, e)
            return host
        if ip:
            logger.debug("DoH: %s -> %s", host, ip)
            return ip
        return host

    def _slot_releaser(self) -> "Callable[[], None]":
        released = False

        def release() -> None:
            nonlocal released
            if not released:
                released = True
                self._sem.release()
        return release

    def _h1_key(self, u: URL, proxy: Optional[ProxyConfig]) -> _ConnKey:
        k: _ConnKey = (u.host, u.port, proxy, self.impersonate is not None)
        if u.scheme == "http":
            k += (_PLAIN,)
        return k + (self.client_cert.identity,) if self.client_cert is not None else k

    @staticmethod
    def _conn_dead(o: "_Opened") -> bool:
        """Boştaki bağlantı kapanmış mı (EOF görüldü / transport kapanıyor)?"""
        try:
            if o.reader.at_eof():
                return True
            inner = getattr(o.writer, "writer", o.writer)   # AsyncTLSStream -> StreamWriter
            return bool(inner.is_closing())
        except (AttributeError, RuntimeError):
            return True

    def _drop_conn(self, o: "_Opened") -> None:
        """Bağlantıyı eşzamanlı kapatır (wait_closed beklenmez; close() bekler)."""
        try:
            o.writer.close()
        except (OSError, RuntimeError) as e:   # kapalı event loop vb.
            logger.debug("could not close an idle connection: %s", e)
            return
        self._closing_add(o)

    def _closing_add(self, o: "_Opened") -> None:
        """close() edilmiş asyncio bağlantısının kapanışını arka planda izler (bkz. _closing)."""
        if B._is_trio() or o.loop is None or o.loop is not B.current_token():
            return
        self._closing_track(o.writer, o.loop)

    def _closing_track(self, writer: Any, loop: Any) -> None:
        try:
            task = loop.create_task(B._quiet_wait_closed(writer))
        except RuntimeError:                   # döngü kapalı
            return
        self._closing[task] = (writer, loop)
        task.add_done_callback(self._closing_done)

    def _closing_done(self, task: Any) -> None:
        self._closing.pop(task, None)

    def _idle_expired(self, o: "_Opened", now: float) -> bool:
        exp = self.limits.keepalive_expiry
        return exp is not None and now - o.last_used >= exp

    def _idle_purge(self) -> None:
        """Süresi dolan boşta bağlantıları kapatır."""
        now = time.perf_counter()
        for key in list(self._idle):
            keep = []
            for o in self._idle[key]:
                if self._idle_expired(o, now) or self._conn_dead(o):
                    self._drop_conn(o)
                else:
                    keep.append(o)
            if keep:
                self._idle[key] = keep
            else:
                del self._idle[key]

    def _idle_count(self) -> int:
        return sum(len(v) for v in self._idle.values())

    def _idle_pop(self, key: _ConnKey) -> "Optional[_Opened]":
        now = time.perf_counter()
        if now - self._purged_at > 1.0:         # bütün havuz saniyede en çok bir kez taranır
            self._purged_at = now
            self._idle_purge()
        lst = self._idle.get(key)
        loop = B.current_token()
        if loop is None:
            return None
        while lst:
            o = lst.pop()               # en son kullanılan (LIFO) en taze olandır
            if not lst:
                del self._idle[key]
            if o.loop is loop and not self._idle_expired(o, now) and not self._conn_dead(o):
                return o
            self._drop_conn(o)
        return None

    async def _open(self, u: URL, proxy: Optional[ProxyConfig], metrics: Optional[RequestMetrics],
                    reuse: bool = True) -> "_Opened":
        """Havuz slotu alır; boşta uygun HTTP/1.1 bağlantısı varsa onu, yoksa yenisini
        açar. Slot ``release()`` ile geri verilir."""
        try:
            await B.wait_ready(self._sem.acquire(), self._tmo().pool)
        except asyncio.TimeoutError:
            raise PoolTimeout(
                f"No free connection in the pool within {self._tmo().pool} s "
                f"(max_connections={self.limits.max_connections}).") from None
        release = self._slot_releaser()
        key = self._h1_key(u, proxy)

        try:
            if reuse:
                o = self._idle_pop(key)
                if o is not None:
                    o.release, o.reused = release, True
                    if metrics:
                        metrics.connection_reused = True
                        metrics.connect_start = metrics.connect_end = time.perf_counter()
                    return o
            if metrics:
                metrics.connect_start = time.perf_counter()
            plain = u.scheme == "http"      # düz HTTP/1.1: TLS yok, h2c yok
            reader, writer, alpn = await self._connect(u.host, u.port, proxy, tls=not plain,
                                                       forward=plain)
        except BaseException:
            release()
            raise
        if metrics:
            metrics.connect_end = time.perf_counter()
            metrics.tls_end     = time.perf_counter()
        fwd = proxy if plain and proxy is not None and proxy.is_http else None
        return _Opened(reader, writer, alpn, release, key=key,
                       loop=B.current_token(), forward_proxy=fwd)

    async def _h1_finish(self, o: "_Opened", reusable: bool, abort: bool = False) -> None:
        """İstek bitti: bağlantıyı havuza koyar ya da kapatır; slot HER durumda geri verilir.

        ``abort``: istek hata ile kesildi (ör. ``Timeout.write`` aşıldı): gönderilmemiş
        veri beklenmeden bağlantı koparılır (yoksa ``wait_closed`` okumayan sunucuda takılır)."""
        try:
            if abort and not reusable:
                inner = getattr(o.writer, "writer", o.writer)    # AsyncTLSStream -> StreamWriter
                transport = getattr(inner, "transport", None)
                if transport is not None:
                    transport.abort()
            if reusable:
                # Yanıttan sonra elde kalan veri sonraki yanıt sanılmamalı: bağlantı kapatılır.
                stray = getattr(o.reader, "stray_data", None)
                reusable = stray is None or not stray()
            if reusable:
                o.last_used = time.perf_counter()
                cap = self.limits.max_keepalive_connections
                if cap is None:
                    cap = self.limits.max_connections
                if self._idle_count() >= cap:
                    self._idle_purge()          # yer, süresi dolanlardan açılır (her istek zaten temizler)
                exp = self.limits.keepalive_expiry
                if self._idle_count() < cap and not (exp is not None and exp <= 0):
                    self._idle.setdefault(o.key, []).append(o)
                    return
            o.writer.close()
            try:
                await B.wait_closed(o.writer)
            except OSError as e:  # ssl kapanış hataları dahil
                logger.debug("wait_closed error ignored: %s", e)
            except BaseException:
                # İptal (ör. anyio iptal kapsamı her await'i yeniden iptal eder): kapanış
                # yarım kaldı; session.close() bekler.
                self._closing_add(o)
                raise
        finally:
            o.release()

    def _h2_get(self, key: _ConnKey) -> Optional[AsyncHttp2Connection]:
        """Kaynak için yeniden kullanılabilir canlı HTTP/2 bağlantısı (yoksa None)."""
        conn = self._h2.get(key)
        if conn is None:
            return None
        drop = False
        loop_ok = conn.loop is not None and conn.loop is B.current_token()
        expiry = self.limits.keepalive_expiry
        if not loop_ok or not conn.usable:
            drop = True
        elif expiry is not None and conn.active_streams == 0 \
                and time.perf_counter() - conn.last_used > expiry:
            drop = True
        if drop:
            del self._h2[key]
            if loop_ok and not conn.closed:
                task = B.spawn(conn.close())
                self._bg_tasks.add(task)
                task.add_done_callback(self._bg_tasks.discard)
            return None
        return conn

    async def _start_h2(self, key: _ConnKey, opened: "_Opened") -> AsyncHttp2Connection:
        # read/write/drain/close/wait_closed tek nesnede (AsyncTLSStream, AnyioStream); asyncio'nun
        # ssl bağlantısında okuyucu ve yazıcı ayrıdır.
        stream = opened.writer if opened.reader is opened.writer else _Duplex(opened.reader, opened.writer)
        conn = AsyncHttp2Connection(
            stream, read_timeout=self._tmo().read, write_timeout=self._tmo().write,
            on_close=opened.release, profile=PLAIN if self.impersonate is None else self.impersonate,
        )
        try:
            await B.wait_for(conn.start(), self._tmo().connect)
        except BaseException:
            await conn.close()
            opened.release()
            raise
        self._h2[key] = conn
        return conn

    async def _timed_exchange(self, method: str, u: URL, proxy: Optional[ProxyConfig],
                              req_headers: Headers, raw_body: Body,
                              metrics: Optional[RequestMetrics], stream: bool = False) -> _ExchangeResult:
        """:meth:`_exchange` + ``Timeout.total`` (istek başına toplam süre sınırı).

        ``read`` her okuma için ayrı işler; damla damla veri yollayan sunucuyu
        yalnızca ``total`` keser. Sınır bağlantı kurulumunu (ya da havuzdan almayı)
        ve gövdesiyle birlikte yanıtı kapsar; akış gövdesinin okumaları da (bkz.
        :class:`_TotalBounded`), senkron taraftaki gibi, kalan süreyle sınırlıdır."""
        total = self._tmo().total
        if total is None:
            return await self._exchange(method, u, proxy, req_headers, raw_body, metrics, stream=stream)
        # Nedeni saati yeniden okuyarak değil, hatanın NEREDEN geldiğine bakarak belirle:
        # içteki read/write zaman aşımı _InnerTimeout ile taşınır (TimeoutError değildir),
        # dıştaki wait_for'un kendi zaman aşımı ise total'dır. Eskiden "geçen süre < total"
        # karşılaştırması kaba saatli platformlarda (Windows) total'ı içteki hataya bağlıyordu.
        end = time.perf_counter() + total
        r: _ExchangeResult = await _within_total(
            self._exchange(method, u, proxy, req_headers, raw_body, metrics, stream=stream), total, total)
        if stream and not isinstance(r[2], (bytes, bytearray)):
            return r[0], r[1], _TotalBounded(r[2], end, total), r[3], r[4]
        return r

    async def _exchange(self, method: str, u: URL, proxy: Optional[ProxyConfig],
                        req_headers: Headers, raw_body: Body,
                        metrics: Optional[RequestMetrics], stream: bool = False) -> _ExchangeResult:
        """Bağlantıyı bulur/kurar ve isteği h2 veya HTTP/1.1 ile yapar.

        ``(status, Headers, body_raw, send_time, http_version)`` döner.
        """
        # Telde yazılmadan (bağlantı açılmadan) ÖNCE: CR/LF/NUL içeren başlık ya da
        # bozuk metot/hedef, HTTP/1.1'de istek enjeksiyonuna yol açar (h2/h3'te malformed).
        check_request_line(method, u.raw_path.decode("latin-1"))
        check_headers(req_headers)
        if (self._h3 is not None and u.scheme == "https"     # h3 yalnızca https
                and not isinstance(raw_body, StreamingBody)):  # akış: _raw_request belleğe aldı
            if proxy is not None or (self._rotator is not None and not self._direct()):
                if self._h3.state.force:
                    raise ProxyError("http3='force' cannot be used with a proxy (UDP).")
            else:
                t = self._tmo()      # istek düzeyi timeout= dahil
                r3 = await self._h3.exchange(
                    u.host, u.port, method, u.raw_path.decode("latin-1"),
                    req_headers._wire(self._H2_SKIP),
                    raw_body, t.total if t.total is not None else t.read_timeout)
                if r3 is not None:
                    if metrics:
                        metrics.bytes_sent = len(raw_body)
                        metrics.first_byte_time = time.perf_counter()
                    return r3[0], r3[1], r3[2], time.perf_counter(), "HTTP/3"
        key = self._origin_key(u, proxy)
        for attempt in (0, 1):
            conn = self._h2_get(key)
            opened: Optional[_Opened] = None
            if conn is not None:
                if metrics:
                    metrics.connection_reused = True
                    metrics.connect_start = metrics.connect_end = time.perf_counter()
            elif (u.scheme != "http"
                  and self._origin_proto.get(key) != "h1"):
                # Protokol henüz bilinmiyor: aynı kaynağa eşzamanlı gelen isteklerin
                # tek bir h2 bağlantısını paylaşabilmesi için ilk el sıkışma serileşir.
                async with self._origin_locks.setdefault(key, B.Lock()):
                    conn = self._h2_get(key)
                    if conn is None and self._origin_proto.get(key) != "h1":
                        opened = await self._open(u, proxy, metrics)
                        if opened.alpn == "h2":
                            conn = await self._start_h2(key, opened)
                            opened = None
                        else:
                            self._origin_proto[key] = "h1"
                if conn is None and opened is None:
                    # İlk el sıkışma beklenirken kaynağın yalnızca HTTP/1.1 konuştuğu anlaşıldı:
                    # bekleyenler sırayla değil, eşzamanlı bağlanır.
                    opened = await self._open(u, proxy, metrics)
            else:
                opened = await self._open(u, proxy, metrics)

            if conn is not None:
                try:
                    return await self._h2_exchange(conn, method, u, req_headers, raw_body, metrics,
                                                   stream=stream)
                except H2StreamRefused as e:
                    if attempt == 0 and _api.body_replayable(raw_body):
                        logger.debug("h2 stream was not processed, retrying on a new connection: %s", e)
                        continue
                    raise ProtocolError(f"HTTP/2 request failed: {e}") from e
            assert opened is not None    # h2 bağlantısı yoksa HTTP/1.1 bağlantısı açıldı
            try:
                return await self._h1_exchange(opened, method, u, req_headers, raw_body, metrics,
                                               stream=stream)
            except _StaleConn as st:
                # Havuzdaki bağlantı sunucu tarafında kapanmıştı ve yanıttan HİÇ bayt
                # gelmedi: bir kez, taze bağlantıyla yeniden dene (zaman aşımı hariç).
                # Başa sarılamayan akış gövdesi yeniden gönderilmez (boş/yarım gitmez).
                if not _api.body_replayable(raw_body):
                    _api.not_replayed(st.cause)
                    raise st.cause from None
                logger.debug("Stale connection, retrying (%s)", st.cause)
                opened = await self._open(u, proxy, metrics, reuse=False)
                if opened.alpn == "h2":     # pragma: no cover - h1 olarak bilinen kaynak
                    opened.release()
                    opened.writer.close()
                    raise ProtocolError("Unexpected ALPN h2 (the origin was known to speak h1).") from st
                return await self._h1_exchange(opened, method, u, req_headers, raw_body, metrics,
                                               stream=stream)
        raise NetworkError("All connection attempts failed.")  # pragma: no cover

    # RFC 7540 §8.1.2.2: bağlantıya özgü başlıklar h2'de yasaktır; Host -> :authority.
    _H2_SKIP = frozenset({"host", "connection", "keep-alive", "proxy-connection",
                          "transfer-encoding", "upgrade"})

    async def _h2_exchange(self, conn: AsyncHttp2Connection, method: str, u: URL,
                           req_headers: Headers, raw_body: Body,
                           metrics: Optional[RequestMetrics], stream: bool = False) -> _ExchangeResult:
        h2_headers = req_headers._wire(self._H2_SKIP)
        host = f"[{u.host}]" if ":" in u.host else u.host
        authority = host if u.port == 443 else f"{host}:{u.port}"
        if metrics:
            metrics.bytes_sent = sum(len(k) + len(v) for k, v in h2_headers) + (
                0 if isinstance(raw_body, StreamingBody) else len(raw_body))
        send_time = time.perf_counter()
        h2_body = raw_body.aiter_chunks() if isinstance(raw_body, StreamingBody) else raw_body
        # Bu İSTEĞİN süreleri: bağlantı yeniden kullanılıyorsa onu açan isteğin
        # süreleri (ör. timeout=None -> sınırsız) burada geçerli DEĞİLDİR.
        tmo = self._tmo()
        try:
            if stream:
                h = await conn.request_stream(method, authority, u.raw_path.decode("latin-1"),
                                              h2_headers, h2_body,
                                              read_timeout=tmo.read, write_timeout=tmo.write)
                if metrics:
                    metrics.first_byte_time = h.first_byte_time or time.perf_counter()
                headers = Headers()
                for k, v in h.headers:
                    headers.add(k, v)
                return h.status, headers, _AsyncH2Stream(h), send_time, "HTTP/2"
            r = await conn.request(method, authority, u.raw_path.decode("latin-1"),
                                   h2_headers, h2_body,
                                   read_timeout=tmo.read, write_timeout=tmo.write)
        except H2StreamRefused:
            raise
        except (Http2StreamError, Http2ConnectionError) as e:
            raise ProtocolError(f"HTTP/2 request failed: {e}") from e
        if metrics:
            if isinstance(raw_body, StreamingBody):
                metrics.bytes_sent += raw_body.sent
            metrics.first_byte_time = r.first_byte_time or time.perf_counter()
        headers = Headers()
        for k, v in r.headers:
            headers.add(k, v)
        return r.status, headers, r.body, send_time, "HTTP/2"

    @staticmethod
    def _h1_framing(method: str, status: int, headers: Headers) -> str:
        """"none" | "chunked" | "length" | "eof" (RFC 9112 §6.3; bkz.
        :func:`~fasthttpc.protocol.http1_parser.response_framing`)."""
        return response_framing(method, status, headers).kind

    @staticmethod
    async def _h1_read_body(reader: Any, framing: BodyFraming, first: bytes,
                            read_to: Optional[float],
                            max_size: Optional[int] = DEFAULT_MAX_DECOMPRESSED_SIZE,
                            ) -> "tuple[bytes, int]":
        """HTTP/1.1 gövdesi (RFC 9112 §6.3): ``(gövde, artakalan_bayt)``.

        Eksik gövde ConnectionResetError'dır. ``artakalan_bayt`` > 0 ise bağlantıda
        yanıta ait olmayan veri var demektir (bağlantı yeniden kullanılmamalı).
        """
        if framing.kind == "length" and framing.length is not None and not framing.codings \
                and len(first) >= framing.length:
            return first[:framing.length], len(first) - framing.length     # başlıklarla birlikte geldi
        state = _BodyState()
        out = BytesIO()
        read_body = getattr(reader, "read_body", None)
        if framing.kind == "length" and not framing.codings and framing.length >= 65536 and read_body is not None:
            out.write(first)
            while (left := framing.length - out.tell()) > 0:
                left -= await read_body(out, left, read_to)     # kayıtlar doğrudan out'a çözülür
                if left:
                    data = await _read(reader, 65536, read_to)
                    if not data:
                        raise ConnectionResetError(
                            f"Incomplete response body: received {out.tell()}/{framing.length} bytes.")
                    out.write(memoryview(data)[:left])
                    state.extra = max(0, len(data) - left)
            return out.getvalue(), state.extra
        async for c in AsyncSession._h1_iter_body(reader, framing, first, read_to, state, max_size=max_size):
            out.write(c)
        return out.getvalue(), state.extra

    @staticmethod
    def _h1_iter_body(reader: Any, framing: BodyFraming, first: bytes,
                      read_to: Optional[float], state: "_BodyState", stream: bool = False,
                      max_size: Optional[int] = DEFAULT_MAX_DECOMPRESSED_SIZE,
                      ) -> "AsyncGenerator[bytes, None]":
        """:meth:`_h1_iter_framed` + ``chunked`` dışındaki aktarım kodlamalarının
        (``Transfer-Encoding: gzip, chunked``) açılması (Content-Encoding ile aynı
        ``max_size`` sınırı)."""
        raw = AsyncSession._h1_iter_framed(reader, framing, first, read_to, state, stream)
        if not framing.codings:
            return raw
        return AsyncSession._h1_transfer_decode(raw, framing.codings, max_size)

    @staticmethod
    async def _h1_transfer_decode(raw: "AsyncGenerator[bytes, None]", codings: "tuple[str, ...]",
                                  max_size: Optional[int]) -> "AsyncGenerator[bytes, None]":
        dec = IncrementalDecoder(", ".join(codings), max_size, strict=True)
        try:
            async for c in raw:
                for out in dec.decode_iter(c):
                    yield out
            for out in dec.flush_iter():
                yield out
        finally:
            await raw.aclose()

    @staticmethod
    async def _h1_iter_framed(reader: Any, framing: BodyFraming, first: bytes,
                              read_to: Optional[float], state: "_BodyState",
                              stream: bool = False) -> "AsyncGenerator[bytes, None]":
        """HTTP/1.1 gövdesini PARÇA PARÇA üretir (boş parça yok); sonunda
        ``state.extra`` artakalan bayt sayısıdır. ``stream=False`` iken
        bağlantı-kapanışlı (eof) gövdede 2 sn sessizlik gövdenin sonu sayılır
        (eski HTTP/1.0 davranışı); akışta okuma zaman aşımı hata olur."""
        async def more() -> bytes:
            return await _read(reader, 65536, read_to)

        if framing.kind == "none":
            state.extra = len(first)    # gövde YOK: bağlantıdan veri beklenmez
            return

        buf = bytearray(first)
        if framing.kind == "chunked":
            async def need_line() -> int:
                nl = buf.find(b"\r\n")
                while nl == -1:
                    c = await more()
                    if not c:
                        raise ConnectionResetError("Chunked body was cut off.")
                    buf.extend(c)
                    nl = buf.find(b"\r\n")
                return nl

            while True:
                nl = await need_line()
                try:
                    sz = parse_chunk_size(buf[:nl])
                except ValueError:
                    raise ProtocolError("Invalid chunk size.") from None
                del buf[:nl + 2]
                if sz == 0:
                    # trailer'lar (varsa) boş satıra kadar tüketilir: bağlantı temiz kalsın
                    while True:
                        nl = await need_line()
                        empty = nl == 0
                        del buf[:nl + 2]
                        if empty:
                            state.extra = len(buf)
                            return
                remaining = sz
                while remaining > 0:
                    if not buf:
                        c = await more()
                        if not c:
                            raise ConnectionResetError("Chunked body was cut off.")
                        buf.extend(c)
                    take = min(remaining, len(buf))
                    yield bytes(buf[:take])
                    del buf[:take]
                    remaining -= take
                while len(buf) < 2:         # chunk sonu CRLF
                    c = await more()
                    if not c:
                        raise ConnectionResetError("Chunked body was cut off.")
                    buf.extend(c)
                if buf[:2] != b"\r\n":
                    raise ProtocolError("Malformed chunked body: no CRLF after the chunk data.")
                del buf[:2]

        if framing.kind == "length":
            n = framing.length
            got = 0
            data = first
            while True:
                if data:
                    piece = bytes(data[:n - got])           # tamamı gövdeyse kopyalanmaz
                    got += len(piece)
                    state.extra = len(data) - len(piece)
                    if piece:
                        yield piece
                if got >= n:
                    return
                data = await more()
                if not data:
                    raise ConnectionResetError(f"Incomplete response body: received {got}/{n} bytes.")

        if buf:
            yield bytes(buf)
        while True:                          # bağlantı kapanana kadar (HTTP/1.0)
            try:
                c = await B.wait_for(reader.read(65536),
                                     timeout=read_to if stream else 2.0)
            except ConnectionResetError:
                return
            except asyncio.TimeoutError:
                if stream:
                    raise
                return
            if not c:
                return
            yield c

    async def _send_h1_stream(self, writer: Any, head: bytes, body: StreamingBody,
                              chunked: bool) -> int:
        """HTTP/1.1 istek başlığı + akış gövdesi (chunked ya da Content-Length); her
        parçadan sonra ``drain`` ``Timeout.write`` ile sınırlıdır. Gönderilen bayt sayısı."""
        write_to = self._tmo().write
        writer.write(head)
        await _drain(writer, write_to)
        sent = len(head)
        chunks = body.aiter_chunks()
        try:
            async for chunk in chunks:
                if chunked:
                    chunk = b"".join((b"%x\r\n" % len(chunk), chunk, b"\r\n"))
                await _write_all(writer, chunk, write_to)
                sent += len(chunk)
        finally:
            await chunks.aclose()
        if chunked:
            writer.write(b"0\r\n\r\n")
            await _drain(writer, write_to)
            sent += 5
        return sent

    async def _h1_exchange(self, opened: "_Opened", method: str, u: URL,
                           req_headers: Headers, raw_body: Body,
                           metrics: Optional[RequestMetrics], stream: bool = False) -> _ExchangeResult:
        """Bağlantıda tek HTTP/1.1 isteği. Bağlantı yeniden kullanılabilirse havuza
        döner; aksi halde (Connection: close, HTTP/1.0, eof çerçeveli gövde, hata,
        iptal) kapatılır. Slot her durumda serbest bırakılır."""
        reader, writer = opened.reader, opened.writer
        read_to = self._tmo().read
        reusable = False
        finished = False
        failed = False           # istek yarıda kaldı: bağlantı tamponu boşaltılmadan kesilir
        got_bytes = False        # yanıttan en az 1 bayt geldi mi (yeniden deneme güvenliği)
        try:
            target = u.raw_path.decode()
            fwd = opened.forward_proxy
            if fwd is not None:          # http:// + HTTP proxy: mutlak biçim (CONNECT yok)
                target = absolute_form(u.host, u.port, target)
            head = f"{method} {target} HTTP/1.1\r\n".encode("latin-1") + h1_header_block(
                self.impersonate, req_headers, self._h1_blocks)
            if fwd is not None and "proxy-authorization" not in req_headers:
                head += "".join([f"{k}: {v}\r\n" for k, v in forward_proxy_headers(fwd)]).encode("latin-1")
            head += b"\r\n"
            if isinstance(raw_body, StreamingBody):
                chunked = "chunked" in req_headers.get("transfer-encoding", "").lower()
                n_sent = await self._send_h1_stream(writer, head,
                                                    raw_body, chunked)
                if metrics:
                    metrics.bytes_sent = n_sent
            else:
                raw_request = head + (raw_body or b"")
                if metrics:
                    metrics.bytes_sent = len(raw_request)

                await _write_all(writer, raw_request, self._tmo().write)
            send_time = time.perf_counter()

            first_body_chunk = b""
            for _ in range(MAX_INTERIM_RESPONSES + 1):
                hdr_acc: "bytes | bytearray" = first_body_chunk
                sep = hdr_acc.find(b"\r\n\r\n")
                while sep == -1:
                    if len(hdr_acc) > MAX_RESPONSE_HEADER_BYTES:
                        raise ProtocolError(
                            f"Response header block exceeds {MAX_RESPONSE_HEADER_BYTES} bytes (no CRLFCRLF).")
                    chunk = await _read(reader, 65536, read_to)
                    if not chunk:
                        raise ConnectionResetError(
                            "Server closed the connection before the response headers were complete.")
                    if not got_bytes and metrics:
                        metrics.first_byte_time = time.perf_counter()
                    got_bytes = True
                    search_from = max(0, len(hdr_acc) - 3)
                    if hdr_acc:
                        if isinstance(hdr_acc, bytes):
                            hdr_acc = bytearray(hdr_acc)
                        hdr_acc += chunk
                    else:
                        hdr_acc = chunk             # olağan durum: bütün başlıklar tek kayıtta
                    sep = hdr_acc.find(b"\r\n\r\n", search_from)
                headers_raw      = bytes(hdr_acc[:sep])
                first_body_chunk = bytes(hdr_acc[sep + 4:])
                status_code, http10, resp_headers = parse_head(headers_raw)
                if not is_interim(status_code):
                    break
            else:
                raise ProtocolError("Server sent too many interim (1xx) responses.")
            # RFC 9112 §6.3; çelişkili/geçersiz çerçeveleme -> ConnectionError (bağlantı kapanır)
            framing = response_framing(method, status_code, resp_headers, http10)
            # TE+CL ya da kapanışla biten gövde: bağlantı bir daha kullanılmaz.
            no_reuse = framing.close or framing.kind == "eof"
            max_size = self.limits.max_decompressed_size
            streamable = stream and framing.kind != "none" and not (
                framing.kind == "length" and framing.length == 0)
            if streamable:
                conn_tokens = _tokens(resp_headers.get("connection", ""))
                req_close = "close" in req_headers.get("connection", "").lower()
                reusable = (
                    status_code != 101 and not req_close and "close" not in conn_tokens
                    and (not http10 or "keep-alive" in conn_tokens) and not no_reuse)
                state = _BodyState()
                agen = self._h1_iter_body(reader, framing, first_body_chunk, read_to, state,
                                          stream=True, max_size=max_size)
                finished = True          # bağlantıyı akış yönetir
                return (status_code, resp_headers,
                        _AsyncH1Stream(self, opened, agen, state, reusable),
                        send_time, "HTTP/1.1")

            body_raw, extra = await self._h1_read_body(
                reader, framing, first_body_chunk, read_to, max_size)

            conn_tokens = _tokens(resp_headers.get("connection", ""))
            req_close = "close" in req_headers.get("connection", "").lower()
            reusable = (
                status_code != 101 and extra == 0 and not req_close
                and "close" not in conn_tokens
                and (not http10 or "keep-alive" in conn_tokens)
                and not no_reuse
            )
            return status_code, resp_headers, bytes(body_raw), send_time, "HTTP/1.1"
        except BaseException as e:
            failed = True
            if (opened.reused and not got_bytes
                    and isinstance(e, (ConnectionError, OSError))
                    and not isinstance(e, (TimeoutError, asyncio.TimeoutError))):
                # Çağıran yeniden dener; bu bağlantı kapatılır, slot bırakılır.
                finished = True
                await self._h1_finish(opened, False)
                raise _StaleConn(e) from e
            raise
        finally:
            if not finished:
                await self._h1_finish(opened, reusable, abort=failed)

    def _from_cache(self, entry: CacheEntry, url: object,
                    metrics: Optional[RequestMetrics]) -> Response:
        """Önbellekteki yanıtın bu isteğe ait kopyası (bkz. session._from_cache)."""
        resp = serve(entry)
        resp.url = str(url)
        if metrics:
            resp.metrics = metrics
            if metrics.request_start:
                resp.elapsed = time.perf_counter() - metrics.request_start
        return resp

    async def _raw_request(
        self,
        method:  str,
        url:     str,
        headers: Optional[HeaderDict] = None,
        body:    Body            = b"",
        metrics: Optional[RequestMetrics] = None,
        stream:  bool            = False,
    ) -> Response:
        """Tek async HTTP isteği (ALPN'e göre HTTP/2 veya HTTP/1.1).
        ``stream=True``: gövde okunmadan döner (``aiter_*``/``aread``/``aclose``)."""
        u = parsed_url(url)

        proxy_cfg, proxy = self._select_proxy(u)

        req_dict: dict[str, Any] = {"method": method, "url": url, "headers": headers or {},
                                    "body": body}
        req_dict = await self._run_request_hooks(req_dict)

        # Profilin tarayıcı başlıkları (User-Agent, Accept-Encoding, sec-ch-ua...)
        # + kullanıcı başlıkları (geçersiz kılar); büyük/küçük harf duyarsız.
        req_headers = self._base_headers(u, req_dict.get("headers"))
        cookie_header = self._cookie_header(u)
        if cookie_header and "cookie" not in req_headers:
            req_headers["Cookie"] = cookie_header

        cx: "Optional[CacheExchange]" = None
        if self._cache is not None:
            cx = CacheExchange(self._cache, str(url), method, req_headers, stream)
            if cx.hit is not None:                     # taze: ağa çıkılmaz
                return await self._run_response_hooks(
                    self._from_cache(cx.hit, url, metrics))
            for name, value in cx.conditional.items():
                req_headers[name] = value

        raw_body: Body = req_dict.get("body") or b""
        if isinstance(raw_body, StreamingBody) and self._h3_may_try(u, proxy_cfg):
            # HTTP/3: akış gövdesi belleğe alınır (QUIC gönderimi zaten tamponlar; h3
            # denemesi h2/h1'e düşebilir ya da yeni bağlantıda yinelenebilir).
            raw_body = await raw_body.aread()
        if isinstance(raw_body, StreamingBody):
            # Çerçeve: uzunluk biliniyorsa Content-Length, yoksa chunked (h2'de başlık düşer).
            for name in ("content-length", "transfer-encoding"):
                if name in req_headers:
                    del req_headers[name]
            if raw_body.length is not None:
                req_headers["Content-Length"] = str(raw_body.length)
            else:
                req_headers["Transfer-Encoding"] = "chunked"
        elif raw_body:
            req_headers["Content-Length"] = str(len(raw_body))

        if metrics:
            metrics.request_start = time.perf_counter()

        try:
            status_code, resp_headers, body_raw, send_time, http_version = await self._timed_exchange(
                method, u, proxy_cfg, req_headers, raw_body, metrics, stream=stream)

            if metrics:
                metrics.transfer_end   = time.perf_counter()
                metrics.bytes_received = len(body_raw) if isinstance(body_raw, (bytes, bytearray)) else 0
                metrics.total_end      = time.perf_counter()

            if isinstance(body_raw, (bytes, bytearray)):
                ce  = resp_headers.get("content-encoding", "").lower()
                body_final = decode_body(bytes(body_raw), ce, self.limits.max_decompressed_size,
                                         partial=status_code == 206)
            else:
                body_final = b""

            self._update_cookies(resp_headers, u)

            if isinstance(body_raw, (bytes, bytearray)):
                resp = Response(status_code=status_code, headers=resp_headers, body=body_final)
            else:
                resp = Response(status_code=status_code, headers=resp_headers, astream=body_raw)
                resp._max_decompressed_size = self.limits.max_decompressed_size
            resp.http_version = http_version
            resp.tls_info = (None if u.scheme == "http"
                             else self._tls_infos.get((u.host, u.port, proxy_cfg)))
            resp.url = str(url)
            if metrics and metrics.request_start:
                resp.elapsed = time.perf_counter() - metrics.request_start

            if metrics:
                resp.metrics = metrics

            if cx is not None:
                entry = cx.complete(resp)
                if entry is not None:                  # 304: gövde önbellekten
                    resp = self._from_cache(entry, url, metrics)

            if proxy and self._rotator and metrics and metrics.first_byte_time:
                ttfb = (metrics.first_byte_time - send_time) * 1000
                self._rotator.update_perf(proxy, ttfb)

            resp = await self._run_response_hooks(resp)
            return resp

        except Exception as raw:
            e = translate(raw)
            if proxy and self._rotator:
                self._rotator.mark_failed(proxy)
            for plugin in self._plugins:
                if await call_async(plugin, "on_error", e) is None:
                    return Response(0, body=b"")
            if e is raw:
                raise
            raise e

                                                                                
    # --- Faz 5 kancaları: transport + retry -------------------------------

    def _h3_may_try(self, u: URL, proxy: Optional[ProxyConfig]) -> bool:
        """Bu istek için HTTP/3 denenecek mi (h3 açık, https, proxy yok, hedef biliniyor)?"""
        h3 = self._h3
        return (h3 is not None and u.scheme == "https" and proxy is None
                and (self._rotator is None or self._direct())
                and h3.state.target_for(u.host, u.port) is not None)

    async def _send(self, method: str, url: str, headers: Optional[HeaderDict] = None,
                    body: Body = b"", metrics: Optional[RequestMetrics] = None,
                    stream: bool = False) -> Response:
        """Tek isteği transport'a (verilmişse) ya da ağa gönderir."""
        if self.transport is None:
            resp = await self._raw_request(method, url, headers=headers, body=body,
                                           metrics=metrics, stream=stream)
            if self._h3 is not None and str(url).lower().startswith("https:"):
                u = URL(str(url))
                self._h3.state.observe(u.host, u.port, resp.headers)    # Alt-Svc keşfi
            return resp
        try:
            req_dict = await self._run_request_hooks(
                {"method": method, "url": url, "headers": headers or {}, "body": body}
            )
            h = {k: v for k, v in dict(req_dict.get("headers") or {}).items() if v is not None}
            cookie_header = self._cookie_header(URL(req_dict["url"]))
            if cookie_header and not any(k.lower() == "cookie" for k in h):
                h["Cookie"] = cookie_header
            req = Request(method=req_dict["method"], url=req_dict["url"], headers=h,
                          data=req_dict.get("body") or None)
            if "host" not in req.headers:
                req.headers["Host"] = req.url.host
            req.timeout = self._tmo()
            resp = await self.transport.handle_async_request(req)
            self._update_cookies(resp.headers, req.url)
            return await self._run_response_hooks(resp)
        except Exception as raw:
            e = translate(raw)
            for plugin in self._plugins:
                if await call_async(plugin, "on_error", e) is None:
                    return Response(0, body=b"")
            if e is raw:
                raise
            raise e

    async def _send_with_retries(self, method: str, url: str, **kwargs: Any) -> Response:
        """``self.retries`` politikasına göre ``_send``'i tekrarlar."""
        retry = self.retries
        attempt = 0
        body = kwargs.get("body")
        while True:
            try:
                resp = await self._send(method, url, **kwargs)
            except Exception as e:
                if not retry.should_retry_error(method, e, attempt):
                    raise
                if not _api.body_replayable(body):
                    _api.not_replayed(e)      # akış gövdesi tükendi: boş/yarım gövde gitmez
                    raise
                attempt += 1
                delay = retry.get_delay(attempt)
            else:
                if not retry.should_retry_status(method, resp.status_code, attempt):
                    return resp
                if not _api.body_replayable(body):
                    logger.debug("HTTP %s: the streaming body cannot be rewound, not retrying",
                                 resp.status_code)
                    return resp
                attempt += 1
                delay = retry.get_delay(attempt, resp)
                await resp.aclose()      # akış yanıtıysa bağlantıyı bırak
            logger.debug("retry %d in %.2fs", attempt, delay)
            if delay:
                await B.sleep(delay)

    # --- kimlik / hook / hop ------------------------------------------------

    def _auth_for(self, auth: AuthArg, url_creds: "tuple[str, str] | None",
                  host: str) -> "tuple[Auth | None, str | None]":
        """(Auth | None, kaynak): istek > oturum > .netrc (trust_env) > URL'deki user:pass@."""
        chosen = self.auth if auth is USE_CLIENT_DEFAULT else auth
        if chosen is not None:
            return resolve_auth(chosen), "explicit"
        if self.trust_env:
            creds = netrc_credentials(host)
            if creds:
                return BasicAuth(*creds), "netrc"
        if url_creds:
            return BasicAuth(*url_creds), "url"
        return None, None

    async def _call_hooks(self, event: str, arg: Any, req_hooks: "_api.HookMap | None" = None,
                          **kw: Any) -> Any:
        """Hook'ları çalıştırır. Yanıtta requests hook'u ``None`` dışı dönerse yanıt değişir."""
        if event == "request":
            for fn in _api.hook_list(self.event_hooks, "request"):
                await _maybe(fn(arg))
            return arg
        for fn in _api.hook_list(self.event_hooks, "response"):
            await _maybe(fn(arg))
        for fn in _api.hook_list(self.hooks, "response") + _api.hook_list(req_hooks, "response"):
            out = await _maybe(fn(arg, **kw))
            if out is not None:
                arg = out
        return arg

    async def _hop(self, auth: "Auth | None", method: str, url: str, headers: HeaderDict,
                   body: Body, metrics: RequestMetrics, req_hooks: "_api.HookMap",
                   hkw: "dict[str, Any]", stream: bool = False) -> "tuple[Response, list[Response]]":
        """Tek yönlendirme adımı: auth akışı (401 yeniden denemesi dahil) + hook'lar.

        Döner: (son yanıt, ara yanıtlar). Ara yanıtlar (ör. 401 challenge) ``history``'ye girer.
        """
        has_req_hooks = bool(_api.hook_list(self.event_hooks, "request"))
        extras: list[Response] = []
        if auth is None and not has_req_hooks:
            resp = await self._send_with_retries(method, url, headers=headers, body=body, metrics=metrics,
                                                 stream=stream)
            hooked: Response = await self._call_hooks("response", resp, req_hooks, **hkw)
            return hooked, extras
        removed = [k for k, v in headers.items() if v is None]
        base = Request(method, url, data=body or None,
                       headers={k: v for k, v in headers.items() if v is not None})
        flow = auth.auth_flow(base) if auth is not None else None
        req = next(flow) if flow is not None else base
        while True:
            await self._call_hooks("request", req)
            h: HeaderDict = {k.decode("latin-1"): v.decode("latin-1") for k, v in req.headers.raw
                             if k.lower() != b"content-length"}
            lower = {x.lower() for x in h}
            h.update({k: None for k in removed if k.lower() not in lower})
            target = url if req.url is base.url else str(req.url)
            resp = await self._send_with_retries(req.method, target, headers=h,
                                                 body=_api.request_body(req), metrics=metrics,
                                                 stream=stream)
            resp = await self._call_hooks("response", resp, req_hooks, **hkw)
            if flow is None:
                return resp, extras
            try:
                req = flow.send(resp)
            except StopIteration:
                return resp, extras
            if stream:
                await _discard_stream(resp)     # 401 ara yanıtı: bağlantı havuza dönsün
            extras.append(resp)
            if not _api.body_replayable(_api.request_body(req)):
                raise UnrewindableBodyError(_api.UNREWINDABLE_AUTH)

    async def request(
        self,
        method:          str,
        url:             "str | URL",
        data:            Any        = None,
        json:            Any        = None,
        headers:         HeadersArg = None,
        files:           "dict[str, Any] | None" = None,
        allow_redirects: bool       = True,
        params:          ParamsArg  = None,
        cookies:         CookiesArg = None,
        auth:            AuthArg    = USE_CLIENT_DEFAULT,
        timeout:         TimeoutArg = USE_CLIENT_DEFAULT,
        hooks:           "dict[str, Any] | None" = None,
        stream:          bool       = False,
        proxy:           ProxyArg   = USE_CLIENT_DEFAULT,
    ) -> Response:
        """HTTP isteği. ``stream=True``: gövde OKUNMADAN döner; ``async for c in
        r.aiter_bytes()``, ``await r.aread()`` ile okunur, ``await r.aclose()`` (ya da
        ``async with``) ile bırakılır. requests/httpx uyumlu ek parametreler:

        ``params`` (dict/liste/str; URL'deki sorguya eklenir), ``cookies`` (yalnızca bu
        istek için; yönlendirmede başka origin'e gitmez), ``auth`` (oturumunkini ezer;
        ``None`` oturum auth'unu kapatır), ``timeout`` (float, ``(connect, read)`` ya da
        :class:`Timeout`; ``None`` sınırsız), ``hooks`` (``{"response": [fn]}``),
        ``proxy`` (bu istek ve yönlendirmeleri için oturumunkini ezer: URL ya da
        ``{"https": url}``; ``None`` doğrudan bağlanır, ortam değişkenlerine de bakmaz).
        """
        url, url_creds = _api.split_userinfo(_api.join_base(self.base_url, url))
        url = _api.apply_params(url, self.params, params)
        current_url    = url
        redirect_count = 0
        history: list[Response] = []
        metrics = RequestMetrics(request_start=time.perf_counter())
        merged = self._merged_headers(headers)
        body = _api.encode_body(data, json, files, merged, allow_async=True)
        req_hooks = _api.normalize_hooks(hooks)
        req_cookies = _api.parse_cookie_arg(cookies)
        tmo = _api.resolve_timeout(timeout, self.timeout)
        hkw = _api.hook_kwargs(self, tmo or self.timeout)
        first_origin = parsed_url(current_url).origin
        retry_plugins = [p for p in self._plugins if isinstance(p, RetryPlugin)]
        # try'dan hemen önce: arada bir hata çıkarsa ayar sonraki isteğe sızmasın.
        proxy_token = _api.set_proxy_override(self, proxy)
        token = _api.set_timeout_override(self, tmo)
        try:
            while True:
                cur = parsed_url(current_url)
                same_origin = cur.origin == first_origin
                hop_auth, _src = self._auth_for(
                    auth if same_origin else None, url_creds if same_origin else None, cur.host)
                if ((not same_origin and _src == "explicit")
                        or _api.is_downgrade(first_origin[0], cur.scheme)):
                    # https -> http: hiçbir kimlik (.netrc dahil) düz metin olarak gitmez.
                    hop_auth = None
                hop_headers = dict(merged)
                if same_origin and req_cookies and not _api._has(hop_headers, "cookie"):
                    jar = self.cookie_jar.header_for(
                        host=cur.host, path=cur.path, secure=(cur.scheme == "https"))
                    hop_headers["Cookie"] = _api.merge_cookie_header(jar, req_cookies)
                attempt = 0
                while True:
                    resp, extras = await self._hop(hop_auth, method, current_url, hop_headers,
                                             body, metrics, req_hooks, hkw, stream=stream)
                    delay = None
                    for plugin in retry_plugins:
                        if plugin.should_retry(resp, attempt):
                            delay = plugin.delay_for(resp, attempt)
                            break
                    if delay is None or not _api.body_replayable(body):
                        break         # akış gövdesi başa sarılamıyorsa yeniden denenmez
                    await resp.aclose()      # tekrar denenecek yanıt (akışsa bağlantıyı bırak)
                    if delay:
                        await B.sleep(delay)
                    attempt += 1
                history.extend(extras)
                if history:
                    resp.history = list(history)

                if not allow_redirects or resp.status_code not in (301, 302, 303, 307, 308):
                    if not allow_redirects:
                        resp.next = _api.next_request(resp, method, current_url, merged, body)
                    return resp

                if redirect_count >= self.max_redirects:
                    raise TooManyRedirects(f"Too many redirects (max_redirects={self.max_redirects}).")

                location = resp.headers.get("location", "")
                if not location:
                    return resp

                history.append(resp)
                metrics.redirect_count += 1

                if stream:
                    await _discard_stream(resp)
                base = URL(current_url)
                current_url = _resolve_location(base, location)

                # Farklı bir origin'e gidiyorsak Authorization/Cookie TAŞINMAZ;
                # aksi hâlde kimlik bilgisi üçüncü bir siteye sızar.
                new_url = URL(current_url)
                if (new_url.scheme, new_url.host, new_url.port) != base.origin and merged:
                    merged = {
                        k: v for k, v in dict(merged).items()
                        if k.lower() not in ("authorization", "cookie", "proxy-authorization")
                    }

                if resp.status_code in (301, 302, 303):
                    method = "HEAD" if method.upper() == "HEAD" else "GET"
                    body   = b""
                    merged = {k: v for k, v in merged.items()
                              if k.lower() not in ("content-type", "content-length",
                                                   "transfer-encoding")}
                elif not _api.body_replayable(body):
                    # 307/308: gövde AYNEN yeniden gönderilmeli; tükenmiş üreteç boş/yarım gider.
                    raise UnrewindableBodyError(
                        _api.UNREWINDABLE_REDIRECT.format(status=resp.status_code))

                redirect_count += 1
                logger.debug("Redirect (%s) -> %s", resp.status_code, current_url)
        finally:
            _api.reset_timeout_override(token)
            _api.reset_proxy_override(proxy_token)

    def _merged_headers(self, headers: HeadersArg) -> HeaderDict:
        """Oturum başlıkları + istek başlıkları (istek kazanır; büyük/küçük harf
        duyarsız). ``None`` değerler, varsayılanı kaldırmak için korunur."""
        merged: HeaderDict = {}
        index: dict[str, str] = {}
        # Duck-typed (requests uyumu): ``items()`` olan her nesne ya da (ad, değer) çiftleri.
        sources: "tuple[Any, ...]" = (self.headers, headers or {})
        for src in sources:
            pairs: "Iterable[tuple[str, str | None]]" = (
                src.items() if hasattr(src, "items") else src)
            for k, v in pairs:
                lk = k.lower()
                if lk in index:
                    del merged[index[lk]]
                index[lk] = k
                merged[k] = v
        return merged

    def stream(self, method: str, url: "str | URL", **kwargs: Any) -> _AsyncStreamContext:
        """httpx tarzı: ``async with s.stream("GET", url) as r:`` — çıkışta kapanır."""
        return _AsyncStreamContext(self, method, url, kwargs)

    async def get(self, url: "str | URL", headers: HeadersArg = None, allow_redirects: bool = True,
                  params: ParamsArg = None, cookies: CookiesArg = None,
                  auth: AuthArg = USE_CLIENT_DEFAULT, timeout: TimeoutArg = USE_CLIENT_DEFAULT,
                  hooks: "dict[str, Any] | None" = None, stream: bool = False,
                  proxy: ProxyArg = USE_CLIENT_DEFAULT) -> Response:
        return await self.request("GET", url, headers=headers, allow_redirects=allow_redirects,
                                  params=params, cookies=cookies, auth=auth, timeout=timeout,
                                  hooks=hooks, stream=stream, proxy=proxy)

    async def post(self, url: "str | URL", data: Any = None, json: Any = None,
                   headers: HeadersArg = None, files: "dict[str, Any] | None" = None,
                   allow_redirects: bool = True, params: ParamsArg = None,
                   cookies: CookiesArg = None, auth: AuthArg = USE_CLIENT_DEFAULT,
                   timeout: TimeoutArg = USE_CLIENT_DEFAULT, hooks: "dict[str, Any] | None" = None,
                   stream: bool = False,
                   proxy: ProxyArg = USE_CLIENT_DEFAULT) -> Response:
        return await self.request("POST", url, data=data, json=json, headers=headers, files=files,
                                  allow_redirects=allow_redirects, params=params, cookies=cookies,
                                  auth=auth, timeout=timeout, hooks=hooks,
                                  stream=stream, proxy=proxy)

    async def put(self, url: "str | URL", data: Any = None, json: Any = None,
                  headers: HeadersArg = None, files: "dict[str, Any] | None" = None,
                  allow_redirects: bool = True, params: ParamsArg = None,
                  cookies: CookiesArg = None, auth: AuthArg = USE_CLIENT_DEFAULT,
                  timeout: TimeoutArg = USE_CLIENT_DEFAULT, hooks: "dict[str, Any] | None" = None,
                  stream: bool = False,
                  proxy: ProxyArg = USE_CLIENT_DEFAULT) -> Response:
        return await self.request("PUT", url, data=data, json=json, headers=headers, files=files,
                                  allow_redirects=allow_redirects, params=params, cookies=cookies,
                                  auth=auth, timeout=timeout, hooks=hooks,
                                  stream=stream, proxy=proxy)

    async def patch(self, url: "str | URL", data: Any = None, json: Any = None,
                    headers: HeadersArg = None, allow_redirects: bool = True,
                    params: ParamsArg = None, cookies: CookiesArg = None,
                    auth: AuthArg = USE_CLIENT_DEFAULT, timeout: TimeoutArg = USE_CLIENT_DEFAULT,
                    hooks: "dict[str, Any] | None" = None, stream: bool = False,
                    proxy: ProxyArg = USE_CLIENT_DEFAULT) -> Response:
        return await self.request("PATCH", url, data=data, json=json, headers=headers,
                                  allow_redirects=allow_redirects, params=params, cookies=cookies,
                                  auth=auth, timeout=timeout, hooks=hooks,
                                  stream=stream, proxy=proxy)

    async def delete(self, url: "str | URL", headers: HeadersArg = None,
                     allow_redirects: bool = True, params: ParamsArg = None,
                     cookies: CookiesArg = None, auth: AuthArg = USE_CLIENT_DEFAULT,
                     timeout: TimeoutArg = USE_CLIENT_DEFAULT,
                     hooks: "dict[str, Any] | None" = None, stream: bool = False,
                     proxy: ProxyArg = USE_CLIENT_DEFAULT) -> Response:
        return await self.request("DELETE", url, headers=headers, allow_redirects=allow_redirects,
                                  params=params, cookies=cookies, auth=auth, timeout=timeout,
                                  hooks=hooks, stream=stream, proxy=proxy)

    async def head(self, url: "str | URL", headers: HeadersArg = None,
                   allow_redirects: bool = False, params: ParamsArg = None,
                   cookies: CookiesArg = None, auth: AuthArg = USE_CLIENT_DEFAULT,
                   timeout: TimeoutArg = USE_CLIENT_DEFAULT, hooks: "dict[str, Any] | None" = None,
                   proxy: ProxyArg = USE_CLIENT_DEFAULT) -> Response:
        """HEAD; ``allow_redirects`` varsayılanı ``False`` (requests/httpx gibi)."""
        return await self.request("HEAD", url, headers=headers, allow_redirects=allow_redirects,
                                  params=params, cookies=cookies, auth=auth, timeout=timeout,
                                  hooks=hooks, proxy=proxy)

    async def options(self, url: "str | URL", headers: HeadersArg = None,
                      allow_redirects: bool = True, params: ParamsArg = None,
                      cookies: CookiesArg = None, auth: AuthArg = USE_CLIENT_DEFAULT,
                      timeout: TimeoutArg = USE_CLIENT_DEFAULT,
                      hooks: "dict[str, Any] | None" = None, stream: bool = False,
                      proxy: ProxyArg = USE_CLIENT_DEFAULT) -> Response:
        return await self.request("OPTIONS", url, headers=headers,
                                  allow_redirects=allow_redirects, params=params, cookies=cookies,
                                  auth=auth, timeout=timeout, hooks=hooks,
                                  stream=stream, proxy=proxy)

    async def gather(self, *requests: "tuple[Any, ...]") -> list[Response]:
        """
        Birden fazla isteği paralel çalıştır.
        requests: [(method, url), (method, url, {headers}), ...]
        """
        tasks = []
        for req in requests:
            kw: dict[str, Any]
            if len(req) == 2:
                method, url = req; kw = {}
            else:
                method, url, kw = req
            tasks.append(self.request(method, url, **kw))
        results: list[Response] = await B.gather(*tasks)
        return results

                                                                                

    async def ws_connect(self, url: str, *, compression: bool = True,
                         max_size: "int | None" = DEFAULT_MAX_MESSAGE) -> "AsyncWebSocket":
        """Async WebSocket bağlantısı açar.

        ``compression``: tarayıcılar gibi permessage-deflate (RFC 7692) teklif edilir; sunucu
        kabul ederse iki yön de sıkıştırılır. ``max_size``: birleştirilmiş ve açılmış tek
        mesajın üst sınırı (bayt); aşan bağlantı 1009 ile kapatılır, ``None`` sınırsızdır.
        """
        return await AsyncWebSocket.connect(_api.join_base(self.base_url, url), self,
                                            compression=compression, max_size=max_size)

    async def websocket(self, url: str, *, compression: bool = True,
                        max_size: "int | None" = DEFAULT_MAX_MESSAGE) -> "AsyncWebSocket":
        """Senkron ``Session.websocket`` ile aynı ad (``ws_connect`` takma adı)."""
        return await self.ws_connect(url, compression=compression, max_size=max_size)

                                                                                

    async def close(self) -> None:
        conns, self._h2 = list(self._h2.values()), {}
        running = B.current_token()
        idle = [o for lst in self._idle.values() for o in lst]
        self._idle = {}
        waits = []
        for o in idle:
            self._drop_conn(o)
            if running is not None and o.loop is running:
                waits.append(o.writer)
        # Kapanışı süren (iptal edilmiş / düşürülmüş) bağlantılar: bu döngüdekiler beklenir.
        for w, loop in list(self._closing.values()):
            if running is not None and loop is running and w not in waits:
                waits.append(w)
        # Karşı taraf TLS close_notify'a yanıt vermezse (ssl kapanış zaman aşımı
        # 30 sn) close() takılmasın: kısa süre bekle, kalanı arka planda kapanır.
        await B.close_streams(waits, 1.0)
        for c in conns:
            if running is not None and c.loop is running:
                await c.close()
        if self._h3 is not None:
            await self._h3.close()
        if self.transport is not None:
            self.transport.close()
        if self.client_cert is not None and self._owns_cert:
            self.client_cert.close()          # özel anahtar referansını bırak

    async def __aenter__(self) -> "AsyncSession":
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.close()


                                                                               
                 
                                                                               

class _Duplex:
    """``StreamReader`` + ``StreamWriter`` -> :class:`AsyncHttp2Connection`'ın beklediği tek akış."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.read = reader.read
        self.write, self.writelines, self.drain = writer.write, writer.writelines, writer.drain
        self.close, self.wait_closed = writer.close, writer.wait_closed


class AsyncWebSocket:
    """asyncio tabanlı WebSocket bağlantısı (``ws://`` ve ``wss://``).

    Bağlantı :meth:`AsyncSession._connect` ile kurulur: ``impersonate`` varsa
    tarayıcı ClientHello'su (ALPN yalnızca ``http/1.1``; WebSocket h2 üzerinden
    yükseltilemez), ``proxy``/``proxies``/rotasyon varsa proxy tüneli üzerinden.
    """

    GUID = GUID

    def __init__(self, reader: Any, writer: Any, core: "WebSocketCore | None" = None,
                 write_timeout: "float | None" = None):
        self._reader = reader
        self._writer = writer
        self._core = core if core is not None else WebSocketCore()
        self._write_timeout = write_timeout
        self._released = False

    @classmethod
    async def connect(cls, url: str, session: AsyncSession, compression: bool = True,
                      max_size: "int | None" = DEFAULT_MAX_MESSAGE) -> "AsyncWebSocket":
        from urllib.parse import urlparse
        u   = URL(url)
        tls = u.scheme in ("wss", "https")
        default = 443 if tls else 80
        # URL modeli şema-varsayılan portu yalnızca http/https için bilir.
        port = urlparse(str(url)).port or default
        proxy_cfg, proxy_url = session._select_proxy(u)
        try:
            reader, writer, _ = await session._connect(
                u.host, port, proxy_cfg, alpn=["http/1.1"], tls=tls)
        except Exception as e:
            if proxy_url and session._rotator:
                session._rotator.mark_failed(proxy_url)
            raise_translated(e, connecting=True)

        try:
            req, expected = handshake_request(u.host, port, default, u.raw_path.decode(), compression)
            writer.write(req)
            await _drain(writer, session.timeout.write)

            resp = bytearray()
            while b"\r\n\r\n" not in resp:
                chunk = await B.wait_for(reader.read(4096), session.timeout.read)
                if not chunk:
                    raise ProtocolError(
                        f"Connection closed before the WebSocket Upgrade response was complete: {bytes(resp[:200])!r}")
                resp += chunk
                if len(resp) > 65536:
                    raise ProtocolError("WebSocket Upgrade response headers are too large.")
            head, _, leftover = bytes(resp).partition(b"\r\n\r\n")
            core = WebSocketCore(validate_handshake_response(head, expected, compression), max_size)
        except BaseException as e:
            B.drop(writer)
            raise_translated(e)

        core.feed(leftover)          # 101'den hemen sonra gelen frame'ler kaybolmasın
        return cls(reader, writer, core, session.timeout.write)

    async def _send(self, data: bytes) -> None:
        try:
            self._writer.write(data)
            await _drain(self._writer, self._write_timeout)
        except OSError as e:
            raise_translated(e)

    async def _flush(self) -> None:
        """Çekirdeğin ürettiği yanıtlar (pong, kapanış). Karşı taraf kapatmış olabilir."""
        core = self._core
        if core.outgoing:
            data, core.outgoing = bytes(core.outgoing), bytearray()
            try:
                self._writer.write(data)
                await B.wait_for(self._writer.drain(), 2.0 if core.closed else self._write_timeout)
            except (OSError, asyncio.TimeoutError, RuntimeError) as e:
                if not core.closed:
                    raise_translated(e)
                logger.debug("Could not send the WebSocket CLOSE frame: %s", e)

    async def send_text(self, text: str) -> None:
        await self._send(self._core.send(WebSocketFrame.OP_TEXT, text.encode("utf-8")))

    async def send_binary(self, data: bytes) -> None:
        await self._send(self._core.send(WebSocketFrame.OP_BINARY, bytes(data)))

    async def recv(self) -> "tuple[int, bytes]":
        """Sıradaki TAM mesaj (parçaları birleştirilmiş, sıkıştırması açılmış): ``(opcode, payload)``.
        Bağlantı kapandıysa ``(OP_CLOSE, kapanış yükü ya da b"")``."""
        core = self._core
        while True:
            await self._flush()
            got = core.next_message()
            if got is not None:
                return got
            try:
                chunk = await self._reader.read(65536)
            except OSError as e:
                raise_translated(e)
            if chunk:
                core.feed(chunk)
            else:
                core.eof()

    async def recv_text(self) -> str:
        """Sıradaki mesajın metni (kapanışta ``""``)."""
        op, payload = await self.recv()
        return "" if op == WebSocketFrame.OP_CLOSE else payload.decode("utf-8", errors="replace")

    async def close(self) -> None:
        if self._released:
            return
        self._released = True
        core = self._core
        if not core.closed:
            core.outgoing += core.close(CLOSE_NORMAL)
            core.closed = True
        try:
            await self._flush()
        finally:
            self._writer.close()
        try:
            await B.wait_closed(self._writer)
        except OSError as e:
            logger.debug("WebSocket wait_closed error ignored: %s", e)

    async def __aenter__(self) -> "AsyncWebSocket": return self
    async def __aexit__(self, *a: object) -> None: await self.close()


async def _start_tls_py310(reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                           ctx: ssl.SSLContext, host: str) -> asyncio.StreamWriter:
    """Python 3.10 için ``StreamWriter.start_tls`` karşılığı (3.11'de eklendi).

    Var olan (proxy tüneli) transport'u ``loop.start_tls`` ile TLS'e yükseltir ve
    aynı StreamReader'ı besleyen protokolü yeni transport'a bağlar; 3.11'deki
    ``StreamWriter.start_tls`` gövdesiyle aynı adımlar.
    """
    loop = asyncio.get_running_loop()
    # StreamReaderProtocol; aşağıda typeshed'in tanımlamadığı özel alanlarına yazılır.
    protocol: Any = writer.transport.get_protocol()
    await writer.drain()
    new_transport = await loop.start_tls(
        writer.transport, protocol, ctx, server_hostname=host)
    if new_transport is None:     # pragma: no cover - typeshed: Transport | None
        raise TLSError("TLS upgrade failed (transport closed).")
    # StreamReaderProtocol yeni transport'u bilmeli (3.11: _replace_writer).
    protocol._transport = new_transport
    protocol._over_ssl = True
    new_writer = asyncio.StreamWriter(new_transport, protocol, reader, loop)
    protocol._stream_writer = new_writer
    return new_writer
