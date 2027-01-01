"""
fasthttpc Session — FAZ 1 + FAZ 2 + düzeltmeler

Düzeltmeler:
  - TEST 6: session'da header parse artık Headers sınıfı kullanıyor
    (content-length/chunked tespiti güvenilir hale getirildi)
  - Chunked body toplama: partial marker sorununu önlemek için
    byte-level search yerine state-machine yaklaşımı
  - _read_body_stream() yardımcı metodu ile body okuma merkezileştirildi
  - Timeout objesi desteği eklendi (connect/read ayrı)
  - Multipart/form-data encoder entegre edildi
  - response.elapsed otomatik doldurulur
"""
from __future__ import annotations
import functools
import os
import select
import threading
import time
from typing import (TYPE_CHECKING, Any, Generator, Iterable, Optional, TypedDict,
                    Union)

from .models.urls     import URL
from .models.headers  import Headers, check_header_field, check_request_line
from .models.request  import Request
from .models.response import Response
from .transport.connection_pool import DIRECT, POOL_CLOSED_MESSAGE, ConnectionPool
from .transport.iotimeout       import IOTimeouts, is_attributed, total_timeout_error
from .transport.plain           import PlainSocket
from .transport.proxy           import (ProxyConfig, absolute_form, authority, forward_proxy_headers,
                                         resolve_proxy)
from .security.tls_adapter      import TLSAdapter
from .security.alerts          import describe_alert
from .protocol.http1_parser     import (MAX_RESPONSE_HEADER_BYTES, BodyFraming, parse_chunk_size,
                                         response_framing)
from .streaming  import IncrementalDecoder, decode_body
from .protocol.http2_parser     import (Http2Connection, Http2StreamError, Http2ConnectionError,
                                         Http2RefusedError)
from .metrics    import RequestMetrics
from .cache      import CacheExchange, ResponseCache, serve
from .buffer     import AdaptiveReceiver, get_pool
from .timeout    import Timeout
from .protocol.websocket import DEFAULT_MAX_MESSAGE
from .config     import Limits, environ_ca_bundle, resolve_verify
from .security.client_cert import ClientCert
from .security.ech import ECH, ECHPolicy
from .retry      import Retry
from .multipart  import encode_multipart
from .cookies    import CookieJar
from .fingerprint import PLAIN, drop_h2_only_defaults, merge_default_headers, order_h1
from ._log       import get_logger
from .profile_check import warn_if_old
from . import _api
from ._api       import (USE_CLIENT_DEFAULT, AuthArg, Body, CookiesArg, HeaderDict, HeadersArg,
                          ParamsArg, ProxyArg, TimeoutArg)
from ._body      import StreamingBody
from .exceptions import (ECHError, NetworkError, ProtocolError, ProxyError, TLSError, TooManyRedirects,
                         UnrewindableBodyError, raise_translated, translate)
from .auth       import resolve_auth, netrc_credentials, BasicAuth
from .plugins    import Plugin, RetryPlugin, call_sync

if TYPE_CHECKING:
    from .async_session import ProxyRotator
    from .auth import Auth
    from .cache import CacheEntry
    from .http3.manager import SyncHttp3
    from .protocol.dns_over_https import DoHResolver
    from .security.ech import ECHConfig
    from .protocol.http2_parser import H2ClientStream, WebSocketConnection
    from .transport.connection_pool import HTTPConnection
    from .transport.mock import BaseTransport
    from .transport.proxy import EnvProxies, ProxySpec

logger = get_logger("session")

_BodyGen = Generator[bytes, None, None]


# Yalnızca gerektiğinde geçirilen isteğe bağlı anahtar kelime argümanları (varsayılan
# çağrılar bit bit aynı kalsın diye): ``**`` ile açılınca mypy anahtarları tek tek denetler.
class _AcquireKw(TypedDict, total=False):
    proxy: "str | ProxyConfig"
    connect_timeout: Optional[float]
    io: IOTimeouts


class _LegacyKw(TypedDict, total=False):
    legacy_tls: bool


class _CertKw(TypedDict, total=False):
    client_cert: ClientCert


def _resolve_location(base: URL, location: str) -> str:
    """Redirect ``Location`` başlığını mutlak URL'ye çevirir (RFC 9110 §10.2.2).

    Mutlak, protokol-göreli (``//host/yol``), kökten (``/yol``) ve göreli
    (``yol``) biçimlerin hepsini destekler.
    """
    location = location.strip()
    if location.startswith(("http://", "https://")):
        return location
    if location.startswith("//"):
        return f"{base.scheme}:{location}"

    default_port = 443 if base.scheme == "https" else 80
    netloc = base.host if base.port == default_port else f"{base.host}:{base.port}"
    origin = f"{base.scheme}://{netloc}"

    if location.startswith("/"):
        return origin + location

    base_dir = base.path.rsplit("/", 1)[0]
    return f"{origin}{base_dir}/{location}"


def _proxy_spec(proxy: "ProxySpec", proxies: "ProxySpec") -> "ProxySpec":
    """proxy= (tek URL) ve proxies= (sözlük) parametrelerini birleştirir/doğrular."""
    if proxy is not None and proxies is not None:
        raise ValueError("proxy= and proxies= cannot be given together.")
    spec = proxy if proxy is not None else proxies
    for scheme in ("https", "http"):
        resolve_proxy(spec, scheme)  # hatalı URL'i erken (Session kurulurken) yakala
    return spec


def _env_proxies(proxy: "ProxySpec", proxies: "ProxySpec", trust_env: bool) -> "EnvProxies | None":
    """trust_env iken ve açık proxy verilmemişse ortamdaki proxy ayarları (yoksa None)."""
    if not trust_env or proxy is not None or proxies is not None:
        return None
    from .transport.proxy import environ_proxies
    return environ_proxies()


_DISCARD_LIMIT = 65536


def _discard_stream(resp: Response) -> None:
    """Yönlendirme yanıtının gövdesini (küçükse) tüketir ki h1 bağlantısı havuza
    dönsün; büyükse/hata olursa yanıt kapatılır."""
    try:
        n = 0
        for c in resp.iter_raw():
            n += len(c)
            if n > _DISCARD_LIMIT:
                break
    except Exception as e:  # noqa: BLE001 - yönlendirme gövdesi önemsiz
        logger.debug("could not read the redirect body: %s", e)
    resp.close()


def _from_cache(entry: "CacheEntry", req: Request, metrics: "RequestMetrics | None") -> Response:
    """Önbellekteki yanıtın BU isteğe ait kopyası.

    Önbellekteki Response birden çok iş parçacığına paylaşılır; ``request``/``metrics``/
    ``history`` doğrudan ona yazılsaydı istekler birbirinin alanlarını ezerdi."""
    cached = serve(entry)
    cached.request = req
    if metrics:
        cached.metrics = metrics
        if metrics.request_start:
            cached.elapsed = time.perf_counter() - metrics.request_start
    return cached


class _StreamContext:
    """``Session.stream(...)`` dönüşü: ``with`` bloğunda Response verir, çıkışta kapatır."""

    def __init__(self, session: "Session", method: str, url: "str | URL",
                 kwargs: "dict[str, Any]"):
        self._args = (session, method, url, kwargs)
        self._resp: Optional[Response] = None

    def __enter__(self) -> Response:
        session, method, url, kwargs = self._args
        self._resp = resp = session.request(method, url, stream=True, **kwargs)
        return resp

    def __exit__(self, *exc: object) -> None:
        if self._resp is not None:
            self._resp.close()


class _H1BodyStream:
    """HTTP/1.1 akış gövdesi: bağlantının sahibi. Gövde bitince bağlantı (yeniden
    kullanılabilirse) havuza döner; erken ``close()``/hata -> bağlantı kapatılır."""

    def __init__(self, session: "Session", conn: "HTTPConnection", gen: "_BodyGen",
                 reusable: bool, metrics: "RequestMetrics | None", header_bytes: int = 0):
        self._s, self._conn, self._gen = session, conn, gen
        self._reusable, self._metrics = reusable, metrics
        self._received = header_bytes
        self._done = False

    def read_chunk(self) -> bytes:
        if self._done:
            return b""
        try:
            chunk: bytes = next(self._gen)
        except StopIteration:
            self._finish(self._reusable)
            return b""
        except BaseException as e:
            self._finish(False)
            raise_translated(e)
        self._received += len(chunk)
        return chunk

    def _finish(self, reuse: bool) -> None:
        if self._done:
            return
        self._done = True
        conn = self._conn
        m = self._metrics
        if m:
            m.transfer_end = m.total_end = time.perf_counter()
            m.bytes_received = self._received
        if not reuse:
            conn.close()
        self._s.pool.release(conn)    # kapalı bağlantıyı havuza koymaz, slotu iade eder

    def close(self) -> None:
        self._gen.close()
        self._finish(False)

    def __del__(self) -> None:
        try:
            if not self._done:
                self.close()
        except Exception:  # noqa: BLE001 - yorumlayıcı kapanışı
            pass


class _H2BodyStream:
    """HTTP/2 akış gövdesi. Bitince bağlantı havuza döner (GOAWAY varsa kapatılır);
    erken ``close()`` stream'i RST_STREAM(CANCEL) ile iptal eder, bağlantı yaşar."""

    def __init__(self, session: "Session", conn: "HTTPConnection", h2_stream: "H2ClientStream",
                 metrics: "RequestMetrics | None"):
        self._s, self._conn, self._st = session, conn, h2_stream
        self._metrics, self._received = metrics, 0
        self._done = False

    def read_chunk(self) -> bytes:
        if self._done:
            return b""
        try:
            chunk: bytes = self._st.read_chunk()
        except BaseException as e:
            self._finish()
            if isinstance(e, (Http2StreamError, Http2ConnectionError)):
                raise ProtocolError(f"HTTP/2 request failed: {e}") from e
            raise_translated(e)
        if not chunk:
            self._finish()
            return b""
        self._received += len(chunk)
        return chunk

    def _finish(self) -> None:
        if self._done:
            return
        self._done = True
        conn, st = self._conn, self._st
        m = self._metrics
        if m:
            m.transfer_end = m.total_end = time.perf_counter()
            m.bytes_received = self._received
        if st.broken or (conn.h2_conn is not None and conn.h2_conn.goaway is not None):
            conn.close()
        self._s.pool.release(conn)

    def close(self) -> None:
        if self._done:
            return
        self._st.close()          # bitmediyse CANCEL; kilidi bırakır
        self._finish()

    def __del__(self) -> None:
        try:
            if not self._done:
                self.close()
        except Exception:  # noqa: BLE001
            pass
def _no_await(out: Any) -> Any:
    """Senkron oturumda hook coroutine döndürürse açık bir hata ver."""
    import inspect
    if inspect.isawaitable(out):
        if hasattr(out, "close"):
            out.close()
        raise TypeError("Hook returned a coroutine; the sync Session supports only plain function "
                        "hooks (use AsyncSession for async hooks).")
    return out


class _H2Refused(ProtocolError):
    """HTTP/2 isteği sunucu tarafından İŞLENMEDİ (GOAWAY); güvenle yeniden denenebilir."""


def _idle_conn_dead(conn: "HTTPConnection") -> bool:
    """Havuzdan alınan boştaki HTTP/1.1 bağlantısında okunacak bir şey var mı (sunucu
    kapatmış: EOF / beklenmeyen veri)? Başa sarılamayan akış gövdesi böyle bir bağlantıda
    gönderilmeye başlanırsa bayat bağlantı yeniden denemesi yapılamazdı."""
    try:
        r, _, _ = select.select([conn.socket.raw_socket], [], [], 0)
    except (OSError, ValueError):
        return True
    return bool(r)


def _send_h1_stream(sock: Any, head: bytes, body: StreamingBody, chunked: bool) -> int:
    """HTTP/1.1 istek başlığı + akış gövdesi; gönderilen bayt sayısını döner.

    ``chunked``: her (boş olmayan) parça ``boyut CRLF veri CRLF`` olarak, sonunda
    ``0 CRLF CRLF``; değilse parçalar olduğu gibi (``Content-Length``). Her gönderim
    ``sock.send_record`` -> ``iotimeout.send_all`` ile ``Timeout.write`` (kalan ``total``
    ile kısaltılmış) içinde tamamlanmalıdır; gövde belleğe alınmaz."""
    sock.send_record(head)
    sent = len(head)
    for chunk in body:
        if chunked:
            chunk = b"".join((b"%x\r\n" % len(chunk), chunk, b"\r\n"))
        sock.send_record(chunk)
        sent += len(chunk)
    if chunked:
        sock.send_record(b"0\r\n\r\n")
        sent += 5
    return sent

class Session:
    """
    fasthttpc senkron HTTP istemcisi.

    Args:
        impersonate:     TLS fingerprint profili: ``"chrome_158"`` (varsayılan), ``"firefox_160"``,
                         ``"safari_27"``, eski ``"chrome_131"``/``"firefox_133"``/``"safari_18"``
                         (takma adlar: ``"chrome"``, ``"firefox"``, ``"safari"`` güncel sürüme;
                         ``"firefox_120"``, ``"safari_17"``) ya da ``None`` (tarayıcı taklidi yok).
        max_connections: Origin başına en fazla bağlantı (``limits`` verilmezse).
        timeout:         Zaman aşımı — float (saniye) veya :class:`Timeout` objesi.
        max_redirects:   Maksimum redirect sayısı.
        cache:           ``True`` → yerleşik cache, ``ResponseCache`` objesi → özel cache.
        cache_ttl:       Sunucunun süre bildirmediği yanıtlar kaç saniye taze sayılsın (``None``: sayılmaz;
                         yalnızca ETag/Last-Modified ile doğrulanır).
        resolver:        Opsiyonel :class:`~fasthttpc.protocol.dns_over_https.DoHResolver`.
                         Verilirse host adları DNS-over-HTTPS ile çözülür.
        verify:          ``True`` (varsayılan; certifi + sistem CA'ları) veya özel CA
                         bundle'ının PEM dosya yolu. ``False`` DESTEKLENMEZ (ValueError).
        retries:         ``int`` veya :class:`~fasthttpc.retry.Retry`. Varsayılan: kapalı.
        transport:       Opsiyonel transport (ör. :class:`~fasthttpc.transport.mock.MockTransport`);
                         verilirse istekler ağ yerine buna gönderilir.
        limits:          Opsiyonel :class:`~fasthttpc.config.Limits`; verilirse
                         ``max_connections`` parametresini geçersiz kılar.
        auth:            Oturum düzeyi kimlik: ``("kullanici", "parola")`` (Basic),
                         :class:`~fasthttpc.auth.BasicAuth` / ``DigestAuth`` /
                         ``BearerAuth`` ya da özel (requests ``__call__`` veya httpx
                         ``auth_flow``). ``s.auth`` ile değiştirilebilir.
        hooks:           requests tarzı ``{"response": [fn, ...]}``; ``fn(response, **kw)``
                         yeni Response döndürebilir.
        event_hooks:     httpx tarzı ``{"request": [fn], "response": [fn]}``.
        trust_env:       ``True`` (varsayılan; requests/httpx gibi) iken ortam okunur: ``.netrc``
                         (``NETRC`` dahil) kimliği; ``proxy``/``proxies`` verilmemişse
                         ``HTTP_PROXY``/``HTTPS_PROXY``/``ALL_PROXY``/``NO_PROXY``;
                         ``verify=True`` ise ``REQUESTS_CA_BUNDLE``/``SSL_CERT_FILE``/
                         ``CURL_CA_BUNDLE`` (yalnızca HANGİ CA bundle'ının kullanılacağını
                         değiştirir; doğrulama kapanmaz). Proxy ve CA değişkenleri oturum
                         kurulurken okunur.
        params:          Her isteğe eklenen varsayılan sorgu parametreleri.
        cert:            İstemci sertifikası (mTLS), YALNIZCA oturum düzeyinde: ``"client.pem"``
                         (sertifika+anahtar), ``("cert.pem", "key.pem")``, ``("cert.pem", "key.pem",
                         "parola")`` veya ``ClientCert.from_pkcs12(yol, parola)``. Bağlantı havuzu ve
                         TLS bilet önbelleği anahtarına sertifika kimliği girer.
        headers:         Oturum düzeyi varsayılan başlıklar (``s.headers`` ile
                         değiştirilebilir). Öncelik: profilin tarayıcı
                         başlıkları < ``headers`` < istek başlıkları; değeri
                         ``None`` olan başlık varsayılanı kaldırır.
        proxy / proxies: ``"http://..."`` / ``"socks5://..."`` ya da şema sözlüğü
                         (``{"https": ...}``). Verilirse (``proxies={}`` dahil) proxy ortam
                         değişkenleri okunmaz. Düz ``http://`` hedefler HTTP proxy'sine
                         mutlak biçimli istekle (CONNECT'siz), SOCKS5'te tünelden gider.
        http3:           DENEYSEL, varsayılan ``False``. ``True`` (Alt-Svc keşfi, h2'ye
                         düşüş), ``"force"`` ya da ``fasthttpc.http3.Http3Options``.
                         ``fasthttpc[http3]`` (aioquic) gerektirir.
        legacy_tls:      ``True`` -> TLS 1.2 CBC / statik RSA eski sunucu modu
                         (varsayılan ``False``; TLS 1.0/1.1 hiçbir zaman).
        ech:             Encrypted Client Hello: ``"require"`` (ya da ``True``; kullanılamıyorsa
                         ``ECHError``, site adı açık gönderilmez), ``"prefer"`` (yoksa ECH'siz)
                         ya da :class:`~fasthttpc.ECH`. ``resolver=`` ister.

    Örnek::

        with Session(impersonate="chrome_131", timeout=Timeout(connect=5, read=30)) as s:
            r = s.get("https://example.com")
            print(r.status_code, r.elapsed)
    """

    def __init__(
        self,
        impersonate:     "str | None"                 = "chrome_158",
        max_connections: int                          = 10,
        timeout:         Union[float, int, Timeout]   = 30.0,
        max_redirects:   int                          = 10,
        cache:           "bool | ResponseCache"       = False,
        cache_ttl:       "float | None"               = None,
        resolver:        "DoHResolver | None"         = None,
        verify:          "bool | str"                 = True,
        retries:         "int | Retry | None"         = None,
        transport:       "BaseTransport | None"       = None,
        limits:          "Limits | None"              = None,
        proxies:         "ProxySpec"                  = None,
        proxy:           "ProxySpec"                  = None,
        headers:         HeadersArg                   = None,
        http3:           "bool | str | object"        = False,
        legacy_tls:      bool                         = False,
        auth:            AuthArg                      = None,
        hooks:           "dict[str, Any] | None"      = None,
        event_hooks:     "dict[str, Any] | None"      = None,
        trust_env:       bool                         = True,
        params:          ParamsArg                    = None,
        *,
        cert:            "ClientCert | str | os.PathLike[str] | tuple[Any, ...] | None" = None,
        base_url:        "str | URL"     = "",
        ech:             "bool | str | ECH | None" = None,
    ) -> None:
        # Eski sunucu uyumluluk modu: YALNIZCA açıkça True verilirse TLS 1.2 CBC/statik RSA/EMS'siz
        # sunucular kabul edilir (sertifika doğrulaması ve DOWNGRD kontrolü AYNEN sürer).
        # Bkz. security/tls12_legacy.py ve README "Legacy TLS".
        from .security.tls12_legacy import normalize_legacy
        self.legacy_tls    = normalize_legacy(legacy_tls)
        self.impersonate   = impersonate
        warn_if_old(impersonate)
        # requests/httpx uyumu: oturum düzeyi kimlik, hook'lar ve varsayılan params.
        self.auth          = auth
        self.hooks         = _api.normalize_hooks(hooks)
        self.event_hooks   = _api.normalize_event_hooks(event_hooks)
        self.trust_env     = trust_env
        # Göreli URL'lerin eklendiği taban (httpx gibi); sonradan değiştirilebilir.
        self.base_url      = _api.check_base_url(base_url)
        self.params        = params
        self._plugins: list[Plugin] = []
        # mTLS (oturum düzeyi): cert= yol | (cert, key) | (cert, key, parola) | ClientCert.
        # Yükleme hatası burada (kurucuda) ClientCertError(ValueError) olarak yükselir.
        self.client_cert   = ClientCert.coerce(cert)
        self._owns_cert    = self.client_cert is not None and not isinstance(cert, ClientCert)
        # Oturum düzeyi varsayılan başlıklar (requests gibi mutable): profilin
        # tarayıcı başlıklarını geçersiz kılar, istek başlıkları bunları.
        self.headers       = Headers(headers)
        self.resolver      = resolver      # opsiyonel DoHResolver (AsyncSession ile aynı ad)
        self._rotator: "ProxyRotator | None" = None
        self.timeout       = Timeout.from_value(timeout)
        self.max_redirects = max_redirects
        self.verify        = verify
        self._ca_path      = resolve_verify(verify)
        if self._ca_path is None and trust_env:
            self._ca_path = environ_ca_bundle()
        self.retries       = Retry.from_value(retries)
        self.transport     = transport
        self._ech = ECHPolicy.from_option(ech, resolver=resolver, impersonate=impersonate, http3=http3)
        self.limits        = limits if limits is not None else Limits(max_connections=max_connections)
        self.pool          = ConnectionPool(
            max_connections=self.limits.max_connections,
            timeout=self.timeout.connect_timeout,
            resolver=self._ech.dns(resolver) if self._ech is not None else resolver,
            proxy=_proxy_spec(proxy, proxies),
            tls_scope=self.client_cert.identity if self.client_cert is not None else None,
            env_proxies=_env_proxies(proxy, proxies, trust_env),
        )
        self.limits.apply_to_pool(self.pool)
        self.cookie_jar = CookieJar()

        if isinstance(cache, ResponseCache):
            self._cache: ResponseCache | None = cache
        elif cache:
            self._cache = ResponseCache(default_ttl=cache_ttl)
        else:
            self._cache = None

        self._receiver = AdaptiveReceiver()
        self._pool     = get_pool()
        # close() kalıcıdır ve iş parçacıkları arasında bir kez çalışır (bkz. close()).
        self._close_lock = threading.Lock()
        self._closed     = False
        # HTTP/3 (opsiyonel, aioquic): True -> Alt-Svc keşfi + h2'ye düşüş, "force" -> doğrudan h3.
        self._h3: "SyncHttp3 | None" = None
        from .http3.options import Http3Options
        _h3opts = Http3Options.from_value(http3)
        if _h3opts is not None and self.client_cert is not None:
            # HTTP/3 yolu istemci sertifikası (mTLS) göndermez: cert= varken h3 KULLANILMAZ
            # (aksi halde istek sertifikasız bir QUIC bağlantısıyla gidebilirdi).
            if _h3opts.mode == "force":
                raise ValueError("http3='force' cannot be combined with cert= (mTLS).")
            _h3opts = None
        if _h3opts is not None:
            from .http3.manager import SyncHttp3
            self._h3 = SyncHttp3(_h3opts, self._ca_path, impersonate)

                                                                               

    # RFC 7540 §8.1.2.2 — bu header'lar HTTP/2'de yasaktır, gönderilirse
    # sunucu genellikle stream'i PROTOCOL_ERROR ile RST_STREAM eder.
    _H2_FORBIDDEN_HEADERS = frozenset({
        "connection", "keep-alive", "proxy-connection",
        "transfer-encoding", "upgrade",
    })

    def _open_tls(self, conn: "HTTPConnection", host: str, port: int,
                  alpn: "list[str] | None" = None) -> Any:
        """Yeni bağlantının TLS'i. ECH reddedilirse sunucunun gönderdiği yapılandırmayla yeni
        TCP bağlantısında bir kez daha denenir (RFC 9849 §6.1.6)."""
        if self._ech is None:
            return self._negotiate(conn.socket, host, port, alpn=alpn)
        config, retried = self._ech.config_for(host, port, conn.proxied), False
        while True:
            try:
                return self._negotiate(conn.socket, host, port, alpn=alpn, ech=config)
            except ECHError as e:
                config, retried = self._ech.after_rejection(host, e, retried), True
                conn.reconnect()

    def _negotiate(self, sock: Any, host: str, port: int, alpn: "list[str] | None" = None,
                   ech: "ECHConfig | None" = None) -> Any:
        """TLS el sıkışması: tarayıcı profiliyle kendi yığınımız, ``impersonate=None`` iken
        sistem OpenSSL'i (security/openssl.py)."""
        if self.impersonate is None:
            from .security.openssl import negotiate
            return negotiate(sock, host, ca_path=self._ca_path, port=port,
                             **self._legacy_kw(), **self._cert_kw())
        if ech is not None:
            from .tls13.sync_socket import SyncTLSSocket
            return SyncTLSSocket.negotiate(sock, host, self.impersonate, ca_path=self._ca_path, port=port,
                                           ech=ech, alpn=alpn, **self._legacy_kw(), **self._cert_kw())
        if alpn is not None:
            return TLSAdapter.negotiate(sock, host, self.impersonate, ca_path=self._ca_path, port=port,
                                        alpn=alpn, **self._legacy_kw(), **self._cert_kw())
        return TLSAdapter.negotiate(sock, host, self.impersonate, ca_path=self._ca_path, port=port,
                                    **self._legacy_kw(), **self._cert_kw())

    def _legacy_kw(self) -> _LegacyKw:
        """legacy_tls kapalıyken HİÇ kwarg geçirilmez (varsayılan çağrılar bit bit aynı kalır)."""
        return {"legacy_tls": True} if self.legacy_tls else {}

    def _cert_kw(self) -> _CertKw:
        """İstemci sertifikası yalnızca verilmişse geçirilir."""
        return {"client_cert": self.client_cert} if self.client_cert is not None else {}

    @staticmethod
    def _tls_info(conn: "HTTPConnection") -> "dict[str, Any] | None":
        from .security.tls12_legacy import tls_info
        sock = getattr(conn, "socket", None)
        state = getattr(sock, "state", None)
        return tls_info(state) if isinstance(state, dict) else None

    def _send_h2_request(self, conn: "HTTPConnection", req: Request,
                         metrics: "RequestMetrics | None", stream: bool = False) -> Response:
        """HTTP/2 üzerinden tek bir isteği gönderir ve Response nesnesi döner."""
        # HTTP header değerleri RFC 7230 gereği ISO-8859-1 (latin-1) alfabesindedir;
        # ascii decode, Türkçe/aksanlı karakter içeren Accept-Language, Cookie vb.
        # değerlerde UnicodeDecodeError fırlatır. latin-1 hiçbir byte için başarısız olmaz.
        h2_headers = [(k.decode("latin-1").lower(), v.decode("latin-1")) for k, v in req.headers.raw]
        # HTTP/1.1'e özgü Host header'ı h2'de :authority pseudo-header'ı olarak zaten gidiyor.
        # Connection-specific header'lar da RFC 7540 gereği tamamen yasak.
        h2_headers = [
            (k, v) for k, v in h2_headers
            if k != "host" and k not in self._H2_FORBIDDEN_HEADERS
        ]

        if metrics:
            metrics.bytes_sent = len(req.body) + sum(len(k) + len(v) for k, v in h2_headers)
        h2_body: "bytes | StreamingBody" = req.stream if req.stream is not None else req.body

        host = req.url.host
        if ":" in host:
            host = f"[{host}]"
        default_port = 443 if req.url.scheme == "https" else 80
        authority = host if req.url.port == default_port else f"{host}:{req.url.port}"

        h2 = conn.h2_conn
        assert h2 is not None    # çağıran yalnızca ALPN h2 bağlantısında çağırır
        h2_stream = None
        try:
            if stream:
                h2_stream = h2.request_stream(
                    method=req.method, authority=authority,
                    path=req.url.raw_path.decode("latin-1"),
                    headers=h2_headers, body=h2_body,
                )
                status_code, resp_header_pairs, body_raw = (
                    h2_stream.status, list(h2_stream.headers), b"")
            else:
                status_code, resp_header_pairs, body_raw = h2.request(
                    method=req.method,
                    authority=authority,
                    path=req.url.raw_path.decode("latin-1"),
                    headers=h2_headers,
                    body=h2_body,
                )
        except Http2RefusedError as e:
            raise _H2Refused(f"HTTP/2 request was not processed: {e}") from e
        except (Http2StreamError, Http2ConnectionError) as e:
            raise ProtocolError(f"HTTP/2 request failed: {e}") from e

        if metrics:
            if req.stream is not None:
                metrics.bytes_sent += req.stream.sent
            metrics.first_byte_time = time.perf_counter()
            metrics.transfer_end    = time.perf_counter()
            metrics.bytes_received  = len(body_raw)

        resp_headers = Headers()
        for k, v in resp_header_pairs:
            resp_headers.add(k, v)

        if h2_stream is not None:
            resp = Response(status_code=status_code, headers=resp_headers,
                            stream=_H2BodyStream(self, conn, h2_stream, metrics))
            resp._max_decompressed_size = self.limits.max_decompressed_size
            resp.request = req
            resp.http_version = "HTTP/2"
            if metrics:
                resp.metrics = metrics
            self._update_cookies(resp_headers, req.url)
            return resp

        ce = resp_headers.get("content-encoding", "").lower()
        body_raw = decode_body(body_raw, ce, self.limits.max_decompressed_size)

        resp         = Response(status_code=status_code, headers=resp_headers, body=body_raw)
        resp.request = req
        resp.http_version = "HTTP/2"
        resp.tls_info = self._tls_info(conn)
        if metrics:
            metrics.total_end = time.perf_counter()
            resp.metrics = metrics

        self._update_cookies(resp_headers, req.url)
        return resp

    def _h3_may_try(self, u: URL) -> bool:
        """Bu istek için HTTP/3 denenecek mi (h3 açık, https, proxy yok, hedef biliniyor)?"""
        h3 = self._h3
        return (h3 is not None and u.scheme == "https" and not self._uses_proxy(u)
                and h3.state.target_for(u.host, u.port) is not None)

    def _uses_proxy(self, u: URL) -> bool:
        """Bu istek bir proxy'den mi geçecek (istek düzeyi > rotasyon > oturum/ortam)?"""
        override = _api.proxy_override(self)
        if override is not USE_CLIENT_DEFAULT:
            return resolve_proxy(override, u.scheme) is not None
        return self._rotator is not None or self.pool.proxy_for(u) is not None

    def _h3_attempt(self, req: Request, metrics: "RequestMetrics | None") -> "Response | None":
        """HTTP/3 denemesi: Response ya da None (h2/h1'e düş). Ayrıntı: fasthttpc.http3."""
        h3 = self._h3
        assert h3 is not None    # yalnızca http3= etkinken çağrılır
        if self._uses_proxy(req.url):
            # UDP bir HTTP proxy'sinden geçemez.
            if h3.state.force:
                raise ProxyError("http3='force' cannot be used with a proxy (UDP).")
            return None
        t = self._tmo()      # istek düzeyi timeout= dahil
        timeout = t.total if t.total is not None else t.read_timeout
        h3_headers = [(k.decode("latin-1").lower(), v.decode("latin-1")) for k, v in req.headers.raw]
        h3_headers = [(k, v) for k, v in h3_headers
                      if k != "host" and k not in self._H2_FORBIDDEN_HEADERS]
        if metrics:
            metrics.bytes_sent = len(req.body) + sum(len(k) + len(v) for k, v in h3_headers)
        r = h3.exchange(req.url.host, req.url.port, req.method,
                              req.url.raw_path.decode("latin-1"), h3_headers, req.body, timeout)
        if r is None:
            return None
        status_code: int
        resp_headers: Headers
        body: bytes
        status_code, resp_headers, body = r
        body = decode_body(body, resp_headers.get("content-encoding", "").lower(),
                           self.limits.max_decompressed_size)
        resp = Response(status_code=status_code, headers=resp_headers, body=body)
        resp.request = req
        resp.http_version = "HTTP/3"
        if metrics:
            metrics.first_byte_time = metrics.transfer_end = metrics.total_end = time.perf_counter()
            metrics.bytes_received = len(body)
            resp.metrics = metrics
            if metrics.request_start:
                resp.elapsed = time.perf_counter() - metrics.request_start
        self._update_cookies(resp_headers, req.url)
        return resp

    def _arm_timeouts(self, conn: "HTTPConnection", start: float) -> None:
        """Bu isteğin ETKİN zaman aşımını bağlantıya uygular (yeni ya da havuzdan).

        Soket zaman aşımı bağlantıya değil İSTEĞE aittir: her istekte yeniden
        ayarlanır. Eskiden yalnızca TLS el sıkışmasından sonra ayarlandığından,
        yeniden kullanılan (keep-alive / HTTP/2) bağlantıda bağlantıyı açan ilk
        isteğin süresi kalıyor; istek düzeyi ``timeout=`` ve ``Timeout.total``
        yok sayılıyordu. ``total`` (``start``'tan, yani havuzdan alma/bağlanma
        dahil sayılır) her okumadan/gönderimden önce kalan süreye göre kısaltılır
        (h1: :meth:`_read_app_data`, h2: ``Http2Connection.deadline``).

        Süreler bağlantının soket sarmalayıcısına (``sock.io``) yazılır: bağlantı bu
        isteğe (bu iş parçacığına) kiralıyken her gönderim ``write``, her okuma ``read``
        ile sınırlıdır; akış gövdesi başka bir iş parçacığında okunsa da aynı süreler
        geçerlidir ve başka bir isteğe sızmaz (sonraki kiracı kendininkini yazar).
        """
        tmo = self._tmo()
        read = tmo.read_timeout
        write = tmo.write_timeout
        total = tmo.total
        deadline = None if total is None else start + total
        io = IOTimeouts(read, write, deadline)
        sock = conn.socket
        sock.io = io
        sock.raw_socket.settimeout(io.budget(read))     # total dolduysa TimeoutError
        h2 = conn.h2_conn
        if h2 is not None:
            h2.read_timeout = read
            h2.write_timeout = write
            h2.deadline = deadline

    def _end_deadline(self, conn: "HTTPConnection") -> None:
        """Toplam süre sınırını kaldırır (akış gövdesi yalnızca ``read`` ile sınırlı;
        istek bitti). Soket, isteğin tam ``read`` süresine döner."""
        io: "IOTimeouts | None" = getattr(conn.socket, "io", None)
        had = False
        if io is not None and io.deadline is not None:
            io.deadline = None
            had = True
        h2 = conn.h2_conn
        if h2 is not None and h2.deadline is not None:
            h2.deadline = None
            had = True
        if had and not conn.is_closed:
            conn.socket.raw_socket.settimeout(io.read if io is not None else self._tmo().read_timeout)

    def _read_app_data(self, conn: "HTTPConnection") -> bytes:
        """Sadece Application Data döner; post-handshake handshake mesajları
        (NewSessionTicket vb.) TLS katmanında yutulur."""
        sock = conn.socket
        io: "IOTimeouts | None" = getattr(sock, "io", None)
        while True:
            by_total = False
            if io is not None and io.deadline is not None:
                t, by_total = io.limit(io.read)
                sock.raw_socket.settimeout(t)
            try:
                rec: "tuple[bytes, int]" = sock.recv_record(skip_post_handshake=True)
            except TimeoutError as e:
                # Süre kurulurken total belirleyiciyse neden total'dır (saat yeniden okunmaz).
                if by_total and not is_attributed(e):
                    raise total_timeout_error() from None
                raise
            msg, m_type = rec
            if m_type == 23:
                return msg
            elif m_type == 21:
                if msg == b"\x01\x00":  # close_notify
                    return b""
                raise TLSError(f"Encrypted TLS alert from the server: {describe_alert(bytes(msg))}")
            # m_type == 22 buraya artık gelmez (skip_post_handshake yuttu)



    @staticmethod
    def _body_framing(method: str, status_code: int, headers: Headers) -> str:
        """Yanıt gövdesinin çerçevelenme biçimi (RFC 9112 §6.3; bkz.
        :func:`~fasthttpc.protocol.http1_parser.response_framing`).

        ``"none"`` (HEAD, 1xx, 204, 304: gövde YOK, bağlantıdan veri beklenmez),
        ``"chunked"``, ``"length"`` ya da ``"eof"`` (bağlantı kapanana kadar).
        Çelişkili/geçersiz ``Content-Length`` ya da bilinmeyen aktarım kodlaması:
        :class:`ConnectionError`.
        """
        return response_framing(method, status_code, headers).kind

    def _collect_body(
        self,
        conn: "HTTPConnection",
        first_body_chunk: bytes,
        headers: Headers,
        metrics: RequestMetrics | None = None,
        framing: "BodyFraming | None" = None,
    ) -> bytes:
        """Gövdeyi tamamen toplar (bkz. :meth:`_iter_body`)."""
        return b"".join(self._iter_body(conn, first_body_chunk, headers, framing))

    def _iter_body(self, conn: "HTTPConnection", first_body_chunk: bytes, headers: Headers,
                   framing: "BodyFraming | None" = None) -> _BodyGen:
        """
        Headers parse edildikten sonra body'yi PARÇA PARÇA üretir (boş parça yok).

        Çerçeveleme :func:`response_framing` sonucudur. ``chunked`` dışındaki aktarım
        kodlamaları (``Transfer-Encoding: gzip, chunked``) burada, Content-Encoding ile
        aynı ``Limits.max_decompressed_size`` sınırıyla açılır.
        """
        if framing is None:
            framing = response_framing("GET", 200, headers)
        raw = self._iter_framed(conn, first_body_chunk, framing)
        if not framing.codings:
            return raw
        return self._transfer_decode(raw, framing.codings)

    def _transfer_decode(self, raw: _BodyGen, codings: "tuple[str, ...]") -> _BodyGen:
        dec = IncrementalDecoder(", ".join(codings), self.limits.max_decompressed_size,
                                 strict=True)
        try:
            for c in raw:
                yield from dec.decode_iter(c)
            yield from dec.flush_iter()
        finally:
            raw.close()

    def _iter_framed(self, conn: "HTTPConnection", first_body_chunk: bytes,
                     framing: BodyFraming) -> _BodyGen:
        """
        Çerçevelenmiş (aktarım kodlaması açılmamış) gövde parçaları.

        Chunked: proper chunk state-machine (TLS record boundary sorununu çözer)
        Content-Length: tam miktar okunana kadar devam et; eksik gelirse
        ``ConnectionResetError`` (sessizce kısaltılmış gövde DÖNMEZ).
        Bilinmiyor: bağlantı kapanana kadar oku (HTTP/1.0 uyumu). Bu modda
        close_notify'sız TCP kapanışı normal sayılır (çoğu HTTP/1.0 sunucusu
        TLS'i düzgün kapatmaz; tarayıcılar/curl da böyle davranır).
        """
        if framing.kind == "none":
            return
        if framing.kind == "chunked":
            yield from self._iter_chunked(conn, first_body_chunk)
            return

        if framing.kind == "length":
            content_length = framing.length
            remaining = content_length
            chunk = first_body_chunk
            while True:
                if chunk:
                    piece = chunk[:remaining]
                    remaining -= len(piece)
                    if piece:
                        yield bytes(piece)
                if remaining <= 0:
                    return
                chunk = self._read_app_data(conn)
                if not chunk:
                    raise ConnectionResetError(
                        f"Incomplete response body: received {content_length - remaining}/{content_length} bytes."
                    )

        if first_body_chunk:
            yield bytes(first_body_chunk)
        while True:
            try:
                chunk = self._read_app_data(conn)
            except ConnectionResetError:
                return  # close_notify'sız EOF: bağlantı-kapanışlı gövdenin sonu
            if not chunk:
                return
            yield chunk

    def _iter_chunked(self, conn: "HTTPConnection", first_chunk: bytes) -> _BodyGen:
        """
        Proper chunked state-machine (üreteç).
        TLS record sınırlarından bağımsız çalışır: yeterli veri olmadığında
        recv_record() ile daha fazla alır. Bellek: en çok bir chunk + bir record.
        """
        buf = bytearray(first_chunk)

        def fill() -> None:
            more = self._read_app_data(conn)
            if not more:
                raise ConnectionResetError("Chunked body was cut off.")
            buf.extend(more)

        while True:
            nl = buf.find(b"\r\n")
            while nl == -1:
                fill()
                nl = buf.find(b"\r\n")
            size_line = bytes(buf[:nl])
            del buf[:nl + 2]
            try:
                chunk_size = parse_chunk_size(size_line)
            except ValueError:
                raise ProtocolError(f"Invalid chunk size: {size_line[:20]!r}") from None

            if chunk_size == 0:
                # Trailer satırlarını ve kapanış boş satırını TÜKET; aksi hâlde
                # artan baytlar keep-alive bağlantıda bir sonraki yanıtı bozar.
                while True:
                    nl = buf.find(b"\r\n")
                    while nl == -1:
                        fill()
                        nl = buf.find(b"\r\n")
                    bos = nl == 0
                    del buf[:nl + 2]
                    if bos:
                        return

            remaining = chunk_size
            while remaining > 0:
                if not buf:
                    fill()
                take = min(remaining, len(buf))
                yield bytes(buf[:take])
                del buf[:take]
                remaining -= take
            while len(buf) < 2:       # chunk sonu CRLF
                fill()
            if buf[:2] != b"\r\n":
                raise ProtocolError("Malformed chunked body: no CRLF after the chunk data.")
            del buf[:2]

                                                                               

    def _raw_request(
        self,
        method:  str,
        url:     "str | URL",
        data:    Any      = None,
        json:    Any      = None,
        headers: HeadersArg = None,
        files:   "dict[str, Any] | None" = None,
        metrics: RequestMetrics | None = None,
        stream:  bool = False,
    ) -> Response:
        """
        Ham HTTP isteği gönderir. Redirect, cache, retry döngüsü bu metodun üzerinde yönetilir.

        Args:
            method:  HTTP metodu (GET, POST, vb.)
            url:     Hedef URL (string veya URL objesi)
            data:    Form verisi (dict veya bytes)
            json:    JSON gövdesi (dict)
            headers: Ek başlıklar
            files:   Dosya yükleme — multipart/form-data olarak encode edilir
            metrics: İstek metrikleri objesi
            stream:  True ise gövde OKUNMADAN döner (bkz. ``Response.iter_*``)
        """
                                         
        extra_headers: dict[str, str] = {}
        # HTTP/3 denenecekse akış gövdesi belleğe alınır: aioquic gönderilen veriyi zaten
        # tamponlar ve h3 denemesi h2/h1'e düşebilir ya da yeni bağlantıda yinelenebilir
        # (gövde yeniden gönderilir). Sonraki adımlar (yönlendirme vb.) bu kopyayı kullanır.
        if isinstance(data, StreamingBody) and self._h3_may_try(
                url if isinstance(url, URL) else URL(url)):
            data = data.read()
        if files is not None:
            mp_body, mp_ct = encode_multipart(
                fields=data if isinstance(data, dict) else None,
                files=files,
            )
            data = mp_body
            extra_headers["Content-Type"] = mp_ct
            files = None

        # Profilin tarayıcı başlıkları (User-Agent, Accept-Encoding, sec-ch-ua...)
        # + kullanıcı başlıkları; kullanıcınınki varsayılanı geçersiz kılar.
        req = Request(method=method, url=url, data=data, json=json,
                      headers=merge_default_headers(self.impersonate, headers or {}),
                      files=files)
        for k, v in extra_headers.items():
            req.headers[k] = v

                               
        if "host"       not in req.headers:
            req.headers["Host"] = authority(req.url.host, req.url.port, req.url.scheme)
        if "connection" not in req.headers: req.headers["Connection"] = "keep-alive"
        # Çerezler yalnızca domain/path/Secure kurallarına uyanlar arasından
        # seçilir; redirect başka bir host'a giderse oraya gönderilmez.
        cookie_header = self.cookie_jar.header_for(
            host=req.url.host, path=req.url.path, secure=(req.url.scheme == "https")
        )
        if cookie_header:
            req.headers["Cookie"] = cookie_header

                        
        cx: "CacheExchange | None" = None
        if self._cache is not None:
            cx = CacheExchange(self._cache, str(url), method, req.headers, stream)
            if cx.hit is not None:
                return _from_cache(cx.hit, req, metrics)      # taze: ağa çıkılmaz
            for k, v in cx.conditional.items():
                req.headers[k] = v

        # Telde yazılmadan (bağlantı açılmadan) ÖNCE: CR/LF/NUL içeren başlık ya da
        # bozuk metot/hedef, HTTP/1.1'de istek enjeksiyonuna yol açar (h2/h3'te malformed).
        check_request_line(req.method, req.url.raw_path.decode("latin-1"))
        for raw_k, raw_v in req.headers.raw:
            check_header_field(raw_k, raw_v)

        resp = self._network(req, metrics, stream)
        if cx is not None:
            entry = cx.complete(resp)
            if entry is not None:                             # 304: gövde önbellekten
                return _from_cache(entry, req, metrics)
        return resp

    def _network(self, req: Request, metrics: "RequestMetrics | None", stream: bool) -> Response:
        """Hazır isteği telde gönderir (h3 denemesi, havuz, bayat bağlantı yeniden denemesi)."""
        if self._ech is not None:
            self._ech.check_scheme(req.url.scheme, req.url.host)
        if (self._h3 is not None and req.url.scheme == "https"      # h3 yalnızca https
                and req.stream is None):                            # akış: yukarıda belleğe alındı
            h3_resp = self._h3_attempt(req, metrics)
            if h3_resp is not None:
                return h3_resp

        retry_count = 0
        override = _api.proxy_override(self)
        while retry_count < 2:
            if metrics:
                metrics.connect_start = time.perf_counter()

            conn: "HTTPConnection | None" = None
            rot_proxy = None
            is_new_conn = False
            got_bytes = False
            attempt_start = time.perf_counter()     # Timeout.total buradan sayılır
            try:
                acq: _AcquireKw = {}
                if override is not USE_CLIENT_DEFAULT:          # istek düzeyi proxy=
                    acq["proxy"] = resolve_proxy(override, req.url.scheme) or DIRECT
                elif self._rotator is not None:
                    rot_proxy = self._rotator.next()
                    if rot_proxy is not None:
                        acq["proxy"] = rot_proxy
                if self._tmo() is not self.timeout:    # istek düzeyi timeout=
                    acq["connect_timeout"] = self._tmo().connect_timeout
                if ("proxy" in acq or self.pool.proxy is not None
                        or self.pool.env_proxies is not None):
                    # Proxy tüneli (CONNECT/SOCKS5) gönderimleri: write (+ kalan total).
                    total = self._tmo().total
                    # read: tünel okumalarının süresi (connect; gönderimden sonra geri yüklenir).
                    acq["io"] = IOTimeouts(self._tmo().connect_timeout, self._tmo().write_timeout,
                                           None if total is None else attempt_start + total)
                conn = self.pool.acquire(req.url, timeout=self._tmo().pool, **acq)
                is_new_conn = not conn.tls_established
                new_h2: "Http2Connection | None" = None
                logger.debug("conn id=%s new=%s tls=%s h2=%s",
                             id(conn), is_new_conn, conn.tls_established,
                             conn.h2_conn is not None)

                if metrics:
                    metrics.connection_reused = not is_new_conn
                    metrics.connect_end       = time.perf_counter()
                if (not is_new_conn and conn.h2_conn is None and req.stream is not None
                        and not req.stream.rewindable and _idle_conn_dead(conn)):
                    # Başa sarılamayan gövde, sunucunun kapattığı bağlantıda harcanmasın:
                    # gövdeye dokunmadan taze bağlantıyla yeniden dene (aşağıdaki dal).
                    raise ConnectionResetError("Idle connection was closed by the server.")

                     
                if is_new_conn and req.url.scheme == "http":
                    # Düz HTTP/1.1 (h2c yok): TLS ve ALPN yok, aynı kayıt arayüzü.
                    conn.socket = PlainSocket(conn.socket)
                    conn.socket.raw_socket.settimeout(self._tmo().read_timeout)
                    conn.tls_established = True
                elif is_new_conn:
                    if metrics: metrics.tls_start = time.perf_counter()
                    logger.debug("starting a TLS handshake with profile %s (%s)",
                                 self.impersonate, req.url.host)
                    conn.socket = self._open_tls(conn, req.url.host, req.url.port)
                    conn.socket.raw_socket.settimeout(self._tmo().read_timeout)
                    conn.tls_established = True
                    if metrics: metrics.tls_end = time.perf_counter()
                    logger.debug("TLS established (ALPN: %s)", conn.socket.state.get("alpn") or "none")
                if conn.h2_conn is None and (conn.socket.state or {}).get("alpn") == "h2":
                    # Yeni ya da pre_warm ile el sıkışması önceden yapılmış bağlantı.
                    new_h2 = conn.h2_conn = Http2Connection(
                        conn.socket, profile=PLAIN if self.impersonate is None else self.impersonate)

                # Yeni ya da yeniden kullanılan bağlantı: zaman aşımı HER istekte.
                self._arm_timeouts(conn, attempt_start)
                if new_h2 is not None:
                    new_h2.send_preface_and_settings()     # gönderim: write ile sınırlı

                if conn.h2_conn is not None:
                    resp = self._send_h2_request(conn, req, metrics, stream=stream)
                    # Başlıklar (akışsızsa gövde de) geldi: total burada biter; akış
                    # gövdesi h1'deki gibi her okumada isteğin read süresiyle sınırlıdır.
                    self._end_deadline(conn)
                    if resp._stream is not None:
                        # Bağlantıyı akış yönetir (bitince/close'ta havuza döner).
                        if metrics and metrics.request_start:
                            resp.elapsed = time.perf_counter() - metrics.request_start
                        return resp
                    if conn.h2_conn is not None and conn.h2_conn.goaway is not None:
                        # Sunucu GOAWAY ile kapatıyor: yanıt tamam ama bağlantı
                        # yeniden kullanılmaz (RFC 9113 §6.8).
                        conn.close()
                    self.pool.release(conn)
                    if metrics and metrics.request_start:
                        resp.elapsed = time.perf_counter() - metrics.request_start
                    return resp

                                 
                target = req.url.raw_path.decode("ascii")
                fwd: "ProxyConfig | None" = conn.conn_data.get("forward_proxy")
                if fwd is not None:      # http:// + HTTP proxy: mutlak biçim (CONNECT yok)
                    target = absolute_form(req.url.host, req.url.port, target)
                req_lines = [f"{req.method} {target} HTTP/1.1"]
                h1_pairs = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in req.headers.raw]
                h1_pairs = order_h1(self.impersonate,
                                    drop_h2_only_defaults(self.impersonate, h1_pairs))
                if fwd is not None and "proxy-authorization" not in req.headers:
                    h1_pairs += forward_proxy_headers(fwd)
                for k, v in h1_pairs:
                    req_lines.append(f"{k}: {v}")
                head = "\r\n".join(req_lines).encode("ascii") + b"\r\n\r\n"
                if req.stream is None:
                    raw_bytes = head + req.body
                    if metrics: metrics.bytes_sent = len(raw_bytes)
                    conn.socket.send_record(raw_bytes)
                else:
                    # Akış gövdesi: parça parça (chunked ya da Content-Length), belleğe almadan.
                    chunked = "chunked" in req.headers.get("transfer-encoding", "").lower()
                    n_sent = _send_h1_stream(conn.socket, head, req.stream, chunked)
                    if metrics: metrics.bytes_sent = n_sent
                send_time = time.perf_counter()

                                                                            
                # bytearray + kaldığı yerden arama: header'lar çok record'a bölünse
                # bile birleştirme/arama doğrusal kalır.
                header_acc  = bytearray()
                got_bytes   = False   # yanıttan en az 1 bayt geldi mi (yeniden deneme güvenliği)
                first_byte  = True
                sep         = -1
                while True:
                    chunk = self._read_app_data(conn)
                    if not chunk:
                        break
                    got_bytes = True
                    if first_byte and metrics:
                        metrics.first_byte_time = time.perf_counter()
                        first_byte = False
                    search_from = max(0, len(header_acc) - 3)
                    header_acc += chunk
                    sep = header_acc.find(b"\r\n\r\n", search_from)
                    if sep != -1:
                        break
                    if len(header_acc) > MAX_RESPONSE_HEADER_BYTES:
                        raise ProtocolError(
                            f"Response header block exceeds {MAX_RESPONSE_HEADER_BYTES} bytes (no CRLFCRLF).")
                header_buf = bytes(header_acc)

                if not header_buf:
                    raise ConnectionResetError("Server closed the connection without sending a response.")
                if sep == -1:
                    # CRLF CRLF görülmeden kapanış: yarım başlık bloğu yanıt SAYILMAZ
                    # (eskiden sep=-1 dilimleri çöp başlık/gövde üretip 200 dönüyordu).
                    raise ConnectionResetError(
                        "Server closed the connection before the response headers were complete.")

                headers_raw      = header_buf[:sep]
                first_body_chunk = header_buf[sep + 4:]

                                                                              
                resp_headers = Headers()
                lines        = headers_raw.split(b"\r\n")
                for line in lines[1:]:
                    if b":" not in line:
                        continue
                    hk, _, hv = line.partition(b":")
                    try:
                        k_str = hk.strip().decode("latin-1")
                        v_str = hv.strip().decode("latin-1")
                        resp_headers.add(k_str, v_str)
                    except (UnicodeDecodeError, ValueError) as e:
                        logger.debug("Invalid response header skipped %r: %s", line[:80], e)

                             
                status_code = 0
                try:
                    parts = lines[0].decode("ascii", errors="ignore").split(" ", 2)
                    if len(parts) >= 2:
                        status_code = int(parts[1])
                except (ValueError, IndexError):
                    pass

                                                                           
                                                                    
                http10   = lines[0].upper().startswith(b"HTTP/1.0")
                # RFC 9112 §6.3; çelişkili/geçersiz çerçeveleme -> ConnectionError (bağlantı kapanır)
                framing  = response_framing(req.method, status_code, resp_headers, http10)
                conn_hdr = resp_headers.get("connection", "").lower()
                # TE+CL ya da kapanışla biten gövde: bağlantı bir daha kullanılmaz.
                no_reuse = framing.close or framing.kind == "eof"
                if stream and framing.kind != "none" and not (
                        framing.kind == "length" and framing.length == 0):
                    # Akış: gövdeyi OKUMADAN dön. Toplam süre sınırı (deadline)
                    # akış gövdesine uygulanmaz; her okuma İSTEĞİN read süresiyle
                    # sınırlıdır (eskiden oturumunkiyle: istek düzeyi timeout= yok sayılırdı).
                    self._end_deadline(conn)
                    reusable = not ("close" in conn_hdr or no_reuse
                                    or (http10 and "keep-alive" not in conn_hdr))
                    gen = self._iter_body(conn, first_body_chunk, resp_headers, framing)
                    resp = Response(status_code=status_code, headers=resp_headers,
                                    stream=_H1BodyStream(self, conn, gen, reusable, metrics,
                                                         len(headers_raw) + 4))
                    resp._max_decompressed_size = self.limits.max_decompressed_size
                    resp.request = req
                    if metrics:
                        metrics.transfer_end = time.perf_counter()
                        resp.metrics = metrics
                        if metrics.first_byte_time:
                            conn.update_ttfb((metrics.first_byte_time - send_time) * 1000)
                    self._update_cookies(resp_headers, req.url)
                    if metrics and metrics.request_start:
                        resp.elapsed = time.perf_counter() - metrics.request_start
                    return resp
                body_raw = self._collect_body(conn, first_body_chunk, resp_headers, metrics, framing)
                self._end_deadline(conn)

                if metrics:
                    metrics.transfer_end   = time.perf_counter()
                    metrics.bytes_received = len(headers_raw) + 4 + len(body_raw)
                    if metrics.first_byte_time:
                        ttfb_ms = (metrics.first_byte_time - send_time) * 1000
                        conn.update_ttfb(ttfb_ms)

                                                                           
                ce       = resp_headers.get("content-encoding", "").lower()
                body_raw = decode_body(body_raw, ce, self.limits.max_decompressed_size)

                resp         = Response(status_code=status_code, headers=resp_headers, body=body_raw)
                resp.request = req
                resp.tls_info = self._tls_info(conn)

                if metrics:
                    metrics.total_end = time.perf_counter()
                    resp.metrics = metrics                              

                self._update_cookies(resp_headers, req.url)

                if ("close" in conn_hdr or no_reuse
                        or (http10 and "keep-alive" not in conn_hdr)):
                    # Yeniden kullanılamaz: kapat VE havuza iade et. release()
                    # kapalı bağlantıyı havuza koymaz ama semaphore slotunu
                    # geri verir; atlanırsa max_connections kadar "close"
                    # yanıtından sonra havuz kalıcı kilitlenir.
                    conn.close()
                    self.pool.release(conn)
                else:
                    self.pool.release(conn)

                if metrics and metrics.request_start:
                    resp.elapsed = time.perf_counter() - metrics.request_start
                return resp

            except (ConnectionResetError, ConnectionError, TimeoutError, OSError) as e:
                # conn döngü başında None'a çekiliyor: acquire() patlarsa bir
                # ÖNCEKİ turdan kalan bayat bağlantıyı ikinci kez release edip
                # semaphore sayacını bozmuyoruz.
                if (conn is None and rot_proxy is not None and self._rotator is not None
                        and not isinstance(e, TimeoutError)):
                    self._rotator.mark_failed(rot_proxy)   # proxy'ye bağlanılamadı
                connecting = conn is None or not conn.tls_established
                if conn is not None:
                    conn.close()
                    self.pool.release(conn)  # close() semaphore'a dokunmaz
                    conn = None
                    if isinstance(e, _H2Refused) or (
                            not is_new_conn and not got_bytes
                            and not isinstance(e, TimeoutError)):
                        # Yeniden kullanılan bağlantı sunucu tarafında kapanmış
                        # olabilir; yanıttan HİÇ bayt gelmediyse ve hata zaman aşımı
                        # değilse yeniden denemek güvenlidir. Zaman aşımı (sunucu
                        # isteği işliyor olabilir) ya da yarım yanıt YENİDEN
                        # DENENMEZ: POST çift gönderilir, bekleme süresi katlanır.
                        # GOAWAY ile işlenmediği bildirilen h2 isteği (yeni
                        # bağlantıda bile) güvenle yeniden denenir. Akış gövdesi
                        # yalnızca başa sarılabiliyorsa (boş/yarım gövde gitmez).
                        if _api.body_replayable(req.stream):
                            retry_count += 1
                            logger.debug("Stale connection, retrying (%s)", e)
                            continue
                        _api.not_replayed(e)
                raise_translated(e, connecting)
            except BaseException:
                # Beklenmeyen hata (encoding, parsing, KeyboardInterrupt vb.) — bağlantıyı havuzda
                # yarım bırakmamak için kapatıp semaphore'u serbest bırak.
                if conn is not None:
                    conn.close()
                    self.pool.release(conn)
                    conn = None
                raise

        raise NetworkError("All connection attempts failed.")

                                                                                

    # --- Faz 5 kancaları: transport + retry -------------------------------

    def _tmo(self) -> Timeout:
        """Etkin zaman aşımı: istek düzeyi ``timeout=`` varsa o, yoksa oturumunki."""
        return _api.effective_timeout(self, self.timeout)

    def use(self, plugin: Plugin) -> "Session":
        """Plugin ekle (``AsyncSession.use`` ile aynı arayüz; kancalar düz fonksiyon).

        Zincir çağrı destekli: ``s.use(p1).use(p2)``.
        """
        self._plugins.append(plugin)
        return self

    def _send(self, method: str, url: "str | URL", headers: "HeaderDict | None" = None,
              body: Body = b"",
              metrics: RequestMetrics | None = None, stream: bool = False) -> Response:
        """Tek bir isteği gönderir: plugin kancaları + transport verilmişse ona, yoksa ağa."""
        try:
            req_dict: dict[str, Any] = {"method": method, "url": url, "headers": headers or {},
                                        "body": body}
            for plugin in self._plugins:
                req_dict = call_sync(plugin, "on_request", req_dict)
            method, url = req_dict["method"], req_dict["url"]
            body = req_dict.get("body") or b""
            hdrs = req_dict.get("headers") or {}
            if self.transport is None:
                resp = self._raw_request(method, url, data=body or None, headers=hdrs,
                                         metrics=metrics, stream=stream)
                if self._h3 is not None and str(url).lower().startswith("https:"):
                    u = URL(str(url))
                    self._h3.state.observe(u.host, u.port, resp.headers)    # Alt-Svc keşfi
            else:
                req = Request(method=method, url=url, data=body or None,
                              headers={k: v for k, v in dict(hdrs).items() if v is not None})
                if "host" not in req.headers:
                    req.headers["Host"] = req.url.host
                cookie_header = self.cookie_jar.header_for(
                    host=req.url.host, path=req.url.path, secure=(req.url.scheme == "https")
                )
                if cookie_header and "cookie" not in req.headers:
                    req.headers["Cookie"] = cookie_header
                req.timeout = self._tmo()
                resp = self.transport.handle_request(req)
                self._update_cookies(resp.headers, req.url)
                if metrics and metrics.request_start:
                    resp.elapsed = time.perf_counter() - metrics.request_start
            for plugin in self._plugins:
                resp = call_sync(plugin, "on_response", resp)
            return resp
        except Exception as raw:
            e = translate(raw)
            for plugin in self._plugins:
                if call_sync(plugin, "on_error", e) is None:
                    return Response(0, body=b"")
            if e is raw:
                raise
            raise e

    def _send_with_retries(self, method: str, url: "str | URL", **kwargs: Any) -> Response:
        """``self.retries`` politikasına göre ``_send``'i tekrarlar."""
        retry = self.retries
        attempt = 0
        body = kwargs.get("body")
        while True:
            try:
                resp = self._send(method, url, **kwargs)
            except Exception as e:
                if not retry.should_retry_error(method, e, attempt):
                    raise
                if not _api.body_replayable(body):
                    _api.not_replayed(e)      # akış gövdesi tükendi: boş/yarım gövde gitmez
                    raise
                attempt += 1
                delay = retry.get_delay(attempt)
                logger.debug("Network error (%s), retry %d in %.2fs", e, attempt, delay)
            else:
                if not retry.should_retry_status(method, resp.status_code, attempt):
                    return resp
                if not _api.body_replayable(body):
                    logger.debug("HTTP %s: the streaming body cannot be rewound, not retrying",
                                 resp.status_code)
                    return resp
                attempt += 1
                delay = retry.get_delay(attempt, resp)
                resp.close()      # akış yanıtıysa bağlantıyı bırak
                logger.debug("HTTP %s, retry %d in %.2fs",
                             resp.status_code, attempt, delay)
            if delay:
                time.sleep(delay)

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

    def _call_hooks(self, event: str, arg: Any, req_hooks: "_api.HookMap | None" = None,
                    **kw: Any) -> Any:
        """Hook'ları çalıştırır. Yanıtta requests hook'u ``None`` dışı dönerse yanıt değişir."""
        if event == "request":
            for fn in _api.hook_list(self.event_hooks, "request"):
                _no_await(fn(arg))
            return arg
        for fn in _api.hook_list(self.event_hooks, "response"):
            _no_await(fn(arg))
        for fn in _api.hook_list(self.hooks, "response") + _api.hook_list(req_hooks, "response"):
            out = _no_await(fn(arg, **kw))
            if out is not None:
                arg = out
        return arg

    def _hop(self, auth: "Auth | None", method: str, url: str, headers: HeaderDict, body: Body,
             metrics: RequestMetrics, req_hooks: "_api.HookMap", hkw: "dict[str, Any]",
             stream: bool = False) -> "tuple[Response, list[Response]]":
        """Tek yönlendirme adımı: auth akışı (401 yeniden denemesi dahil) + hook'lar.

        Döner: (son yanıt, ara yanıtlar). Ara yanıtlar (ör. 401 challenge) ``history``'ye girer.
        """
        has_req_hooks = bool(_api.hook_list(self.event_hooks, "request"))
        extras: list[Response] = []
        if auth is None and not has_req_hooks:
            resp = self._send_with_retries(method, url, headers=headers, body=body, metrics=metrics,
                                           stream=stream)
            hooked: Response = self._call_hooks("response", resp, req_hooks, **hkw)
            return hooked, extras
        removed = [k for k, v in headers.items() if v is None]
        base = Request(method, url, data=body or None,
                       headers={k: v for k, v in headers.items() if v is not None})
        flow = auth.auth_flow(base) if auth is not None else None
        req = next(flow) if flow is not None else base
        while True:
            self._call_hooks("request", req)
            h: HeaderDict = {k.decode("latin-1"): v.decode("latin-1") for k, v in req.headers.raw
                             if k.lower() != b"content-length"}
            lower = {x.lower() for x in h}
            h.update({k: None for k in removed if k.lower() not in lower})
            target = url if req.url is base.url else str(req.url)
            resp = self._send_with_retries(req.method, target, headers=h,
                                           body=_api.request_body(req), metrics=metrics,
                                           stream=stream)
            resp = self._call_hooks("response", resp, req_hooks, **hkw)
            if flow is None:
                return resp, extras
            try:
                req = flow.send(resp)
            except StopIteration:
                return resp, extras
            if stream:
                _discard_stream(resp)     # 401 ara yanıtı: bağlantı havuza dönsün
            extras.append(resp)
            if not _api.body_replayable(_api.request_body(req)):
                raise UnrewindableBodyError(_api.UNREWINDABLE_AUTH)

    def request(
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
        """HTTP isteği. requests/httpx uyumlu ek parametreler:

        ``params`` (dict/liste/str; URL'deki sorguya eklenir), ``cookies`` (yalnızca bu
        istek için; yönlendirmede başka origin'e gitmez), ``auth`` (oturumunkini ezer;
        ``None`` oturum auth'unu kapatır), ``timeout`` (float, ``(connect, read)`` ya da
        :class:`Timeout`; ``None`` sınırsız), ``hooks`` (``{"response": [fn]}``),
        ``proxy`` (bu istek ve yönlendirmeleri için oturumunkini ezer: URL ya da
        ``{"https": url}``; ``None`` doğrudan bağlanır, ortam değişkenlerine de bakmaz).

        ``stream=True``: gövde OKUNMADAN döner; ``r.iter_content``/``iter_lines``/
        ``iter_bytes``/``raw`` ile okunur, ``r.close()`` (ya da ``with``) ile bırakılır.
        Gövde sonuna kadar okununca bağlantı havuza döner.

        İş parçacığı güvenlidir: aynı oturum birden çok iş parçacığından aynı anda
        kullanılabilir. ``close()`` sonrasında ``RuntimeError``.
        """
        if self._closed:
            raise RuntimeError(POOL_CLOSED_MESSAGE)
        url, url_creds = _api.split_userinfo(_api.join_base(self.base_url, url))
        url = _api.apply_params(url, self.params, params)
        current_url    = url
        redirect_count = 0
        history: list[Response] = []
        metrics = RequestMetrics(request_start=time.perf_counter())
        merged = self._merged_headers(headers)
        body = _api.encode_body(data, json, files, merged)
        req_hooks = _api.normalize_hooks(hooks)
        req_cookies = _api.parse_cookie_arg(cookies)
        tmo = _api.resolve_timeout(timeout, self.timeout)
        hkw = _api.hook_kwargs(self, tmo or self.timeout)
        first_origin = URL(current_url).origin
        retry_plugins = [p for p in self._plugins if isinstance(p, RetryPlugin)]
        # try'dan hemen önce: arada bir hata çıkarsa ayar sonraki isteğe sızmasın.
        proxy_token = _api.set_proxy_override(self, proxy)
        token = _api.set_timeout_override(self, tmo)
        try:
            while True:
                cur = URL(current_url)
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
                    resp, extras = self._hop(hop_auth, method, current_url, hop_headers,
                                             body, metrics, req_hooks, hkw, stream=stream)
                    delay = None
                    for plugin in retry_plugins:
                        if plugin.should_retry(resp, attempt):
                            delay = plugin.delay_for(resp, attempt)
                            break
                    if delay is None or not _api.body_replayable(body):
                        break         # akış gövdesi başa sarılamıyorsa yeniden denenmez
                    resp.close()      # tekrar denenecek yanıt (akışsa bağlantıyı bırak)
                    if delay:
                        time.sleep(delay)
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
                    _discard_stream(resp)     # yönlendirme gövdesi: küçükse tüketip bağlantıyı koru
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
                    method = "GET"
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

    def stream(self, method: str, url: "str | URL", **kwargs: Any) -> _StreamContext:
        """httpx tarzı: ``with s.stream("GET", url) as r:`` — gövde akıtılır, çıkışta kapanır."""
        return _StreamContext(self, method, url, kwargs)

    def get(self, url: "str | URL", headers: HeadersArg = None, allow_redirects: bool = True,
            params: ParamsArg = None, cookies: CookiesArg = None,
            auth: AuthArg = USE_CLIENT_DEFAULT, timeout: TimeoutArg = USE_CLIENT_DEFAULT,
            hooks: "dict[str, Any] | None" = None, stream: bool = False,
            proxy: ProxyArg = USE_CLIENT_DEFAULT) -> Response:
        return self.request("GET", url, headers=headers, allow_redirects=allow_redirects,
                            params=params, cookies=cookies, auth=auth, timeout=timeout, hooks=hooks,
                            stream=stream, proxy=proxy)

    def websocket(self, url: str, *, compression: bool = True,
                  max_size: "int | None" = DEFAULT_MAX_MESSAGE) -> "WebSocketConnection":
        """
        WebSocket bağlantısı açar (RFC 6455 HTTP Upgrade handshake).
        'ws://' ve 'wss://' şemalarını destekler; 'wss://' TLS fingerprint
        taklidini (chrome_131 vb.) kullanır.

        Context manager olarak kullanılabilir:
            with session.websocket("wss://example.com/socket") as ws:
                ws.send_text("merhaba")
                opcode, payload = ws.recv()

        ``compression``: tarayıcılar gibi permessage-deflate (RFC 7692) teklif edilir; sunucu
        kabul ederse iki yön de sıkıştırılır. ``max_size``: birleştirilmiş ve açılmış tek
        mesajın üst sınırı (bayt); aşan bağlantı 1009 ile kapatılır, ``None`` sınırsızdır.
        """
        from .protocol.http2_parser import WebSocketConnection
        return WebSocketConnection.handshake(self, _api.join_base(self.base_url, url),
                                             compression=compression, max_size=max_size)

    def post(self, url: "str | URL", data: Any = None, json: Any = None, headers: HeadersArg = None,
             files: "dict[str, Any] | None" = None, allow_redirects: bool = True,
             params: ParamsArg = None, cookies: CookiesArg = None,
             auth: AuthArg = USE_CLIENT_DEFAULT, timeout: TimeoutArg = USE_CLIENT_DEFAULT,
             hooks: "dict[str, Any] | None" = None, stream: bool = False,
             proxy: ProxyArg = USE_CLIENT_DEFAULT) -> Response:
        return self.request("POST", url, data=data, json=json, headers=headers, files=files,
                            allow_redirects=allow_redirects, params=params, cookies=cookies,
                            auth=auth, timeout=timeout, hooks=hooks,
                            stream=stream, proxy=proxy)

    def put(self, url: "str | URL", data: Any = None, json: Any = None, headers: HeadersArg = None,
            files: "dict[str, Any] | None" = None, allow_redirects: bool = True,
            params: ParamsArg = None, cookies: CookiesArg = None,
            auth: AuthArg = USE_CLIENT_DEFAULT, timeout: TimeoutArg = USE_CLIENT_DEFAULT,
            hooks: "dict[str, Any] | None" = None, stream: bool = False,
            proxy: ProxyArg = USE_CLIENT_DEFAULT) -> Response:
        return self.request("PUT", url, data=data, json=json, headers=headers, files=files,
                            allow_redirects=allow_redirects, params=params, cookies=cookies,
                            auth=auth, timeout=timeout, hooks=hooks,
                            stream=stream, proxy=proxy)

    def patch(self, url: "str | URL", data: Any = None, json: Any = None,
              headers: HeadersArg = None, allow_redirects: bool = True, params: ParamsArg = None,
              cookies: CookiesArg = None, auth: AuthArg = USE_CLIENT_DEFAULT,
              timeout: TimeoutArg = USE_CLIENT_DEFAULT, hooks: "dict[str, Any] | None" = None,
              stream: bool = False,
              proxy: ProxyArg = USE_CLIENT_DEFAULT) -> Response:
        return self.request("PATCH", url, data=data, json=json, headers=headers,
                            allow_redirects=allow_redirects, params=params, cookies=cookies,
                            auth=auth, timeout=timeout, hooks=hooks,
                            stream=stream, proxy=proxy)

    def delete(self, url: "str | URL", headers: HeadersArg = None, allow_redirects: bool = True,
               params: ParamsArg = None, cookies: CookiesArg = None,
               auth: AuthArg = USE_CLIENT_DEFAULT, timeout: TimeoutArg = USE_CLIENT_DEFAULT,
               hooks: "dict[str, Any] | None" = None, stream: bool = False,
               proxy: ProxyArg = USE_CLIENT_DEFAULT) -> Response:
        return self.request("DELETE", url, headers=headers, allow_redirects=allow_redirects,
                            params=params, cookies=cookies, auth=auth, timeout=timeout, hooks=hooks,
                            stream=stream, proxy=proxy)

    def head(self, url: "str | URL", headers: HeadersArg = None, allow_redirects: bool = False,
             params: ParamsArg = None, cookies: CookiesArg = None,
             auth: AuthArg = USE_CLIENT_DEFAULT, timeout: TimeoutArg = USE_CLIENT_DEFAULT,
             hooks: "dict[str, Any] | None" = None,
             proxy: ProxyArg = USE_CLIENT_DEFAULT) -> Response:
        """HEAD; ``allow_redirects`` varsayılanı ``False`` (requests/httpx gibi)."""
        return self.request("HEAD", url, headers=headers, allow_redirects=allow_redirects,
                            params=params, cookies=cookies, auth=auth, timeout=timeout, hooks=hooks,
                            proxy=proxy)

    def options(self, url: "str | URL", headers: HeadersArg = None, allow_redirects: bool = True,
                params: ParamsArg = None, cookies: CookiesArg = None,
                auth: AuthArg = USE_CLIENT_DEFAULT, timeout: TimeoutArg = USE_CLIENT_DEFAULT,
                hooks: "dict[str, Any] | None" = None, stream: bool = False,
                proxy: ProxyArg = USE_CLIENT_DEFAULT) -> Response:
        return self.request("OPTIONS", url, headers=headers, allow_redirects=allow_redirects,
                            params=params, cookies=cookies, auth=auth, timeout=timeout, hooks=hooks,
                            stream=stream, proxy=proxy)

    def pre_warm(self, hosts: list[str], count: int = 2) -> dict[str, int]:
        return self.pool.prewarm(
            hosts, count=count,
            tls_negotiate_fn=self._warm_tls,
        )

    def _warm_tls(self, sock: Any, host: str, _profile: Any, port: int) -> Any:
        if self._ech is None:
            return self._negotiate(sock, host, port)
        proxied = self.pool.proxy_for(URL(f"https://{host}:{port}/")) is not None
        return self._negotiate(sock, host, port, ech=self._ech.config_for(host, port, proxied))

    def pool_stats(self) -> "dict[str, Any]":
        return self.pool.stats()

    def set_proxies(self, proxies: list[str], strategy: str = "round_robin") -> "Session":
        """Proxy listesini ayarla ve rotasyonu etkinleştir (``AsyncSession`` ile aynı).

        Rotasyon etkinken her istek için sıradaki proxy (``proxy=``/``proxies=``
        yerine) kullanılır; bağlantılar proxy başına ayrı havuzlanır. Bağlantı
        kurulamayan proxy devre dışı bırakılır.
        """
        from .async_session import ProxyRotator
        from .transport.proxy import parse_proxy_url
        for url in proxies:
            parse_proxy_url(url)   # hatalı URL'i erken yakala
        self._rotator = ProxyRotator(proxies, strategy=strategy)
        return self

                                                                                

    @property
    def cookies(self) -> dict[str, str]:
        """Geriye dönük uyumluluk için isim->değer sözlüğü (salt okunur görünüm)."""
        return self.cookie_jar.as_dict()

    def _update_cookies(self, response_headers: Headers, url: URL) -> None:
        self.cookie_jar.update_from_headers(
            response_headers.get_list("set-cookie"),
            request_host=url.host,
            request_path=url.path,
            secure_origin=url.scheme in ("https", "wss"),
        )

                                                                                

    def close(self) -> None:
        """Oturumu KALICI olarak kapatır; herhangi bir iş parçacığından, birden çok kez
        çağrılabilir (yalnızca ilk çağrı iş yapar).

        Başka iş parçacıklarında süren istekler KESİLMEZ: o anda bağlantısını almış her
        alışveriş biter (yanıt ya da akış gövdesi sonuna kadar okunabilir) ve kullandığı
        bağlantı havuza dönmeden kapatılır. Boştaki bağlantılar hemen kapanır. Bağlantı
        almamış her istek — ``close()`` sonrasında başlayanlar, havuzda boş slot
        bekleyenler ve süren bir çağrının sonraki adımı (yönlendirme, yeniden deneme,
        auth challenge'ı) — ``RuntimeError`` verir. ``cert=`` yol/ikili olarak
        verildiyse özel anahtar, kirada bağlantı kalmayınca bırakılır (süren bir
        el sıkışması yarıda anahtarsız kalmaz)."""
        with self._close_lock:
            if self._closed:
                return
            self._closed = True
        try:
            if self._h3 is not None:
                self._h3.close()
        finally:
            self.pool.close(on_drained=self._release_cert)
            if self.transport is not None:
                self.transport.close()

    def _release_cert(self) -> None:
        if self.client_cert is not None and self._owns_cert:
            self.client_cert.close()          # özel anahtar referansını bırak

    def __enter__(self) -> "Session":
        return self

    def __exit__(self, *args: object) -> None:
        self.close()
