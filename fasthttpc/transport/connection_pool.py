"""
Senkron bağlantı havuzu (``Session``; birden çok iş parçacığından kullanılır).

- **HTTP/1.1** bağlantısı ``acquire()`` ile ÖZEL olarak kiralanır; ``release()``'e kadar başka
  iş parçacığına verilmez.
- **HTTP/2** bağlantısı paylaşılır: her ``acquire()`` aynı sokete bakan ayrı bir görünüm
  (:meth:`HTTPConnection.view`) döner. Bağlantı, sunucunun eşzamanlı stream sınırı dolunca
  ikincisiyle desteklenir; son kullanıcı da bırakınca boşa çıkar.
- Origin (ve proxy/mTLS kapsamı) başına kullanımda + kurulmakta olan bağlantı sayısı
  ``max_connections``'ı aşmaz. Yer yoksa ``timeout`` (``Timeout.pool``) kadar beklenir,
  sonra ``PoolTimeout``.
- Sunucunun HTTP/2 konuşup konuşmadığı bilinmiyorken ilk istek dalgası tek el sıkışmayı
  bekler: h2 çıkarsa hepsi onu paylaşır, HTTP/1.1 çıkarsa (ya da bağlantı kurulamazsa)
  kalanlar paralel bağlanır.
- ``release()`` idempotenttir. ``close()`` havuzu kalıcı kapatır: boştakiler hemen, kiradakiler
  iade edilince kapanır; ``on_drained`` son iadede BİR kez çalışır.

Tek kilit vardır (``_lock``); tutulurken G/Ç yapılmaz ve başka kilit beklenmez. ``__del__``
yolları kilidi beklemeden dener, alamazsa ``_orphans`` kuyruğuna bırakır: çöp toplayıcı,
kilidi tutan iş parçacığının içinde çalışıyor olabilir.
"""
from __future__ import annotations
import socket
import threading
import collections
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import TYPE_CHECKING, Any, Optional

from ..models.urls import URL
from .happy_eyeballs import connect_infos
from .proxy import (EnvProxies, ProxyConfig, connect_to_proxy, connect_via_proxy, resolve_proxy,
                    select_proxy)


from .._log import get_logger
from ..exceptions import ConnectError, ConnectTimeout, PoolTimeout

if TYPE_CHECKING:
    from ..protocol.http2_parser import Http2Connection
    from .iotimeout import IOTimeouts

logger = get_logger("pool")

# Linux'ta istemci tarafı TCP Fast Open. Not: eski kod `TCP_FASTOPEN`
# kullanıyordu — o SUNUCU tarafı seçeneğidir (dinleme kuyruğu boyutu) ve
# istemcide hiçbir şey yapmaz. İstemci için doğru seçenek budur.
_TCP_FASTOPEN_CONNECT = getattr(socket, "TCP_FASTOPEN_CONNECT", 30)

# Havuzdaki boşta bağlantının azami yaşı. Sunucular keep-alive bağlantılarını
# genelde 5-60 sn sonra kapatır; bundan eskisini kullanıcıya vermek, ilk
# isteğin kesin başarısız olması demektir.
DEFAULT_IDLE_TIMEOUT = 30.0

# ``acquire(proxy=DIRECT)``: oturumun ve ortamın proxy'si yok sayılır, doğrudan bağlanılır
# (bu bağlantılar proxy'lilerden ayrı havuzlanır).
DIRECT = "direct"

POOL_CLOSED_MESSAGE = "Session is closed (close()); no new requests can be sent."


# Opsiyonel DNS-over-HTTPS çözücü. ConnectionPool(resolver=...) ile verilir;
# None ise işletim sisteminin çözücüsü kullanılır.
_DEFAULT_RESOLVER = None


class HTTPConnection:
    """Tek bir TCP/TLS soket bağlantısını ve durumunu sarmalayan sınıf."""

    __slots__ = (
        "origin", "socket", "_dial", "is_closed", "tls_established",
        "conn_data", "ttfb_ms", "_lock", "in_use", "h2_conn", "idle_since", "pool_key",
        "leased", "opening", "users", "parent", "stray",
    )

    def __init__(self, origin: tuple[str, str, int]):
        self.origin: tuple          = origin
        # Ham ``socket.socket``; TLS el sıkışmasından sonra ``EncryptedSocket`` (TLS 1.3)
        # ya da legacy TLS 1.2 soketi ile değiştirilir — ortak bir taban tipi yok.
        self.socket: Any            = None
        self._dial: "tuple[Any, ...] | None" = None     # connect() argümanları (bkz. reconnect)
        self.is_closed: bool        = True
        self.tls_established: bool  = False
        self.conn_data: dict        = {}
        self.ttfb_ms: float         = float("inf")                          
        self._lock                  = threading.Lock()
        self.in_use: bool           = False
        self.h2_conn: "Http2Connection | None" = None   # ALPN "h2" ise Http2Connection nesnesi
        self.idle_since: float      = 0.0
        self.pool_key               = origin     # rotasyonda proxy'yi de içerir
        # Havuzda boşta DEĞİLSE True: yeni oluşturulan bağlantı yaratanındır; havuza
        # dönünce False olur. release() yalnızca True iken iş yapar (çift iade koruması).
        self.leased: bool           = True
        # Kurulmakta ve HTTP/2 olup olmayacağı henüz bilinmiyor (bkz. ConnectionPool.established).
        self.opening: bool          = False
        self.stray: bool            = False     # HTTP/1.1: yanıttan sonra ona ait olmayan bayt geldi
        # Paylaşılan HTTP/2: asıl bağlantıda kullanıcı sayısı, görünümde asıl bağlantı.
        self.users: int             = 0
        self.parent: "HTTPConnection | None" = None

    def view(self) -> "HTTPConnection":
        """Paylaşılan HTTP/2 bağlantısının tek isteğe ait görünümü."""
        v = HTTPConnection(self.origin)
        v.socket, v.h2_conn, v.conn_data = self.socket, self.h2_conn, self.conn_data
        v.pool_key, v.parent, v.in_use = self.pool_key, self, True
        v.is_closed, v.tls_established = False, True
        return v

    def connect(self, timeout: float = 30.0, resolver=None,
                proxy: "ProxyConfig | None" = None, io: "IOTimeouts | None" = None,
                ca_path: "str | None" = None) -> None:
        """Hedef sunucuya ham TCP bağlantısı kurar (IPv4 + IPv6).

        Args:
            resolver: Opsiyonel ``DoHResolver``. Verilirse host adı önce
                DNS-over-HTTPS ile çözülür; ISP/ağ seviyesindeki DNS
                gözetimini ve engellemesini atlar.
            proxy: Opsiyonel ``ProxyConfig``. Verilirse proxy'ye bağlanılıp
                hedefe tünel (CONNECT/SOCKS5) kurulur; hedef adı proxy'de
                çözülür (resolver kullanılmaz). Düz ``http://`` hedef + HTTP
                proxy'sinde tünel kurulmaz: soket proxy'nin kendisine açılır ve
                ``conn_data["forward_proxy"]`` işaretlenir (mutlak biçimli istek).
            io: Opsiyonel ``IOTimeouts``; proxy tüneli (CONNECT/SOCKS5) gönderimleri
                ``io.write`` (kalan ``total`` ile kısaltılmış) ile sınırlanır.
            ca_path: ``https://`` proxy'sinin sertifikası için güven kökleri (``None``: varsayılan).
        """
        scheme, host, port = self.origin
        self._dial = (timeout, resolver, proxy, io, ca_path)

        if proxy is not None:
            if scheme == "http" and proxy.is_http:
                self.socket = connect_to_proxy(proxy, timeout=timeout, ca_path=ca_path)
                self.conn_data["forward_proxy"] = proxy
            else:
                self.socket = connect_via_proxy(proxy, host, port, timeout=timeout, io=io, ca_path=ca_path)
            self.is_closed = False
            return

        if resolver is not None:
            try:
                ip = resolver.resolve_one(host)
                if ip:
                    logger.debug("DoH: %s -> %s", host, ip)
                    host = ip
            except Exception as e:
                if getattr(resolver, "strict", False):      # ech="require": şifresiz DNS'e düşülmez
                    raise
                logger.debug("DoH lookup failed (%s), falling back to the OS resolver: %s",
                             host, e)

        # getaddrinfo, IPv6-only ağlarda ve AAAA kaydı olan hostlarda çalışmak
        # için gerekli. Sabit AF_INET, IPv6-only bir ortamda kütüphaneyi
        # tamamen kullanılamaz kılıyordu.
        try:
            infos = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
        except socket.gaierror as e:
            raise ConnectError(f"Could not resolve '{host}': {e}") from e

        # Happy Eyeballs (RFC 8305): adresler (AAAA + A) sırayla değil yarıştırılır;
        # ör. Windows'ta "localhost" -> ::1 reddi ~2 sn sürer, IPv4 250 ms'de kazanır.
        try:
            raw = connect_infos(infos, timeout, prepare=self._apply_socket_options)
        except PermissionError as e:
            raise ConnectError(
                f"Could not connect to '{host}:{port}' (permission denied / Errno 13). "
                f"The usual causes: (1) the network/firewall blocks the outgoing connection, "
                f"(2) the sandbox/container does not allow opening raw sockets, "
                f"(3) a mandatory proxy has to be used but a direct connection was "
                f"attempted. Original error: {e}"
            ) from e
        except OSError as e:
            cls = ConnectTimeout if isinstance(e, TimeoutError) else ConnectError
            raise cls(f"Could not connect to '{host}:{port}': {e}") from e
        self.socket = raw
        self.is_closed = False

    @property
    def proxied(self) -> bool:
        return self._dial is not None and self._dial[2] is not None

    def reconnect(self) -> None:
        """Ham soketi kapatıp aynı yoldan yenisini açar (TLS henüz kurulmamışken)."""
        assert self._dial is not None
        if self.socket is not None:
            self.socket.close()
        self.connect(*self._dial)

    @staticmethod
    def _apply_socket_options(raw: socket.socket) -> None:
        """Soket seçeneklerini uygular; hepsi opsiyonel hızlandırmadır.

        TCP_NODELAY, SO_KEEPALIVE ve istemci tarafı TCP Fast Open. Bunların
        hiçbiri Windows/container/VPN gibi ortamlarda garanti değildir; her biri
        bağımsız olarak, sessizce atlanabilir.
        """
        for level, opt, val in (
            (socket.IPPROTO_TCP, socket.TCP_NODELAY, 1),
            (socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1),
            (socket.IPPROTO_TCP, _TCP_FASTOPEN_CONNECT, 1),
        ):
            try:
                raw.setsockopt(level, opt, val)
            except (OSError, AttributeError):
                pass

    def update_ttfb(self, ms: float) -> None:
        """Ölçülen TTFB'yi güncelle (thread-safe)."""
        with self._lock:
                                      
            if self.ttfb_ms == float("inf"):
                self.ttfb_ms = ms
            else:
                self.ttfb_ms = 0.7 * self.ttfb_ms + 0.3 * ms

    def close(self) -> None:
        if self.parent is not None:
            # Görünüm: bu isteğin işi bitti; bağlantıda başka istekler olabilir. Bağlantı
            # kendisi bozulduysa (h2_conn.usable) son kullanıcı bırakınca kapatılır.
            self.is_closed = True
            return
        if self.h2_conn is not None:
            self.h2_conn.close()
        target = self.socket
        if hasattr(target, "raw_socket"):
            target = target.raw_socket
        if target:
            try:
                target.close()
            except Exception:
                pass
        self.is_closed = True
        self.tls_established = False
        self.h2_conn = None
        self.in_use = False

    def __lt__(self, other: "HTTPConnection") -> bool:
        """TTFB bazlı karşılaştırma — sorted() ile sıralama için."""
        return self.ttfb_ms < other.ttfb_ms


class _Origin:
    """Bir havuz anahtarının sayaçları (``ConnectionPool._lock`` altında)."""

    __slots__ = ("busy", "opening", "http1", "failures", "shared", "max_streams", "cond")

    def __init__(self, lock: threading.Lock):
        self.busy = 0                   # kullanımda + kurulmakta olan bağlantı
        self.opening = 0                # bunlardan, protokolü henüz bilinmeyenler
        self.http1 = False              # son el sıkışma HTTP/1.1 seçti: dalga bekletilmez
        self.failures = 0               # kurulamayan bağlantı sayısı (bekleyenler fark etsin)
        self.shared: "list[HTTPConnection]" = []     # kullanıcısı olan HTTP/2 bağlantıları
        # Sunucunun son bildirdiği stream sınırı: yeni bağlantıda SETTINGS gelene kadar kullanılır.
        self.max_streams: "Optional[int]" = None
        self.cond = threading.Condition(lock)


class ConnectionPool:
    """Bağlantıları origin bazında saklayan havuz (bkz. modül açıklaması)."""

    def __init__(self, max_connections: int = 10, timeout: float = 30.0,
                 idle_timeout: float = DEFAULT_IDLE_TIMEOUT, resolver=None,
                 proxy=None, tls_scope=None, env_proxies: "EnvProxies | None" = None,
                 ca_path: "str | None" = None):
        self.max_connections = max_connections
        # mTLS: istemci sertifikası kimliği; havuz anahtarına girer, böylece farklı
        # sertifikalı oturumlar (başka havuz örnekleri dahil) bağlantı paylaşmaz.
        self.tls_scope       = tls_scope
        # proxy: None | URL str | ProxyConfig | {"https": url, "all": url}
        self.proxy           = proxy
        self.ca_path         = ca_path          # https:// proxy'sinin güven kökleri
        # trust_env: ortamdan okunan proxy'ler (yalnızca ``proxy`` None iken kullanılır).
        self.env_proxies     = env_proxies
        self.timeout         = timeout
        self.idle_timeout    = idle_timeout
        self.resolver        = resolver
        self._pools: dict[tuple, list[HTTPConnection]] = collections.defaultdict(list)
        self._origins: "dict[tuple, _Origin]" = {}
        # Kısa süreli kilit; tutulurken G/Ç yapılmaz. RLock DEĞİL (bkz. _orphans).
        self._lock = threading.Lock()
        self._orphans: "collections.deque[HTTPConnection]" = collections.deque()
        self._in_use: set[HTTPConnection] = set()      # acquire() ile verilmiş, iade edilmemiş
        self._closed = False
        self._on_drained: list = []                     # close() sonrası, son iadede çalışır



    def _key(self, origin: tuple, proxy=None) -> tuple:
        key = origin if proxy is None else origin + (proxy,)
        if self.tls_scope:
            key += (("mtls", self.tls_scope),)
        return key

    def _origin_locked(self, key: tuple) -> _Origin:
        st = self._origins.get(key)
        if st is None:
            st = self._origins[key] = _Origin(self._lock)
        return st

    @property
    def closed(self) -> bool:
        return self._closed



    def acquire(self, url: URL, block: bool = True, timeout: Optional[float] = None,
                proxy: "str | ProxyConfig | None" = None,
                connect_timeout: Optional[float] = None,
                io: "IOTimeouts | None" = None, multiplex: bool = False) -> HTTPConnection:
        """URL için bir bağlantı: paylaşılan HTTP/2 görünümü, boştaki bağlantı ya da yenisi.

        ``multiplex``: çağıran HTTP/2 konuşabiliyor ve yeni bağlantının protokolü belli olunca
        :meth:`established` çağıracak (``Session`` istekleri). Kapalıyken (WebSocket) bağlantı
        her zaman özeldir. Havuz kapatılmışsa ``RuntimeError``.

        ``proxy``: istek başına proxy (rotasyon ya da istek düzeyi ``proxy=``; ``self.proxy``'yi
        geçersiz kılar; bağlantılar proxy başına ayrı havuzlanır), ``DIRECT`` proxy'siz. ``io``: proxy
        tüneli gönderimlerinin süresi (bkz. :meth:`HTTPConnection.connect`).
        """
        origin = (url.scheme, url.host, url.port)
        key = self._key(origin, proxy)
        end = time.monotonic() + (timeout or self.timeout)
        stale: list[HTTPConnection] = []
        try:
            if multiplex:
                self._probe_suspects(key)
            with self._lock:
                conn = self._lease_locked(key, origin, block, end, multiplex, stale)
        finally:
            for c in stale:
                logger.debug("Dropping an idle connection: %s", origin)
                c.close()
        if conn.parent is not None or conn.tls_established:
            return conn

        try:
            conn.connect(timeout=connect_timeout or self.timeout, resolver=self.resolver,
                         proxy=(self.proxy_for(url) if proxy is None
                                else None if proxy is DIRECT
                                else resolve_proxy(proxy, url.scheme)),
                         **({"io": io} if io is not None else {}),
                         **({"ca_path": self.ca_path} if self.ca_path is not None else {}))
        except BaseException:
            # Yer iade edilmezse kalıcı sızar (havuz dolu görünür).
            conn.close()
            self.release(conn)
            raise
        return conn

    def _probe_suspects(self, key: tuple) -> None:
        """Ölmüş olabilecek HTTP/2 bağlantılarına yanıt gelmiş mi (beklemeden) bakar.

        Bakarken bağlantı KİRALANIR: okunurken başkası kapatırsa dosya numarası yeni bir
        bağlantıya verilebilir ve onun baytları buraya okunurdu."""
        st = self._origins.get(key)
        if st is None:
            return
        views: "list[HTTPConnection]" = []
        with self._lock:
            if self._closed:
                return
            for c in st.shared:
                if c.h2_conn is not None and c.h2_conn.suspect:
                    c.users += 1
                    views.append(c.view())
            pool = self._pools.get(key, [])
            for c in [c for c in pool if c.h2_conn is not None and c.h2_conn.suspect]:
                if st.busy < self.max_connections:
                    pool.remove(c)
                    views.append(self._share_locked(st, self._take_locked(st, c)))
        for v in views:
            try:
                v.h2_conn.probe()       # type: ignore[union-attr]
            finally:
                self.release(v)

    def _lease_locked(self, key: tuple, origin: tuple, block: bool, end: float, multiplex: bool,
                      stale: "list[HTTPConnection]") -> HTTPConnection:
        if self._closed:
            raise RuntimeError(POOL_CLOSED_MESSAGE)
        st = self._origin_locked(key)
        failures = st.failures
        while True:
            self._reap_locked(stale)
            # Kopmuş ya da sunucunun emekliye ayırdığı (GOAWAY) bağlantı sınırdan sayılmaz:
            # üzerinde süren uzun bir akış yeni istekleri bekletmesin.
            for c in [c for c in st.shared if c.h2_conn is not None and not c.h2_conn.usable]:
                st.shared.remove(c)
                st.busy -= 1
            room = st.busy < self.max_connections
            if multiplex:
                for c in st.shared:
                    h2 = c.h2_conn
                    # Şüpheli bağlantı ancak yenisine yer yoksa kullanılır.
                    if (h2 is not None and h2.usable and c.users < h2.max_streams
                            and not (room and h2.suspect)):
                        c.users += 1
                        return c.view()
            # İlk dalga: biri el sıkışırken sonucunu bekle; HTTP/1.1 ya da hata çıktıysa bekleme.
            wait_first = (multiplex and st.opening > 0 and not st.http1
                          and st.failures == failures)
            if room and not wait_first:
                break
            left = end - time.monotonic()
            if left <= 0 or not block:
                if room:
                    break
                raise PoolTimeout(f"Connection pool is full ({self.max_connections}), timed out.")
            st.cond.wait(min(left, 1.0))        # 1 s: _orphans'a düşenler için de uyan
            if self._closed:
                raise RuntimeError(POOL_CLOSED_MESSAGE)

        conn: Optional[HTTPConnection] = None
        now = time.monotonic()
        pool = self._pools[key]
        pool.sort()  # en düşük TTFB önce
        while pool and conn is None:
            c = pool.pop(0)
            if c.is_closed or c.in_use:
                continue
            if (self.idle_timeout and (now - c.idle_since) > self.idle_timeout) or (
                    c.h2_conn is not None and (not c.h2_conn.usable or c.h2_conn.suspect)):
                stale.append(c)                 # sunucu çoktan kapatmış olabilir
                continue
            conn = c
        if conn is None:
            conn = HTTPConnection(origin)
            conn.pool_key = key
        self._take_locked(st, conn)
        if conn.h2_conn is not None:
            return self._share_locked(st, conn)
        if multiplex and (not conn.tls_established
                          or (getattr(conn.socket, "state", None) or {}).get("alpn") == "h2"):
            conn.opening = True
            st.opening += 1
        return conn

    def _take_locked(self, st: _Origin, conn: HTTPConnection) -> HTTPConnection:
        conn.in_use = conn.leased = True
        self._in_use.add(conn)
        st.busy += 1
        return conn

    @staticmethod
    def _share_locked(st: _Origin, conn: HTTPConnection) -> HTTPConnection:
        conn.leased = False                     # kira görünümlerindir
        conn.users = 1
        st.shared.append(conn)
        return conn.view()

    def established(self, conn: HTTPConnection) -> HTTPConnection:
        """Yeni bağlantının protokolü belli oldu. HTTP/2 ise paylaşıma açar ve çağıranın
        kullanacağı görünümü döner; HTTP/1.1 ise bağlantının kendisini."""
        with self._lock:
            st = self._origin_locked(conn.pool_key)
            if conn.opening:
                conn.opening = False
                st.opening -= 1
            st.http1 = conn.h2_conn is None
            if conn.h2_conn is not None and st.max_streams is not None and not conn.h2_conn.settings_received:
                conn.h2_conn.max_streams = st.max_streams
            st.cond.notify_all()
            return conn if conn.h2_conn is None else self._share_locked(st, conn)

    def proxy_for(self, url: URL) -> "ProxyConfig | None":
        """Bu URL için oturum düzeyi proxy: ``proxy=``/``proxies=`` ya da ortam (NO_PROXY dahil)."""
        return select_proxy(url.scheme, url.host, url.port, self.proxy, self.env_proxies)

    def release(self, conn: HTTPConnection, nowait: bool = False) -> None:
        """Bağlantıyı (ya da görünümü) iade eder; kapalıysa yalnızca yeri açılır.

        İdempotent: zaten iade edilmiş bağlantı için hiçbir şey yapmaz. ``nowait``: ``__del__``
        yolları (bkz. modül açıklaması)."""
        if not self._lock.acquire(not nowait):
            self._orphans.append(conn)
            return
        to_close: "list[HTTPConnection]" = []
        try:
            self._release_locked(conn, to_close)
            self._reap_locked(to_close)
            drained: list = []
            if self._closed and not self._in_use and self._on_drained:
                drained, self._on_drained = self._on_drained, []
        finally:
            self._lock.release()
        for c in to_close:
            c.close()
        for cb in drained:
            cb()

    def _reap_locked(self, to_close: "list[HTTPConnection]") -> None:
        while self._orphans:
            self._release_locked(self._orphans.popleft(), to_close)

    def _release_locked(self, conn: HTTPConnection, to_close: "list[HTTPConnection]") -> None:
        if not conn.leased:
            return
        conn.leased = conn.in_use = False
        st = self._origin_locked(conn.pool_key)
        if conn.opening:                        # protokol belli olmadan vazgeçildi
            conn.opening = False
            st.opening -= 1
            st.failures += 1
            st.cond.notify_all()
        if conn.parent is not None:
            conn = conn.parent
            conn.users -= 1
            if conn.h2_conn is not None and conn.h2_conn.settings_received:
                st.max_streams = conn.h2_conn.max_streams
            if conn.users:
                st.cond.notify()                # bir stream yeri açıldı
                return
            conn.in_use = False
            if conn in st.shared:
                st.shared.remove(conn)
            else:
                st.busy += 1                    # sınırdan zaten düşülmüştü (bkz. _lease_locked)
        self._in_use.discard(conn)
        st.busy -= 1
        st.cond.notify()
        if conn.is_closed:
            return
        keep = getattr(self, "max_keepalive_connections", None)
        if keep is None:
            keep = self.max_connections
        # keepalive_expiry=0: keep-alive KAPALI (AsyncSession/httpx ile aynı); None: süre sınırı yok.
        no_keepalive = self.idle_timeout is not None and self.idle_timeout <= 0
        if (self._closed or no_keepalive or len(self._pools.get(conn.pool_key, ())) >= keep
                or (conn.h2_conn is not None and not conn.h2_conn.usable)):
            to_close.append(conn)
        else:
            conn.idle_since = time.monotonic()
            self._pools[conn.pool_key].append(conn)

    def prewarm(
        self,
        hosts: list[str],
        count: int = 2,
        tls_negotiate_fn=None,
        impersonate: str = "chrome_158",
    ) -> dict[str, int]:
        """
        Verilen host listesi için paralel TCP (+TLS) bağlantıları önceden kurar.
        tls_negotiate_fn: TLSAdapter.negotiate uyumlu callable (opsiyonel)
        Döner: {host: başarılı_bağlantı_sayısı}
        """
        if self._closed:
            raise RuntimeError(POOL_CLOSED_MESSAGE)
        results: dict[str, int] = {}

        def _make_conn(host: str, idx: int) -> tuple[str, bool]:
            url = URL(f"https://{host}/")
            origin = (url.scheme, url.host, url.port)
            conn = HTTPConnection(origin)
            try:
                conn.connect(timeout=self.timeout, resolver=self.resolver,
                             proxy=self.proxy_for(url), ca_path=self.ca_path)
                if tls_negotiate_fn:
                    conn.socket = tls_negotiate_fn(conn.socket, url.host, impersonate, port=url.port)
                    conn.tls_established = True
                conn.idle_since = time.monotonic()
                with self._lock:
                    # Havuz sınırını prewarm de aşamamalı; aksi hâlde
                    # max_connections sessizce anlamsızlaşır. Bu arada close()
                    # çağrıldıysa bağlantı havuza konmaz.
                    pkey = self._key(origin)
                    conn.pool_key = pkey
                    added = not self._closed and len(self._pools[pkey]) < self.max_connections
                    if added:
                        conn.leased = False
                        self._pools[pkey].append(conn)
                if not added:
                    conn.close()
                    return host, False
                return host, True
            except Exception as e:
                logger.debug("Pre-warm failed (%s): %s", host, e)
                conn.close()
                return host, False

        tasks = [
            (host, i)
            for host in hosts
            for i in range(count)
        ]

        with ThreadPoolExecutor(max_workers=min(len(tasks), 16)) as executor:
            futures = {executor.submit(_make_conn, h, i): (h, i) for h, i in tasks}
            for future in as_completed(futures):
                host, ok = future.result()
                results[host] = results.get(host, 0) + (1 if ok else 0)

        return results

                                                                              

    def close_all(self) -> None:
        """Boştaki bağlantıları kapatır; havuz kullanılabilir kalır (bkz. :meth:`close`)."""
        with self._lock:
            idle = [c for conns in self._pools.values() for c in conns]
            self._pools.clear()
        for c in idle:
            c.close()

    def close(self, on_drained=None) -> None:
        """Havuzu KALICI olarak kapatır (``Session.close``).

        Boştaki bağlantılar hemen kapanır; başka iş parçacıklarının kullandığı
        bağlantılar kesilmez, iade edildiklerinde kapatılır. Sonraki ``acquire()``
        (yer bekleyen iş parçacıkları dahil) ``RuntimeError`` verir.
        ``on_drained``: kirada bağlantı kalmayınca bir kez çağrılır (hemen ya da son
        ``release()`` içinde)."""
        with self._lock:
            self._closed = True
            idle = [c for conns in self._pools.values() for c in conns]
            self._pools.clear()
            for st in self._origins.values():
                st.cond.notify_all()            # bekleyenler RuntimeError alsın
            run_now = not self._in_use
            if on_drained is not None and not run_now:
                self._on_drained.append(on_drained)
        for c in idle:
            c.close()
        if on_drained is not None and run_now:
            on_drained()

    def stats(self) -> dict:
        """Her origin için havuz istatistiği döner (``idle``: boşta, ``in_use``: kirada)."""
        with self._lock:
            grouped: dict = {}
            for (s, h, p, *_proxy), conns in self._pools.items():
                grouped.setdefault(f"{s}://{h}:{p}", []).extend(conns)
            busy: dict[str, int] = {}
            for c in self._in_use:
                s, h, p = c.pool_key[:3]
                name = f"{s}://{h}:{p}"
                busy[name] = busy.get(name, 0) + 1
                grouped.setdefault(name, [])
            return {
                name: {
                    "idle": len(conns),
                    "in_use": busy.get(name, 0),
                    "avg_ttfb_ms": round(
                        sum(c.ttfb_ms for c in conns if c.ttfb_ms != float("inf"))
                        / max(len([c for c in conns if c.ttfb_ms != float("inf")]), 1),
                        2,
                    ),
                }
                for name, conns in grouped.items()
            }
