"""HTTP yanıt önbelleği (RFC 9111, tek kullanıcılı "private" önbellek).

Kurallar (kısaca):

- Sunucunun söylediği geçerlidir: ``no-store`` hiç saklanmaz; ``max-age`` / ``Expires``
  (``Age`` ve ``Date`` düşülerek) süresince yanıt AĞA ÇIKMADAN döner; süre dolunca ya da
  ``no-cache`` / ``max-age=0`` ise ``If-None-Match`` / ``If-Modified-Since`` ile sorulur.
- Sunucu süre bildirmemişse yanıt TAZE SAYILMAZ: doğrulayıcısı (ETag / Last-Modified) varsa
  her seferinde sorulur, yoksa saklanmaz. ``cache_ttl=`` / ``default_ttl=`` verilirse süre
  bildirmeyen yanıtlar o kadar saniye taze sayılır (kullanıcının bilinçli seçimi).
- ``Vary``'deki istek başlıkları anahtara girer; ``Vary: *`` saklanmaz. ``Authorization`` her
  zaman, ``Cookie`` ise ``private`` ya da ``Set-Cookie`` taşıyan yanıtlarda ``Vary``'de sayılır:
  bir kullanıcının yanıtı başka bir kimliğe verilmez.
- Aynı URL'e başarılı POST/PUT/PATCH/DELETE kaydı siler (RFC 9111 §4.4).
- ``stream=True``, ``Range`` ya da kullanıcının kendi ``If-*`` başlığını verdiği istekler
  önbelleğe hiç girmez.
"""
from __future__ import annotations

import copy
import threading
import time
from collections import OrderedDict
from email.utils import parsedate_to_datetime
from typing import Mapping, NamedTuple, Optional
from urllib.parse import urljoin, urlsplit

from .models.headers import Headers
from .models.response import Response

__all__ = ["CacheEntry", "ResponseCache"]

# Bir URL için saklanan en çok Vary çeşidi.
_MAX_VARIANTS = 8
_CACHEABLE_STATUS = frozenset({200, 203, 204, 301, 308, 410})
# Yalnızca sunucu açıkça süre verdiyse saklananlar.
_EXPLICIT_ONLY_STATUS = frozenset({302, 307, 404})
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})
# Kullanıcı bunlardan birini verdiyse koşullu istek onundur: 304/206/412 ona aittir.
_BYPASS_HEADERS = ("range", "if-none-match", "if-modified-since", "if-match",
                   "if-unmodified-since", "if-range")
# 304 ile güncellenmeyen alanlar (RFC 9111 §3.2): saklanan gövdeyi betimlerler.
_NOT_UPDATED = frozenset({
    b"content-length", b"content-encoding", b"content-range", b"content-type",
    b"transfer-encoding", b"connection", b"keep-alive", b"te", b"trailer", b"upgrade",
    b"proxy-connection", b"proxy-authenticate", b"proxy-authentication-info",
})


class CacheEntry(NamedTuple):
    response:      Response
    etag:          Optional[str]
    last_modified: Optional[str]
    expires_at:    float                       # time.monotonic(); geçmişse doğrulanır
    vary:          "tuple[tuple[str, Optional[str]], ...]" = ()
    stored_at:     float = 0.0                 # time.monotonic() - (kaydedilirkenki yaş)
    size:          int = 0

    @property
    def is_fresh(self) -> bool:
        return time.monotonic() < self.expires_at

    @property
    def age(self) -> float:
        """Yanıtın yaşı (saniye; sunucudaki ``Age`` dahil)."""
        return max(0.0, time.monotonic() - self.stored_at)

    def matches(self, request_headers: "Headers | None") -> bool:
        return all((request_headers.get(name) if request_headers is not None else None) == value
                   for name, value in self.vary)


def _directives(headers: Headers) -> "dict[str, str]":
    """``Cache-Control`` -> ``{ad: değer}`` (adlar küçük harf; tırnaklı değer açılır)."""
    out: dict[str, str] = {}
    buf, quoted, parts = "", False, []
    for ch in headers.get("cache-control", "") or "":
        if ch == '"':
            quoted = not quoted
        elif ch == "," and not quoted:
            parts.append(buf)
            buf = ""
            continue
        buf += ch
    parts.append(buf)
    for part in parts:
        name, _, value = part.strip().partition("=")
        name = name.strip().lower()
        if name and name not in out:
            out[name] = value.strip().strip('"')
    return out


def _seconds(value: "Optional[str]") -> float:
    """delta-seconds; geçersizse 0 (RFC 9111 §4.2.1: geçersiz süre bayat sayılır)."""
    v = (value or "").strip()
    return float(v) if v.isascii() and v.isdigit() else 0.0


def _http_date(value: str) -> "Optional[float]":
    try:
        return parsedate_to_datetime(value.strip()).timestamp()
    except (TypeError, ValueError, IndexError, OverflowError):
        return None


def _lifetime(headers: Headers, cc: "dict[str, str]") -> "Optional[float]":
    """Sunucunun AÇIKÇA verdiği tazelik süresi; vermediyse ``None``."""
    if "no-cache" in cc:
        return 0.0
    if "max-age" in cc:
        return _seconds(cc["max-age"])
    expires = headers.get("expires")
    if expires is not None:
        exp = _http_date(expires)              # "0" / "-1" gibi geçersiz değer: dolmuş
        if exp is None:
            return 0.0
        date = _http_date(headers.get("date", "") or "")
        return max(0.0, exp - (time.time() if date is None else date))
    return None


def _initial_age(headers: Headers, delay: float) -> float:
    """RFC 9111 §4.2.3: ``Age`` + istek süresi ile ``Date``'ten hesaplanan yaşın büyüğü."""
    date = _http_date(headers.get("date", "") or "")
    apparent = 0.0 if date is None else max(0.0, time.time() - date)
    if apparent < 2.0:                         # Date saniye çözünürlüklüdür
        apparent = 0.0
    return max(apparent, _seconds(headers.get("age", "0")) + max(0.0, delay))


def _header_bytes(h: Headers) -> int:
    return sum(len(k) + len(v) + 4 for k, _, v in h._list)


def _snapshot(resp: Response, headers: Headers, body: bytes) -> Response:
    """Saklanan yanıt: kullanıcıya verilenden bağımsız (kullanıcı değiştirirse bozulmaz)."""
    snap = Response(resp.status_code, headers=Headers(headers), body=body)
    snap.http_version = resp.http_version
    snap.tls_info = copy.copy(resp.tls_info)
    snap._reason = resp._reason
    return snap


class ResponseCache:
    """ETag / Last-Modified / max-age / Vary bilen bellek içi yanıt önbelleği.

    ``Session(cache=True)`` bunu kendi kurar; ayar vermek ya da birden çok oturumda
    paylaşmak için nesneyi kendiniz verin::

        cache = ResponseCache(max_size=256, max_bytes=64 * 1024 * 1024)
        with Session(cache=cache) as s:
            s.get(url)
            s.get(url).from_cache      # max-age dolmadıysa True, ağa çıkılmaz

    Args:
        max_size:    En çok kayıt (aşılınca en uzun süredir kullanılmayan silinir).
        default_ttl: Sunucu süre bildirmediğinde taze sayılacak saniye (``None``: taze
                     sayılmaz, yalnızca ETag/Last-Modified ile doğrulanır).
        max_bytes:   Saklanan gövde + başlıkların toplam üst sınırı (``None``: sınırsız).

    İş parçacığı güvenlidir.
    """

    def __init__(self, max_size: int = 256, default_ttl: "Optional[float]" = None,
                 max_bytes: "Optional[int]" = 64 * 1024 * 1024):
        self._max_size = max_size
        self._default_ttl = default_ttl
        self._max_bytes = max_bytes
        self._store: "OrderedDict[str, list[CacheEntry]]" = OrderedDict()
        self._count = 0
        self._bytes = 0
        self._lock = threading.Lock()

    @staticmethod
    def _cache_key(url: str) -> str:
        return str(url).partition("#")[0]      # parça (fragment) sunucuya gitmez

    # --- okuma / yazma ------------------------------------------------------

    def get(self, url: str, method: str = "GET",
            headers: "Headers | Mapping[str, str] | None" = None) -> Optional[CacheEntry]:
        """Kayıt (taze ya da doğrulanması gereken; bkz. :attr:`CacheEntry.is_fresh`) ya da ``None``.

        ``headers``: istek başlıkları; ``Vary``'li yanıtlarda doğru çeşidi seçer."""
        if method.upper() != "GET":
            return None
        h = headers if headers is None or isinstance(headers, Headers) else Headers(headers)
        key = self._cache_key(url)
        with self._lock:
            variants = self._store.get(key)
            if not variants:
                return None
            self._store.move_to_end(key)
            for entry in reversed(variants):
                if entry.matches(h):
                    return entry
        return None

    def store(self, url: str, method: str, response: Response,
              request_headers: "Headers | Mapping[str, str] | None" = None,
              delay: float = 0.0) -> bool:
        """Yanıtı saklar; saklanamıyorsa ``False`` (``no-store`` ise eski kaydı da siler).

        ``delay``: isteğin başlamasından bu yana geçen süre (yaşa eklenir)."""
        if method.upper() != "GET":
            return False
        rh = request_headers if isinstance(request_headers, Headers) else Headers(request_headers)
        headers = response.headers
        cc = _directives(headers)
        status = response.status_code
        if "no-store" in cc or "no-store" in _directives(rh):
            self.invalidate(url)
            return False
        if "range" in rh:
            return False
        lifetime = _lifetime(headers, cc)
        if status not in _CACHEABLE_STATUS and not (
                status in _EXPLICIT_ONLY_STATUS and lifetime):
            return False
        vary = self._vary(headers, cc, rh)
        if vary is None:
            return False
        if lifetime is None:
            lifetime = float(self._default_ttl or 0.0)
        age = _initial_age(headers, delay)
        etag = headers.get("etag") or None
        last_modified = headers.get("last-modified") or None
        if lifetime <= age and not (etag or last_modified):
            self._drop_matching(url, rh)       # ne taze ne doğrulanabilir
            return False
        now = time.monotonic()
        body = response.body
        entry = CacheEntry(
            response=_snapshot(response, headers, body), etag=etag, last_modified=last_modified,
            expires_at=now + lifetime - age, vary=vary, stored_at=now - age,
            size=len(body) + _header_bytes(headers))
        return self._put(url, entry, rh)

    @staticmethod
    def _vary(headers: Headers, cc: "dict[str, str]",
              rh: Headers) -> "Optional[tuple[tuple[str, Optional[str]], ...]]":
        names = {n.strip().lower() for n in (headers.get("vary", "") or "").split(",")} - {""}
        if "*" in names:
            return None
        names.add("authorization")
        if "private" in cc or "set-cookie" in headers:
            names.add("cookie")
        return tuple((n, rh.get(n)) for n in sorted(names))

    def _put(self, url: str, entry: CacheEntry, rh: Headers) -> bool:
        key = self._cache_key(url)
        with self._lock:
            old = self._store.get(key, [])
            kept = [e for e in old if not e.matches(rh)]
            self._count -= len(old) - len(kept)
            self._bytes -= sum(e.size for e in old) - sum(e.size for e in kept)
            fits = self._max_size > 0 and (self._max_bytes is None or entry.size <= self._max_bytes)
            if fits:
                while len(kept) >= _MAX_VARIANTS:
                    gone = kept.pop(0)
                    self._count -= 1
                    self._bytes -= gone.size
                kept.append(entry)
                self._count += 1
                self._bytes += entry.size
            if kept:
                self._store[key] = kept
                self._store.move_to_end(key)
            else:
                self._store.pop(key, None)
            while self._count > self._max_size or (
                    self._max_bytes is not None and self._bytes > self._max_bytes):
                k, variants = next(iter(self._store.items()))     # en uzun süredir kullanılmayan
                gone = variants.pop(0)
                self._count -= 1
                self._bytes -= gone.size
                if not variants:
                    del self._store[k]
        return fits

    def _drop_matching(self, url: str, rh: Headers) -> None:
        key = self._cache_key(url)
        with self._lock:
            old = self._store.get(key)
            if not old:
                return
            kept = [e for e in old if not e.matches(rh)]
            self._count -= len(old) - len(kept)
            self._bytes -= sum(e.size for e in old) - sum(e.size for e in kept)
            if kept:
                self._store[key] = kept
            else:
                del self._store[key]

    def refresh(self, url: str, entry: CacheEntry, headers: Headers,
                request_headers: "Headers | None" = None, delay: float = 0.0) -> CacheEntry:
        """304 geldi: saklanan başlıkları 304'ünkilerle günceller, süreyi yeniden başlatır
        (RFC 9111 §4.3.4) ve güncel kaydı döner."""
        new = Headers(entry.response.headers)
        names = {low for _, low, _ in headers._list} - _NOT_UPDATED
        # Eski Date/Age yeni yaşı bozar: 304 bunları taşımasa da düşer.
        drop = names | {b"date", b"age"}
        new._list = [it for it in new._list if it[1] not in drop] + [
            it for it in headers._list if it[1] in names]
        resp = _snapshot(entry.response, new, entry.response.body)
        rh = request_headers if request_headers is not None else Headers()
        if self.store(url, "GET", resp, rh, delay):
            got = self.get(url, "GET", rh)
            if got is not None:
                return got
        return entry._replace(response=resp)

    def build_conditional_headers(self, entry: CacheEntry) -> dict[str, str]:
        """Koşullu GET başlıkları (``If-None-Match`` / ``If-Modified-Since``)."""
        h = {}
        if entry.etag:
            h["If-None-Match"] = entry.etag
        if entry.last_modified:
            h["If-Modified-Since"] = entry.last_modified
        return h

    def invalidate(self, url: str, method: str = "GET") -> None:
        """URL'in bütün kayıtlarını (``Vary`` çeşitleri dahil) siler."""
        with self._lock:
            gone = self._store.pop(self._cache_key(url), None) or []
            self._count -= len(gone)
            self._bytes -= sum(e.size for e in gone)

    def clear(self) -> None:
        with self._lock:
            self._store.clear()
            self._count = self._bytes = 0

    def __len__(self) -> int:
        with self._lock:
            return self._count

    # Boş önbellek de "var"dır: __len__ yüzünden ``if cache:`` boşken yanlış çıkıyordu ve
    # Session(cache=True) hiçbir zaman hiçbir şey saklamıyordu.
    def __bool__(self) -> bool:
        return True

    def __repr__(self) -> str:
        return f"<ResponseCache entries={len(self)} max={self._max_size}>"


class CacheExchange:
    """Tek isteğin önbellekle işi; senkron ve async oturum aynı kodu kullanır.

    Kullanım: kur → ``hit`` doluysa onu döndür → ``conditional``'ı isteğe ekle → yanıt
    gelince :meth:`complete`."""

    __slots__ = ("_cache", "_url", "_method", "_headers", "_entry", "_active", "_start", "hit",
                 "conditional")

    def __init__(self, cache: ResponseCache, url: str, method: str, headers: Headers,
                 stream: bool = False) -> None:
        self._cache, self._url, self._method = cache, str(url), method.upper()
        self._headers = Headers(headers)       # Vary için: koşullu başlıklar eklenmeden önce
        self._entry: Optional[CacheEntry] = None
        self._start = time.monotonic()
        self.hit: Optional[CacheEntry] = None
        self.conditional: dict[str, str] = {}
        cc = _directives(headers)
        self._active = (self._method == "GET" and not stream and "no-store" not in cc
                        and not any(n in headers for n in _BYPASS_HEADERS))
        if not self._active:
            return
        entry = cache.get(self._url, "GET", self._headers)
        if entry is None:
            return
        no_cache = "no-cache" in cc or (not cc and "no-cache" in (headers.get("pragma") or ""))
        young = "max-age" not in cc or entry.age < _seconds(cc["max-age"])
        if entry.is_fresh and young and not no_cache:
            self.hit = entry
            return
        self.conditional = cache.build_conditional_headers(entry)
        if self.conditional:
            self._entry = entry

    def complete(self, resp: Response) -> "Optional[CacheEntry]":
        """Yanıtı işler. 304 bizim koşulumuza geldiyse kullanılacak kaydı döner."""
        status = resp.status_code
        if self._method not in _SAFE_METHODS:
            if 200 <= status < 400:
                self._invalidate_related(resp)
            return None
        if not self._active:
            return None
        delay = time.monotonic() - self._start
        if status == 304:
            if self._entry is None:
                return None
            return self._cache.refresh(self._url, self._entry, resp.headers, self._headers, delay)
        self._cache.store(self._url, "GET", resp, self._headers, delay)
        return None

    def _invalidate_related(self, resp: Response) -> None:
        self._cache.invalidate(self._url)
        origin = urlsplit(self._url)[:2]
        for name in ("location", "content-location"):
            value = resp.headers.get(name)
            if value:
                other = urljoin(self._url, value)
                if urlsplit(other)[:2] == origin:       # başka sitenin kaydı silinmez
                    self._cache.invalidate(other)


def serve(entry: CacheEntry) -> Response:
    """Kayıttan kullanıcıya verilecek bağımsız yanıt (``from_cache=True``, ``Age`` güncel)."""
    resp = copy.copy(entry.response)
    resp.headers = Headers(entry.response.headers)
    resp.headers["Age"] = str(int(entry.age))
    resp.history = []
    resp.next = None
    resp.from_cache = True
    return resp
