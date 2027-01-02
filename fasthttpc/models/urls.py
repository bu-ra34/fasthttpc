                          
import functools
import re
from typing import Any
from urllib.parse import urlsplit, urlencode, parse_qs, quote, unquote

from ..exceptions import InvalidURL

# ASCII dışı, denetim karakterleri ve RFC 3986'nın host'ta izin vermediği imler.
_BAD_HOST = re.compile(r'[^!$-;=A-Z\[\]_a-z~]')
_KEEP = "".join(chr(c) for c in range(128) if c != 32)      # denetim karakterini istek yolu reddeder

# Olağan URL (ASCII, kimliksiz, IPv6'sız): istek başına birkaç URL kurulur, genel ayrıştırıcı
# pahalıdır. Uymayan her şey (büyük harfli şema, IDN, boşluk, hatalar) genel yoldan geçer.
_SIMPLE = re.compile(r"(https?)://([A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)(?::([0-9]{1,4}))?"
                     r"(/[!\"$->@-~]*)?(?:\?([!\"$-~]*))?(?:#[!-~]*)?")

class QueryParams:
    """Immutable (değişmez) query parametreleri yönetimi."""
    def __init__(self, query_string: str = ""):
        self._dict = parse_qs(query_string, keep_blank_values=True)

    def set(self, key: str, value: str) -> 'QueryParams':
        new_q = QueryParams()
        new_q._dict = dict(self._dict)
        new_q._dict[key] = [value]
        return new_q

    def __str__(self) -> str:
                                           
        return urlencode(self._dict, doseq=True)

class URL:
    """Immutable URL nesnesi."""

    def __init__(self, url: str):
        self._params: "QueryParams | None" = None    # ilk erişimde ayrıştırılır (bkz. property)
        m = _SIMPLE.fullmatch(url) if type(url) is str else None
        if m is not None:
            scheme, host, port, path, query = m.groups()
            self.scheme: str = scheme
            self.host: str = host.lower()
            self.username = self.password = ""
            self.port: int = (int(port) if port else 0) or (443 if scheme == "https" else 80)
            self.path: str = path or "/"
            self.raw_query: str = query or ""
            return
        try:
            parsed = urlsplit(url)
        except ValueError as e:
            raise InvalidURL(f"{e}: {url!r}") from e
        self.scheme = (parsed.scheme or "https").lower()

        if not parsed.hostname:
            raise InvalidURL(
                f"URL has no host: {url!r}. An absolute URL with a scheme is expected "
                f"(e.g. 'https://example.com/path')."
            )

        host = parsed.hostname.lower()
        # Uluslararası alan adları tel üzerinde punycode olmak zorundadır
        # (RFC 5891); 'köşe.com' ham UTF-8 olarak gönderilirse SNI ve Host
        # başlığı geçersiz olur.
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            pass
        if _BAD_HOST.search(host):
            raise InvalidURL(f"Invalid character in the host name: {url!r}")
        self.host = host
        # URL'deki ``user:pass@`` (str(URL)/istek satırına ASLA yazılmaz; auth için).
        self.username = unquote(parsed.username) if parsed.username else ""
        self.password = unquote(parsed.password) if parsed.password else ""

        try:
            self.port = parsed.port or (443 if self.scheme in ("https", "wss") else 80)
        except ValueError as e:
            raise InvalidURL(f"Invalid port in URL: {url!r}") from e

        self.path = parsed.path or "/"
        # Ham query string SAKLANIR. parse_qs -> urlencode turundan geçirmek
        # sorguyu yeniden yazar: '?foo' -> '?foo=' olur, parametre sırası ve
        # tekrar eden anahtarların düzeni değişir, kodlama farklılaşır. İmza
        # doğrulayan API'lerde bu doğrudan 403 demektir.
        self.raw_query = parsed.query

    @property
    def params(self) -> QueryParams:
        if self._params is None:
            self._params = QueryParams(self.raw_query)
        return self._params

    @params.setter
    def params(self, value: QueryParams) -> None:
        self._params = value

    def copy_with(self, **kwargs: Any) -> 'URL':
        """İstenen parametreleri değiştirerek yeni bir URL nesnesi döner."""
                                        
        new_url = URL.__new__(URL)
        new_url.scheme = kwargs.get("scheme", self.scheme)
        new_url.host = kwargs.get("host", self.host)
        new_url.username = kwargs.get("username", self.username)
        new_url.password = kwargs.get("password", self.password)
        new_url.port = kwargs.get("port", self.port)
        new_url.path = kwargs.get("path", self.path)
        if "params" in kwargs:
            new_url.params = kwargs["params"]
            new_url.raw_query = str(kwargs["params"])
        else:
            new_url.raw_query = kwargs.get("raw_query", self.raw_query)
            # raw_query değiştiyse eski params'ı taşıma; ilk erişimde yeniden ayrıştırılır.
            new_url._params = self._params if new_url.raw_query == self.raw_query else None
        return new_url

    @property
    def raw_path(self) -> bytes:
        """İstek satırına basılacak (path + query) bytes verisi.

        Kullanıcının verdiği hâliyle korunur; yalnız boşluk ve ASCII dışı karakterler
        (UTF-8 olarak) yüzdelenir, çünkü istek satırında bulunamazlar.
        """
        q = self.raw_query
        full_path = f"{self.path}?{q}" if q else self.path
        if full_path.isascii() and " " not in full_path:
            return full_path.encode("ascii")
        try:
            return quote(full_path, safe=_KEEP).encode("ascii")
        except UnicodeEncodeError as e:
            raise InvalidURL(f"URL cannot be encoded as UTF-8: {full_path!r}") from e

    @property
    def origin(self) -> tuple[str, str, int]:
        return (self.scheme, self.host, self.port)

    def __str__(self) -> str:
        default = 443 if self.scheme in ("https", "wss") else 80
        host = f"[{self.host}]" if ":" in self.host else self.host
        netloc = host if self.port == default else f"{host}:{self.port}"
        q = f"?{self.raw_query}" if self.raw_query else ""
        return f"{self.scheme}://{netloc}{self.path}{q}"

    def __repr__(self) -> str:
        return f"URL({self})"


@functools.lru_cache(maxsize=256)
def _parsed(url: str) -> URL:
    return URL(url)


def parsed_url(url: "str | URL") -> URL:
    """İç kullanım: aynı metin için PAYLAŞILAN ``URL``. Kullanıcıya verilmez, değiştirilmez."""
    return url if isinstance(url, URL) else _parsed(url) if type(url) is str and len(url) <= 2048 else URL(url)
