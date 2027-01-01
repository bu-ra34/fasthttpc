                             
from collections.abc import ItemsView, Mapping, MutableMapping, ValuesView
import functools
import re
import typing

from ..exceptions import InvalidURL

# HTTP header adları ve değerleri RFC 7230 §3.2.4 gereği ISO-8859-1 (latin-1)
# alfabesindedir, ASCII değil. latin-1, 0-255 arası her byte için bire bir
# (kayıpsız) bir Unicode karşılığa sahiptir; bu yüzden hiçbir zaman
# UnicodeEncodeError/UnicodeDecodeError fırlatmaz. Kullanıcının Accept-Language,
# Cookie, X-* gibi header'lara Türkçe/aksanlı/UTF-8 karakter koyması gayet
# olağan bir senaryodur ve ascii bunu kaldıramaz.
_HDR_ENCODING = "latin-1"

# RFC 9110 §5.1 (field-name = token) ve §5.5 (field-value: CR/LF/NUL YASAK).
# HTTP/2-3 pseudo-header'ları (":method" vb.) tek ':' önekiyle izinlidir. ``\Z``: ``$`` sondaki
# satır sonunu da kabul ederdi ("X-A\n").
_TOKEN_RE = re.compile(r"^:?[!#$%&'*+\-.^_`|~0-9A-Za-z]+\Z")
_BAD_VALUE_RE = re.compile(r"[\r\n\x00]")
_TOKEN_BYTES_RE = re.compile(rb"^:?[!#$%&'*+\-.^_`|~0-9A-Za-z]+\Z")
_BAD_BYTES_RE = re.compile(rb"[\r\n\x00]")
_BAD_TARGET_RE = re.compile(r"[\x00-\x1f\x7f]")


def check_header_field(name: "str | bytes", value: "str | bytes") -> None:
    """Giden bir başlığı telde yazmadan önce doğrular; geçersizse ``ValueError``.

    CR/LF/NUL içeren değer ya da token olmayan ad, HTTP/1.1'de başlık/istek
    enjeksiyonuna (request smuggling) yol açar; HTTP/2-3'te de RFC 9113 §8.2.1 /
    RFC 9114 §4.2 gereği "malformed" sayılır. requests/httpx de bunları reddeder.
    """
    n = name.decode(_HDR_ENCODING) if isinstance(name, bytes) else str(name)
    v = value.decode(_HDR_ENCODING) if isinstance(value, bytes) else str(value)
    if not _TOKEN_RE.match(n):
        raise ValueError(f"Invalid HTTP header name: {n!r}")
    if _BAD_VALUE_RE.search(v):
        raise ValueError(f"HTTP header value must not contain CR/LF/NUL ({n!r}): {v!r}")


@functools.lru_cache(maxsize=1024)
def _valid_name(name: bytes) -> bool:
    return _TOKEN_BYTES_RE.match(name) is not None


def check_headers(headers: "Headers") -> None:
    """Bütün giden başlıklar için :func:`check_header_field`; olağan durumda tek arama."""
    lst = headers._list
    if all([_valid_name(k) for k, _, _ in lst]) and not _BAD_BYTES_RE.search(b"".join([v for _, _, v in lst])):
        return
    for k, _, v in lst:
        check_header_field(k, v)


def _name_entry(key: str) -> "tuple[bytes, bytes]":
    raw = key.encode(_HDR_ENCODING, errors="ignore")
    return raw, raw.lower()


_name_entry_cached = functools.lru_cache(maxsize=1024)(_name_entry)


def _name(key: str) -> "tuple[bytes, bytes]":
    """``(ham ad, küçük harfli ad)``; kısa adlar (pratikte hepsi) önbellekten."""
    return _name_entry_cached(key) if len(key) <= 64 else _name_entry(key)


class _Items(ItemsView[str, str]):
    """``Headers.items()``: aynı sonuç, ama başlık başına listeyi yeniden taramadan."""

    _mapping: "Headers"

    def __iter__(self) -> "typing.Iterator[tuple[str, str]]":
        return iter(self._mapping._merged().items())


class _Values(ValuesView[str]):
    _mapping: "Headers"

    def __iter__(self) -> "typing.Iterator[str]":
        return iter(self._mapping._merged().values())


def check_request_line(method: str, target: str) -> None:
    """İstek satırının (metot + hedef) enjeksiyona açık olmadığını doğrular."""
    if not _TOKEN_RE.match(method) or method.startswith(":"):
        raise ValueError(f"Invalid HTTP method: {method!r}")
    if not target or _BAD_TARGET_RE.search(target):
        raise InvalidURL(f"Request target must not contain control characters (CR/LF/NUL etc.): {target!r}")


class Headers(MutableMapping[str, str]):
    """
    HTTP Header'ları için case-insensitive, sıralı multi-dict yapısı.
    """
    def __init__(self, headers: typing.Optional[typing.Union[
            "Headers", Mapping[typing.Any, typing.Any], list[typing.Any]]] = None):
                                     
        self._list: list[tuple[bytes, bytes, bytes]] = []
        
        if isinstance(headers, Headers):
            # Kopya: çoklu değerler (Set-Cookie...) ve özgün yazım/sıra korunur.
            self._list = list(headers._list)
        elif isinstance(headers, Mapping):
            # dict dışındaki Mapping'ler de (MappingProxyType, httpx/requests başlık
            # nesneleri...) kabul edilir; eskiden yalnızca dict'e bakıldığı için bunlar
            # SESSİZCE yok sayılıyordu (ör. ``Session(headers=Headers(...))``).
            self._extend_set(headers.items())
        elif isinstance(headers, list):
            self._extend_set(headers)

    def _extend_set(self, items: typing.Iterable[typing.Any]) -> None:
        """Art arda ``self[k] = v`` ile AYNI sonuç, ama doğrusal: her ``__setitem__``
        listenin tamamını yeniden kuruyordu (n başlık -> O(n^2))."""
        lst = self._list
        index = {item[1]: i for i, item in enumerate(lst)}
        if len(index) != len(lst):          # yinelenen ad varsa (olmamalı) genel yol
            for k, v in items:
                self[k] = v
            return
        for k, v in items:
            raw_key, lookup = _name(k)
            entry = (raw_key, lookup, str(v).encode(_HDR_ENCODING, errors="replace"))
            i = index.get(lookup)
            if i is None:
                index[lookup] = len(lst)
                lst.append(entry)
            else:
                lst[i] = entry               # ilk konumunda yerinde güncelle (sıra korunur)

    def __getitem__(self, key: str) -> str:
        """Key'i bul, varsa tüm değerleri virgülle birleştirip dön."""
        lookup = _name(key)[1]
        values = [v for _, l_key, v in self._list if l_key == lookup]
        if not values:
            raise KeyError(key)
        return (values[0] if len(values) == 1 else b", ".join(values)).decode(_HDR_ENCODING)

    def get(self, key: str, default: typing.Any = None) -> typing.Any:
        lookup = _name(key)[1]
        for _, l_key, _v in self._list:
            if l_key == lookup:
                return self[key]
        return default

    def __contains__(self, key: object) -> bool:
        if not isinstance(key, str):
            return False
        lookup = _name(key)[1]
        for _, l_key, _v in self._list:
            if l_key == lookup:
                return True
        return False

    def _merged(self) -> "dict[str, str]":
        """Küçük harfli ad -> (yinelenenler virgülle birleşmiş) değer, sırayla."""
        out: "dict[str, str]" = {}
        for _, l_key, v in self._list:
            k, s = l_key.decode(_HDR_ENCODING), v.decode(_HDR_ENCODING)
            out[k] = f"{out[k]}, {s}" if k in out else s
        return out

    def items(self) -> "ItemsView[str, str]":
        return _Items(self)

    def values(self) -> "ValuesView[str]":
        return _Values(self)

    def __setitem__(self, key: str, value: str) -> None:
        """Header'ı ayarlar; aynı isimdeki ÖNCEKİ tüm değerleri siler.

        Çoklu değer korunacaksa :meth:`add` kullanılmalıdır. Set-Cookie gibi
        başlıklar tek bir yanıtta birden çok kez gelir ve ``__setitem__`` ile
        parse edilirse yalnızca sonuncusu hayatta kalır.
        """
        raw_key, lookup = _name(key)
        val_bytes = str(value).encode(_HDR_ENCODING, errors="replace")

        # Var olan girdinin yerinde güncellenmesi sırayı korur; sondan
        # eklemek header sırasını bozar (bu da bir parmak izi sinyalidir).
        entry = (raw_key, lookup, val_bytes)
        lst = self._list
        for i, item in enumerate(lst):
            if item[1] == lookup:
                break
        else:
            # Yeni ad: Python döngüsüyle yeniden kurmadan (C düzeyinde) sona ekle. Yeni
            # liste nesnesi: süren bir iterasyon eski listeyi görmeye devam eder.
            self._list = lst + [entry]
            return
        # İlk eşleşme yerinde güncellenir, aynı adlı sonraki girdiler silinir.
        self._list = lst[:i] + [entry] + [it for it in lst[i + 1:] if it[1] != lookup]

    def add(self, key: str, value: str) -> None:
        """Var olan değerleri silmeden yeni bir header satırı ekler.

        Set-Cookie, Link, Via, Warning gibi tekrar edebilen başlıklar için
        kullanılır (RFC 9110 §5.2).
        """
        raw_key, lookup = _name(key)
        self._list.append((
            raw_key,
            lookup,
            str(value).encode(_HDR_ENCODING, errors="replace"),
        ))

    def setdefault_header(self, key: str, value: str) -> None:
        """Header yoksa ekler, varsa dokunmaz."""
        if key.lower() not in {k.lower() for k in self}:
            self[key] = value

    def __delitem__(self, key: str) -> None:
        lookup = key.encode(_HDR_ENCODING, errors="ignore").lower()
        new_list = [item for item in self._list if item[1] != lookup]
        if len(new_list) == len(self._list):
            raise KeyError(key)
        self._list = new_list

    def __iter__(self) -> typing.Iterator[str]:
                                
        seen = set()
        for _, l_key, _ in self._list:
            if l_key not in seen:
                seen.add(l_key)
                yield l_key.decode(_HDR_ENCODING, errors="replace")

    def __len__(self) -> int:
        return len(set(l_key for _, l_key, _ in self._list))

    def get_list(self, key: str) -> list[str]:
        """Aynı key'den birden fazla varsa hepsini döndür (örn: Set-Cookie)."""
        lookup = key.encode(_HDR_ENCODING, errors="ignore").lower()
        return [v.decode(_HDR_ENCODING, errors="replace") for _, l_key, v in self._list if l_key == lookup]

    @property
    def raw(self) -> list[tuple[bytes, bytes]]:
        """Transport katmanı için (raw_key, value) formatı."""
        return [(k, v) for k, _, v in self._list]

    def _wire(self, forbidden: "typing.Container[str]") -> "list[tuple[str, str]]":
        """HTTP/2-3 için küçük harfli (ad, değer); ``host`` ve ``forbidden`` dışındakiler."""
        out = []
        for _, name, v in self._list:
            k = name.decode(_HDR_ENCODING)
            if k != "host" and k not in forbidden:
                out.append((k, v.decode(_HDR_ENCODING)))
        return out

    def __repr__(self) -> str:
        return f"Headers({dict(self.items())})"
