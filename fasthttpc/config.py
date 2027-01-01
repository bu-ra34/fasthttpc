"""
fasthttpc — istemci yapılandırması: :class:`Timeout` ve :class:`Limits`.

httpx'in ``Timeout``/``Limits`` arayüzüne benzer::

    from fasthttpc import Session, Timeout, Limits

    s = Session(
        timeout=Timeout(10.0, connect=5.0),           # read/write/pool = 10, connect = 5
        limits=Limits(max_connections=20, keepalive_expiry=30.0),
    )

Geriye dönük uyumluluk: ``Session(timeout=30)`` (float/int) hâlâ geçerlidir;
``Timeout.from_value()`` sayıyı tüm alanlara uygular. Eski
``Timeout(default, connect=..., read=...)`` çağrıları ve ``connect_timeout`` /
``read_timeout`` özellikleri aynen çalışır.
"""
from __future__ import annotations

import os
from typing import Any, Mapping, Optional, Union

from .streaming import DEFAULT_MAX_DECOMPRESSED_SIZE

_DEFAULT_TIMEOUT = 30.0
_UNSET = object()


class Timeout:
    """
    Zaman aşımı ayarları (saniye; ``None`` → sınırsız/varsayılan).

    Args:
        timeout: Belirtilmeyen tüm alanlar için varsayılan değer. Başka bir
                 :class:`Timeout` da verilebilir (kopyalanır).
        connect: TCP + TLS el sıkışma süresi.
        read:    Sunucudan veri okuma süresi.
        write:   Sunucuya veri yazma süresi.
        pool:    Havuzdan boş bağlantı bekleme süresi.
        total:   Tek bir HTTP isteğinin (yanıt gövdesi dahil) toplam süre sınırı.
                 ``read`` her okuma çağrısı için ayrı işlediğinden, damla damla
                 veri yollayan (slow-loris) sunucu onu hiç tetiklemez; ``total``
                 tetikler. Varsayılan ``None`` (sınırsız).
    """

    __slots__ = ("default", "connect", "read", "write", "pool", "total")

    def __init__(
        self,
        timeout: "Union[float, int, Timeout, None]" = None,
        *,
        connect: object = _UNSET,
        read:    object = _UNSET,
        write:   object = _UNSET,
        pool:    object = _UNSET,
        default: object = _UNSET,
        total:   object = _UNSET,
    ) -> None:
        if default is not _UNSET:  # eski timeout.Timeout(default=...) imzası
            if timeout is not None:
                raise TypeError("timeout and default cannot be given together.")
            timeout = default  # type: ignore[assignment]
        vals: dict[str, Optional[float]]
        total_val: Optional[float]
        self.default: Optional[float]
        if isinstance(timeout, Timeout):
            base = timeout
            self.default = base.default
            total_val = base.total
            vals = {"connect": base.connect, "read": base.read,
                    "write": base.write, "pool": base.pool}
        else:
            self.default = float(timeout) if timeout is not None else None
            total_val = None
            vals = dict.fromkeys(("connect", "read", "write", "pool"), self.default)
        for name, given in (("connect", connect), ("read", read),
                            ("write", write), ("pool", pool)):
            if given is not _UNSET:
                vals[name] = None if given is None else float(given)  # type: ignore[arg-type]
            v = vals[name]
            if v is not None and v < 0:
                raise ValueError(f"Timeout.{name} cannot be negative: {v}")
        if total is not _UNSET:
            total_val = None if total is None else float(total)  # type: ignore[arg-type]
        if total_val is not None and total_val <= 0:
            raise ValueError(f"Timeout.total must be positive: {total_val}")
        self.total: Optional[float] = total_val
        self.connect: Optional[float] = vals["connect"]
        self.read:    Optional[float] = vals["read"]
        self.write:   Optional[float] = vals["write"]
        self.pool:    Optional[float] = vals["pool"]

    @classmethod
    def from_value(cls, value: "Union[float, int, Timeout, None]") -> "Timeout":
        """float/int/Timeout/None → Timeout. ``None`` → 30 sn varsayılan."""
        if isinstance(value, cls):
            return value
        if isinstance(value, bool):
            raise TypeError("timeout cannot be a bool; pass seconds (float) or a Timeout.")
        if isinstance(value, (int, float)):
            return cls(float(value))
        if value is None:
            return cls(_DEFAULT_TIMEOUT)
        raise TypeError(f"Invalid timeout value: {value!r}")

    # Geriye dönük uyumluluk (timeout.py API'si) -------------------------
    @property
    def connect_timeout(self) -> float:
        return self.connect if self.connect is not None else _DEFAULT_TIMEOUT

    @property
    def read_timeout(self) -> float:
        return self.read if self.read is not None else _DEFAULT_TIMEOUT

    @property
    def write_timeout(self) -> float:
        return self.write if self.write is not None else _DEFAULT_TIMEOUT

    @property
    def pool_timeout(self) -> float:
        return self.pool if self.pool is not None else _DEFAULT_TIMEOUT

    def as_dict(self) -> dict[str, Optional[float]]:
        return {"connect": self.connect, "read": self.read,
                "write": self.write, "pool": self.pool}

    def __eq__(self, other: object) -> bool:
        return (isinstance(other, Timeout) and self.as_dict() == other.as_dict()
                and self.total == other.total)

    def __repr__(self) -> str:
        return (f"Timeout(connect={self.connect}, read={self.read}, "
                f"write={self.write}, pool={self.pool}, total={self.total})")


class Limits:
    """
    Bağlantı havuzu sınırları.

    Args:
        max_connections:           Origin başına eşzamanlı en fazla bağlantı.
        max_keepalive_connections: Havuzda boşta tutulacak en fazla bağlantı
                                   (``None`` → ``max_connections``).
        keepalive_expiry:          Boştaki bağlantının kapatılmadan önce
                                   bekleyebileceği süre (saniye).
        max_decompressed_size:     Content-Encoding (gzip/deflate/br/zstd) ya da
                                   aktarım kodlaması açıldıktan sonra yanıt gövdesi
                                   için üst sınır (bayt). Aşılınca
                                   :class:`~fasthttpc.DecompressedSizeError`
                                   (sıkıştırma bombası koruması; gövde asla sessizce
                                   kısaltılmaz). Varsayılan 256 MiB; ``None`` sınırı
                                   kapatır. Sıkıştırılmamış gövdeye uygulanmaz.
    """

    __slots__ = ("max_connections", "max_keepalive_connections", "keepalive_expiry",
                 "max_decompressed_size")

    def __init__(
        self,
        *,
        max_connections:           int             = 10,
        max_keepalive_connections: Optional[int]   = None,
        keepalive_expiry:          Optional[float] = 30.0,
        max_decompressed_size:     Optional[int]   = DEFAULT_MAX_DECOMPRESSED_SIZE,
    ) -> None:
        for name, v in (("max_connections", max_connections),
                        ("max_keepalive_connections", max_keepalive_connections),
                        ("keepalive_expiry", keepalive_expiry)):
            if v is not None and v < 0:
                raise ValueError(f"Limits.{name} cannot be negative: {v}")
        if not isinstance(max_connections, int) or max_connections < 1:
            raise ValueError("Limits.max_connections must be at least 1.")
        self.max_connections = max_connections
        self.max_keepalive_connections = max_keepalive_connections
        self.keepalive_expiry = keepalive_expiry
        if max_decompressed_size is not None and (
                isinstance(max_decompressed_size, bool) or not isinstance(max_decompressed_size, int)
                or max_decompressed_size < 1):
            raise ValueError("Limits.max_decompressed_size must be a positive integer (bytes) or "
                             f"None: {max_decompressed_size!r}")
        self.max_decompressed_size = max_decompressed_size

    def apply_to_pool(self, pool: Any) -> None:
        """Sınırları bir :class:`ConnectionPool` örneğine uygular."""
        pool.max_connections = self.max_connections
        pool.max_keepalive_connections = self.max_keepalive_connections
        # None → boşta kalma süresi sınırsız (havuz 0/None'ı "kontrol yok" sayar).
        pool.idle_timeout = self.keepalive_expiry

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Limits) and (
            self.max_connections, self.max_keepalive_connections, self.keepalive_expiry,
            self.max_decompressed_size,
        ) == (other.max_connections, other.max_keepalive_connections, other.keepalive_expiry,
              other.max_decompressed_size)

    def __repr__(self) -> str:
        return (f"Limits(max_connections={self.max_connections}, "
                f"max_keepalive_connections={self.max_keepalive_connections}, "
                f"keepalive_expiry={self.keepalive_expiry}, "
                f"max_decompressed_size={self.max_decompressed_size})")


VERIFY_FALSE_MESSAGE = (
    "verify=False is not supported: fasthttpc deliberately does not allow turning off "
    "certificate verification (it raises an error rather than opening a connection "
    "exposed to MITM). If you use a corporate/private CA, pass its CA bundle with "
    "verify=\"/path/ca.pem\"."
)


def resolve_verify(verify: "bool | str | os.PathLike[str]") -> Optional[str]:
    """``verify`` parametresini cert_validator'ın ``ca_path`` değerine çevirir.

    ``True`` → ``None`` (varsayılan güven deposu), yol → mutlak yol.
    ``False`` → :class:`ValueError` (bilinçli olarak desteklenmez).
    """
    if verify is True:
        return None
    if verify is False:
        raise ValueError(VERIFY_FALSE_MESSAGE)
    if isinstance(verify, (str, os.PathLike)):
        path = os.fspath(verify)
        if not os.path.isfile(path):
            raise FileNotFoundError(f"CA bundle given to verify not found: {path!r}")
        return os.path.abspath(path)
    raise TypeError(f"verify must be True or the path of a PEM file, got {type(verify).__name__}.")


# requests: REQUESTS_CA_BUNDLE, CURL_CA_BUNDLE; httpx/OpenSSL: SSL_CERT_FILE.
CA_BUNDLE_ENV_VARS = ("REQUESTS_CA_BUNDLE", "SSL_CERT_FILE", "CURL_CA_BUNDLE")


def environ_ca_bundle(environ: "Optional[Mapping[str, str]]" = None) -> Optional[str]:
    """``trust_env=True`` + ``verify=True`` iken ortamdaki CA bundle yolu (yoksa ``None``).

    Yalnızca HANGİ güven deposunun kullanılacağını değiştirir (``verify="yol"`` ile aynı
    semantik: yalnızca o PEM dosyası); doğrulama hiçbir zaman kapanmaz. Açık
    ``verify="yol"`` her zaman önceliklidir (bu fonksiyon o durumda çağrılmaz).
    Değişken var olmayan bir dosyayı gösteriyorsa sessizce varsayılana dönülmez:
    değişkenin adıyla :class:`FileNotFoundError`. ``SSL_CERT_DIR`` desteklenmez.
    """
    env = os.environ if environ is None else environ
    for name in CA_BUNDLE_ENV_VARS:
        path = (env.get(name) or "").strip()
        if not path:
            continue
        if not os.path.isfile(path):
            raise FileNotFoundError(
                f"CA bundle in the {name} environment variable not found: {path!r} "
                f"(fix it, or pass trust_env=False / verify=\"path\").")
        return os.path.abspath(path)
    return None
