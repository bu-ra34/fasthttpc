"""HTTP/3 (QUIC) desteği.

Güncel tarayıcı profilleri (chrome_158, edge_159, firefox_160, safari_27 ve mobil biçimleri) kendi QUIC
istemcimizle gider ve ek paket istemez. Yakalaması olmayan profiller aioquic kullanır:
``pip install 'fasthttpc[http3]'``. Modüller yalnızca HTTP/3 kullanılınca yüklenir.
"""
from .altsvc import AltSvcCache, AltService, parse_alt_svc
from .options import Http3Options


def available(impersonate: "str | None" = "chrome_158") -> bool:
    """Bu profille HTTP/3 kullanılabilir mi (gerekiyorsa aioquic kurulu mu)?"""
    from .engine import require_engine
    try:
        require_engine(impersonate)
    except ImportError:
        return False
    return True


__all__ = ["AltSvcCache", "AltService", "Http3Options", "available", "parse_alt_svc"]
