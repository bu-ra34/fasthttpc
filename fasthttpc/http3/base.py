"""HTTP/3'ün iki çekirdeğinin (``client``: kendi QUIC'imiz, ``core``: aioquic) ortak parçaları."""
from __future__ import annotations

import collections
import ipaddress
from typing import Callable, Optional

from ..exceptions import ConnectError, ProtocolError

# Çok adresli çözümlemede (ör. localhost -> ::1, 127.0.0.1) SON OLMAYAN bir adres, bu süre
# içinde sunucudan hiç datagram gelmezse bırakılıp sıradakine geçilir (RFC 8305'teki sabit
# "connection attempt delay" fikri; QUIC Initial'ı birkaç kez yeniden gönderilecek kadar uzun).
# Yanıt gelen adrese bağlanılır: el sıkışması kalan toplam sürenin tamamını kullanabilir.
ADDRESS_PROBE_TIMEOUT = 1.0


def address_probe_window(remaining: float, addrs_left: int) -> "Optional[float]":
    """Sıradaki adresin "ilk yanıt" bekleme penceresi (sn); ``None``: son adres, sınır yok.

    Eski davranış kalan süreyi adreslere EŞİT bölüyordu: sessiz (ya da ICMP reddinin
    bildirilmediği) ilk adres payının tamamını harcıyor, çalışan son adrese soğuk bir QUIC
    el sıkışması için yetersiz süre kalıyordu. Artık son olmayan adres en fazla
    ``min(ADDRESS_PROBE_TIMEOUT, remaining / addrs_left)`` sn yanıtsız beklenir; hızlı
    başarısızlıkta (ICMP reddi) kullanılmayan süre zaten sonraki adrese kalır."""
    if addrs_left <= 1:
        return None
    return max(0.0, min(ADDRESS_PROBE_TIMEOUT, remaining / addrs_left))


class Http3Error(ProtocolError):
    """HTTP/3 taşıma hatası (ConnectionError alt sınıfı: retry politikasıyla uyumlu)."""


class Http3ConnectError(Http3Error, ConnectError):
    """İstek gönderilmeden ÖNCE oluşan hata (el sıkışma/UDP/sertifika): h2'ye düşmek güvenli."""

    def __init__(self, message: str, cause: "BaseException | None" = None):
        super().__init__(message)
        self.cause = cause


class Http3RequestRefused(Http3Error):
    """Sunucu isteği işlemedi (GOAWAY ya da H3_REQUEST_REJECTED): yeni bağlantıda yeniden denemek güvenli."""


# RFC 9114 §8.1 hata kodları. §4.1.1: REJECTED yalnızca hiç işlenmemiş istek içindir ("Servers MUST
# NOT use the H3_REQUEST_REJECTED error code for requests that were partially or fully processed";
# istemci böyle bir isteği "as though they had never been sent at all" sayıp yeniden deneyebilir).
# CANCELLED (ve diğer kodlar) bu güvenceyi VERMEZ: istek kısmen işlenmiş olabilir, yeniden denenmez.
H3_REQUEST_REJECTED = 0x10B
H3_REQUEST_CANCELLED = 0x10C


class _Stream:
    def __init__(self, stream_id: int):
        self.stream_id = stream_id
        self.headers: "Optional[list[tuple[bytes, bytes]]]" = None
        self.chunks: "collections.deque[bytes]" = collections.deque()
        self.method = ""
        self.got = 0                # gelen gövde baytı
        self.ended = False
        self.error: "Optional[BaseException]" = None
        self.refused = False
        self.notify: "Optional[Callable[[], None]]" = None

    def wake(self) -> None:
        if self.notify is not None:
            self.notify()


def authority_for(host: str, port: int) -> str:
    try:
        is_v6 = ipaddress.ip_address(host).version == 6
    except ValueError:
        is_v6 = False
    h = f"[{host}]" if is_v6 else host
    return h if port == 443 else f"{h}:{port}"
