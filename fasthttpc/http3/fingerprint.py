"""QUIC/HTTP3 parmak izi profilleri.

İki yol vardır. Gerçek bir QUIC yakalaması olan profiller (``BROWSERS``: Chrome 158, Edge 159,
Firefox 160, Safari 27) kendi QUIC istemcimizle (``http3/quic``) gider: ClientHello, taşıma
parametreleri, ilk datagramların düzeni ve HTTP/3 ayarları yakalamadan alınmıştır. Kaynaklar:

  [C147] Chrome 147'nin ham Initial datagramları (juerson/sing-box-lx
         transport/wireguard/testdata/chrome_147_initial.bin): şifresi çözülüp okundu; düzeni
         tests/test_quic_fingerprint.py'de bizim ürettiğimizle karşılaştırılır.
  [MIM]  roachadam/mimicry profiles/data/*-windows.json, *-macos.json ve profiles/evidence/http3.md:
         Chrome 158, Edge 159, Firefox 160, Safari 27 yakalamalarından çıkarılmış değerler.
  [CI]   lexiforest/curl-impersonate tests/signatures/chrome154.yaml, safari270.yaml.
  [FOX]  FoxIO JA4: Chrome QUIC ``q13d0312h3_55b375c5d22e_178839b6cec1``.

Yakalaması olmayan profiller (chrome_131 ve eski adlar) aioquic ile gider; aşağıdaki
``QuicProfile`` notu onlar içindir.

Taklit EDİLEBİLEN: QUIC transport parametreleri (akış denetim pencereleri, idle timeout,
stream sınırları, CID limiti), UDP datagram boyutu, HTTP/3 SETTINGS (değerler, sıra, GREASE
ayarı) ve QPACK dinamik tablo kapasitesi.
Taklit EDİLEMEYEN: QUIC içindeki TLS ClientHello'nun tam yapısı (uzantı sırası/GREASE/
ML-KEM key_share/ECH) aioquic'e aittir; Initial paket şifreleme/padding ayrıntıları ve
Chrome'un ``google_*`` transport parametreleri de aioquic üzerinden yazılamaz.
Değerler Chrome'un (quiche) bilinen varsayılanlarından, ağ erişimi olmadan DOĞRULANAMADAN
derlenmiştir: yaklaşık kabul edin.
"""
from __future__ import annotations

import os
import random
from dataclasses import dataclass
from typing import Any, Optional

from ..fingerprint import get_profile

# HTTP/3 ayar kimlikleri
QPACK_MAX_TABLE_CAPACITY = 0x1
MAX_FIELD_SECTION_SIZE = 0x6
QPACK_BLOCKED_STREAMS = 0x7


@dataclass(frozen=True)
class QuicProfile:
    name: str
    max_data: int
    max_stream_data: int
    idle_timeout: float
    max_streams_bidi: int
    max_streams_uni: int
    active_connection_id_limit: int
    max_datagram_size: int
    qpack_table_capacity: int
    max_field_section_size: int
    # Chrome QPACK_BLOCKED_STREAMS=100 ilan eder; aioquic bloklanan akışı işleyemez
    # (pylsqpack.StreamBlocked yakalanmıyor) -> DÜRÜST değer 0; fark belgelenmiştir.
    qpack_blocked_streams: int = 0
    grease_setting: bool = True


CHROME = QuicProfile(
    name="chrome", max_data=15 * 1024 * 1024, max_stream_data=6 * 1024 * 1024,
    idle_timeout=30.0, max_streams_bidi=100, max_streams_uni=103,
    active_connection_id_limit=4, max_datagram_size=1350,
    qpack_table_capacity=65536, max_field_section_size=262144,
)
DEFAULT = QuicProfile(
    name="default", max_data=1048576, max_stream_data=1048576, idle_timeout=60.0,
    max_streams_bidi=128, max_streams_uni=128, active_connection_id_limit=8,
    max_datagram_size=1280, qpack_table_capacity=0, max_field_section_size=65536,
    grease_setting=False,
)


def profile_for(impersonate: Optional[str]) -> QuicProfile:
    """Yalnızca Chrome ailesi için gerçek bir QUIC profili var; diğerleri aioquic varsayılanı."""
    if impersonate and str(impersonate).lower().startswith("chrome"):
        return CHROME
    return DEFAULT


def h3_settings(profile: QuicProfile, rng: "random.Random | None" = None) -> dict[int, int]:
    """Sıralı HTTP/3 SETTINGS sözlüğü (Chrome sırası: 1, 6, 7, GREASE)."""
    s: dict[int, int] = {}
    if profile is DEFAULT:
        return s
    s[QPACK_MAX_TABLE_CAPACITY] = profile.qpack_table_capacity
    s[MAX_FIELD_SECTION_SIZE] = profile.max_field_section_size
    s[QPACK_BLOCKED_STREAMS] = profile.qpack_blocked_streams
    if profile.grease_setting:
        r = rng or random.Random(int.from_bytes(os.urandom(4), "big"))
        s[0x1F * r.randrange(0, 2**20) + 0x21] = r.randrange(0, 2**30)   # RFC 9114 §7.2.4.1
    return s


def apply_quic_profile(quic: Any, profile: QuicProfile) -> "dict[str, int]":
    """QuicConnection'ın (özel) yerel transport parametre alanlarını ayarlar.

    aioquic özel alanlarına dokunur; sürüm değişirse sessizce atlanır ve atlananlar
    döndürülür (parmak izi iddiasını şişirmemek için). Kapsam: bağlantıdan ÖNCE çağrılmalı.
    """
    applied: "dict[str, int]" = {}
    try:
        quic._local_active_connection_id_limit = profile.active_connection_id_limit
        applied["active_connection_id_limit"] = profile.active_connection_id_limit
        for attr, val in (("_local_max_streams_bidi", profile.max_streams_bidi),
                          ("_local_max_streams_uni", profile.max_streams_uni)):
            lim = getattr(quic, attr)
            lim.value = lim.sent = val
            applied[attr[7:]] = val
    except AttributeError:      # pragma: no cover - aioquic iç yapısı değişirse
        pass
    return applied


# -- kendi QUIC istemcimizin profilleri --------------------------------------------------

GREASE = -1              # bağlantı başına seçilen ayrılmış değer (31 * N + 27 ya da + 33)


@dataclass(frozen=True)
class BrowserQuic:
    """Bir tarayıcı ailesinin teldeki QUIC ve HTTP/3 davranışı."""
    tls: "dict[str, Any]"                                  # TCP TLS profilinden farklar
    parameters: "tuple[tuple[int, Any], ...]"                          # (kimlik, int | bytes | "scid" | "versions")
    order: str                                 # parametre sırası: shuffled | fixed | rotated
    datagram_size: int
    split: str                                 # ilk uçuş: chaos | sni | ordered
    settings: "tuple[tuple[int, int], ...]"
    pseudo_order: "tuple[str, ...]"
    datagram_size_v6: Optional[int] = None
    extra_versions: "tuple[int, ...]" = ()                 # version_information'da v1'in yanında
    scid_length: int = 0
    extra_cids: int = 0                        # el sıkışmadan sonra verilen kimlik sayısı
    biased_dcid: bool = False
    packet_numbers: str = "per_space"          # shared (1'den, ortak) | random | per_space
    ack_every: int = 2                         # ilk 100 paketten sonra
    grease_setting: bool = False
    grease_frame: Optional[int] = None         # denetim akışındaki GREASE çerçevesinin en uzun hâli
    eager_qpack_streams: bool = False          # kodlayıcı ve çözücü akışları hemen açılır
    priority_update: bool = False

    @property
    def qpack_capacity(self) -> int:
        return int(dict(self.settings).get(QPACK_MAX_TABLE_CAPACITY, 0))

    @property
    def qpack_blocked(self) -> int:
        return int(dict(self.settings).get(QPACK_BLOCKED_STREAMS, 0))


_CHROMIUM_SIGALGS = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201]


def _tls_overrides(name: str, drop: "tuple[str, ...]", *, grease: bool, before: str = "",
                   **fields: Any) -> "dict[str, Any]":
    p = get_profile(name)
    order = [e for e in p["extensions_order"] if e not in drop and (grease or e != "GREASE")]
    order.insert(order.index(before) if before else len(order), "transport_parameters")
    out = {"extensions_order": order, "alpn": ["h3"],
           "cipher_suites": [c for c in p["cipher_suites"] if c in ("GREASE", 0x1301, 0x1302, 0x1303)],
           "supported_versions": ["GREASE", 0x0304]}
    if not grease:
        for key in ("cipher_suites", "supported_groups", "key_share_groups", "supported_versions"):
            out[key] = [v for v in out.get(key, p[key]) if v != "GREASE"]
    return dict(out, **fields)


_TLS12_ERA = ("extended_master_secret", "renegotiation_info", "ec_point_formats", "session_ticket",
              "status_request", "signed_certificate_timestamp")


def _chromium(name: str) -> BrowserQuic:
    return BrowserQuic(                                                    # [C147][MIM][CI][FOX]
        tls=_tls_overrides(name, _TLS12_ERA, grease=False, alps_protocols=["h3"],
                           signature_algorithms=_CHROMIUM_SIGALGS),
        parameters=((0x01, 30000), (0x03, 1472), (0x04, 15728640), (0x05, 6291456), (0x06, 6291456),
                    (0x07, 6291456), (0x08, 100), (0x09, 103), (0x0F, "scid"), (0x11, "versions"),
                    (0x20, 65536), (0x3128, b"ORIG"), (GREASE, 15)),
        order="shuffled", datagram_size=1250, datagram_size_v6=1230, split="chaos",
        extra_versions=(GREASE, 1), packet_numbers="shared", ack_every=10,
        settings=((0x01, 65536), (0x06, 262144), (0x07, 100), (0x33, 1)), grease_setting=True,
        grease_frame=3, priority_update=True,
        pseudo_order=(":method", ":authority", ":scheme", ":path"))


_SAFARI = BrowserQuic(                                                     # [MIM][CI]
    # Yakalamalarda 2026-10-25'ten sonra 0xff080808 parametresi gitmiyor (Apple tarafı anahtarı).
    tls=_tls_overrides("safari_27", ("extended_master_secret", "renegotiation_info", "ec_point_formats"),
                       grease=True, before="compress_certificate"),
    parameters=((0x01, 300000), (0x04, 16777216), (0x05, 2097152), (0x06, 2097152), (0x07, 2097152),
                (0x09, 8), (0x0E, 64), (0x0F, "scid")),
    order="rotated", datagram_size=1200, split="ordered",
    settings=((0x01, 16383), (0x07, 100)), grease_setting=True,
    pseudo_order=(":method", ":scheme", ":authority", ":path"))

_FIREFOX = BrowserQuic(                                                    # [MIM]
    tls=_tls_overrides("firefox_160", ("ec_point_formats", "session_ticket", "signed_certificate_timestamp"),
                       grease=False, shuffle_extensions=True,
                       extensions_last=("transport_parameters", "ech_grease"),
                       cert_compression=[0x0001, 0x0003, 0x0002],
                       signature_algorithms=[0x0403, 0x0503, 0x0603, 0x0203, 0x0804, 0x0805, 0x0806,
                                             0x0401, 0x0501, 0x0601, 0x0201]),
    parameters=((0x01, 30000), (0x04, 25165824), (0x05, 12582912), (0x06, 1048576), (0x07, 1048576),
                (0x08, 100), (0x09, 100), (0x0B, 20), (0x0E, 8), (0x0F, "scid"), (0x11, "versions"),
                (0x1D, b""), (0xFF02DE1A, 1000), (0x20, 65535)),
    order="fixed", datagram_size=1252, split="sni", extra_versions=(GREASE, 0x6B3343CF, 1),
    scid_length=3, extra_cids=4, biased_dcid=True, packet_numbers="random",
    settings=((0x01, 65536), (0x07, 20), (0x2B603742, 0), (0xFFD277, 1), (0x33, 1), (0x08, 1)),
    grease_frame=7, eager_qpack_streams=True,
    pseudo_order=(":method", ":scheme", ":authority", ":path"))

# Android Chrome'un ayrı bir QUIC yakalaması yok: TCP profilinde olduğu gibi masaüstününkidir.
BROWSERS: "dict[str, BrowserQuic]" = {
    "chrome_158": _chromium("chrome_158"), "chrome_158_android": _chromium("chrome_158_android"),
    "edge_159": _chromium("edge_159"), "firefox_160": _FIREFOX,
    "safari_27": _SAFARI, "safari_27_ios": _SAFARI,
}


def browser_for(impersonate: Optional[str]) -> "Optional[BrowserQuic]":
    """Kendi QUIC istemcimizin kullanacağı profil; yakalaması yoksa ``None`` (aioquic)."""
    return BROWSERS.get(get_profile(impersonate)["_name"]) if impersonate else None
