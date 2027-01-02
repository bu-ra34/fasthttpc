"""
FAZ 4 — Özellik 22: DNS-over-HTTPS Resolver
Sistem DNS'inden tamamen bağımsız, şifreli çözümleme.
Cloudflare (1.1.1.1) ve Google (8.8.8.8) DoH destekli.
Thread-safe TTL cache dahil.
"""
from __future__ import annotations
import base64
import json
import socket
import struct
import threading
import time
from typing import Optional
from urllib.parse import urlencode

from ..transport.happy_eyeballs import create_connection


def _dns_query(name: str, qtype: int) -> bytes:
    """Tek soruluk DNS sorgusu (RFC 1035 §4); DoH'ta kimlik 0'dır (RFC 8484 §4.1)."""
    labels = name.rstrip(".").encode("idna").split(b".")
    if any(not 0 < len(x) < 64 for x in labels):
        raise ValueError(f"Invalid DNS name: {name!r}")
    question = b"".join(bytes([len(x)]) + x for x in labels) + b"\x00"
    return struct.pack("!6H", 0, 0x0100, 1, 0, 0, 0) + question + struct.pack("!HH", qtype, 1)


def _dns_name(msg: bytes, at: int) -> "tuple[bytes, int]":
    """Sıkıştırılmış olabilen ad ve ondan sonraki konum."""
    labels, end, jumps = [], -1, 0
    while True:
        if at >= len(msg):
            raise ValueError("truncated DNS name")
        n = msg[at]
        if n >= 0xC0:
            if at + 1 >= len(msg) or jumps > 32:
                raise ValueError("malformed DNS name")
            end = end if end >= 0 else at + 2
            at, jumps = ((n & 0x3F) << 8) | msg[at + 1], jumps + 1
        elif n > 63:
            raise ValueError("malformed DNS label")
        else:
            at += 1
            if not n:
                return b".".join(labels).lower(), end if end >= 0 else at
            labels.append(msg[at:at + n])
            at += n


def _https_records(msg: bytes) -> "list[tuple[int, int, bytes, dict[int, bytes]]]":
    """DNS yanıtındaki HTTPS kayıtları (RFC 9460): ``(TTL, öncelik, hedef, parametreler)``.
    Hedef ``b""``: kaydın kendi adı (CNAME zincirinin sonu; A kaydı da oraya gider). Ad yoksa boş liste; yanıt hatalı ya da bozuksa ``ValueError``."""
    try:
        _id, flags, qd, an, _ns, _ar = struct.unpack_from("!6H", msg)
        if not flags & 0x8000 or flags & 0x000F not in (0, 3):
            raise ValueError(f"DNS server answered with rcode {flags & 0x000F}")
        at = 12
        for _ in range(qd):
            at = _dns_name(msg, at)[1] + 4
        out = []
        for _ in range(an):
            at = _dns_name(msg, at)[1]
            rtype, _cls, ttl, n = struct.unpack_from("!HHIH", msg, at)
            at += 10
            end = at + n
            if end > len(msg):
                raise ValueError("truncated DNS record")
            if rtype == 65:
                priority = struct.unpack_from("!H", msg, at)[0]
                target, cur = _dns_name(msg, at + 2)
                params: "dict[int, bytes]" = {}
                while cur < end:
                    key, size = struct.unpack_from("!HH", msg, cur)
                    cur += 4 + size
                    if cur > end or key in params:
                        raise ValueError("malformed SvcParams")
                    params[key] = msg[cur - size:cur]
                out.append((ttl, priority, target, params))
            at = end
        return out
    except struct.error as e:
        raise ValueError("truncated DNS message") from e


class DoHCache:
    """TTL'li DNS cache — tekrar sorgulama önler."""
    def __init__(self):
        self._store: dict[str, tuple[list[str], float]] = {}
        self._lock  = threading.Lock()

    def get(self, host: str) -> Optional[list[str]]:
        with self._lock:
            entry = self._store.get(host)
        if not entry:
            return None
        ips, expires = entry
        if time.monotonic() > expires:
            with self._lock:
                self._store.pop(host, None)
            return None
        return ips

    def set(self, host: str, ips: list[str], ttl: int = 300) -> None:
        with self._lock:
            self._store[host] = (ips, time.monotonic() + ttl)

    def invalidate(self, host: str) -> None:
        with self._lock:
            self._store.pop(host, None)

    def __len__(self) -> int:
        with self._lock:
            return len(self._store)


class DoHResolver:
    """
    DNS-over-HTTPS çözümleyici.

    Kullanım:
        resolver = DoHResolver(provider="cloudflare")
        ips = resolver.resolve("example.com")
        # → ['93.184.216.34']

    Session entegrasyonu:
        session = Session(dns_resolver=DoHResolver())
    """

    PROVIDERS = {
        "cloudflare": ("1.1.1.1", "/dns-query"),
        "google":     ("8.8.8.8", "/resolve"),
        "quad9":      ("9.9.9.9", "/dns-query"),
    }

    def __init__(
        self,
        provider:   str   = "cloudflare",
        timeout:    float = 5.0,
        cache:      bool  = True,
        fallback:   bool  = True,                               
    ):
        if provider not in self.PROVIDERS:
            raise ValueError(f"Unknown DoH provider: {provider}. Options: {list(self.PROVIDERS)}")
        self._host, self._path = self.PROVIDERS[provider]
        self._timeout  = timeout
        self._cache    = DoHCache() if cache else None
        self._fallback = fallback
        self._provider = provider
        self._ech: "dict[tuple[str, int], tuple[Optional[bytes], float]]" = {}

    # --- HTTPS kaydı (ECH yapılandırması) ---------------------------------------

    def _exchange(self, query: bytes) -> bytes:
        """DNS mesajını RFC 8484 ile gönderir; ham DNS yanıtını döner."""
        import http.client
        from ..security.openssl import client_context
        conn = http.client.HTTPSConnection(self._host, timeout=self._timeout,
                                           context=client_context(alpn=("http/1.1",)))
        try:
            q = base64.urlsafe_b64encode(query).rstrip(b"=").decode()
            conn.request("GET", f"/dns-query?dns={q}", headers={"Accept": "application/dns-message"})
            r = conn.getresponse()
            body = r.read(65536)
            if r.status != 200:
                raise OSError(f"DoH server answered with HTTP status {r.status}")
            return body
        except http.client.HTTPException as e:
            raise OSError(f"DoH request failed: {e!r}") from e
        finally:
            conn.close()

    def resolve_ech(self, host: str, port: int = 443) -> Optional[bytes]:
        """``host``'un DNS HTTPS kaydındaki ECHConfigList; kayıtta ECH yoksa ``None``.

        Sorgu başarısızsa ``OSError``/``ValueError`` verir ("ECH yok" ile karışmaz).
        Başka bir ada ya da kapıya yönlendiren kayıtlar atlanır: bağlantı özgün ada kurulur."""
        key = (host, port)
        cached = self._ech.get(key)
        if cached is not None and time.monotonic() < cached[1]:
            return cached[0]
        name = host if port == 443 else f"_{port}._https.{host}"
        found, ttl = None, 60
        for t, priority, target, params in sorted(_https_records(self._exchange(_dns_query(name, 65))),
                                                  key=lambda r: r[1]):
            mandatory = params.get(0, b"")
            known = all(int.from_bytes(mandatory[i:i + 2], "big") in (1, 2, 4, 5, 6)
                        for i in range(0, len(mandatory), 2))
            same_port = params.get(3) in (None, port.to_bytes(2, "big"))
            own = target in (b"", name.encode("idna").lower(), host.encode("idna").lower())
            if priority and known and same_port and own and params.get(5):
                found, ttl = params[5], max(t, 1)
                break
        if self._cache is not None:
            self._ech[key] = (found, time.monotonic() + min(ttl, 86400))
        return found

                                                                               

    def _query_https(self, name: str, qtype: str = "A") -> list[str]:
        """DoH sunucusuna HTTPS GET isteği atar, A/AAAA kayıtları döner."""
        from ..security.openssl import client_context
        ctx = client_context(alpn=("http/1.1",))
        raw = create_connection((self._host, 443), timeout=self._timeout)
        sock = ctx.wrap_socket(raw, server_hostname=self._host)

        try:
            req = (
                f"GET {self._path}?{urlencode({'name': name, 'type': qtype})} HTTP/1.1\r\n"
                f"Host: {self._host}\r\n"
                f"Accept: application/dns-json\r\n"
                f"Connection: close\r\n\r\n"
            )
            sock.sendall(req.encode("ascii"))

            resp = b""
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                resp += chunk
        finally:
            sock.close()

                              
        if b"\r\n\r\n" not in resp:
            return []
        body = resp.split(b"\r\n\r\n", 1)[1]

                                             
        if b"\r\n" in body and body[:4].isalnum():
            try:
                parts  = body.split(b"\r\n")
                body   = b"".join(p for i, p in enumerate(parts) if i % 2 == 1)
            except Exception:
                pass

        try:
            data = json.loads(body)
        except Exception:
            return []

        ips = []
        for answer in data.get("Answer", []):
                          
            if answer.get("type") in (1, 28):
                ip = answer.get("data", "").strip()
                if ip:
                    ips.append(ip)
                ttl = answer.get("TTL", 300)

        return ips

                                                                               

    def resolve(self, host: str, qtype: str = "A", fallback: Optional[bool] = None) -> list[str]:
        """
        Host'u IP adresine çöz.
        Cache'te varsa direkt döner, yoksa DoH sorgular.
        DoH başarısız ve fallback=True ise sistem DNS kullanılır (``None``: kurucudaki ayar).
        """
                                
        try:
            socket.inet_pton(socket.AF_INET, host)
            return [host]
        except OSError:
            pass
        try:
            socket.inet_pton(socket.AF_INET6, host)
            return [host]
        except OSError:
            pass

                       
        if self._cache:
            cached = self._cache.get(host)
            if cached:
                return cached

                     
        try:
            ips = self._query_https(host, qtype)
            if ips:
                if self._cache:
                    self._cache.set(host, ips)
                return ips
        except Exception:
            pass

                              
        if self._fallback if fallback is None else fallback:
            try:
                info = socket.getaddrinfo(host, None, socket.AF_INET)
                ips  = list({r[4][0] for r in info})
                if ips and self._cache and fallback is None:
                    self._cache.set(host, ips, ttl=60)
                return ips
            except Exception:
                pass

        return []

    def resolve_one(self, host: str) -> Optional[str]:
        """İlk IP adresini döner veya None."""
        ips = self.resolve(host)
        return ips[0] if ips else None

    def cache_stats(self) -> dict:
        if not self._cache:
            return {"enabled": False}
        return {"enabled": True, "entries": len(self._cache)}

    def __repr__(self) -> str:
        return f"<DoHResolver provider={self._provider} cache={len(self._cache) if self._cache else 0}>"
