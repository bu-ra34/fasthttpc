"""Ayrıştırıcıların her birine, sonra bütün istemciye bozuk sunucu verisi veren hedefler.

Her hedefin sözü aynıdır: girdi ne olursa olsun ya sonuç ya da o katmanın belgelenmiş hata
türü çıkar; takılma, ``IndexError`` gibi ham hatalar ve parçalanmaya göre değişen sonuç bulgudur.
"""
from __future__ import annotations

import asyncio
import atexit
import contextlib
import gzip
import os
import random
import re
import struct
import tempfile
import zlib
from typing import Any, Callable, Iterator

from .engine import Mismatch, Target

TARGETS: "dict[str, Target]" = {}


def register(cls: "type[Target]") -> "type[Target]":
    TARGETS[cls.name] = cls()
    return cls


def chunks(data: bytes, width: int = 2) -> "Iterator[bytes]":
    """``[uzunluk][bayt]`` dizisi; bozuk uzunluk kalanı verir."""
    at = 0
    while at < len(data):
        n = int.from_bytes(data[at:at + width], "big")
        at += width
        yield data[at:at + n]
        at += n


def pack(*parts: bytes, width: int = 2) -> bytes:
    return b"".join(len(p).to_bytes(width, "big") + p for p in parts)


def pieces(data: bytes, seed: int) -> "Iterator[bytes]":
    """Aynı baytların başka bir bölünüşü."""
    rng, at = random.Random(seed), 0
    while at < len(data):
        n = rng.choice((1, 1, 2, 3, 7, 50, 1000, 20000))
        yield data[at:at + n]
        at += n


def same(a: Any, b: Any, what: str) -> None:
    if a != b:
        raise Mismatch(f"{what}: {str(a)[:300]!r} != {str(b)[:300]!r}")


def outcome(f: "Callable[[], Any]", *errors: "type[BaseException]") -> Any:
    try:
        return f()
    except errors as e:
        return type(e).__name__


def temp_file(data: bytes) -> str:
    fd, path = tempfile.mkstemp(suffix=".pem")
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    atexit.register(os.unlink, path)
    return path


# ---------------------------------------------------------------- saf ayrıştırıcılar

@register
class Hpack(Target):
    name = "hpack"
    tokens = (b"\x82", b"\xbe", b"\x3f\xe1\x1f", b"\x20", b"\x40", b"\x00", b"\xff\xff\xff\xff\x0f")

    def setup(self) -> None:
        from fasthttpc.protocol import http2_parser as m
        self.m, self.allowed = m, (m.HpackDecodingError,)
        try:
            import hpack
            self.ref: Any = hpack
        except ImportError:
            self.ref = None

    def seeds(self) -> "list[bytes]":
        h = bytes.fromhex
        return [pack(h("828684410f7777772e6578616d706c652e636f6d"), h("828684be58086e6f2d6361636865")),
                pack(h("828684418cf1e3c2e5f23a6ba0ab90f4ff"), h("828684be5886a8eb10649cbf")),
                pack(h("3fe11f488264025885aec3771a4b"), h("4883640effc1c0bf"))]

    def run(self, data: bytes) -> Any:
        d = self.m.HpackDecoder()
        ref = self.ref.Decoder(max_header_list_size=1 << 30) if self.ref else None
        for block in chunks(data):
            got = d.decode(block)
            if ref is not None:
                try:
                    expected = [(bytes(n), bytes(v)) for n, v in ref.decode(block, raw=True)]
                except self.ref.HPACKError as e:
                    return "only ours", str(e)[:20]
                same([(n.encode("latin-1", "surrogateescape"), v.encode("latin-1", "surrogateescape"))
                      for n, v in got], expected, "hpack")
        return None


@register
class Qpack(Target):
    name = "qpack"
    tokens = (b"\x3f\xbd\x01", b"\xc0", b"\x80", b"\x10", b"\x50", b"\x20", b"\x02\x80", b"\x03\x81")

    def setup(self) -> None:
        from fasthttpc.http3 import qpack
        self.m, self.allowed = qpack, (qpack.QpackError,)

    def seeds(self) -> "list[bytes]":
        h = bytes.fromhex
        return [pack(h("000000510b2f696e6465782e68746d6c"[2:]), width=2),
                pack(h("003fbd01c00f7777772e6578616d706c652e636f6dc10c2f73616d706c652f70617468"), h("0103811011"),
                     h("004a637573746f6d2d6b65790c637573746f6d2d76616c7565"), h("0105008011c181"[2:])),
                pack(b"\x01\x00\x00\xd1\xd7\x50\x0aexample.com"[:-1])]

    def run(self, data: bytes) -> Any:
        def decode(split: bool) -> Any:
            d, out = self.m.Decoder(4096, 16, 65536), []
            for i, c in enumerate(chunks(data)):
                if c[:1] and not c[0] & 1:
                    for p in pieces(c[1:], i) if split else (c[1:],):
                        d.feed(p)
                    for s, section in d.unblocked():
                        out.append((s, d.decode(s, section)))
                    d.report_inserts()
                elif c and c[0] == 0xFF:
                    d.cancel(i * 4)
                else:
                    try:
                        out.append((i, d.decode(i * 4, c[1:])))
                    except self.m.Blocked:
                        out.append((i, "blocked"))
            return out, bytes(d.out)
        same(outcome(lambda: decode(False), *self.allowed), outcome(lambda: decode(True), *self.allowed), "qpack")
        return len(decode(False)[1]) > 3


@register
class WebSocket(Target):
    name = "websocket"
    tokens = (b"\x81", b"\x01", b"\x80", b"\x88\x02\x03\xe8", b"\x89\x00", b"\xc1", b"\x7e\x00\x80", b"\x7f" + bytes(7))

    def setup(self) -> None:
        from fasthttpc.exceptions import ProtocolError
        from fasthttpc.protocol import websocket
        self.m, self.allowed = websocket, (ProtocolError,)

    def seeds(self) -> "list[bytes]":
        c = zlib.compressobj(9, zlib.DEFLATED, -15)
        z = (c.compress(b"Hello" * 9) + c.flush(zlib.Z_SYNC_FLUSH))[:-4]
        return [b"\0\x81\x05Hello\x88\x02\x03\xe8", b"\0\x01\x03Hel\x89\x01x\x80\x02lo", b"\1\xc1" + bytes((len(z),)) + z,
                b"\2\xc1" + bytes((len(z),)) + z + b"\xc1" + bytes((len(z),)) + z, b"\0\x82\x7e\x01\x00" + bytes(256)]

    def run(self, data: bytes) -> Any:
        def talk(split: bool) -> Any:
            mode, body = data[0] if data else 0, data[1:]
            z = self.m.PerMessageDeflate(server_no_context_takeover=mode & 3 == 1) if mode & 3 else None
            core, out = self.m.WebSocketCore(z, max_size=1 << 20), []
            try:
                for p in pieces(body, len(body)) if split else (body,):
                    core.feed(p)
                    while (m := core.next_message()) is not None:
                        out.append(m)
                        if m[0] == 8 and core.closed:
                            return out, bytes(core.outgoing), None
            except self.allowed as e:
                return out, bytes(core.outgoing), type(e).__name__ + str(e)
            return out, bytes(core.outgoing), None

        def plain(r: Any) -> Any:                   # maske rastgele: çözülmüş çerçeveler karşılaştırılır
            sent, at = [], 0
            while at < len(r[1]):
                f, n = self.m.WebSocketFrame.parse(r[1][at:])
                sent.append((f.opcode, f.payload))
                at += n
            return r[0], sent, r[2]
        whole = talk(False)
        same(plain(whole), plain(talk(True)), "websocket")
        return whole[2] and whole[2][:60], min(len(whole[0]), 4)


@register
class Sse(Target):
    name = "sse"
    tokens = (b"data:", b"data: ", b"id:", b"event:", b"retry:", b"\n\n", b"\r\n\r\n", b"\r\r", b"\xef\xbb\xbf", b"\0", b": x")

    def setup(self) -> None:
        from fasthttpc.exceptions import DecodeError
        from fasthttpc.sse import EventStreamParser
        self.cls, self.allowed = EventStreamParser, (DecodeError,)

    def seeds(self) -> "list[bytes]":
        return [b"\xef\xbb\xbfid: 1\nevent: a\ndata: x\ndata: y\nretry: 10\n\n", b"data\r\n\r\n: yorum\rdata:\xc4\xb1\r\r"]

    def run(self, data: bytes) -> Any:
        def go(parts: "Any") -> Any:
            p = self.cls(4096)
            return [repr(e) for c in parts for e in p.feed(c)]
        whole = outcome(lambda: go((data,)), *self.allowed)
        same(whole, outcome(lambda: go(pieces(data, len(data))), *self.allowed), "sse")


@register
class Decoders(Target):
    name = "decoders"
    tokens = (b"\x1f\x8b\x08\0\0\0\0\0\0\x03", b"\x78\x9c", b"\x03\0", b"\xff\xff")
    CODINGS = ("gzip", "deflate", "gzip, deflate", "deflate, gzip", "x-gzip", "identity")

    def setup(self) -> None:
        from fasthttpc.exceptions import DecodeError
        from fasthttpc.streaming import IncrementalDecoder
        self.cls, self.allowed = IncrementalDecoder, (DecodeError,)

    def seeds(self) -> "list[bytes]":
        t = b"merhaba dunya " * 40
        raw = zlib.compressobj(9, zlib.DEFLATED, -15)
        return [b"\0" + gzip.compress(t, mtime=0), b"\1" + zlib.compress(t), b"\1" + raw.compress(t) + raw.flush(),
                b"\2" + zlib.compress(gzip.compress(t, mtime=0)), b"\3" + gzip.compress(zlib.compress(t), mtime=0),
                b"\0" + gzip.compress(t, mtime=0) * 2, b"\0" + gzip.compress(bytes(3 << 20), mtime=0)]

    def run(self, data: bytes) -> Any:
        coding = self.CODINGS[data[0] % len(self.CODINGS)] if data else "gzip"

        def go(parts: Any) -> bytes:
            d, out = self.cls(coding, 1 << 20), bytearray()
            for c in parts:
                out += d.decode(c)
            out += d.flush()
            if len(out) > 1 << 20:
                raise Mismatch(f"limit passed: {len(out)}")
            return bytes(out)
        whole = outcome(lambda: go((data[1:],)), *self.allowed)
        parts = outcome(lambda: go(pieces(data[1:], len(data))), *self.allowed)
        if isinstance(whole, bytes) or isinstance(parts, bytes):        # iki hata farklı türde olabilir
            same(whole, parts, "decoders")
        return type(whole), coding


@register
class TextHeaders(Target):
    """Sunucunun başlıklarında gelen metinler: Set-Cookie, Alt-Svc, WWW-Authenticate, Cache-Control, tarih."""
    name = "headers"
    tokens = (b"; ", b", ", b"=", b'"', b"\\", b"Max-Age=", b"Expires=", b"Domain=.", b"Path=/", b"Secure", b"SameSite=None",
              b"h3=\":443\"", b"ma=", b"clear", b"Digest ", b"nonce=", b"realm=", b"Basic ", b"max-age=", b"no-store",
              b"s-maxage", b"Wed, 09 Jun 2021 10:18:14 GMT", b"%", b"__Host-", b"persist=1")
    limit = 2048

    def setup(self) -> None:
        from fasthttpc import Headers, Response, auth, cache, cookies, retry, sse
        from fasthttpc.http3 import altsvc
        from fasthttpc.protocol import http1_parser, websocket
        from fasthttpc.exceptions import DecodeError, ProtocolError
        from fasthttpc.http3.altsvc import parse_alt_svc
        del altsvc, http1_parser
        self.Headers, self.Response, self.auth, self.cache, self.cookies = Headers, Response, auth, cache, cookies
        self.retry, self.sse, self.ws, self.parse_alt_svc = retry, sse, websocket, parse_alt_svc
        self.errors = (DecodeError, ProtocolError)

    def seeds(self) -> "list[bytes]":
        return [b"\0a=b; Path=/; Max-Age=10; Domain=.example.com; Secure; HttpOnly; SameSite=Lax",
                b"\0a=b; Expires=Wed, 09 Jun 2027 10:18:14 GMT", b"\0__Host-x=\"q\"; Secure; Path=/",
                b"\1h3=\":443\"; ma=86400; persist=1, h3-29=\"alt.example.com:8443\"; ma=10", b"\1clear",
                b"\2Digest realm=\"a, b\", nonce=\"c\\\"d\", qop=\"auth,auth-int\", algorithm=SHA-256, Basic realm=x",
                b"\3public, max-age=60, s-maxage=\"70\", no-cache=\"Set-Cookie, X\", stale-if-error=5",
                b"\4Wed, 09 Jun 2027 10:18:14 GMT", b"\x04120", b"\5text/html; charset=\"utf-8\"", b"\5text/plain; charset=zlib",
                b"\6permessage-deflate; server_max_window_bits=10; client_no_context_takeover",
                b"\7</a>; rel=\"next\"; title=x, <b>; rel=prev"]

    def run(self, data: bytes) -> Any:
        kind, text = data[0] % 8 if data else 0, data[1:].decode("latin-1")
        if kind == 0:
            c = self.cookies.parse_set_cookie(text, "www.example.com", "/a/b")
            jar = self.cookies.CookieJar()
            jar.update_from_headers([text], "www.example.com", "/a/b")
            sent = jar.header_for("www.example.com", "/a/b", True)
            if sent and ("\r" in sent or "\n" in sent or "\0" in sent):
                raise Mismatch(f"control character in Cookie: {sent!r}")
            fd, path = tempfile.mkstemp()
            os.close(fd)
            try:
                jar.save(path)
                other = self.cookies.CookieJar()
                other.load(path)
                kept = other.header_for("www.example.com", "/a/b", True)
            finally:
                os.unlink(path)
            if kept != sent and c is not None and c.expires_at is not None:
                same(sent, kept, "cookies.txt")
            return c is None, sent is None
        if kind == 1:
            got = self.parse_alt_svc(text)
            return got if got is None else min(len(got), 3)
        if kind == 2:
            got = self.auth.parse_challenges(text)
            return min(len(got), 3), sorted(k for _, p in got for k in p if k in ("nonce", "realm", "qop"))[:3].__str__()
        if kind == 3:
            h = self.Headers([("Cache-Control", text), ("Date", "Wed, 09 Jun 2027 10:18:14 GMT"), ("Age", text[:20])])
            d = self.cache._directives(h)
            life, age = self.cache._lifetime(h, d), self.cache._initial_age(h, 0.0)
            if (life is not None and life < 0) or age < 0:
                raise Mismatch(f"negative time {life} {age}")
            return tuple(k in d for k in ("max-age", "no-store", "private", "s-maxage", "no-cache")), life is None
        if kind == 4:
            v = self.retry.Retry.parse_retry_after(text)
            if v is not None and not v >= 0:
                raise Mismatch(f"Retry-After {v}")
            self.cache._http_date(text)
            return v is None
        if kind in (5, 7):
            r = self.Response(200, self.Headers([("Content-Type", text), ("Link", text), ("Content-Disposition", text)]),
                              b"\xff\xfea\xc4\xb1")
            out = (r.encoding.lower() in ("utf-8", "latin-1"), type(r.text).__name__)
            _ = r.links
            try:
                self.sse.check_content_type(text)
            except self.errors:
                pass
            return out
        try:
            return repr(self.ws.PerMessageDeflate.from_response([text]) is None)
        except self.errors as e:
            return str(e)[:20]


@register
class Urls(Target):
    """``Location`` ve kullanıcı adresleri, proxy adresleri."""
    name = "urls"
    tokens = (b"http://", b"https://", b"//", b"/../", b"@", b":", b"[::1]", b"%2f", b"%", b"?", b"#", b"\\", b"xn--", b":443",
              b"socks5://", "\u0130".encode(), b"\t")
    limit = 1024

    def setup(self) -> None:
        from fasthttpc import _api
        from fasthttpc.exceptions import HTTPError
        from fasthttpc.models.urls import URL
        from fasthttpc.transport.proxy import parse_proxy_url
        self.api, self.URL, self.proxy = _api, URL, parse_proxy_url
        self.allowed = (HTTPError, ValueError)

    def seeds(self) -> "list[bytes]":
        return [b"https://u:p@example.com:8443/a/../b?x=1#f", b"http://[::1]:80/", "https://örnek.com/ş?ı=ç".encode(),
                b"socks5://user:pa%40ss@127.0.0.1:1080", b"//host/path", b"../x?y", b"https://a.b/%zz%41"]

    def run(self, data: bytes) -> Any:
        text = data.decode("utf-8", "surrogateescape")
        outcome(lambda: self.proxy(text), *self.allowed)
        clean, _ = self.api.split_userinfo(text)
        u = self.URL(clean)
        path = u.raw_path.decode("ascii")
        if re.search(r"[^!-~]", u.host) or " " in path or "\r" in path or "\n" in path:
            raise Mismatch(f"bad request target: {u.host!r} {path!r}")
        return u.scheme in ("http", "https")


@register
class Dns(Target):
    name = "dns"
    tokens = (b"\xc0\x0c", b"\x00\x41", b"\x00\x05", b"\0", b"\x03www")

    def setup(self) -> None:
        from fasthttpc.protocol import dns_over_https as m
        from fasthttpc.security import ech
        self.m, self.ech, self.allowed = m, ech, (ValueError,)

    def seeds(self) -> "list[bytes]":
        q = self.m._dns_query("www.example.com", 65)
        name = q[12:-4]
        head = struct.pack("!6H", 0, 0x8180, 1, 2, 0, 0)
        rr = b"\xc0\x0c" + struct.pack("!HHIH", 65, 1, 60, 15) + b"\0\1\0" + struct.pack("!HH", 1, 3) + b"\x02h2" + struct.pack("!HH", 5, 1) + b"x"
        cname = b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 60, 2) + b"\xc0\x10"
        return [head + name + b"\0\x41\0\1" + cname + rr, head + name + b"\0\x41\0\1" + rr + rr, q]

    def run(self, data: bytes) -> Any:
        return min(len(self.m._https_records(data)), 3)


@register
class EchConfigs(Target):
    name = "ech"

    def setup(self) -> None:
        from fasthttpc.exceptions import HTTPError
        from fasthttpc.security import ech
        self.m, self.allowed = ech, (HTTPError, ValueError)

    def seeds(self) -> "list[bytes]":
        body = b"\x07" + struct.pack("!HH", 0x20, 32) + bytes(range(32)) + struct.pack("!HHHHH", 8, 1, 1, 1, 3) + b"\x40\x0bexample.com\0\0"
        one = struct.pack("!HH", 0xFE0D, len(body)) + body
        ee = struct.pack("!HHHH", len(one) + 6, 0xFE0D, len(one) + 2, len(one)) + one
        return [b"\0" + struct.pack("!H", len(one)) + one, b"\0" + struct.pack("!H", 2 * len(one)) + one * 2,
                b"\1" + b"\x08" + len(ee).to_bytes(3, "big") + ee]

    def run(self, data: bytes) -> Any:
        if data[:1] == b"\1":
            got = self.m.retry_configs(data[1:])
            return None if got is None else outcome(lambda: bool(self.m.select_config(got)), *self.allowed)
        c = self.m.select_config(data[1:])
        return c and self.m.valid_public_name(c.public_name)


# ---------------------------------------------------------------- HTTP/1.1, bütün istemci

class FeedSocket:
    """Sunucunun baytlarını verilen parçalarla sunan, yazılanı yutan soket."""

    def __init__(self, parts: "Any"):
        self.parts = [p for p in parts if p]
        self.sent = bytearray()

    def recv(self, n: int) -> bytes:
        if not self.parts:
            return b""
        p = self.parts.pop(0)
        if len(p) > n:
            self.parts.insert(0, p[n:])
        return p[:n]

    def sendall(self, data: Any) -> None:
        self.sent += data

    def send(self, data: Any) -> int:
        self.sent += data
        return len(data)

    def settimeout(self, t: Any) -> None: ...
    def setsockopt(self, *a: Any) -> None: ...
    def shutdown(self, *a: Any) -> None: ...
    def close(self) -> None: ...

    def gettimeout(self) -> float:
        return 5.0

    def fileno(self) -> int:
        return -1


class FeedStream:
    """``FeedSocket``'in asyncio karşılığı: okuyucu ve yazıcı."""

    def __init__(self, parts: "Any"):
        self.reader = asyncio.StreamReader()
        for p in parts:
            self.reader.feed_data(p)
        self.reader.feed_eof()
        self.sent = bytearray()
        self.transport = self

    def write(self, data: bytes) -> None:
        self.sent += data

    async def drain(self) -> None:
        await asyncio.sleep(0)

    def is_closing(self) -> bool:
        return False

    def get_extra_info(self, *a: Any) -> None:
        return None

    def close(self) -> None: ...
    def abort(self) -> None: ...

    async def wait_closed(self) -> None: ...


def summary(r: Any) -> Any:
    return r.status_code, list(r.headers.items()), r.content, r.http_version if hasattr(r, "http_version") else None


@register
class Http1(Target):
    name = "http1"
    tokens = (b"\r\n", b"\r\n\r\n", b"HTTP/1.1 200 OK\r\n", b"HTTP/1.1 100 Continue\r\n\r\n", b"HTTP/1.0 200\r\n", b"Content-Length: 5\r\n",
              b"Transfer-Encoding: chunked\r\n", b"0\r\n\r\n", b"5\r\nhello\r\n", b"Content-Encoding: gzip\r\n", b"Set-Cookie: a=b\r\n",
              b"Location: /x\r\n", b"HTTP/1.1 302 X\r\n", b"Connection: close\r\n", b": ", b";ext=1", b"Trailer: x\r\n", b"HTTP/1.1 204 X\r\n",
              b"HTTP/1.1 304 X\r\n", b"HTTP/1.1 401 X\r\nWWW-Authenticate: Basic\r\n")
    METHODS = ("GET", "HEAD", "POST", "GET")

    def setup(self) -> None:
        import logging
        import fasthttpc
        from fasthttpc import _backend
        from fasthttpc.transport import connection_pool
        logging.getLogger("fasthttpc").setLevel(logging.CRITICAL)
        self.f, self.pool, self.backend = fasthttpc, connection_pool, _backend
        self.allowed = (fasthttpc.HTTPError,)
        self.loop = asyncio.new_event_loop()

    def seeds(self) -> "list[bytes]":
        gz = gzip.compress(b"merhaba", mtime=0)
        return [b"\0HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
                b"\0HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n3;a=b\r\nabc\r\n0\r\nX: y\r\n\r\n",
                b"\1HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", b"\2HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 201 C\r\n\r\neof govde",
                b"\0HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n" % len(gz) + gz,
                b"\3HTTP/1.1 302 F\r\nLocation: /b\r\nContent-Length: 0\r\nSet-Cookie: a=b\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
                b"\0HTTP/1.1 204 N\r\n\r\n", b"\0HTTP/1.1 304 N\r\nETag: x\r\n\r\n",
                b"\0HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n%x\r\n" % len(gz) + gz + b"\r\n0\r\n\r\n"]

    def _sync(self, method: str, parts: Any) -> Any:
        real, used = self.pool.connect_infos, [False]

        def connect(*a: Any, **k: Any) -> Any:
            if used[0]:
                raise ConnectionRefusedError("second connection")
            used[0] = True
            return FeedSocket(parts)
        self.pool.connect_infos = connect
        try:
            with self.f.Session(trust_env=False, max_redirects=3, retries=0) as s:
                return summary(s.request(method, "http://127.0.0.1:9/a", data=b"x" if method == "POST" else None))
        except self.f.HTTPError as e:
            return type(e).__name__
        finally:
            self.pool.connect_infos = real

    async def _async(self, method: str, parts: Any) -> Any:
        real, used = self.backend.open_connection, [False]

        async def connect(*a: Any, **k: Any) -> Any:
            if used[0]:
                raise ConnectionRefusedError("second connection")
            used[0] = True
            st = FeedStream(parts)
            return st.reader, st
        self.backend.open_connection = connect
        try:
            async with self.f.AsyncSession(trust_env=False, max_redirects=3, retries=0) as s:
                return summary(await s.request(method, "http://127.0.0.1:9/a", data=b"x" if method == "POST" else None))
        except self.f.HTTPError as e:
            return type(e).__name__
        finally:
            self.backend.open_connection = real

    def run(self, data: bytes) -> Any:
        method, body = self.METHODS[data[0] % 4] if data else "GET", data[1:]
        a = self._sync(method, [body])
        b = self._sync(method, pieces(body, len(body)))
        c = self.loop.run_until_complete(self._async(method, pieces(body, 7)))
        # İkinci bağlantı gereken yönlendirme: fazladan gelen baytların ne zaman görüldüğü sonucu değiştirir.
        if "ConnectError" not in (a, b, c):
            same(a, b, "http1 split")
            same(a, c, "http1 async")
        return a if isinstance(a, str) else a[0]


# ---------------------------------------------------------------- HTTP/2

def h2_frames(data: bytes) -> bytes:
    """``[tür][bayrak][akış][uzunluk 2][yük]`` dizisini geçerli çerçeve sınırlarıyla yazar."""
    out, at = bytearray(), 0
    while at + 5 <= len(data):
        t, flags, s, n = data[at], data[at + 1], data[at + 2], int.from_bytes(data[at + 3:at + 5], "big")
        payload = data[at + 5:at + 5 + n]
        at += 5 + n
        sid = s if s < 250 else {250: 0x7FFFFFFF, 251: 0x80000001}.get(s, s << 20)
        out += len(payload).to_bytes(3, "big") + bytes((t % 12, flags)) + sid.to_bytes(4, "big") + payload
    return bytes(out)


def fr(t: int, flags: int, sid: int, payload: bytes = b"") -> bytes:
    return bytes((t, flags, sid)) + len(payload).to_bytes(2, "big") + payload


@register
class Http2(Target):
    """Çerçeve dizileri senkron ve async istemciye: sonuç aynı olmalı."""
    name = "http2"
    tokens = (fr(4, 0, 0), fr(4, 1, 0), fr(1, 4, 1, b"\x88"), fr(1, 5, 1, b"\x88"), fr(0, 1, 1, b"ab"), fr(0, 0, 1, b"ab"), fr(9, 4, 1, b"\x88"),
              fr(8, 0, 0, b"\0\0\0\1"), fr(8, 0, 1, b"\x7f\xff\xff\xff"), fr(3, 0, 1, b"\0\0\0\0"), fr(3, 0, 1, b"\0\0\0\x07"),
              fr(7, 0, 0, b"\0\0\0\1\0\0\0\0"), fr(6, 0, 0, bytes(8)), fr(5, 4, 1, b"\0\0\0\2\x82"), fr(1, 0xD, 1, b"\1\x88\0"), fr(1, 4, 3, b"\x88"),
              fr(4, 0, 0, b"\0\4\x7f\xff\xff\xff"), fr(4, 0, 0, b"\0\5\0\0\x40\0"), fr(4, 0, 0, b"\0\3\0\0\0\0"), fr(4, 0, 0, b"\0\1\0\0\0\0"))

    def setup(self) -> None:
        import logging
        import fasthttpc
        from fasthttpc.protocol import async_h2, sync_h2
        logging.getLogger("fasthttpc").setLevel(logging.CRITICAL)
        self.sync, self.async_ = sync_h2.Http2Connection, async_h2.AsyncHttp2Connection
        self.allowed = (fasthttpc.HTTPError, ConnectionError)
        self.loop = asyncio.new_event_loop()

    def seeds(self) -> "list[bytes]":
        lit = b"\x88\x0f\x0d\x025\x30"[:0] + b"\x88" + b"\x00\x0ccontent-type\x04text" + b"\x5c\x012"
        return [fr(4, 0, 0) + fr(1, 4, 1, b"\x88") + fr(0, 1, 1, b"merhaba"),
                fr(4, 0, 0, b"\0\3\0\0\0\x64\0\4\0\1\0\0") + fr(4, 1, 0) + fr(1, 0, 1, lit[:5]) + fr(9, 4, 1, lit[5:]) + fr(0, 9, 1, b"\1ok\0"),
                fr(1, 4, 1, b"\x08\x03100") + fr(1, 4, 1, b"\x88") + fr(0, 0, 1, b"x") + fr(1, 5, 1, b"\x00\x01t\x01v"),
                fr(6, 0, 0, b"12345678") + fr(8, 0, 0, b"\0\0\1\0") + fr(7, 0, 0, b"\0\0\0\1\0\0\0\0") + fr(1, 5, 1, b"\x8d"),
                fr(1, 0x25, 1, b"\0\0\0\0\x10\x88"), fr(3, 0, 1, b"\0\0\0\x0d")]

    def _headers(self, hs: Any) -> Any:
        return [(k, v) for k, v in (hs.items() if hasattr(hs, "items") else hs)]

    def _sync(self, wire: bytes) -> Any:
        feed = list(pieces(wire, len(wire)))

        class Sock:
            def send_record(self, d: Any, content_type: int = 23, use_app_keys: bool = True) -> None: ...

            def recv_record(self, skip_post_handshake: bool = False) -> Any:
                if not feed:
                    raise ConnectionResetError("end of input")
                return feed.pop(0), 23
        c = self.sync(Sock())
        try:
            status, hs, body = c.request("POST", "h.example", "/", [], b"g" * 10)
            return status, self._headers(hs), body
        except self.allowed as e:
            return self._kind(e)

    @staticmethod
    def _kind(e: BaseException) -> str:
        return "error"

    async def _async(self, wire: bytes) -> Any:
        feed = list(pieces(wire, 3))

        class Stream:
            closed = False

            async def read(self, n: int = -1) -> bytes:
                await asyncio.sleep(0)
                if not feed:
                    return b""
                p = feed.pop(0)
                if 0 <= n < len(p):
                    feed.insert(0, p[n:])
                    p = p[:n]
                return p

            async def readexactly(self, n: int) -> bytes:
                out = b""
                while len(out) < n:
                    p = await self.read(n - len(out))
                    if not p:
                        raise asyncio.IncompleteReadError(out, n)
                    out += p
                return out

            def write(self, d: Any) -> None: ...

            async def drain(self) -> None:
                await asyncio.sleep(0)

            def close(self) -> None: ...

            async def wait_closed(self) -> None: ...
        c = self.async_(Stream(), read_timeout=3, write_timeout=3)
        try:
            await c.start()
            r = await c.request("POST", "h.example", "/", [], b"g" * 10)
            return r.status, self._headers(r.headers), r.body
        except self.allowed as e:
            return self._kind(e)
        finally:
            with contextlib.suppress(*self.allowed):
                await c.close()

    def run(self, data: bytes) -> Any:
        wire = data[1:] if data[:1] == b"\xee" else h2_frames(data)
        a = self._sync(wire)
        b = self.loop.run_until_complete(self._async(wire))
        # Yanıt tamamlandıktan sonraki bozukluk yalnız birini etkileyebilir: iki başarı eşit olmalı.
        if a != "error" and b != "error":
            same(a, b, "http2 sync/async")
        return a if a == "error" else a[0], b == "error"


# ---------------------------------------------------------------- TLS

class Tamper:
    """Fuzz girdisini sahte sunucunun mesajlarına uygulanacak değişikliklere çevirir:
    ``[mesaj no][işlem][yer 2][uzunluk][bayt]``. Numaranın 0x20 biti mesajın türünü, 0x40
    biti (TLS 1.3) mesajı değil şifrelenecek kaydı, ikisi birden sunucunun yazdığı ham baytları
    değiştirir."""

    def __init__(self, data: bytes):
        self.ops: "dict[int, list[tuple[int, int, bytes]]]" = {}
        at = 0
        while at + 5 <= len(data) and len(self.ops) < 40:
            no, op, pos, n = data[at], data[at + 1], int.from_bytes(data[at + 2:at + 4], "big"), data[at + 4]
            self.ops.setdefault(no & 0x7F, []).append((op, pos, data[at + 5:at + 5 + n]))
            at += 5 + n
        self.count = self.records = self.flights = 0

    def message(self, hs: "Callable[[int, bytes], bytes]", kind: int, body: bytes) -> bytes:
        for op, pos, _ in self.ops.get(0x20 | self.count & 31, ()):
            kind = pos & 255
        return hs(kind, self(body))

    def record(self, seal: "Callable[..., bytes]", content: bytes, kind: int, pad: int = 0) -> bytes:
        before = after = b""
        for op, pos, value in self.ops.get(0x40 | self.records & 31, ()):
            k = op % 8
            if k == 0:
                kind = pos & 255
            elif k == 1:
                before += seal(value, pos & 255, op >> 3)
            elif k == 2:
                content = value
            elif k == 3:
                before += seal(content, kind)
            elif k == 4:                                        # şifresiz kayıt
                before += bytes((pos & 255,)) + b"\3\3" + len(value).to_bytes(2, "big") + value
            elif k == 5:
                pad = pos % 20000
            elif k == 6:
                at = pos % (len(content) + 1)
                before, content = before + seal(content[:at], kind), content[at:]
            else:
                after += seal(value, 22)
        self.records += 1
        return before + seal(content, kind, pad) + after

    def wire(self, data: bytes) -> bytes:
        self.flights += 1
        return self._edit(data, 0x60 | self.flights - 1 & 31)

    def __call__(self, body: bytes) -> bytes:
        self.count += 1
        return self._edit(body, self.count - 1 & 31)

    def _edit(self, body: bytes, no: int) -> bytes:
        b = bytearray(body)
        for op, pos, value in self.ops.get(no, ()):
            at = pos % (len(b) + 1)
            kind = op % 8
            if kind == 0:
                b[at:at + len(value)] = value
            elif kind == 1:
                b[at:at] = value
            elif kind == 2:
                del b[at:at + 1 + op // 8]
            elif kind == 3:
                del b[at:]
            elif kind == 4:
                b[:] = value
            elif kind == 5 and at < len(b):
                b[at] ^= 1 << op // 8 % 8
            elif kind == 6 and at + 2 <= len(b):                # uzunluk alanı
                n = int.from_bytes(b[at:at + 2], "big") + op // 8 - 16
                b[at:at + 2] = (n & 0xFFFF).to_bytes(2, "big")
            elif kind == 7:
                b += value
        return bytes(b)


def op(no: int, kind: int, pos: int, value: bytes = b"") -> bytes:
    return bytes((no, kind)) + pos.to_bytes(2, "big") + bytes((len(value),)) + value


TAMPERS = tuple(op(no, kind, pos) for no in (0, 1, 2, 3, 4) for kind, pos in ((2, 0), (3, 4), (142, 0), (134, 2), (5, 1))) + (
    op(0x22, 0, 13), op(0x21, 0, 11), op(0x20, 0, 1), op(0x23, 0, 20), op(0x40, 0, 23), op(0x42, 1, 21, b"\2\x28"), op(0x42, 1, 23, b"x"),
    op(0x41, 4, 20, b"\1"), op(0x41, 4, 21, b"\2\x28"), op(0x40, 2, 0), op(0x43, 5, 17000), op(0x42, 6, 9), op(0x45, 1, 22, b"\x18\0\0\1\1"),
    op(0x46, 1, 22, b"\x18\0\0\1\0"), op(0x45, 1, 21, b"\1\0"), op(0x45, 1, 22, b"\x0d\0\0\3\0\0\0"), op(0x46, 6, 2), op(0x45, 1, 20, b"\1"),
    op(0x60, 1, 0, b"\x14\3\3\0\1\1"), op(0x60, 1, 0, b"\x15\3\3\0\2\2\x28"), op(0x60, 1, 0, b"HTTP/1.1 400 Bad"), op(0x60, 0, 3, b"\xff\xff"),
    op(0x60, 1, 0, b"\x16\3\3\0\0"), op(0x60, 0, 0, b"\x17"), op(0x60, 3, 9), op(0x61, 1, 0, b"\x14\3\3\0\1\1"), op(0x60, 0, 1, b"\4"),
    op(1, 7, 0, b"\0\x10\0\0"), op(0, 7, 0, b"\0\x29\0\2\0\0"), op(5, 4, 0, b"\x18\0\0\1\1"), op(1, 1, 0, b"\0\x1c\0\2\x40\0"))


class _Tls(Target):
    limit = 512
    tokens = TAMPERS

    def setup(self) -> None:
        import logging
        import tls13_fakeserver as fake
        import fasthttpc
        from fasthttpc import tls13
        from fasthttpc.security import tls_adapter
        logging.getLogger("fasthttpc").setLevel(logging.CRITICAL)
        self.fake, self.tls13, self.adapter = fake, tls13, tls_adapter
        self.pki = fake.PKI("example.com")
        self.ca = temp_file(self.pki.ca_pem())
        self.hs, self.seal = fake.hs, fake._Dir.seal
        self.allowed = (fasthttpc.HTTPError,)

    def restore(self) -> None:
        self.fake.hs, self.fake._Dir.seal = self.hs, self.seal

    def server(self, flags: int, data: bytes) -> Any:
        """Her el sıkışma mesajının gövdesi ``Tamper``'dan geçer; özet de değişmiş mesajı
        kapsadığı için ``Finished`` doğru kalır ve bozukluk ayrıştırıcıya ulaşır."""
        tamper = Tamper(data)
        names = ["no_ccs", "coalesce", "cert_request", "trust_anchors", "split_records", "alps_new"]
        real = self.seal
        self.wire = tamper.wire
        self.fake.hs = lambda t, body: tamper.message(self.hs, t, body)
        self.fake._Dir.seal = lambda d, content, kind, pad=0: tamper.record(lambda *a: real(d, *a), content, kind, pad)
        return self.fake.FakeTLS13Server(
            self.pki, suite=(0x1301, 0x1302, 0x1303)[flags % 3], alpn=("h2", "http/1.1", None)[flags // 3 % 3],
            hrr_group=0x0017 if flags & 128 else None, tickets=flags % 2 + 1,
            tamper={n for i, n in enumerate(names) if flags >> 1 + i % 6 & 1 and i != 4 or i == 4 and flags % 7 == 6})

    def seeds(self) -> "list[bytes]":
        return [bytes((f,)) for f in (0, 1, 2, 4, 8, 12, 16, 32, 64, 128, 130)] + [
            bytes((f,)) + t for f in (0, 128) for t in TAMPERS]


@register
class Tls13(_Tls):
    """sans-IO TLS 1.3 istemcisi (async yol ve HTTP/3'ün temeli)."""
    name = "tls13"

    def run(self, data: bytes) -> Any:
        try:
            server = self.server(data[0] if data else 0, data[1:])
            conn = self.tls13.TLSClientConnection("example.com", "chrome_131", ca_path=self.ca)
            to_server, app = conn.initiate(), False
            for _ in range(8):
                try:
                    to_client = self.wire(server.receive(to_server)) if to_server else b""
                except Exception:                       # sunucu kendi bozduğu el sıkışmayı sürdüremedi
                    return "server"
                if server.state == "CONNECTED" and not app:
                    app = True
                    to_client += server.send_app(b"merhaba")
                if not to_client:
                    break
                for p in pieces(to_client, len(data)):
                    conn.receive_data(p)
                to_server = conn.data_to_send()
            return conn.handshake_complete, app
        finally:
            self.restore()


@register
class Tls13Sync(_Tls):
    """Senkron oturumun TLS 1.3 el sıkışması ve kayıt okuyucusu."""
    name = "tls13_sync"

    def run(self, data: bytes) -> Any:
        try:
            server = self.server(data[0] if data else 0, data[1:])
            broken: "list[bool]" = []
            wire = self.wire

            class Sock(FeedSocket):
                def sendall(self, d: Any) -> None:
                    try:
                        self.parts += [p for p in pieces(wire(server.receive(bytes(d))), len(data))]
                        if server.state == "CONNECTED" and not self.sent:
                            self.sent += b"1"
                            self.parts.append(server.send_app(b"merhaba"))
                    except Exception:
                        broken.append(True)

                def send(self, d: Any) -> int:
                    self.sendall(d)
                    return len(d)

                def getpeername(self) -> Any:
                    return ("127.0.0.1", 443)
            result = self.adapter.TLSAdapter.negotiate(Sock([]), "example.com", "chrome_131", ca_path=self.ca)
            sock = result if hasattr(result, "recv_record") else result[0]
            if hasattr(sock, "recv_record"):
                return bytes(sock.recv_record(skip_post_handshake=True)[0]) == b"merhaba"
            return type(sock).__name__
        except OSError as e:                            # Session bunları HTTPError'a çevirir
            return type(e).__name__
        finally:
            self.restore()


@register
class TlsMessages(Target):
    """El sıkışma mesajı ayrıştırıcıları tek tek (TLS 1.2 dahil)."""
    name = "tls_messages"
    tokens = (b"\0\x2b\0\2\3\4", b"\0\x33", b"\0\x10\0\5\0\3\2h2", b"\0\0", b"\0\x17\0\0", b"\xff\x01\0\1\0", b"\0\x0d\0\4\0\2\4\3", b"\x2a\x86\x48")

    def setup(self) -> None:
        import tls13_fakeserver as fake
        from fasthttpc.exceptions import HTTPError
        from fasthttpc.security import cert_validator as cv, keyshare, mtls, session_tickets as st, tls12, tls_adapter as ta
        from fasthttpc import tls_crafter as tc
        from fasthttpc.tls13 import connection as c13
        pki = fake.PKI("example.com")
        self.ca = temp_file(pki.ca_pem())
        certs = b"".join(len(d).to_bytes(3, "big") + d + b"\0\0" for d in pki.chain_der())
        certs12 = b"".join(len(d).to_bytes(3, "big") + d for d in pki.chain_der())
        hs, ext = fake.hs, fake.ext
        sh_ext = ext(43, b"\3\4") + ext(51, b"\0\x1d\0\x20" + bytes(32))
        sh = b"\3\3" + bytes(range(32)) + b"\x20" + bytes(32) + b"\x13\1\0" + len(sh_ext).to_bytes(2, "big") + sh_ext
        sh12_ext = ext(23, b"") + ext(0xFF01, b"\0") + ext(16, b"\0\3\2h2") + ext(11, b"\1\0")
        sh12 = b"\3\3" + bytes(range(32)) + b"\0\xc0\x2f\0" + len(sh12_ext).to_bytes(2, "big") + sh12_ext
        hrr_ext = ext(43, b"\3\4") + ext(51, b"\0\x17") + ext(44, b"\0\2ab")
        hrr = b"\3\3" + fake.HRR_RANDOM + b"\0\x13\1\0" + len(hrr_ext).to_bytes(2, "big") + hrr_ext
        ee = ext(16, b"\0\3\2h2") + ext(28, b"\x40\1") + ext(17613, b"")
        cr = ext(13, b"\0\4\4\3\x08\4") + ext(47, b"\0\4\0\2\x30\0")
        from fasthttpc.tls_crafter import TLSImpersonator
        hello = TLSImpersonator("example.com", profile="chrome_131")
        made = hello.build_client_hello()
        raw = made[0] if isinstance(made, tuple) else made
        ch = tls12.parse_client_hello(bytes(raw)[5:])
        ske = b"\3\0\x1d\x20" + bytes(32) + b"\4\3\0\4abcd"
        self.cases: "list[tuple[Callable[[bytes], Any], bytes]]" = [
            (ta.parse_server_hello, hs(2, sh)),
            (lambda m: keyshare.parse_hrr(m[4:]), hs(2, hrr)),
            (c13.parse_alpn, hs(8, len(ee).to_bytes(2, "big") + ee)),
            (c13.parse_record_size_limit, hs(8, len(ee).to_bytes(2, "big") + ee)),
            (ta._parse_record_size_limit, hs(8, len(ee).to_bytes(2, "big") + ee)),
            (tc.encrypted_extensions_types, hs(8, len(ee).to_bytes(2, "big") + ee)),
            (lambda m: cv.validate_server_certificate(m, "example.com", ca_path=self.ca), hs(11, b"\0" + len(certs).to_bytes(3, "big") + certs)),
            (st.parse_new_session_ticket, hs(4, struct.pack("!II", 3600, 7) + b"\1\0\0\3abc\0\0")),
            (mtls.parse_certificate_request_13, hs(13, b"\0" + len(cr).to_bytes(2, "big") + cr)),
            (mtls.parse_certificate_request_12, hs(13, b"\2\1\x40\0\4\4\3\x08\4\0\4\0\2\x30\0")),
            (lambda m: tls12.parse_server_hello_12(m, ch), hs(2, sh12)),
            (tls12.parse_certificate_chain, hs(11, len(certs12).to_bytes(3, "big") + certs12)),
            (tls12.parse_certificate_status, hs(22, b"\1\0\0\3abc")),
            (tls12.parse_server_key_exchange, hs(12, ske)),
            (ta.parse_key_update, hs(24, b"\0")),
        ]
        self.allowed = (HTTPError, ValueError, cv.CertificateValidationError)

    def seeds(self) -> "list[bytes]":
        return [bytes((i,)) + seed for i, (_, seed) in enumerate(self.cases)]

    def run(self, data: bytes) -> Any:
        parse, _ = self.cases[data[0] % len(self.cases)] if data else self.cases[0]
        parse(data[1:])
        return data[:1]


@register
class Tls12(Target):
    """TLS 1.2 istemcisi, elle yürütülen sunucuya karşı (iş parçacıklı)."""
    name = "tls12"
    limit = 512
    tokens = TAMPERS
    timeout = 20.0

    def setup(self) -> None:
        import logging
        import tls12_servers as fake
        import fasthttpc
        from fasthttpc.security.tls_adapter import TLSAdapter
        logging.getLogger("fasthttpc").setLevel(logging.CRITICAL)
        self.fake, self.negotiate = fake, TLSAdapter.negotiate
        self.pki = fake.PKI12()
        self.ca = temp_file(self.pki.ca_pem())
        self.hs = fake.hs
        self.allowed = (fasthttpc.HTTPError,)

    def seeds(self) -> "list[bytes]":
        return [bytes((f,)) for f in range(8)] + [b"\0" + t for t in TAMPERS]

    def run(self, data: bytes) -> Any:
        import socket
        import threading
        flags, tamper = data[0] if data else 0, Tamper(data[1:])
        self.fake.hs = lambda t, body: tamper.message(self.hs, t, body)
        a, b = socket.socketpair()
        a.settimeout(0.5)                       # kısaltılmış mesaj iki ucu da bekletir: süre aşımı beklenen sonuç
        server = self.fake.Fake12Server(self.pki, suite=(0xC02F, 0xC030, 0xCCA8, 0xC02B)[flags % 4] if flags < 128 else 0xC02F,
                                        alpn="h2" if flags & 4 else None, split_flight=bool(flags & 8), ticket=not flags & 16)
        t = threading.Thread(target=server.serve, args=(b,), daemon=True)
        t.start()
        try:
            r = self.negotiate(a, self.fake.HOST, "chrome_131", ca_path=self.ca)
            return type(r).__name__
        except OSError as e:
            return type(e).__name__
        finally:
            a.close()
            t.join(10)
            self.fake.hs = self.hs


# ---------------------------------------------------------------- QUIC ve HTTP/3
# test_quic.Peer: 1-RTT anahtarlarını bilen, el ile kurulan sunucu


@register
class QuicFrames(Target):
    """El sıkışması bitmiş bağlantıya doğru şifrelenmiş ama bozuk çerçeveler."""
    name = "quic_frames"
    tokens = (b"\x01", b"\x02\0\0\0\0", b"\x03\5\0\1\2\1\1\0\0\0", b"\x04\3\0\1", b"\x05\3\0", b"\x06\0\4\4\0\0\0", b"\x07\1x", b"\x0a\3\1x",
              b"\x0b\3\1x", b"\x0f\3\0\1x", b"\x10\x80\1\0\0", b"\x11\0\x44\0", b"\x12\x20", b"\x13\1", b"\x14\0", b"\x15\0\0", b"\x16\1",
              b"\x18\1\0\x08abcdefgh" + bytes(16), b"\x19\0", b"\x1a12345678", b"\x1b12345678", b"\x1c\0\0\0", b"\x1d\0\0", b"\x1e",
              b"\xff", b"\xbf\xff\xff\xff", b"\x40\x40", b"\x0e\3\x7f\xff\1x")
    limit = 4096

    def setup(self) -> None:
        import test_quic
        from fasthttpc.http3.quic.connection import QuicError
        self.q, self.allowed = test_quic, (QuicError,)

    def seeds(self) -> "list[bytes]":
        return [pack(*self.tokens[i:i + 5]) for i in range(0, len(self.tokens), 3)] + [pack(t) for t in self.tokens]

    def run(self, data: bytes) -> Any:
        p = self.q.Peer()
        q = p.q
        sid = q.open_stream()
        q.send(sid, b"istek" * 50, True)
        q.open_stream(unidirectional=True)
        p.take()
        for frames in chunks(data):
            p.now += 0.01
            p.send(frames[:1200])
            q.transmit(p.now)
            if q.closed:
                break
            when = q.deadline()
            if when is not None and when <= p.now + 0.01:
                q.handle_timer(p.now + 0.01)
        for _ in range(4):                              # zamanlayıcılar sonsuz döngüye girmemeli
            when = q.deadline()
            if when is None:
                break
            p.now = max(p.now, when)
            q.handle_timer(p.now)
            sent = q.transmit(p.now)
            if len(sent) > 200:
                raise Mismatch(f"{len(sent)} datagrams at once")
            after = q.deadline()
            if after is not None and after <= p.now and not sent and not q.closed:
                raise Mismatch("timer does not advance")
        if q.closed is None:
            return "open"
        return q.closed.code if 0 <= q.closed.code < 0x20 else "other"


@register
class QuicDatagrams(Target):
    """Şifresi çözülemeyen ham datagramlar: bağlantı durumu değişmemeli."""
    name = "quic_raw"

    def setup(self) -> None:
        import test_quic
        from fasthttpc.http3.quic.connection import QuicConnection
        from fasthttpc.http3 import fingerprint
        from fasthttpc.http3.quic import packet
        self.q, self.cls, self.fp, self.pk = test_quic, QuicConnection, fingerprint, packet

    def seeds(self) -> "list[bytes]":
        h = bytes.fromhex
        retry = h("ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba")
        vn = b"\x80\0\0\0\0\0\x08abcdefgh\0\0\0\1\x1a\x2a\x3a\x4a"
        initial = b"\xc0\0\0\0\1\0\x08SRVCIDxx\0\x44\0" + bytes(1030)
        return [b"\0" + pack(retry), b"\0" + pack(vn), b"\0" + pack(initial), b"\1" + pack(b"\x40abcdef" + bytes(40)), b"\2" + pack(b"\6\0\4\2\0\0\0")]

    def run(self, data: bytes) -> Any:
        mode = data[0] % 3 if data else 0
        if mode == 1:
            p = self.q.Peer()
            for d in chunks(data[1:]):
                p.q.receive(d, 1.0)
            if p.q.closed is not None and not any(d[-16:] == b"T" * 16 for d in chunks(data[1:])):
                raise Mismatch(f"unauthenticated datagram closed the connection: {p.q.closed}")
            return None
        q = self.cls("h.example", "chrome_158", self.fp.browser_for("chrome_158"))
        q.start(0.0)
        q.transmit(0.0)
        if mode == 0:
            for d in chunks(data[1:]):
                q.receive(d, 0.1)
                q.transmit(0.1)
        else:                                           # Initial anahtarı herkesçe bilinir
            _, keys = self.pk.initial_keys(q.dcid)
            for n, frames in enumerate(chunks(data[1:])):
                head = bytearray(b"\xc1\0\0\0\1") + bytes((len(q.scid),)) + q.scid + b"\x06SRVCID\0"
                body = frames[:1100].ljust(20, b"\0")
                head += (0x4000 | len(body) + 18).to_bytes(2, "big") + n.to_bytes(2, "big")
                q.receive(self.pk.protect(keys, head, n, 2, body), 0.1)
                q.transmit(0.1)
        return q.closed is not None


@register
class Http3(Target):
    """Kendi HTTP/3 istemcimiz: kontrol, QPACK ve istek akışlarında bozuk veri."""
    name = "http3"
    tokens = (b"\0", b"\x04\0", b"\x04\5\1\x50\0\x07\x10", b"\x07\1\0", b"\x0d\1\0", b"\1\3\0\0\xd9", b"\0\2ok", b"\x05\0", b"\x21\0", b"\x03\0",
              b"\x3f\xbd\x01", b"\x02", b"\x03", b"\1\5\0\0\xd9\x54\0", b"\x40\x54")

    def setup(self) -> None:
        import test_quic
        from fasthttpc.http3.client import BrowserH3Core
        self.q, self.cls = test_quic, BrowserH3Core

    def seeds(self) -> "list[bytes]":
        s = lambda no, fin, d: bytes((no, fin)) + len(d).to_bytes(2, "big") + d     # noqa: E731
        control = s(1, 0, b"\0\x04\x05\1\x50\0\x07\x10")
        return [control + s(0, 1, b"\1\3\0\0\xd9\0\2ok"), control + s(0, 0, b"\1\3\0\0\xd9") + s(0, 1, b"\0\1o\0\1k"),
                control + s(2, 0, b"\2\x3f\xbd\1\x41a\1b") + s(0, 1, b"\1\4\2\0\xd9\x80"), control + s(1, 0, b"\7\1\0") + s(0, 1, b""),
                control + s(0, 1, b"\1\4\2\0\xd9\x80") + s(2, 0, b"\2\x3f\xbd\1\x41a\1b"), control + s(3, 0, b"\x40\x21xyz") + s(0, 2, b"")]

    def run(self, data: bytes) -> Any:
        p = self.q.Peer()
        core = make_h3(self.cls, p.q)
        streams = [core.send_request("GET", "h.example", "/", []), core.send_request("POST", "h.example", "/", [], b"x")]
        p.take()
        offsets: "dict[int, int]" = {}
        ids = [streams[0].stream_id, 3, 7, 11, streams[1].stream_id, 15]
        at = 0
        while at + 4 <= len(data) and not core.closed:
            no, fin, n = data[at] % 6, data[at + 1], int.from_bytes(data[at + 2:at + 4], "big") % 1100
            d = data[at + 4:at + 4 + n]
            at += 4 + n
            sid, off = ids[no], offsets.get(ids[no], 0)
            frame = b"\4" + self.q.put_varint(sid) + b"\x41\0" + self.q.put_varint(off) if fin == 2 else self.q.stream(sid, off, d, bool(fin & 1))
            offsets[sid] = off + len(d)
            p.q.receive(p.packet(frame), 1.0)
            core._pump()
            p.q.transmit(1.0)
        return [(st.ended, st.headers is None, type(st.error).__name__) for st in streams].__str__()


def make_h3(cls: Any, quic: Any) -> Any:
    from fasthttpc.http3.fingerprint import browser_for
    core = cls("h.example", 443, ca_path=None, impersonate="chrome_158", browser=browser_for("chrome_158"), clock=lambda: 1.0)
    core.quic = quic
    core._open_control_streams()
    core.handshake_done = True
    return core
