"""Server-Sent Events: ayrıştırma (WHATWG) ve senkron/async akış, h1 ve h2."""
from __future__ import annotations

import asyncio
import random
import time

import pytest

import fasthttpc as fh
from app_server import AppServer
from fasthttpc import AsyncSession, MockTransport, Response, ServerSentEvent, Session
from fasthttpc.sse import EventStreamParser

CT = [("Content-Type", "text/event-stream; charset=utf-8")]

# (akış, beklenen olaylar) — örnekler WHATWG HTML §9.2.6'dandır.
CASES = [
    (b"data: YHOO\ndata: +2\ndata: 10\n\n", [ServerSentEvent(data="YHOO\n+2\n10")]),
    (b": test stream\n\ndata: first event\nid: 1\n\ndata:second event\nid\n\ndata:  third event\n\n",
     [ServerSentEvent(data="first event", id="1"), ServerSentEvent(data="second event"),
      ServerSentEvent(data=" third event")]),
    (b"data\n\ndata\ndata\n\ndata:", [ServerSentEvent(data=""), ServerSentEvent(data="\n")]),
    (b"data:test\n\ndata: test\n\n", [ServerSentEvent(data="test")] * 2),
    (b"\xef\xbb\xbfevent: a\r\ndata: 1\r\n\r\nevent: b\rdata: 2\r\r",
     [ServerSentEvent("a", "1"), ServerSentEvent("b", "2")]),
    (b"id: 7\ndata: x\n\ndata: y\n\n", [ServerSentEvent(data="x", id="7"), ServerSentEvent(data="y", id="7")]),
    (b"id: 7\ndata: x\n\nid: a\0b\ndata: y\n\n",                     # NUL içeren kimlik yok sayılır
     [ServerSentEvent(data="x", id="7"), ServerSentEvent(data="y", id="7")]),
    (b"retry: 1500\ndata: x\n\nretry: 15x\ndata: y\n\n",
     [ServerSentEvent(data="x", retry=1500), ServerSentEvent(data="y")]),
    (b"event: yalniz\n\ndata: x\n\n", [ServerSentEvent(data="x")]),    # verisiz blok olay değildir
    (b"foo: bar\ndata: x:y\n\n", [ServerSentEvent(data="x:y")]),
    (b"data: bitmemis olay\n", []),
    ("data: ğüş €\n\n".encode(), [ServerSentEvent(data="ğüş €")]),
    (b"data: \xff\n\n", [ServerSentEvent(data="\ufffd")]),
]


@pytest.mark.parametrize("raw,expected", CASES)
def test_ayristirma_her_bolunmede_ayni(raw, expected):
    """Parça sınırı nereye düşerse düşsün (bayt bayt dahil) aynı olaylar çıkar."""
    def parse(pieces):
        p = EventStreamParser()
        return [e for c in pieces for e in p.feed(c)]

    assert parse([raw]) == expected
    assert parse([raw[i:i + 1] for i in range(len(raw))]) == expected
    rnd = random.Random(1)
    for _ in range(50):
        cuts = sorted(rnd.randrange(len(raw) + 1) for _ in range(3))
        assert parse([raw[a:b] for a, b in zip([0, *cuts], [*cuts, len(raw)])]) == expected


def test_cr_ile_biten_olay_lf_beklemeden_verilir():
    p = EventStreamParser()
    assert p.feed(b"data: 1\r\n\r") == [ServerSentEvent(data="1")]
    assert p.feed(b"\ndata: 2\r\n\r\n") == [ServerSentEvent(data="2")]


def test_sonsuz_satir_ve_olay_sinirlanir():
    p = EventStreamParser(max_event_bytes=1000)
    with pytest.raises(fh.DecodeError, match="limit of 1000"):
        p.feed(b"data: " + b"x" * 2000)
    p = EventStreamParser(max_event_bytes=1000)
    with pytest.raises(fh.DecodeError, match="limit of 1000"):
        for _ in range(100):
            p.feed(b"data: " + b"x" * 20 + b"\n")
    p = EventStreamParser(max_event_bytes=1000)      # sınır olay başınadır, akış başına değil
    assert sum(len(p.feed(b"data: " + b"x" * 500 + b"\n\n")) for _ in range(50)) == 50


def test_json():
    assert ServerSentEvent(data='{"a": [1, 2]}').json() == {"a": [1, 2]}


@pytest.mark.parametrize("kind", ["plain", "h1", "h2"])
@pytest.mark.parametrize("mode", ["sync", "async"])
def test_olaylar_aninda_gelir(kind, mode):
    """Olaylar akış bitmeden, geldikleri anda verilir."""
    pieces = [b"data: 0\n", b"\nevent: t\ndata: 1\n\n", b"data: 2\n\n"]
    srv = AppServer(lambda r: (200, CT, pieces), kind, piece_delay=0.15)
    base = f"{'http' if kind == 'plain' else 'https'}://localhost:{srv.port}/"
    times, events = [], []

    def see(ev):
        times.append(time.monotonic())
        events.append((ev.event, ev.data))

    async def go():
        async with AsyncSession(verify=srv.verify, timeout=10) as s:
            async with s.stream("GET", base) as r:
                async for ev in r.aiter_sse():
                    see(ev)
    try:
        if mode == "async":
            asyncio.run(go())
        else:
            with Session(verify=srv.verify, timeout=10) as s, s.get(base, stream=True) as r:
                for ev in r.iter_sse():
                    see(ev)
    finally:
        srv.close()
    assert events == [("message", "0"), ("t", "1"), ("message", "2")]
    assert times[2] - times[1] > 0.08          # üçüncüsü beklenirken ikincisi verilmişti


@pytest.mark.parametrize("headers", [{"Content-Type": "text/html"}, {}])
def test_olay_akisi_olmayan_yanit_acik_hata(headers):
    t = MockTransport(lambda req: Response(200, headers, b"<h1>data: x</h1>\n\n"))
    with Session(transport=t) as s:
        with pytest.raises(fh.DecodeError, match="text/event-stream"):
            list(s.get("https://ornek.test/").iter_sse())


def test_akissiz_yanitta_da_calisir():
    t = MockTransport(lambda req: Response(200, dict(CT), b"data: 1\n\ndata: 2\n\n"))
    with Session(transport=t) as s:
        assert [e.data for e in s.get("https://ornek.test/").iter_sse()] == ["1", "2"]
