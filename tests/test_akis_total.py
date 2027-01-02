"""``Timeout.total`` akış (``stream=True``) gövdesini de kapsar: senkron/async, HTTP/1.1 ve HTTP/2."""
import asyncio
import time

import pytest

from app_server import AppServer
from fasthttpc import AsyncSession, ReadTimeout, Session, Timeout, TotalTimeout

imps = pytest.mark.parametrize("imp", ["chrome", None])


@pytest.fixture(params=["h1", "h2"])
def srv(request):
    s = AppServer(lambda r: (200, [], [b"x" * 100] * (3 if r.path == "/kisa" else 30)), request.param, piece_delay=0.05)
    yield s
    s.close()


def _sync(srv, imp, tmo, path="/", before=0.0, **kw):
    with Session(impersonate=imp, verify=srv.ca_path, **kw) as s:
        r = s.get(srv.base + path, stream=True, timeout=tmo)
        time.sleep(before)
        n = sum(map(len, r.iter_raw()))
        assert s.get(srv.base + "/kisa", timeout=Timeout(read=5)).status_code == 200       # süre sızmadı
        return n


async def _async(srv, imp, tmo, path="/", before=0.0, **kw):
    async with AsyncSession(impersonate=imp, verify=srv.ca_path, **kw) as s:
        r = await s.get(srv.base + path, stream=True, timeout=tmo)
        await asyncio.sleep(before)
        n = sum([len(c) async for c in r.aiter_raw()])
        assert (await s.get(srv.base + "/kisa", timeout=Timeout(read=5))).status_code == 200
        return n


def call(mode, *a, **kw):
    return _sync(*a, **kw) if mode == "sync" else asyncio.run(_async(*a, **kw))


@pytest.mark.parametrize("mode", ["sync", "async"])
@imps
def test_damla_damla_gelen_govdeyi_total_keser(mode, imp, srv):
    t = time.perf_counter()
    with pytest.raises(TotalTimeout):
        call(mode, srv, imp, Timeout(connect=5, read=5, total=0.5))
    assert 0.4 < time.perf_counter() - t < 1.5
    with pytest.raises(TotalTimeout):                       # okumalar arasında geçen süre de sayılır
        call(mode, srv, imp, Timeout(connect=5, read=5, total=0.5), "/kisa", before=0.6)


@pytest.mark.parametrize("mode", ["sync", "async"])
@imps
def test_suresinde_biten_ve_total_verilmeyen_akis(mode, imp, srv):
    assert call(mode, srv, imp, Timeout(connect=5, read=5, total=5), "/kisa") == 300
    assert call(mode, srv, imp, Timeout(connect=5, read=0.5)) == 3000                     # ~1,5 sn sürer


@pytest.mark.parametrize("mode", ["sync", "async"])
def test_read_dolarsa_neden_total_degil(mode):
    s = AppServer(lambda r: (200, [], [b"x"] * 3), "h1", piece_delay=1)
    with pytest.raises(ReadTimeout) as e:
        call(mode, s, "chrome", Timeout(connect=5, read=0.3, total=30))
    assert not isinstance(e.value, TotalTimeout)
    s.close()


def test_trio_altinda(srv):
    anyio = pytest.importorskip("anyio")
    pytest.importorskip("trio")

    async def go():
        async with AsyncSession(verify=srv.ca_path) as s:
            r = await s.get(srv.base + "/", stream=True, timeout=Timeout(read=5, total=0.5))
            with pytest.raises(TotalTimeout):
                async for _ in r.aiter_raw():
                    pass
            assert (await s.get(srv.base + "/kisa")).status_code == 200
    anyio.run(go, backend="trio")
