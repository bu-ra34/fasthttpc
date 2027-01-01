"""Fuzz hedeflerinin kısa, tekrarlanabilir koşusu ve bulunmuş hataların girdileri.

Uzun koşu: ``python -m fuzz --seconds 3600``. Bulunan girdi ``tests/fuzz_girdileri/<hedef>-<ad>``
olarak eklenir ve burada her seferinde yeniden denenir.
"""
import random
import time
import zlib
from pathlib import Path

import pytest

from fuzz import engine, load_targets

FOLDER = Path(__file__).parent / "fuzz_girdileri"
TARGETS = load_targets()
RUNS = {"tls12": 25, "tls13": 60, "tls13_sync": 60, "http1": 80, "http2": 150, "http3": 60, "quic_frames": 60,
        "quic_raw": 60}


@pytest.fixture(scope="module", params=sorted(TARGETS))
def target(request):
    t = TARGETS[request.param]
    t.setup()
    yield t
    t.teardown()


def check(target, data):
    _, e = engine.execute(target, data, limit=60)       # yavaş CI makinesi takılma sanılmasın
    if e is not None:
        raise AssertionError(f"{target.name}: {data!r}") from e


def test_bulunmus_girdiler(target):
    for path in sorted(FOLDER.glob(f"{target.name}-*")):
        check(target, path.read_bytes())


def test_tohumlar_ve_kisa_kosu(target):
    rng = random.Random(zlib.crc32(target.name.encode()))
    mutate = engine.Mutator(rng, target.tokens)
    corpus = target.seeds()
    for data in corpus:
        check(target, data)
    for _ in range(RUNS.get(target.name, 400)):
        check(target, mutate(rng.choice(corpus), rng.choice(corpus), target.limit))


def test_motor_eklenen_hatayi_bulur(tmp_path):
    """Motorun kendisi: iç içe koşulların ardındaki hata bulunmalı, kısaltılmalı, kaydedilmeli."""
    class Buggy(engine.Target):
        name = "buggy"
        allowed = (ValueError,)

        def seeds(self):
            return [b"aaaa"]

        def run(self, data):
            depth = 0
            for a, b in zip(data, b"\xffZ\0"):
                if a != b:
                    break
                depth += 1
            if depth == 3:
                raise IndexError("bulundu")
            return depth

    class NoCoverage:
        def take(self):
            return 0
    store = engine.Store(tmp_path, "buggy")
    stats = engine.fuzz(Buggy(), 0.2, store, 1, NoCoverage(), log=lambda _: None)
    assert stats["runs"] > 1 and stats["corpus"] >= 1
    store = engine.Store(tmp_path / "2", "buggy")
    rng, seen = random.Random(3), {}
    corpus, mutate = [b"aaaa"], engine.Mutator(rng)
    for _ in range(200_000):
        data = mutate(rng.choice(corpus), rng.choice(corpus), 64)
        hint, e = engine.execute(Buggy(), data)
        if e is not None:
            small = engine.shrink(Buggy(), data, engine.where(e), 2.0)
            assert small == b"\xffZ\0" and store.report(engine.where(e), small, e)
            assert not store.report(engine.where(e), small, e)
            return
        if hint not in seen:
            seen[hint] = True
            corpus.append(data)
    raise AssertionError("bulunamadı")


@pytest.mark.parametrize("yol", ["sistem", "bekci"])
def test_takilma_bulgudur(yol, monkeypatch):
    if yol == "bekci":                          # Windows: SIGALRM yok
        monkeypatch.delattr(engine.signal, "setitimer", raising=False)

    class Slow(engine.Target):
        def run(self, data):
            while data:
                pass
            return "bitti"
    _, e = engine.execute(Slow(), b"x", limit=0.05)
    assert isinstance(e, engine.Hang)
    for _ in range(50):                         # biten hedefin bekçisi sonradan yükselmez
        assert engine.execute(Slow(), b"", limit=0.01) == ("bitti", None)
    time.sleep(0.05)


@pytest.mark.parametrize("name,expected", [
    ("http1", 200), ("http2", (200, False)), ("tls13", (True, True)), ("tls13_sync", True),
    ("http3", "[(True, False, 'NoneType'), (False, True, 'NoneType')]")])
def test_ilk_tohum_gecerli_bir_konusma(name, expected):
    """Bozulacak konuşmanın kendisi geçerli olmazsa fuzz ilk denetimden öteye geçemez."""
    t = TARGETS[name]
    t.setup()
    try:
        assert engine.execute(t, t.seeds()[0], limit=60) == (expected, None)
    finally:
        t.teardown()
