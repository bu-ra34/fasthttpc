"""Kapsam güdümlü bozma motoru.

Yeni bir satıra, dala ya da yeni bir hata mesajına ulaşan girdi tohumlara katılır ve sonraki
girdiler ondan türetilir. Kapsam ``sys.monitoring`` ile ölçülür (Python 3.12+): bir yer ilk
görüldüğünde izlemesi kapatılır, bu yüzden ısındıktan sonra neredeyse bedavadır. Daha eski
Python'da yalnız hata mesajları yol gösterir.
"""
from __future__ import annotations

import ctypes
import hashlib
import os
import random
import re
import signal
import sys
import threading
import time
import traceback
from pathlib import Path
from types import CodeType
from typing import Any, Callable, Iterator, Optional

PACKAGE = str(Path(__file__).resolve().parent.parent / "fasthttpc")
INTERESTING = (0, 1, 2, 3, 4, 5, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128, 191, 192, 254, 255)


class Hang(BaseException):
    """Girdi süresinde bitmedi (``except Exception`` yakalamasın diye BaseException)."""


class Mismatch(AssertionError):
    """Aynı girdinin iki işlenişi farklı sonuç verdi."""


class Coverage:
    def __init__(self) -> None:
        self.new = 0
        self.total = 0
        self.mon: Any = getattr(sys, "monitoring", None)
        if self.mon is None:
            return
        m, ev = self.mon, self.mon.events
        m.use_tool_id(m.COVERAGE_ID, "fasthttpc-fuzz")
        kinds = [ev.LINE]
        if hasattr(ev, "BRANCH_LEFT"):                  # 3.14: her yön ayrı kapatılabilir
            kinds += [ev.BRANCH_LEFT, ev.BRANCH_RIGHT]
        for kind in kinds:
            m.register_callback(m.COVERAGE_ID, kind, self._hit)
        m.set_events(m.COVERAGE_ID, sum(kinds))

    def _hit(self, code: CodeType, *_: Any) -> Any:
        if code.co_filename.startswith(PACKAGE):
            self.new += 1
        return self.mon.DISABLE

    def take(self) -> int:
        n, self.new = self.new, 0
        self.total += n
        return n

    def close(self) -> None:
        if self.mon is not None:
            self.mon.set_events(self.mon.COVERAGE_ID, 0)
            self.mon.free_tool_id(self.mon.COVERAGE_ID)


class Mutator:
    def __init__(self, rng: random.Random, tokens: "tuple[bytes, ...]" = ()):
        self.rng, self.tokens = rng, tokens

    def __call__(self, data: bytes, other: bytes, limit: int = 1 << 16) -> bytes:
        rng, b = self.rng, bytearray(data)
        for _ in range(1 << rng.randrange(5)):
            self._one(b, other)
        return bytes(b[:limit])

    def _one(self, b: bytearray, other: bytes) -> None:
        rng = self.rng
        op = rng.randrange(12)
        at = rng.randrange(len(b) + 1)
        if op == 0 and b:
            b[at - 1] ^= 1 << rng.randrange(8)
        elif op == 1 and b:
            b[at - 1] = rng.choice(INTERESTING)
        elif op == 2 and b:
            b[at - 1] = (b[at - 1] + rng.randint(-8, 8)) & 255
        elif op == 3 and b:                             # tamsayı alanı: 2, 3, 4 ya da 8 bayt
            n = rng.choice((2, 2, 3, 4, 8))
            if at + n <= len(b):
                old = int.from_bytes(b[at:at + n], "big")
                top = (1 << 8 * n) - 1
                new = rng.choice((old + rng.randint(-4, 4), 0, top, top >> 1, (top >> 1) + 1,
                                  len(b), len(b) - at, rng.randrange(top + 1), old * 2, old >> 1))
                b[at:at + n] = (new & top).to_bytes(n, "big")
        elif op == 4:
            b[at:at] = rng.randbytes(rng.randint(1, 8))
        elif op == 5:
            b[at:at] = bytes((rng.choice(INTERESTING),)) * (1 << rng.randrange(11))
        elif op == 6 and b:
            del b[at:at + (1 << rng.randrange(8))]
        elif op == 7 and b:                             # bir parçayı çoğalt ya da taşı
            n = 1 << rng.randrange(8)
            piece = b[at:at + n] * rng.choice((1, 1, 2, 16))
            to = rng.randrange(len(b) + 1)
            b[to:to] = piece
        elif op == 8 and other:                         # başka bir tohumdan parça
            i = rng.randrange(len(other))
            b[at:at + rng.choice((0, 0, 8, 64))] = other[i:i + (1 << rng.randrange(10))]
        elif op == 9 and other:
            b[at:] = other[rng.randrange(len(other)):]
        elif op >= 10 and self.tokens:
            b[at:at + rng.choice((0, 0, 1, 2, 4))] = rng.choice(self.tokens)


class Target:
    """``run(data)`` girdiyi işler. ``allowed`` dışında bir hata, süre aşımı ya da
    :class:`Mismatch` bulgudur. Dönüş değeri (varsa) kapsam gibi yol gösterir."""

    name = ""
    allowed: "tuple[type[BaseException], ...]" = ()
    tokens: "tuple[bytes, ...]" = ()
    limit = 1 << 14
    timeout = 5.0

    def setup(self) -> None: ...

    def teardown(self) -> None:
        loop = self.__dict__.pop("loop", None)
        if loop is not None:
            loop.close()

    def seeds(self) -> "list[bytes]":
        return [b""]

    def run(self, data: bytes) -> Any:
        raise NotImplementedError


def _shape(text: str) -> str:
    """Mesajın girdiye bağlı olmayan başı (kapsam niyetine)."""
    return re.split(r"[^A-Za-z _.-]", text, maxsplit=1)[0][:60]


def where(e: BaseException) -> str:
    """Hatanın kimliği: türü ve fasthttpc içindeki son satırı."""
    frames = [f for f in traceback.extract_tb(e.__traceback__) if f.filename.startswith(PACKAGE)]
    f = frames[-1] if frames else traceback.extract_tb(e.__traceback__)[-1]
    return f"{type(e).__name__}-{Path(f.filename).stem}-{f.name}-{f.lineno}"


def _watchdog(seconds: float) -> "Callable[[], None]":
    """``SIGALRM`` olmayan sistemde: süre dolunca çağıran iş parçacığında :class:`Hang` yükseltir.
    C'de bekleyen çağrıyı kesmez, Python'a dönünce yükselir. Dönen işlev denetimi kaldırır."""
    ident = ctypes.c_ulong(threading.get_ident())
    lock, done = threading.Lock(), False

    def ring() -> None:
        with lock:
            if not done:
                ctypes.pythonapi.PyThreadState_SetAsyncExc(ident, ctypes.py_object(Hang))

    def stop() -> None:
        nonlocal done
        with lock:
            done = True
            ctypes.pythonapi.PyThreadState_SetAsyncExc(ident, None)     # henüz yükselmediyse geri al
        timer.cancel()

    timer = threading.Timer(seconds, ring)
    timer.daemon = True
    timer.start()
    return stop


def execute(target: Target, data: bytes, limit: Optional[float] = None) -> "tuple[Any, Optional[BaseException]]":
    """``(ipucu, bulgu)``. Süre denetimi ``SIGALRM`` ile, yoksa (Windows) :func:`_watchdog` ile."""
    seconds = limit or target.timeout
    alarm = hasattr(signal, "setitimer")

    def ring(*_: Any) -> None:
        raise Hang(f"more than {seconds} s")

    old = signal.signal(signal.SIGALRM, ring) if alarm else None
    stop = None if alarm else _watchdog(seconds)
    if alarm:
        signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        return target.run(data), None
    except target.allowed as e:
        if isinstance(e, Mismatch):
            return None, e
        return (type(e).__name__, _shape(str(e))), None
    except KeyboardInterrupt:
        raise
    except BaseException as e:
        return None, e
    finally:
        if alarm:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, old)
        if stop is not None:
            stop()


def shrink(target: Target, data: bytes, key: str, budget: float = 20.0) -> bytes:
    """Aynı bulguyu veren daha kısa girdi."""
    end = time.monotonic() + budget
    size = len(data) // 2
    while size and time.monotonic() < end:
        at = 0
        while at < len(data) and time.monotonic() < end:
            smaller = data[:at] + data[at + size:]
            _, e = execute(target, smaller)
            if e is not None and where(e) == key:
                data = smaller
            else:
                at += size
        size //= 2
    return data


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:16]


class Store:
    """Tohumlar ve bulgular diskte; birkaç süreç aynı klasörü paylaşabilir."""

    def __init__(self, root: Path, name: str):
        self.corpus, self.findings = root / "corpus" / name, root / "findings" / name
        self.corpus.mkdir(parents=True, exist_ok=True)
        self._seen: "set[str]" = set()

    def fresh(self) -> Iterator[bytes]:
        for entry in os.scandir(self.corpus):
            if entry.name not in self._seen and not entry.name.startswith("."):
                self._seen.add(entry.name)
                yield Path(entry.path).read_bytes()

    def add(self, data: bytes) -> None:
        name = digest(data)
        self._seen.add(name)
        tmp = self.corpus / f".{name}.{os.getpid()}"
        tmp.write_bytes(data)
        tmp.replace(self.corpus / name)

    def report(self, key: str, data: bytes, e: BaseException) -> bool:
        folder = self.findings / re.sub(r"[^\w.-]", "_", key)
        if folder.exists():
            return False
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "input").write_bytes(data)
        (folder / "trace.txt").write_text("".join(traceback.format_exception(type(e), e, e.__traceback__)))
        return True


def fuzz(target: Target, seconds: float, store: Store, seed: int, cover: Coverage,
         log: "Callable[[str], None]" = print) -> "dict[str, Any]":
    rng = random.Random(seed)
    mutate = Mutator(rng, target.tokens)
    target.setup()
    corpus: "list[bytes]" = []
    hints: "set[Any]" = set()
    runs = slow = found = 0
    began = cpu = 0.0

    def one(data: bytes, keep: bool = False) -> None:
        nonlocal runs, found, slow
        runs += 1
        hint, e = execute(target, data)
        fresh = cover.take() > 0
        if e is not None:
            key = where(e)
            if not (store.findings / re.sub(r"[^\w.-]", "_", key)).exists():
                data = shrink(target, data, key)
                _, again = execute(target, data)
                cover.take()
                if store.report(key, data, again or e):
                    found += 1
                    log(f"FINDING {target.name}: {key} ({len(data)} bytes)")
            return
        if hint is not None and hint not in hints:
            hints.add(hint)
            fresh = True
        if fresh and not keep:
            store.add(data)
        if fresh or keep:
            corpus.append(data)

    began, cpu = time.monotonic(), time.process_time()
    for s in target.seeds():
        one(s[:target.limit], keep=True)
    end, sync = began + seconds, 0.0
    while time.monotonic() < end:
        if time.monotonic() >= sync:                    # öbür süreçlerin buldukları
            for data in store.fresh():
                one(data)
            sync = time.monotonic() + 20
            corpus = corpus or [b""]
        for _ in range(50):
            # Yeni bulunanlara ağırlık ver.
            i = max(rng.randrange(len(corpus)), rng.randrange(len(corpus)))
            one(mutate(corpus[i], rng.choice(corpus), target.limit))
            if time.monotonic() >= end:
                break
    return {"target": target.name, "runs": runs, "seconds": round(time.monotonic() - began, 1),
            "cpu": round(time.process_time() - cpu, 1), "corpus": len(corpus), "findings": found}
