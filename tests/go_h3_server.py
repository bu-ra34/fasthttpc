"""Go'nun standart kütüphanesindeki QUIC ve HTTP/3 yığınıyla yerel sunucu.

Go 1.27+ kurulu değilse testler atlanır. Kaynak GOROOT'tan kopyalanır; hiçbir şey indirilmez."""
from __future__ import annotations

import functools
import os
import random
import re
import select
import shutil
import socket
import subprocess
import tempfile
import threading

import pytest

from saha.yerel_sunucu import pki_uret

HOST = "h3.example"


@functools.lru_cache(None)
def _binary() -> str:
    go = shutil.which("go")
    if go is None:
        pytest.skip("go is not installed")
    root = subprocess.run([go, "env", "GOROOT"], capture_output=True, text=True).stdout.strip()
    vendored = os.path.join(root, "src", "vendor")
    if not os.path.isdir(os.path.join(vendored, "golang.org/x/net/internal/http3")):
        pytest.skip("this Go has no HTTP/3 server (Go 1.27+ needed)")
    here = os.path.join(os.path.dirname(__file__), "go_h3")
    d = tempfile.mkdtemp()
    shutil.copytree(vendored, os.path.join(d, "vendor"))
    extra = os.path.join(d, "vendor/golang.org/x/net/h3srv")
    os.mkdir(extra)
    with open(os.path.join(here, "h3srv.go"), encoding="utf-8") as f, \
            open(os.path.join(extra, "h3srv.go"), "w", encoding="utf-8") as out:
        out.write(f.read().replace("//go:build h3srv\n", ""))
    shutil.copy(os.path.join(here, "main.go"), d)
    with open(os.path.join(d, "vendor/modules.txt"), encoding="utf-8") as f:
        modules = f.read().replace("golang.org/x/net/http3\n", "golang.org/x/net/http3\ngolang.org/x/net/h3srv\n")
    with open(os.path.join(d, "vendor/modules.txt"), "w", encoding="utf-8") as f:
        f.write(modules)
    requires = "".join(f"\t{m} {v}\n" for m, v in re.findall(r"^# (\S+) (v\S+)$", modules, re.M))
    with open(os.path.join(d, "go.mod"), "w", encoding="utf-8") as f:
        f.write(f"module h3test\n\ngo 1.27\n\nrequire (\n{requires})\n")
    out_path = os.path.join(d, "h3test")
    r = subprocess.run([go, "build", "-mod=vendor", "-o", out_path, "."], cwd=d, capture_output=True, text=True,
                       env={**os.environ, "GOTOOLCHAIN": "local", "GOWORK": "off", "GOFLAGS": ""})
    if r.returncode:
        pytest.skip(f"go build failed: {r.stderr[-800:]}")
    return out_path


class GoH3Server:
    """``h3.example`` sertifikalı; aynı numarada UDP'de HTTP/3, TCP'de HTTP/2."""

    def __init__(self, *flags: str, host: str = HOST):
        binary = _binary()
        self._tmp = tempfile.TemporaryDirectory()
        self.ca_path, *_ = pki_uret(self._tmp.name, host)
        names = [os.path.join(self._tmp.name, n) for n in ("cert.pem", "key.pem")]
        self._p = subprocess.Popen([binary, *flags, *names], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   text=True)
        assert self._p.stdout is not None
        self.port = int(self._p.stdout.readline())

    def shutdown(self) -> None:
        """Düzgün kapanış: GOAWAY, süren isteklerin bitmesi, bağlantıların kapanması."""
        assert self._p.stdin is not None and self._p.stdout is not None
        self._p.stdin.write("quit\n")
        self._p.stdin.flush()
        self._p.stdout.readline()

    def close(self) -> None:
        self._p.kill()
        self._p.communicate()
        self._tmp.cleanup()

    def __enter__(self) -> "GoH3Server":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


class BadNetwork:
    """İstemciyle sunucu arasında UDP vekili: düşürür, yineler, sırasını bozar."""

    def __init__(self, port: int, *, drop: float = 0.0, duplicate: float = 0.0, reorder: float = 0.0,
                 seed: int = 1, drop_first: int = 0):
        self._target = ("127.0.0.1", port)
        self.drop, self.duplicate, self.reorder = drop, duplicate, reorder
        self._rng = random.Random(seed)
        self._drop_first = drop_first
        self._front = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._front.bind(("127.0.0.1", 0))
        self._front.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
        self.port = self._front.getsockname()[1]
        self._backs: "dict[tuple, socket.socket]" = {}
        self._held: "list[tuple]" = []
        self.seen: "list[tuple[bool, bytes]]" = []
        self.record = False
        self.dropped = 0
        self._stop = False
        self._t = threading.Thread(target=self._run, daemon=True)
        self._t.start()

    def _pass(self, send, data: bytes) -> None:
        r = self._rng.random
        if self._drop_first > 0:
            self._drop_first -= 1
            self.dropped += 1
            return
        if r() < self.drop:
            self.dropped += 1
            return
        if r() < self.reorder:
            self._held.append((send, data))
            return
        send(data)
        if r() < self.duplicate:
            send(data)
        for late, old in self._held:
            late(old)
        self._held.clear()

    def _run(self) -> None:
        owner = {}
        while not self._stop:
            ready, _, _ = select.select([self._front, *self._backs.values()], [], [], 0.05)
            if not ready:
                for late, old in self._held:
                    late(old)
                self._held.clear()
            for s in ready:
                try:
                    data, addr = s.recvfrom(65535)
                except OSError:
                    continue
                if s is self._front:
                    back = self._backs.get(addr)
                    if back is None:
                        back = self._backs[addr] = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                        back.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
                        back.connect(self._target)
                        owner[back] = addr
                    if self.record:
                        self.seen.append((True, data))
                    self._pass(back.send, data)
                else:
                    if self.record:
                        self.seen.append((False, data))
                    self._pass(lambda d, a=owner[s]: self._front.sendto(d, a), data)

    def close(self) -> None:
        self._stop = True
        self._t.join()
        for s in (self._front, *self._backs.values()):
            s.close()

    def __enter__(self) -> "BadNetwork":
        return self

    def __exit__(self, *exc) -> None:
        self.close()
