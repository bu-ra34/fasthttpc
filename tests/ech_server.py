"""Go'nun standart TLS yığınıyla ECH sunucusu (``go_ech/main.go``) ve ECHConfig üretimi.

Go 1.24+ yoksa bu sunucuyu kullanan testler atlanır."""
from __future__ import annotations

import functools
import os
import shutil
import struct
import subprocess
import tempfile

import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from saha.yerel_sunucu import pki_uret

HIDDEN, PUBLIC = "secret.example", "public.example"


def ech_config(public_key: bytes, name: str = PUBLIC, config_id: int = 7, max_name: int = 32,
               suites=((1, 1), (1, 3)), exts: bytes = b"", kem: int = 0x20, version: int = 0xFE0D) -> bytes:
    s = b"".join(struct.pack("!HH", *x) for x in suites)
    body = (struct.pack("!BHH", config_id, kem, len(public_key)) + public_key
            + struct.pack("!H", len(s)) + s + bytes([max_name, len(name)]) + name.encode("latin-1")
            + struct.pack("!H", len(exts)) + exts)
    return struct.pack("!HH", version, len(body)) + body


def config_list(*configs: bytes) -> bytes:
    body = b"".join(configs)
    return struct.pack("!H", len(body)) + body


def wrong_list() -> bytes:
    """Sunucunun tanımadığı bir anahtarla yapılandırma (eskimiş DNS kaydı gibi)."""
    return config_list(ech_config(X25519PrivateKey.generate().public_key().public_bytes_raw(), config_id=9))


@functools.lru_cache(None)
def _binary() -> str:
    go = shutil.which("go")
    if go is None:
        pytest.skip("go is not installed")
    out = os.path.join(tempfile.mkdtemp(), "echsrv")
    r = subprocess.run([go, "build", "-o", out, "."], cwd=os.path.join(os.path.dirname(__file__), "go_ech"),
                       env={**os.environ, "GOTOOLCHAIN": "local", "GOFLAGS": "-mod=mod", "GOWORK": "off"},
                       capture_output=True, text=True)
    if r.returncode:
        pytest.skip(f"go build failed (Go 1.24+ needed): {r.stderr[-300:]}")
    return out


class GoECHServer:
    """``hidden`` ve ``public`` adları için sertifikalı sunucu; yanıt: SNI, ECH durumu (JSON)."""

    def __init__(self, *flags: str, ech: bool = True):
        binary = _binary()
        self._tmp = tempfile.TemporaryDirectory()
        dirs, cas = [], []
        for name in (HIDDEN, PUBLIC):
            d = os.path.join(self._tmp.name, name)
            os.mkdir(d)
            cas.append(open(pki_uret(d, name)[0], encoding="ascii"))
            dirs.append(d)
        self.ca_path = os.path.join(self._tmp.name, "ca.pem")
        with open(self.ca_path, "w", encoding="ascii") as f:
            for ca in cas:
                f.write(ca.read())
                ca.close()
        self.public_only_ca = os.path.join(dirs[1], "ca.pem")
        self.hidden_only_ca = os.path.join(dirs[0], "ca.pem")
        key = X25519PrivateKey.generate()
        config = ech_config(key.public_key().public_bytes_raw())
        self.configs = config_list(config)
        args = ["-key", key.private_bytes_raw().hex(), "-config", config.hex()] if ech else []
        self._p = subprocess.Popen([binary, *args, *flags, *dirs], stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, text=True)
        assert self._p.stdout is not None
        self.port = int(self._p.stdout.readline())

    def url(self, host: str = HIDDEN) -> str:
        return f"https://{host}:{self.port}/"

    def __enter__(self) -> "GoECHServer":
        return self

    def __exit__(self, *a: object) -> None:
        self._p.kill()
        self._p.wait()
        assert self._p.stdout is not None
        self._p.stdout.close()
        self._tmp.cleanup()


class FakeResolver:
    """``DoHResolver`` yüzeyi: bütün adlar 127.0.0.1; ``ech``: HTTPS kaydındaki yapılandırma."""

    def __init__(self, ech=None, address="127.0.0.1"):
        self.ech, self.address = ech, address
        self.asked: "list[tuple[str, int]]" = []

    def resolve_one(self, host):
        return self.address

    def resolve_ech(self, host, port):
        self.asked.append((host, port))
        if isinstance(self.ech, Exception):
            raise self.ech
        return self.ech
