# Quick start

## Install

```bash
pip install fasthttpc                  # includes the brotli and zstd decoders
pip install "fasthttpc[trio]"          # optional: AsyncSession under trio
pip install "fasthttpc[http3]"         # optional: HTTP/3 with older profiles (aioquic)
pip install "fasthttpc[all]"           # all of the above
```

Requires Python 3.10+. Runtime dependencies: `cryptography`, `certifi`,
`brotli` and `zstandard` (all ship wheels for CPython 3.10 - 3.15 on Linux,
macOS and Windows). The browser profiles advertise `br` (and `zstd` for
Chrome/Firefox) in `Accept-Encoding`, so the decoders are installed by default;
on PyPy `brotlicffi` is used and zstd needs `pip install "fasthttpc[zstd]"`.
The `fasthttpc[brotli]` and `fasthttpc[zstd]` extras remain as compatibility
aliases. If a decoder is missing, a response compressed with that encoding
raises `fasthttpc.MissingDecoderError` (a `DecodeError`/`ValueError`) naming the
package to install; compressed bytes are never returned silently
(`stream=True` + `iter_raw()` still gives the raw body).
Post-quantum key exchange (X25519MLKEM768) is only offered when the installed
`cryptography` is version 47 or newer.

## First request

```python
import fasthttpc

print(fasthttpc.get("https://httpbin.org/get").json())
```

For more than one request use a `Session`, which keeps connections open:

```python
from fasthttpc import Session

with Session(impersonate="chrome_158") as s:
    r = s.get("https://httpbin.org/get")
    print(r.status_code, r.ok, r.elapsed)
    print(r.headers["content-type"])
    print(r.json())
```

`Session` is a context manager; leaving the block closes pooled connections.
Responses expose `status_code`, `headers`, `url`, `ok`, `reason`, `encoding`,
`content` (bytes), `text` (str), `json()`, `raise_for_status()`, `history`
and `elapsed`.

## Sending data

```python
with Session() as s:
    s.post("https://httpbin.org/post", json={"a": 1})
    s.post("https://httpbin.org/post", data={"k": "v"})
    s.post("https://httpbin.org/post", files={"f": ("a.txt", b"hello", "text/plain")})
    s.get("https://httpbin.org/get", headers={"X-Demo": "1"})
```

## Errors

```python
import fasthttpc

try:
    r = s.get("https://httpbin.org/status/404")
    r.raise_for_status()              # fasthttpc.HTTPStatusError
except fasthttpc.TimeoutException:    # ConnectTimeout, ReadTimeout, PoolTimeout ...
    ...
except fasthttpc.HTTPError as e:      # every error of a request
    print(e)
```

See [errors](errors.md) for the whole tree. Certificate validation failures raise
`CertificateError` and are never retried.

## Debug logging

The library never prints. To see what happens on the wire:

```python
from fasthttpc import enable_debug_logging
enable_debug_logging()
```
