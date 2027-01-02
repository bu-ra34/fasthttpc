# Performance

fasthttpc implements TLS, HTTP/1.1 and HTTP/2 in Python, so the per-record and
per-frame Python overhead decides the throughput of bulk transfers. This page
describes the local benchmark, what profiling showed, and what changed.

## Running the benchmark

```bash
pip install -e ".[dev]"              # h2 is needed for the HTTP/2 server
python benchmarks/local_bench.py     # all scenarios, 64 MiB bodies
python benchmarks/local_bench.py --only h2_download,h2_stream --mb 100
python benchmarks/local_bench.py --profile h2_download   # cProfile, top 25 by tottime
python benchmarks/local_bench.py --json results.json
```

Everything runs on 127.0.0.1 and needs no network. The servers run in a
**separate process**: `saha/yerel_sunucu.py` (stdlib `ssl`, TLS 1.3, HTTP/1.1)
and a small HTTP/2 server built on stdlib `ssl` and the `h2` package
(`benchmarks/_servers.py`). Certificates are verified against a throwaway CA,
the same as in the tests. Verification is never turned off.

Each scenario reports wall time and **client CPU time** (`time.process_time`
of the benchmark process, which contains only fasthttpc). The servers are also
written in Python, and for HTTP/2 they are often the slower side. Wall time is
then limited by the server, so the CPU column is the better measure of client
cost.

| Scenario | What it does |
|---|---|
| `h1_download` / `h1_chunked` | TLS 1.3 + HTTP/1.1, one large body (Content-Length / chunked) |
| `h1_stream` | same, `stream=True` + `iter_bytes()` |
| `h2_download` / `h2_stream` | TLS 1.3 + HTTP/2, one large body, read whole or streamed |
| `h1_small` / `h2_small` | 500 sequential small GETs on one keep-alive connection |
| `handshake` | 30 × (new `Session`, TCP + full TLS 1.3 handshake + one GET) |
| `async_h1` / `async_h2` | `AsyncSession`, 500 concurrent small GETs (pool of 16 / one h2 connection) |
| `async_h2_download` | `AsyncSession`, one large HTTP/2 body |

To compare against an older version, extract it and point
`FASTHTTPC_BENCH_SRC` at it:

```bash
mkdir /tmp/old && git archive v0.6.2 fasthttpc | tar -x -C /tmp/old
FASTHTTPC_BENCH_SRC=/tmp/old python benchmarks/local_bench.py
```

## What profiling showed

- **HTTP/2 receive window (largest cost).** For every 16 KiB DATA frame the
  client sent a connection WINDOW_UPDATE and a stream WINDOW_UPDATE, each in
  its own TLS record. That is two AEAD encryptions and two `sendall` calls per
  frame, about 40 % of the client's CPU time in a 64 MiB HTTP/2 download.
- **Nonce construction.** The per-record nonce was built byte by byte with a
  generator expression (12 Python steps per record, in both directions).
- **Extra copies per record.** The record payload was copied twice out of
  the read buffer (bytearray slice, then `bytes()`). It was then split into
  ciphertext and tag, and joined again for `cryptography`. On send, the result
  was split and joined again. The padding was stripped with a Python loop.
- **Small reads.** `recv(16384)` split every full-size TLS record
  (16 KiB + 22 bytes) over two system calls.
- **Debug strings in the hot loop.** The sync HTTP/2 client built
  `f"gelen frame: {frame!r}"` (an enum lookup and a format) for every frame,
  even with debugging off.
- **Frame parsing.** Each frame was copied to `bytes` and then sliced again in
  `HTTP2Frame.parse`. Whole HTTP/2 bodies were collected in a `bytearray` and
  copied once more by `bytes()`.
- **Async HTTP/2.** The reader task awaited `drain()` (through `wait_for`)
  after every frame, even when nothing had been written.
  `AsyncTLSStream.read()` returned at most one TLS record per call, even when
  several were already decrypted.
- **Small requests.** `Headers(list)` called `__setitem__` once per header, and
  each call rebuilt the whole list, which is O(n²). Every `URL` ran `parse_qs`
  even when nothing read `params`. With a `~/.netrc` file, every request parsed
  it again.
- **Handshake latency (test artifact, not a client bug).** Against the test
  server, each new connection took about 44 ms. The server does not set
  `TCP_NODELAY`, so its response after the TLS 1.3 session tickets waited for
  the client's delayed ACK (Nagle). With `TCP_NODELAY` on the server it takes
  about 2.5 ms. The benchmark server sets it, as production servers do.

## What changed

- **WINDOW_UPDATE batching.** The receive side returns credit in batches, as
  browsers do. A WINDOW_UPDATE goes out once the consumed but unreturned bytes
  reach half the window (Chromium does the same). Until the peer acknowledges our
  SETTINGS the batch is capped at 32 KiB, because a peer that has not seen them
  yet assumes a 65 535-byte window. Connection credit below the threshold stays
  owed when a stream ends and is returned with the next streams. Credit is still only given for consumed data, so backpressure
  for streaming responses is unchanged. Connection and stream updates now go
  in **one** TLS record. With a 65 535-byte window (the `default` profile)
  updates are still sent for every DATA frame, as before. The advertised
  SETTINGS, the connection WINDOW_UPDATE in the preface and the PRIORITY
  frames do not change, so the fingerprint stays the same.
- **Record layer** (`EncryptedSocket`, the sans-IO `TLSClientConnection`, TLS
  1.2): the nonce is built with an integer XOR. `ciphertext || tag` goes
  straight to `cryptography` (new `seal`/`open` methods on the AEAD wrappers).
  The record is copied out of the read buffer once, through a `memoryview`.
  Padding is removed with `rstrip`. The sync path reads 64 KiB per `recv`. The
  security checks are the same: the AEAD tag is verified before anything is
  used, record size limits, sequence-number overflow, CCS and padding rules.
- **HTTP/2 framing:** frame fields are read straight from the buffer and the
  payload is copied once. Bodies are collected in a `BytesIO`, which grows in
  place, so a large body is never in memory twice. Debug
  formatting only runs when debugging is on. The async reader task only
  drains when it has written something, and `AsyncTLSStream.read(n)` returns
  every record that is already decrypted, up to `n` bytes.
- **Small requests:** `Headers` construction is linear and the fast path of
  `__setitem__` no longer rebuilds the list. `URL.params` is parsed lazily.
  The parsed `.netrc` is cached and re-read when its mtime, size or inode
  changes. When there is no such file, its absence is remembered for one second.
- **Per-request work (0.9.0).** Plain URLs skip `urlsplit`. The default headers of
  a profile and their HTTP/1.1 order are prepared once, and HPACK reuses the
  indexed form of headers that did not change. Huffman decoding works per byte
  instead of per bit. On asyncio, a timer is only created when a write really has
  to wait, and HTTP/2 requests that start in the same loop turn leave together, up
  to 8 per `send` (still one TLS record per HEADERS frame). Collecting all 50 was
  13 % slower, because the first request waited for the last one.
- **Large bodies (0.9.0).** When the length is known, TLS 1.3 records are decrypted
  from the receive buffer straight into the memory of the body (`open_records` in
  `crypto_math.py`), in `Session` and `AsyncSession`. That memory grows as data
  arrives, never from the announced length alone. A record that is padded, tampered
  with or not application data is left to the normal path, which checks and handles it.
- **Async reads (0.9.0).** `AsyncTLSStream` takes received bytes directly from the
  transport instead of copying them into asyncio's `StreamReader` and back, stops
  reading when 512 KiB are waiting, and keeps one timer per connection instead of
  one per read.
- **Handshakes (0.9.0).** HKDF uses one-shot `hmac.digest`, and missing optional
  packages are not searched for again on every handshake.

`tests/test_perf_regresyon.py` guards the algorithmic part without timing
thresholds. It counts `recv` calls per MiB of records, TLS records per DATA
frame, and the batched credit (which must still add up to the body size). It
also checks that `Headers(list)` does not go through the quadratic
`__setitem__` path.

## Results

### 0.9.0 against 0.8.0 and other clients

Median of 3 rounds, in alternating order. Node.js 22 server on the same machine,
TLS 1.3 with certificate verification on, Python 3.13, 4-vCPU VM, client and
server pinned to different cores. fasthttpc uses its default browser profile.
**Bold** is the best result in a column.

| Client | Sequential h1 (req/s) | Sequential h2 (req/s) | 50 async h1 (req/s) | 50 async h2 (req/s) | 64 MiB h1 (MiB/s) | 64 MiB h2 (MiB/s) | New connection h1 (ms) |
|---|---|---|---|---|---|---|---|
| **fasthttpc 0.9.0** | 2058 | **1420** | 2609 | **3316** | 737 | 504 | 4.7 |
| fasthttpc 0.8.0 | 1420 | 990 | 1424 | 1569 | 478 | 235 | 5.8 |
| primp | **2415** | n/a | 1560 | n/a | 233 | 494 | **3.4** |
| urllib3 | 1948 | no h2 | no async | no async | 526 | no h2 | 4.4 |
| curl_cffi | 1562 | 1101 | 2632 | 2855 | **806** | **554** | 4.4 |
| aiohttp | no sync | no sync | **3501** | no h2 | not run | no h2 | not run |
| httpx2 | 1325 | 680 | 770 | 794 | 322 | 195 | 5.7 |
| httpx | 1255 | 670 | 285 | 568 | 315 | 208 | 5.8 |
| requests | 1091 | no h2 | no async | no async | 350 | no h2 | 5.2 |
| niquests | 866 | 569 | 868 | 795 | 451 | 309 | 5.8 |

Threads: 32 threads sharing one `Session`.

| Client | h1 (req/s) | h2 (req/s) | h1, 50 ms server delay (req/s) | h2, 50 ms server delay (req/s) |
|---|---|---|---|---|
| **fasthttpc 0.9.0** | 1627 | **1281** | 536 | **587** |
| fasthttpc 0.8.0 | 1175 | 932 | 532 | 521 |
| primp | **3835** | n/a | **588** | n/a |
| urllib3 | 1540 | no h2 | 582 | no h2 |
| curl_cffi | 788 | 812 | 550 | 555 |
| httpx2 | 761 | 687 | 552 | 432 |
| requests | 701 | no h2 | 555 | no h2 |
| niquests | 614 | 563 | 532 | 485 |
| httpx | 516 | 580 | 156 | 415 |

The closest pairs were measured again right afterwards, 6 alternating rounds on a
quieter machine. CPU is the client's own time, per request or per 64 MiB download:

| Scenario | fasthttpc 0.9.0 | curl_cffi | Third |
|---|---|---|---|
| Sequential h1 | **2150** req/s, 0.31 ms | 1810 req/s, 0.39 ms | urllib3 1987 req/s, 0.39 ms |
| Sequential h2 | 1420 req/s, 0.47 ms | **1444** req/s, 0.46 ms | |
| 50 async h1 | 3133 req/s, 0.32 ms | 2859 req/s, 0.35 ms | aiohttp **3974** req/s, 0.25 ms |
| 50 async h2 | **3756** req/s, 0.27 ms | 3156 req/s, 0.32 ms | |
| 64 MiB h1 | **913** MiB/s, 69 ms | 873 MiB/s, 72 ms | urllib3 587 MiB/s, 107 ms |
| 64 MiB h2 | 544 MiB/s, 117 ms | **583** MiB/s, 107 ms | |

Reading the numbers:

- The spread between rounds was usually 5 to 20 %, and more in some cells. Treat
  smaller differences as a tie: fasthttpc and curl_cffi are tied in sequential HTTP/2
  and in both large downloads. The machine was busier during the first two tables, so
  compare rows, not with numbers from another day.
- primp leads small sequential requests. aiohttp is about 27 % ahead for concurrent
  HTTP/1.1; its response parser and its TLS are compiled code. In fasthttpc what is
  left there is spread over many small Python steps (event loop, TLS record, headers,
  pool), with no single hot spot.
- With a 50 ms server delay and 32 threads over HTTP/1.1, fasthttpc is still
  behind most other clients, by 3 to 9 %.
- The large-download path needs `cryptography` 47 or newer (`decrypt_into`). With an
  older version the result is the same but every record is copied, so it is slower.
- primp failed the HTTP/2 small-request scenarios against this server, so those
  cells say n/a. wreq, tls-client and httpcloak were not run. httpx2 was 2.13.1.
  Large uploads were not measured.
- A real network adds latency that hides most of these differences.

On Windows 11 (Intel i5-12500H), 0.9.0 was measured **before** this speed work, as
the median of 5 rounds with other programs running: sequential h1 / h2 632 / 529
req/s (curl_cffi 675 / 695, primp 1165 / 1093), 50 async h1 / h2 1043 / 1258 req/s
(892 / 1569 and 733 / 4212). The final code has not been measured there.

### 0.6.2 against the first round of this work

These were measured on the machine that ran the change: a 4-vCPU Intel Xeon
@ 2.10 GHz VM, Python 3.13.18, cryptography 50.0.1, AES-128-GCM, 64 MiB
bodies. Each cell is the client-CPU rate from the best of 5 runs (wall-clock
rate in brackets). The old and new versions were each run twice, alternating,
and both runs are shown.

| Scenario | 0.6.2 (run 1 / run 2) | this change (run 1 / run 2) |
|---|---|---|
| `h2_download` (MB/s) | 256 / 263 (251 / 252) | **477 / 438** (411 / 419) |
| `h2_stream` (MB/s) | 416 / 410 | **600 / 629** |
| `async_h2_download` (MB/s) | 232 / 225 | **327 / 367** |
| `h1_download` (MB/s) | 485 / 534 | 596 / 587 |
| `h1_chunked` (MB/s) | 454 / 492 | 544 / 515 |
| `h1_stream` (MB/s) | 1150 / 919 | 1447 / 1230 |
| `h2_small` (req/s) | 2296 / 2455 | **3461 / 3170** |
| `async_h2` (req/s) | 3374 / 3478 | 3715 / 4003 |
| `h1_small` (req/s) | 5511 / 5665 | 4602 / 5617 |
| `async_h1` (req/s) | 3672 / 2369 | 3096 / 3568 |
| `handshake` (median ms/connection) | 2.82 / 2.59 | 2.55 / 2.35 |

Caveats:

- Run-to-run noise on this shared VM is about ±15 % for the bulk scenarios and
  higher for the small-request ones. The `h1_small`, `async_h1` and `handshake`
  differences are within that noise. Their per-request cost is mostly generic
  request building, which this change barely touches.
- HTTP/2 gains the most, roughly 1.6–1.8× in CPU throughput for one large
  body. HTTP/1.1 bulk gains about 10–25 %, mostly from fewer system calls and
  copies.
- `h1_stream` runs faster than `h1_download` because reading the whole body
  ends with one `b"".join` of 64 MiB. That copy and its page faults are a
  memory cost, not a protocol cost.
- On a real network, latency and bandwidth usually dominate. These numbers
  show how much CPU the client uses per byte, not end-to-end speed against a
  remote server.
