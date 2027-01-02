# HTTP/3

!!! warning "Experimental, off by default"
    HTTP/3 support is experimental. fasthttpc's own QUIC client is new and has only
    been run against local servers (Go's `net/http` HTTP/3 server, also with lost,
    duplicated and reordered datagrams), not yet against public sites. The aioquic
    path has [live tests](../testing.md#live-http3-tests) against Cloudflare, nginx
    and Google in a separate, weekly workflow.

There are two QUIC implementations, chosen by the profile:

| `impersonate=` | QUIC client | Extra package |
|---|---|---|
| `chrome_158` (default), `chrome_158_android`, `edge_159`, `firefox_160`, `safari_27`, `safari_27_ios` | fasthttpc's own, with the browser's QUIC fingerprint | none |
| every other profile, `default`, `None` | aioquic, no browser ClientHello | `pip install "fasthttpc[http3]"` |

Supported aioquic versions: 1.3 through 1.9 (Python 3.10 gets at most aioquic 1.3).

```python
from fasthttpc import Session, AsyncSession
from fasthttpc.http3 import Http3Options

Session(http3=True)       # "auto": discover h3 through Alt-Svc, fall back to HTTP/2
Session(http3="force")    # always HTTP/3, no fallback
Session(http3=Http3Options(mode="auto", connect_timeout=3.0, disable_for=300.0,
                           idle_timeout=30.0))
AsyncSession(http3=True)  # same options; asyncio only
```

`idle_timeout` must be at least 0.001 seconds (QUIC advertises it in
milliseconds); other values raise `ValueError` when the session is created.

`http3=False` (the default) never uses QUIC. With a profile that needs aioquic
and no aioquic installed, enabling HTTP/3 raises `ImportError`;
`fasthttpc.http3.available(profile)` tells in advance.

## Modes

- **auto** (`http3=True`): the first request to an origin goes over TCP
  (HTTP/2 or HTTP/1.1). If the response carries `Alt-Svc: h3=...`, later
  requests try HTTP/3. If the QUIC handshake fails (UDP blocked, timeout,
  certificate error) before the request is sent, the request silently uses
  TCP and HTTP/3 stays disabled for that origin for `disable_for` seconds.
- **force** (`http3="force"`): HTTP/3 straight away, no fallback; connection and
  certificate errors are raised.

`Http3Options.connect_timeout` bounds the QUIC handshake (default 3 s, kept
short so a blocked UDP path falls back quickly). `r.http_version` is
`"HTTP/3"` for responses that came over QUIC.

## Fingerprint

With the current browser profiles the first flight is built like the browser's:

- **ClientHello.** The browser's own QUIC ClientHello, which differs from its TCP
  one: TLS 1.3 suites only, an empty session ID, ALPN and ALPS `h3`, a shorter
  signature algorithm list, and no GREASE in Chrome, Edge and Firefox. Chrome 158
  gives JA4 `q13d0312h3_55b375c5d22e_178839b6cec1`, the value FoxIO publishes for
  Chrome over QUIC; Edge differs only by not sending `trust_anchors`.
- **Transport parameters.** Values, order (shuffled for Chrome and Edge, fixed for
  Firefox, rotated for Safari), the GREASE parameter, `version_information` and
  Google's connection options.
- **Packets.** Datagram size (1250, 1252 or 1200 bytes), connection ID lengths, first
  packet numbers, and how the ClientHello is cut up: Chrome and Edge scatter it over
  two packets among PING and PADDING frames, Firefox cuts it inside the host name,
  Safari sends it in order.
- **HTTP/3.** SETTINGS with their order and GREASE, the GREASE frame, which
  unidirectional streams are opened, pseudo-header and header order, cookie
  splitting, and Chrome's `PRIORITY_UPDATE` frames.

Sources: the raw Initial datagrams of a Chrome 147 (decrypted and compared byte
layout by byte layout), and published measurements of Chrome 158, Edge 159,
Firefox 160 and Safari 27. They are listed in `fasthttpc/http3/fingerprint.py`, and
`tests/test_quic_fingerprint.py` decrypts what fasthttpc sends and checks it against
them. Firefox's values come from a single measurement project. No QUIC capture of
Chrome on Android was found: `chrome_158_android` uses the desktop values.

Not reproduced: session resumption and 0-RTT (a browser that returns to a site uses
them), entries in the QPACK dynamic table for requests, and the browsers' later
behaviour on the connection (acknowledgment patterns, probing and give-up timers, spin
bit, path migration). As over TCP, Brotli certificate compression is only advertised
when `brotli` is installed and the post-quantum key share only with a `cryptography`
that has ML-KEM.

With a profile that goes through aioquic the ClientHello is aioquic's. For
`chrome_131` the transport parameters, datagram size and SETTINGS follow approximate
Chrome values; other profiles use aioquic defaults.

## Security

Both paths use fasthttpc's certificate validator, on the QUIC handshake and before
any request is sent (chain, hostname, validity, the same rules as TLS over TCP).
fasthttpc's own client also checks the server's CertificateVerify signature, Finished
and transport parameters. With aioquic and `verify="ca.pem"`, aioquic also verifies
against that CA. `verify=False` is not supported here either. No session tickets are
used: there is no resumption and no 0-RTT over HTTP/3.

## Limits

- Not used through proxies (UDP cannot pass an HTTP CONNECT proxy); with
  `http3="force"` and a proxy the request raises `ConnectionError`.
- Not used when `cert=` (mTLS) is set: the HTTP/3 path cannot send a client
  certificate. `http3="force"` together with `cert=` raises `ValueError`.
- `AsyncSession` HTTP/3 needs asyncio. Under trio, `http3=True` falls back to
  HTTP/2 or HTTP/1.1 and `http3="force"` raises `Http3ConnectError`.
- Response bodies are read completely before the response is returned, also
  with `stream=True`.

## Server GOAWAY

A server's HTTP/3 GOAWAY marks the connection as not reusable; requests the
server did not process are retried once on a new connection.

With aioquic: aioquic before 1.8
(the newest release for Python 3.10 is 1.3) drops GOAWAY frames, so fasthttpc
parses them itself on those versions, with the same validation as aioquic 1.8.
aioquic 1.9 also refuses to start a request once a GOAWAY was received or the
connection is closing (RFC 9114 section 5.2). Such a request was never sent, so
fasthttpc retries it once on a new connection too; aioquic's
`InvalidConnectionStateError` does not reach the caller.

## Rejected requests

A server that resets a request stream with `H3_REQUEST_REJECTED` (0x10B) before
sending response headers has not processed the request (RFC 9114 section 4.1.1:
servers must not use this code for requests that were partially or fully
processed). fasthttpc treats it like a GOAWAY refusal: the connection is no
longer used for new requests and the request is retried on a new connection.
Requests already in flight on the old connection still complete; it closes once
they are done.

- A refused request (GOAWAY or `H3_REQUEST_REJECTED`) is retried at most once.
  If the new connection refuses it too, `Http3RequestRefused` (a
  `ConnectionError`) is raised, naming the number of attempts.
- Only buffered bodies are resent. All HTTP/3 request bodies are `bytes` today,
  so this always holds.
- `H3_REQUEST_CANCELLED` (0x10C), any other code, and `H3_REQUEST_REJECTED`
  after the response headers are not retried: the request may have been
  processed. They raise `Http3Error` with the code (`stream was reset: 0x10c`).

## Testing against real servers

The offline suite uses local servers: Go's HTTP/3 server when Go 1.27 or later is
installed, and aioquic's when aioquic is. To check HTTP/3 against public
servers (Alt-Svc discovery, fallback, certificate verification), see
[Live HTTP/3 tests](../testing.md#live-http3-tests).
