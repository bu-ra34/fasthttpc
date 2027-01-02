# Known limits

## TLS

- TLS 1.3 PSK session resumption is implemented but **off by default**. Turn it
  on process-wide with `fasthttpc.security.session_tickets.enable_resumption(True)`
  or the environment variable `FASTHTTPC_TLS_RESUMPTION=1`. TLS 1.2 has no
  resumption, and there is no 0-RTT (early data) at all.
- Hybrid post-quantum X25519MLKEM768 is offered by the Chrome and Firefox
  profiles and `safari_27`, but only when the installed `cryptography` provides
  ML-KEM (version 47 or newer). Without it, the group is dropped from the
  ClientHello, which then no longer matches the browser. `chrome_158`'s ML-DSA
  signature schemes likewise need `cryptography` 48 or newer, which provides
  ML-DSA. On older versions they are dropped.
- secp521r1, x448, ffdhe2048 and ffdhe3072 never get a key_share in the first
  ClientHello (the browsers don't send one either). A server that accepts only
  one of them costs a HelloRetryRequest round trip. The group must be one the
  profile advertises: Firefox and Safari advertise secp521r1, only `firefox_133`
  advertises ffdhe2048/3072, Chrome and `default` advertise none of them, and no
  profile advertises x448. A HelloRetryRequest or TLS 1.2 ServerKeyExchange for
  a group the profile did not advertise is rejected.
- ffdhe is TLS 1.3 only (TLS 1.2 DHE stays rejected), and ffdhe4096/6144/8192
  are not implemented. ffdhe uses `cryptography`'s finite-field Diffie-Hellman,
  which `cryptography` has deprecated. If a future version removes it, the ffdhe
  groups are still advertised (the ClientHello does not change), but a
  HelloRetryRequest asking for one gets an explicit error.
- TLS 1.2: ECDHE + AEAD only by default. CBC and static RSA need
  `legacy_tls=True` ([legacy TLS](features/legacy-tls.md)); DHE, PSK and
  TLS 1.1 or lower are always rejected.
- TLS 1.2 servers without Extended Master Secret (RFC 7627) or
  `renegotiation_info` are refused at ServerHello unless `legacy_tls=True`
  (example: `badssl.com`). The error is
  `handshake_failure: Server did not accept Extended Master Secret (RFC 7627)`;
  it comes before the certificate check, so such a server never reports a
  certificate error.
- ECH (`ech=`) is off by default, needs a browser profile and does not work with
  HTTP/3; see [its limits](features/ech.md#limits). Without `ech=` the profiles send
  only the meaningless ECH extension that browsers send (GREASE), and the site name
  is in the clear.
- No post-handshake client authentication (TLS 1.3 `post_handshake_auth`).

## HTTP

- `http://` is plain HTTP/1.1 only: no h2c (cleartext HTTP/2) and no HTTP/3.
  There is no HSTS, so an `http://` URL is never upgraded to `https://`. (Up to
  0.6.2, `http://` URLs were fetched over TLS.)
- HTTP/2 server push is disabled (`ENABLE_PUSH=0`). PRIORITY frames are not
  sent; the HEADERS priority field follows the profile.
- HTTP/3 is experimental: it is not used through proxies or with `cert=`, is
  not used under trio (`http3=True` falls back, `"force"` raises
  `Http3ConnectError`), buffers whole response bodies and never uses resumption or
  0-RTT. Current browser profiles use fasthttpc's own QUIC client, which is new and
  has only been run against local servers; older profiles need aioquic and carry its
  ClientHello, not a browser's. Live tests against public servers run only weekly and
  on demand (see [Live HTTP/3 tests](testing.md#live-http3-tests)). See
  [HTTP/3](features/http3.md).

## Client

- `Session` is thread-safe (see [using one `Session` from many threads](usage.md#using-one-session-from-many-threads)).
  `Limits.max_connections` limits connections, not requests: over HTTP/2 many
  requests share one connection. To limit how many requests run at once, limit
  your threads. A closed `Session` cannot be reopened.
- On PyPy, zstd decoding needs `pip install "fasthttpc[zstd]"` (zstandard has no
  PyPy wheels); without it a zstd-encoded response raises `MissingDecoderError`.
- Supported proxies are `http://`, `https://`, `socks5://` and `socks5h://`; another
  scheme raises `ValueError`. Proxy and CA bundle environment variables are read once, when the session is created; `SSL_CERT_DIR` is not supported.
  `NO_PROXY` CIDR entries only match IP-literal targets (names are not resolved).
- `impersonate=None` uses Python's `ssl` module, so it has no fingerprint control,
  and its TLS features are those of the OpenSSL that Python was built with.
- The Windows certificate store and the macOS keychain are read through the system's
  own interfaces. The tests read the real stores of GitHub's Windows and macOS
  runners; a root added by a company has only been tried with stand-ins. If reading
  fails, `certifi` is used alone.
- The response cache is in memory only, and it does not store responses to
  `stream=True` requests.
- WebSocket: no HTTP/2 tunnel (RFC 8441), and no automatic ping.
- Four browser families are modelled (Chrome, Edge, Firefox, Safari); profiles age
  (see [Profiles](profiles.md#is-a-profile-out-of-date)).
- Per-request work is pure Python. Large downloads are about as fast as with curl_cffi
  (with `cryptography` 47 or newer); aiohttp's compiled parser is about 27 % faster for
  many concurrent HTTP/1.1 requests (see [Performance](performance.md#results)).

## Browser fingerprint deviations

The current profiles are built from
browser source code and published captures. The [Profiles](profiles.md) page lists
the sources. The table below lists everything known not to match the real browser:

| Profile | Deviation |
|---|---|
| `chrome_158` | Real Chrome retries with the server's trust anchors if the first chain is not trusted (`trust_anchors` in EncryptedExtensions). fasthttpc sends the extension, ignores the server's answer and does not retry. Certificate verification is unchanged. |
| `chrome_158` | The trust anchor list is the Chrome Root Store's at Chromium 158. Real Chrome updates it through the component updater, so the 186-byte extension can drift between Chrome releases. |
| `chrome_158` | The ECH GREASE AEAD is chosen at random between AES-128-GCM and ChaCha20. Chrome picks AES when the CPU has AES hardware. |
| `chrome_158` | Validated against a real capture from Chrome **153**, plus the Chromium 158 source. No Chrome 158 binary capture was available. |
| `chrome_158` and its variants | Chrome 160 became stable on 2027-01-01. The Chromium 160 source sends the same ClientHello as 158, so only the version in `User-Agent` and `sec-ch-ua` is behind. |
| `edge_159` | The TLS data comes from a published measurement of Edge **153**; the HTTP/2 data is Chromium's. No Edge 159 capture was available. |
| `chrome_158_android` | **No Android capture newer than Chrome 131 was found.** The TLS and HTTP/2 layers are taken from the Chromium 158 source, which has no Android-specific branch for them; the headers follow Chromium's Android rules. |
| `safari_27_ios` | TLS and HTTP/2 follow a published Safari 27.0 iOS signature, with the same HPACK caveats as `safari_27`. iPhone only, no iPad profile. |
| `firefox_160` | The ECH GREASE payload length (240) is estimated from NSS's padding formula, not measured. Real Firefox derives it from its inner ClientHello. |
| `firefox_160` | The `zstd` certificate-compression entry is only advertised when `zstandard` is installed, and `brotli` only when `brotli` is installed. |
| `firefox_160` | The TLS values come from the Firefox 160 source. The newest real capture available was Firefox 155. |
| `safari_27` | Built from the Safari 27.0 capture data; 27.1/27.2 are assumed to have the same network stack (only the User-Agent says 27.2). |
| `safari_27`, `safari_18` | HPACK: Safari's encoder (CFNetwork) is closed source. A Safari 26.6.1 capture (277-byte HEADERS payload) confirms Huffman coding and that regular headers are added to the dynamic table. Not verified, Chrome's behaviour assumed: Huffman only when shorter, which pseudo-headers are indexed, name references, no never-indexed fields, table size updates. The `Cookie` header is assumed to be sent as one field (not split). |
| all | HPACK: if a server advertises a `SETTINGS_HEADER_TABLE_SIZE` above 16 MiB, the encoder uses 16 MiB and its table size update says so; Chrome and Firefox would use the advertised value. Real servers advertise 4096 or 65536. |
| all current profiles | HTTP/3: no session resumption or 0-RTT, requests add nothing to the QPACK dynamic table, and the connection's later timing (acknowledgments, probes, spin bit, migration) is fasthttpc's own. Firefox's QUIC values come from a single measurement project, and the exact cut of its ClientHello is approximated when the host name lies in the second half. |
| `chrome_158_android` | HTTP/3: no QUIC capture was found; the desktop values are used. |
| older profiles | HTTP/3 goes through aioquic: no browser ClientHello over QUIC. |

## Project

- Young project with a small user base. There has been an internal security
  review ([Security review (2026-11)](security-audit.md)), but no external audit.
