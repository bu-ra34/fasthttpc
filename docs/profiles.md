# Profiles and fingerprints

`impersonate=` selects a browser profile that controls the **TLS ClientHello**
(cipher suites, extensions and their order, groups, ALPN), the **HTTP/2
fingerprint** (SETTINGS, window updates, HEADERS priority, pseudo-header order,
and the browser's HPACK encoding: Huffman, dynamic table, cookie splitting; see
[HTTP/2](http2.md#hpack-header-compression)) and default **headers and header
order**. The default is `"chrome_158"` for
both `Session` and `AsyncSession`.

| Profile | Browser | Aliases |
|---|---|---|
| `chrome_158` | Chrome 158 (Windows) | `chrome` |
| `chrome_158_android` | Chrome 158 (Android phone) | `chrome_android` |
| `edge_159` | Microsoft Edge 159 (Windows) | `edge` |
| `firefox_160` | Firefox 160 (Windows) | `firefox` |
| `safari_27` | Safari 27.2 (macOS) | `safari`, `safari_27_2` |
| `safari_27_ios` | Safari 27 (iPhone) | `safari_ios` |
| `chrome_131` | Chrome 131 (kept for backward compatibility) | none |
| `firefox_133` | Firefox 133 (kept for backward compatibility) | `firefox_120` |
| `safari_18` | Safari 18.0 (kept for backward compatibility) | `safari_17` |
| `default` | none (fasthttpc's own TLS stack with a plain ClientHello) | none |

An unknown name raises `ValueError`; it never silently falls back to `default`.
Up to 0.6.2 the `chrome`, `firefox` and `safari` aliases (and the `Session`
default) pointed to `chrome_131`, `firefox_133` and `safari_18`; pass those names
explicitly to keep the old fingerprints.

`impersonate=None` uses no profile: both clients then use the system's OpenSSL
([details](usage.md#without-a-browser-fingerprint-impersonatenone)).

## Is a profile out of date?

Looking like an old browser stands out. Two checks help:

```bash
python -m fasthttpc profiles      # exit code 1 if a profile is behind, 2 if nothing could be checked
```

```python
import fasthttpc

for status in fasthttpc.check_profiles():
    print(status)                 # chrome_158: OUTDATED, the current stable version is 160
```

They ask the vendors' own version lists (Google, Microsoft, Mozilla). Apple has no
such list, so Safari is reported as unknown. This is the only code that contacts
those servers, and it runs only when you call it. Separately, creating a session
with a current profile that is more than 120 days old logs one warning. That check
uses the date in the package and no network. The profiles kept for backward
compatibility never warn.

A newer version number does not by itself mean a different fingerprint. Often only
the `User-Agent` and `sec-ch-ua` headers are behind.

```python
from fasthttpc import Session, available_profiles, get_profile, ja3_for_profile

print(available_profiles())
ja3_str, ja3_hash = ja3_for_profile("chrome_158")
```

`ja3_for_profile()` does not read the profile dictionary: it builds a real
ClientHello and parses the bytes that would go on the wire. `ja4_for_profile()`
and `akamai_h2_string()` work the same way.

## Fingerprints of the current profiles

| | `chrome_158` | `firefox_160` | `safari_27` |
|---|---|---|---|
| JA4 | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `t13d1517h2_8daaf6152771_3cbfd9057e0d` | `t13d2013h2_a09f3c656075_7f0f34a4126d` |
| Akamai HTTP/2 | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` | `1:65536;2:0;4:131072;5:16384\|12517377\|0\|m,p,a,s` | `2:0;3:100;4:2097152;9:1\|10420225\|0\|m,s,a,p` |
| Extension order | permuted per connection (GREASE at both ends) | fixed | fixed |

| | `edge_159` | `chrome_158_android` | `safari_27_ios` |
|---|---|---|---|
| JA4 | `t13d1516h2_8daaf6152771_806a8c22fdea` | as `chrome_158` | as `safari_27` |
| Akamai HTTP/2 | as `chrome_158` | as `chrome_158` | as `safari_27` |

The JA4 values assume `cryptography` with ML-KEM and ML-DSA (version 48 or newer).
With an older version the values change; see the footnotes below.

## What changed and where it comes from

**Chrome 158** (`chrome_158`, compared with `chrome_131`). Sources: Chromium
158.0.8127.37 (`net/socket/ssl_client_socket_impl.cc`, `net/base/features.cc`,
the Chrome Root Store `root_store.textproto`, `user_agent_utils.cc`); BoringSSL
`ea9f3a34` (the revision in Chromium 158's DEPS); and a local capture of a real
Google Chrome for Testing 153 ClientHello and HTTP/2 preface. With ECH GREASE off,
which was the capture condition, fasthttpc's `chrome_158` JA4 is identical to that
capture's JA4. The Chrome 158 changes:

- ALPS uses the new code point **17613** instead of 17513 (`kUseNewAlpsCodepointHttp2`
  is enabled by default). The client EncryptedExtensions message uses the same
  code point.
- New extension **51764 (0xca34) `trust_anchors`**
  ([TLS Trust Anchor IDs](https://datatracker.ietf.org/doc/draft-ietf-tls-trust-anchor-ids/)).
  It carries the 28 trust anchor IDs from the Chrome Root Store (186 bytes). Chrome
  keeps the order fixed for the life of a process, so fasthttpc shuffles it once
  per process. This extension is not post-quantum cryptography. It only helps the
  server choose a certificate chain.
- `signature_algorithms` starts with a **GREASE** value, followed by
  **ML-DSA-44/65/87** (0x0904–0x0906) and then the 8 classical schemes.
  fasthttpc really verifies ML-DSA CertificateVerify (pure ML-DSA, empty context,
  per draft-ietf-tls-mldsa) and ML-DSA certificate chains.
- `sec-ch-ua` is computed with Chromium's own GREASE-brand algorithm:
  `"Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158"`.
- HTTP/2 SETTINGS, WINDOW_UPDATE, HEADERS priority, pseudo-header order and
  navigation header order are unchanged from Chrome 131 (confirmed by the capture).

**Firefox 160** (`firefox_160`, compared with `firefox_133`). Sources: Firefox
`FIREFOX_160_0_RELEASE` (NSS 3.132) source; curl-impersonate `firefox155`. The
changes:

- The ECDSA-CBC suites 0xC00A and 0xC009 are gone (15 suites).
- `ffdhe2048` and `ffdhe3072` are no longer in `supported_groups`. Firefox now adds
  them only when DHE suites are enabled, and they are disabled by default.
- ECH GREASE uses AEAD 1 or 3, and its payload length is a multiple of 32 plus 16.
- The navigation `Accept` header is
  `text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8`.
- Certificate compression advertises zstd. fasthttpc now decompresses zstd when
  `zstandard` is installed.
- **No ML-DSA.** Firefox 160 lists ML-DSA in `EnabledSignatureSchemes.h`, but
  `security.tls.enable_mldsa` is `false`. That removes the SSL policy flag NSS
  requires, so ML-DSA is not in the ClientHello.

**Safari 27.2** (`safari_27`, compared with `safari_18`). Sources:
curl-impersonate `safari270` and a real Safari 26.0.1 capture; webkit.org confirms
27.2 is the current release. The changes:

- X25519MLKEM768 is in the groups and key shares.
- The TLS 1.3 suite order is 1302, 1303, 1301.
- `supported_versions` lists only TLS 1.3 and 1.2.
- 0x0203 is gone from the signature algorithms.
- HTTP/2 no longer sends SETTINGS 8 (`ENABLE_CONNECT_PROTOCOL`).
- HEADERS frames carry **no** PRIORITY flag.
- `Accept-Encoding` adds zstd, and `Upgrade-Insecure-Requests` is no longer sent.

**Edge 159** (`edge_159`, compared with `chrome_158`). Sources: a measurement of
Edge 153 on Windows 11 published by Clearcote Labs (2026-09-25), and Scrapfly's
public JA4 database, where the same JA4 is the entry for Edge on Windows with about
10,000 observations. Microsoft's release notes give 2026-12-10 as the stable date of
159. The one TLS difference is that Edge does **not** send `trust_anchors`. The
`sec-ch-ua` value uses Chromium's algorithm with the brand `Microsoft Edge`; it was
checked against real Edge 118, 119 and 120 captures. Over HTTP/3,
`edge_159` follows a published measurement of Edge 159.

**Chrome 158 on Android** (`chrome_158_android`). Source: the Chromium 158 source,
where nothing in the ClientHello or HTTP/2 preface depends on Android. Only
`User-Agent` (the reduced form `Android 10; K`), `sec-ch-ua-mobile: ?1` and
`sec-ch-ua-platform: "Android"` differ. **Not confirmed by a capture**: the newest
Android capture found was Chrome 131.

**Safari 27 on iOS** (`safari_27_ios`). Sources: curl-impersonate's Safari 27.0 iOS
signature, and the same JA4 as the entry for Safari on iOS in Scrapfly's database
(about 6,600 observations). TLS and HTTP/2 are the same as on macOS; the
`User-Agent` is the iPhone's.

## Key exchange groups

| Profile | key_share sent | Also advertised in `supported_groups` |
|---|---|---|
| `chrome_158`, `chrome_158_android`, `edge_159`, `chrome_131` | GREASE, X25519MLKEM768\*, x25519 | secp256r1, secp384r1 |
| `firefox_160` | X25519MLKEM768\*, x25519, secp256r1 | secp384r1, secp521r1 |
| `firefox_133` | X25519MLKEM768\*, x25519, secp256r1 | secp384r1, secp521r1, ffdhe2048, ffdhe3072 |
| `safari_27`, `safari_27_ios` | GREASE, X25519MLKEM768\*, x25519 | secp256r1, secp384r1, secp521r1 |
| `safari_18` | GREASE, x25519 | secp256r1, secp384r1, secp521r1 |
| `default` | x25519 | secp256r1, secp384r1 |

\* Only when the installed `cryptography` provides ML-KEM (version 47 or
newer). Otherwise X25519MLKEM768 is removed from both `supported_groups` and
key_share, and the ClientHello no longer matches the real browser. Similarly,
ML-DSA signature schemes (`chrome_158`) are only advertised when `cryptography`
provides ML-DSA (version 48 or newer).
secp521r1 and ffdhe2048/3072 get no key_share in the first ClientHello, as in
the real browsers. If a server asks for one with HelloRetryRequest, fasthttpc
sends it in the second ClientHello; in TLS 1.2 an advertised secp521r1 can be
picked in ServerKeyExchange. No profile advertises x448.

## HTTP/3

The current profiles (`chrome_158`, `chrome_158_android`, `edge_159`, `firefox_160`,
`safari_27`, `safari_27_ios`) also carry the browser's QUIC and HTTP/3 fingerprint.
Older profiles go through aioquic, whose ClientHello is not a browser's. What is
reproduced, what is not, and the sources: [HTTP/3](features/http3.md#fingerprint).

!!! info "Honest caveats"
    Profiles are snapshots of specific browser versions and age as browsers
    change. Known deviations of the current profiles are listed in
    [Limits](limits.md#browser-fingerprint-deviations). Not implemented:
    Chrome's trust-anchor retry flow. Safari's HPACK encoder is only partly
    verified (closed source). Post-quantum X25519MLKEM768 and ML-DSA
    depend on the `cryptography` version. `legacy_tls=True` appends old suites
    and changes the ClientHello. Session resumption is off by default; when
    turned on, resumed connections add a `pre_shared_key` extension. Anti-bot
    systems may fingerprint more than TLS and HTTP/2.
