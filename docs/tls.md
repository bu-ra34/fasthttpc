# TLS

## Versions

fasthttpc prefers **TLS 1.3** (including HelloRetryRequest with cookie). If the
server selects TLS 1.2, a **safe subset** is supported:

- ECDHE (x25519, x448, secp256r1, secp384r1, secp521r1) with ECDSA/RSA
  certificates. The server's curve must be one the profile advertises.
- AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305.
- Extended Master Secret and `renegotiation_info` are **mandatory**; the
  `DOWNGRD` sentinel in ServerHello.random is checked.
- Rejected with an explicit error: CBC, static RSA, DHE, PSK, export/anonymous,
  SHA-1/MD5/SHA-224 signatures, TLS 1.1 and below, renegotiation.

CBC, static RSA, SHA-1 signatures and servers without EMS can be allowed with
the opt-in [legacy TLS](features/legacy-tls.md) mode. TLS 1.0/1.1 are never
supported.

This applies to fasthttpc's own TLS stack, which both clients use whenever
`impersonate` is set (the default). With `impersonate=None` both use the system's
OpenSSL through Python's `ssl` module instead (TLS 1.2 or newer).

## Verification and `verify=`

Server authentication checks the certificate chain and hostname, the
**CertificateVerify** signature and the server **Finished** MAC. All are
mandatory. IP-address hosts are matched against iPAddress SANs.

```python
Session(verify=True)                 # default: certifi + the system store (Linux, Windows, macOS)
Session(verify="/etc/corp/ca.pem")   # trust exactly this PEM file
Session(verify=False)                # ValueError, by design
```

For a self-signed test server pass that certificate (or its CA) as `verify=`.
`FileNotFoundError` is raised if the path does not exist.

## Client certificates

Both TLS 1.3 and TLS 1.2 answer a server's CertificateRequest. With `cert=` the
client certificate is sent; without it an empty Certificate is sent and the
server decides. See [client certificates](features/client-certs.md).

## Session resumption

TLS 1.3 PSK resumption (RFC 8446 section 4.6.1) is implemented for the sync and
async clients but is **off by default**. Turn it on for the whole process:

```python
from fasthttpc.security import session_tickets
session_tickets.enable_resumption(True)     # or FASTHTTPC_TLS_RESUMPTION=1
```

When enabled, only `psk_dhe_ke` is used (a fresh ECDHE exchange on every
connection, so forward secrecy is kept). Tickets are single-use, live at most
7 days, and are keyed by host, port, trust store and client certificate. A
resumed connection does not re-validate the server certificate; see FHC-17 in
the [security review](security-audit.md).

Not supported: 0-RTT (early data), TLS 1.2 session resumption, and resumption
over HTTP/3. With resumption off, every connection does a full handshake and
`NewSessionTicket` messages are parsed and discarded.

## Key exchange groups

x25519, x448, secp256r1, secp384r1, secp521r1, ffdhe2048, ffdhe3072, and the
hybrid post-quantum group **X25519MLKEM768** when the installed `cryptography`
provides ML-KEM (version 47 or newer). X25519MLKEM768 is offered by the Chrome
and Firefox profiles and by `safari_27`, not by `safari_18` or `default`; see
[profiles](profiles.md).

The first ClientHello is decided by the profile alone: like the browsers, no
profile sends a key_share for secp521r1, x448 or ffdhe. If the server picks one
of them with HelloRetryRequest, the second ClientHello carries a key_share for
it. The group must be in the profile's `supported_groups` and must not be one a
key_share was already sent for, and a second HelloRetryRequest ends the
handshake (RFC 8446 §4.1.4). TLS 1.2 ServerKeyExchange may pick any advertised
ECDHE curve (x25519, x448, secp256r1, secp384r1, secp521r1). ffdhe is TLS 1.3
only.

Peer values are checked:

- secp256r1/384r1/521r1: uncompressed point of the exact length, on the curve.
- x25519/x448: exact length; an all-zero shared secret is rejected.
- ffdhe2048/3072 (RFC 7919 groups, fixed primes, generator 2): the public value
  must be exactly as long as p and satisfy 1 < Y < p-1. The shared secret is
  left-padded with zeros to the length of p.

## Signature schemes

TLS 1.3 CertificateVerify is verified for ECDSA (P-256/384/521), RSA-PSS,
Ed25519/Ed448 and, with `cryptography` 48 or newer, **ML-DSA-44/65/87**
(0x0904–0x0906, pure ML-DSA with an empty context, per draft-ietf-tls-mldsa).
`chrome_158` advertises ML-DSA as current Chrome does; ML-DSA certificate chains
are verified like any other (strict; there are no ML-DSA roots in public trust
stores, so in practice this only applies to private CAs given with `verify=`).
A server that uses a scheme the profile did not offer is rejected.

See also: [client certificates](features/client-certs.md),
[legacy TLS](features/legacy-tls.md), [security model](security.md).
