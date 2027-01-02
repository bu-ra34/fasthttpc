# Security model

Every TLS connection authenticates the server with three mandatory checks:

| Check | What it proves |
|---|---|
| Certificate chain | A trusted CA signed it, hostname matches, validity period |
| **CertificateVerify** | The peer holds the certificate's private key (RFC 8446 section 4.4.3) |
| **Server Finished** | The handshake transcript was not altered (section 4.4.4) |

Trust anchors: `certifi` plus the system store (the CA files on Linux, the
certificate store on Windows, the keychain on macOS), or exactly the PEM given as
`verify=`. System certificates that the system itself does not trust for
servers are left out. That does not remove a root that `certifi` also contains. With `trust_env=True` (default) and `verify=True`, a PEM named by
`REQUESTS_CA_BUNDLE`, `SSL_CERT_FILE` or `CURL_CA_BUNDLE` takes the place of the
default store (this only changes which CAs are trusted; an explicit
`verify="..."` always wins). `verify=False` raises `ValueError`. Certificate errors are never
retried. TLS 1.2 additionally requires EMS and `renegotiation_info`, detects
downgrade sentinels and rejects weak suites (unless `legacy_tls=True`, see
[legacy TLS](features/legacy-tls.md)).

The table describes fasthttpc's own TLS stack. Two paths use OpenSSL through
Python's `ssl` module instead, with the same trust anchors, which also always
verifies the chain and hostname: `impersonate=None` (`Session` and `AsyncSession`)
and the DNS-over-HTTPS resolver. If you need no browser fingerprint, prefer
`impersonate=None`: OpenSSL is far more widely reviewed than this package. HTTP/3 uses the same certificate validator before any request is
sent; with current browser profiles its QUIC and TLS code is fasthttpc's own, too.

## Plain `http://`

`http://` URLs use plain-text HTTP/1.1 (like requests and httpx), with no
integrity or confidentiality. fasthttpc does not implement HSTS and never
upgrades `http://` to `https://`. When a redirect goes from `https://` to
`http://`, it is followed, but that hop sends no credentials: `Authorization`,
`Proxy-Authorization` and `Cookie` headers are dropped, `auth=`, URL
`user:pass@` and `.netrc` credentials are not applied, and `Secure` cookies are
never sent over `http://`. A plain-HTTP response cannot set, overwrite or
delete a `Secure` cookie. Use `allow_redirects=False` if you want to refuse
such redirects entirely.

## Not covered

- No independent third-party audit; the stack is young. An internal review and
  its open items are in [Security review (2026-11)](security-audit.md).
- Constant-time behaviour is only as good as `cryptography`/OpenSSL primitives;
  protocol logic is pure Python.
- Fingerprint impersonation is not an anti-detection guarantee.

Report vulnerabilities privately through GitHub security advisories.
