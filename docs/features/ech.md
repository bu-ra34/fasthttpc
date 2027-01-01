# Encrypted Client Hello (ECH)

Without ECH, the name of the site you connect to travels unencrypted in the first
TLS message (SNI), so the network in between can read it. With ECH (RFC 9849) the
real name is encrypted with a key that the server publishes in DNS, and the network
sees only the provider's public name.

It is **off by default**. Turn it on for a session:

```python
from fasthttpc import DoHResolver, ECHError, Session

with Session(ech="require", resolver=DoHResolver()) as s:
    try:
        r = s.get("https://example.com/")
        print(r.tls_info["ech"])        # True
    except ECHError as e:
        print("not sent:", e)
```

`AsyncSession` takes the same arguments.

## Two modes

| `ech=` | When ECH cannot be used |
|---|---|
| `"require"` (or `True`) | `ECHError`. The real name is not sent in the clear. |
| `"prefer"` | The request goes out without ECH, **with the name in the clear**. A warning is logged and `response.tls_info["ech"]` is `False`. |

There is no mode that falls back without telling you. With `"require"`:

- the name is not looked up through the operating system's unencrypted DNS if the
  DNS-over-HTTPS resolver fails;
- `http://` and `ws://` URLs, redirects to them included, raise `ECHError`;
- a server that has turned ECH off raises `ECHError`.

## Where the key comes from

- From the site's DNS HTTPS record, asked through `resolver=DoHResolver()`. It is
  kept for the record's TTL.
- From you, with `ECH(configs=...)`, as bytes or base64:

```python
from fasthttpc import ECH, Session

s = Session(ech=ECH(configs={"example.com": "AEX+DQBB..."}))
```

Behind a proxy only the second way works: the DNS-over-HTTPS query does not go
through the proxy, so it would show your address and the site to the resolver. The
proxy itself always learns the name, because it has to connect to the site.

If the key is out of date, the server answers with a new one. fasthttpc first
checks the server's certificate for the public name, then connects once more with
the new key. Nothing but the handshake is sent on the first connection, and your
client certificate (`cert=`) is not shown to the public name.

## What it does not hide

- The server's IP address.
- The name, if the site's provider hosts nothing else behind the same public name.
- The name in DNS, if you pass the key yourself and use no `resolver=`.

## Limits

- It needs a browser profile: `impersonate=None` (OpenSSL) raises `ValueError`.
- It cannot be combined with `http3=`, whose handshake would show the name.
- Supported: X25519 with HKDF-SHA256, and AES-128-GCM, AES-256-GCM or
  ChaCha20-Poly1305. Other keys count as "no ECH".
- DNS records that point to another host name or port are skipped.
- TLS session resumption is not used on these connections.
- The layout of the encrypted inner ClientHello follows BoringSSL (Chrome) for
  every profile. For Firefox and Safari this was not compared with a real browser.
- Checked against the RFC 9180 test vectors and Go's TLS server (accepted, rejected,
  HelloRetryRequest). It has not been tried against public ECH servers yet.
