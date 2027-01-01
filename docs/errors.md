# Errors

Every error that a request can raise is a `fasthttpc.HTTPError`. The names are the
same as in httpx. The name in brackets is the built-in exception that the class
also derives from.

```
HTTPError
├── HTTPStatusError                 raise_for_status(); the response is e.response
└── RequestError                    no response
    ├── TimeoutException            (TimeoutError)
    │   ├── ConnectTimeout          (also a ConnectError)
    │   ├── ReadTimeout
    │   ├── WriteTimeout
    │   ├── PoolTimeout             no free connection in time
    │   └── TotalTimeout            Timeout(total=...)
    ├── NetworkError                (ConnectionError)
    │   ├── ConnectError            DNS, TCP or TLS failed
    │   │   ├── ProxyError
    │   │   └── TLSError
    │   │       ├── CertificateError   the server certificate was not accepted
    │   │       └── ECHError           ech= could not be used, or the server rejected it
    │   └── ProtocolError           the server broke HTTP, HTTP/2 or WebSocket rules
    ├── TooManyRedirects            (ConnectionError)
    ├── InvalidURL                  (ValueError)
    ├── DecodeError                 (ValueError) the body could not be decoded, or the
    │   │                           compressed data ended early
    │   ├── MissingDecoderError     brotli or zstandard is not installed
    │   └── DecompressedSizeError   decompression bomb limit
    └── UnrewindableBodyError       (RuntimeError) a used-up stream cannot be sent again
```

## Code written for 0.8

- `except ConnectionError`, `except TimeoutError` and `except ValueError` keep
  working, because the new classes derive from them. Narrower built-in types such
  as `ConnectionResetError` and `socket.gaierror` keep matching too.
- **Messages are in English now.** Up to 0.8 they were Turkish. Code that looks for
  words in `str(e)` stops matching: test the class instead. Inside fasthttpc no
  decision depends on a message, and a test guards that.
- Wrong arguments (`verify=False`, an unknown profile, a bad `cert=` file) still
  raise `ValueError`, `TypeError` or `FileNotFoundError`. They are mistakes in the
  call, not failed requests.
