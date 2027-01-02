"""Tek seferlik istekler: ``fasthttpc.get(url)`` (requests/httpx gibi).

Her çağrı kendi :class:`~fasthttpc.session.Session`'ını açıp kapatır: bağlantı, çerez ve
önbellek paylaşılmaz. Aynı siteye birden çok istek için ``Session`` kat kat hızlıdır."""
from __future__ import annotations

from contextlib import contextmanager
from typing import TYPE_CHECKING, Any, Iterator, Optional

from .session import Session

if TYPE_CHECKING:
    from .models.response import Response
    from .models.urls import URL

__all__ = ["request", "stream", "get", "post", "put", "patch", "delete", "head", "options"]


def request(method: str, url: "str | URL", *, impersonate: Optional[str] = "chrome_158",
            verify: Any = True, cert: Any = None, trust_env: bool = True, retries: Any = None,
            http3: Any = False, **kwargs: Any) -> "Response":
    """Tek istek. Adı verilen parametreler ``Session``'ın, kalanı ``Session.request``'in
    parametreleridir (``params``, ``headers``, ``json``, ``timeout``, ``proxy`` ...).

    ``stream=True`` ile dönen yanıt sonuna kadar okunabilir; ``r.close()`` bağlantıyı kapatır."""
    with Session(impersonate=impersonate, verify=verify, cert=cert, trust_env=trust_env,
                 retries=retries, http3=http3, max_connections=1) as s:
        return s.request(method, url, **kwargs)


@contextmanager
def stream(method: str, url: "str | URL", **kwargs: Any) -> "Iterator[Response]":
    """``with fasthttpc.stream("GET", url) as r:`` — gövde akıtılır, çıkışta kapanır."""
    r = request(method, url, stream=True, **kwargs)
    try:
        yield r
    finally:
        r.close()


def get(url: "str | URL", **kwargs: Any) -> "Response":
    return request("GET", url, **kwargs)


def post(url: "str | URL", data: Any = None, json: Any = None, **kwargs: Any) -> "Response":
    return request("POST", url, data=data, json=json, **kwargs)


def put(url: "str | URL", data: Any = None, json: Any = None, **kwargs: Any) -> "Response":
    return request("PUT", url, data=data, json=json, **kwargs)


def patch(url: "str | URL", data: Any = None, json: Any = None, **kwargs: Any) -> "Response":
    return request("PATCH", url, data=data, json=json, **kwargs)


def delete(url: "str | URL", **kwargs: Any) -> "Response":
    return request("DELETE", url, **kwargs)


def head(url: "str | URL", **kwargs: Any) -> "Response":
    kwargs.setdefault("allow_redirects", False)
    return request("HEAD", url, **kwargs)


def options(url: "str | URL", **kwargs: Any) -> "Response":
    return request("OPTIONS", url, **kwargs)
