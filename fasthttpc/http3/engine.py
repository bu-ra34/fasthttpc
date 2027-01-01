"""Hangi HTTP/3 çekirdeği: yakalaması olan tarayıcı profilleri kendi QUIC istemcimizle, ötekiler
aioquic ile (``fasthttpc[http3]``) gider."""
from __future__ import annotations

from typing import TYPE_CHECKING, Callable, Optional, Union

from .client import BrowserH3Core
from .fingerprint import browser_for

if TYPE_CHECKING:
    from .core import H3Core
    Core = Union[BrowserH3Core, H3Core]
else:
    Core = object


def require_engine(impersonate: Optional[str]) -> None:
    if browser_for(impersonate) is not None:
        return
    try:
        import aioquic  # type: ignore[import-not-found,unused-ignore]  # noqa: F401
    except ImportError as e:
        raise ImportError(
            f"HTTP/3 with impersonate={impersonate!r} needs 'aioquic': pip install 'fasthttpc[http3]'. "
            "Current browser profiles (chrome, edge, firefox, safari) do not need it.") from e


def make_core(host: str, port: int, *, ca_path: Optional[str], impersonate: Optional[str],
              idle_timeout: Optional[float], clock: "Callable[[], float]") -> "Core":
    browser = browser_for(impersonate)
    if browser is not None:
        assert impersonate is not None
        return BrowserH3Core(host, port, ca_path=ca_path, impersonate=impersonate, browser=browser,
                             idle_timeout=idle_timeout, clock=clock)
    from .core import H3Core
    return H3Core(host, port, ca_path=ca_path, impersonate=impersonate, idle_timeout=idle_timeout, clock=clock)
