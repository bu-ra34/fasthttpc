"""
fasthttpc — profiller güncel tarayıcıların gerisinde mi?

Eski bir tarayıcıyı taklit etmek, hiç taklit etmemek kadar göze batar. İki uyarı vardır:

* :func:`check_profiles` (ve ``python -m fasthttpc profiles``) yayıncıların resmî sürüm
  listelerine bakar. Yalnızca siz çağırınca ağa çıkar; oturumlar bunu kendiliğinden YAPMAZ.
* :func:`warn_if_old` ağsızdır: oturum kurulurken profilin tarihi
  :data:`MAX_AGE_DAYS` günden eskiyse günlüğe bir kez WARNING yazar.
"""
from __future__ import annotations

import datetime
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Callable, Optional

from ._log import get_logger
from .exceptions import HTTPError
from .fingerprint import PROFILE_ALIASES, PROFILE_BROWSERS

if TYPE_CHECKING:
    from .session import Session

logger = get_logger("profiles")

MAX_AGE_DAYS = 120

_CHROME = "https://versionhistory.googleapis.com/v1/chrome/platforms/{}/channels/stable/versions?pageSize=1"


def _major(version: str) -> int:
    return int(version.split(".", 1)[0])


def _chrome(d: Any) -> int:
    return _major(d["versions"][0]["version"])


def _edge(d: Any) -> int:
    stable = next(p for p in d if p["Product"] == "Stable")
    return max(_major(r["ProductVersion"]) for r in stable["Releases"] if r["Platform"] == "Windows")


def _firefox(d: Any) -> int:
    return _major(d["LATEST_FIREFOX_VERSION"])


# Safari'nin makine okunur resmî bir sürüm listesi yoktur.
_SOURCES: "dict[str, tuple[str, Callable[[Any], int]]]" = {
    "chrome": (_CHROME.format("win"), _chrome),
    "chrome_android": (_CHROME.format("android"), _chrome),
    "edge": ("https://edgeupdates.microsoft.com/api/products?view=enterprise", _edge),
    "firefox": ("https://product-details.mozilla.org/1.0/firefox_versions.json", _firefox),
}


@dataclass(frozen=True)
class ProfileStatus:
    """Bir profilin durumu. ``latest`` bilinmiyorsa ``None``, nedeni ``error``'dadır."""
    profile: str
    version: int
    latest: "int | None" = None
    error: "str | None" = None

    @property
    def outdated(self) -> bool:
        return self.latest is not None and self.latest > self.version

    def __str__(self) -> str:
        if self.latest is None:
            return f"{self.profile}: unknown ({self.error})"
        if self.outdated:
            return f"{self.profile}: OUTDATED, the current stable version is {self.latest}"
        return f"{self.profile}: up to date"


def check_profiles(session: "Optional[Session]" = None) -> "list[ProfileStatus]":
    """Güncel tutulan profilleri yayıncıların kararlı sürümleriyle karşılaştırır (ağ kullanır).

    ``session``: kullanılacak oturum (proxy, ``verify=`` ...); verilmezse geçici bir oturum.
    Ulaşılamayan kaynak hata YÜKSELTMEZ, o profilin ``error`` alanında görünür."""
    if session is None:
        from .session import Session
        with Session(impersonate=None, timeout=10) as s:
            return check_profiles(s)
    latest: "dict[str, tuple[int | None, str | None]]" = {
        "safari": (None, "Apple publishes no machine-readable version list")}
    out = []
    for name, (browser, version, _) in PROFILE_BROWSERS.items():
        if browser not in latest:
            url, parse = _SOURCES[browser]
            try:
                r = session.get(url)
                r.raise_for_status()
                latest[browser] = parse(r.json()), None
            except (HTTPError, ValueError, LookupError, TypeError, StopIteration) as e:
                latest[browser] = None, f"{type(e).__name__}: {e}"
        out.append(ProfileStatus(name, version, *latest[browser]))
    return out


_warned: "set[str]" = set()


def warn_if_old(profile: "str | None", today: "datetime.date | None" = None) -> None:
    """Profilin temsil ettiği sürüm eskidiyse günlüğe süreç başına bir kez WARNING."""
    if profile is None:
        return
    name = PROFILE_ALIASES.get(profile, profile)
    if name in _warned or name not in PROFILE_BROWSERS:
        return
    day = PROFILE_BROWSERS[name][2]
    age = ((today or datetime.date.today()) - datetime.date.fromisoformat(day)).days
    if age > MAX_AGE_DAYS:
        _warned.add(name)
        logger.warning("The %s profile matches a browser version from %s (%d days ago) and may stand out; "
                       "update fasthttpc, or compare it with the current browsers: "
                       "python -m fasthttpc profiles", name, day, age)


def main() -> int:
    """Çıkış kodu: 0 hepsi güncel, 1 geride kalan var, 2 hiçbiri denetlenemedi."""
    st = check_profiles()
    for s in st:
        print(s)
    if any(s.outdated for s in st):
        return 1
    return 0 if any(s.latest is not None for s in st) else 2
