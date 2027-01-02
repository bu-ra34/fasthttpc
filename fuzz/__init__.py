"""Bozuk veri (fuzz) testi: ``python -m fuzz --help``. Yalnız standart kütüphane, ağ yok."""
from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .engine import Target


def load_targets() -> "dict[str, Target]":
    from . import targets
    return targets.TARGETS
