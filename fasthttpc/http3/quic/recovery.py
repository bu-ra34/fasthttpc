"""Kayıp algılama ve tıkanıklık denetimi (RFC 9002): NewReno, tek yol."""
from __future__ import annotations

from typing import Any, Optional

PACKET_THRESHOLD = 3
GRANULARITY = 0.001
INITIAL_RTT = 0.1             # Chromium ve neqo: ilk PTO 300 ms (RFC'nin önerisi 1 sn)
INITIAL_WINDOW = 32           # paket; Chromium'un başlangıç penceresi
MINIMUM_WINDOW = 2


class Sent:
    """Onay bekleyen bir paket. ``frames``: kaybolursa yeniden kurulacak çerçeveler."""

    __slots__ = ("number", "time", "size", "eliciting", "frames")

    def __init__(self, number: int, time: float, size: int, eliciting: bool, frames: "list[tuple[Any, ...]]"):
        self.number, self.time, self.size = number, time, size
        self.eliciting, self.frames = eliciting, frames


class Rtt:
    def __init__(self) -> None:
        self.latest = 0.0
        self.minimum = 0.0
        self.smoothed = INITIAL_RTT
        self.variance = INITIAL_RTT / 2
        self.sampled = False

    def update(self, sample: float, ack_delay: float) -> None:
        self.latest = sample
        if not self.sampled:
            self.sampled = True
            self.minimum = self.smoothed = sample
            self.variance = sample / 2
            return
        self.minimum = min(self.minimum, sample)
        if sample >= self.minimum + ack_delay:
            sample -= ack_delay
        self.variance += (abs(self.smoothed - sample) - self.variance) / 4
        self.smoothed += (sample - self.smoothed) / 8

    def pto(self, ack_delay: float) -> float:
        if not self.sampled:
            return 3 * INITIAL_RTT
        return self.smoothed + max(4 * self.variance, GRANULARITY) + ack_delay

    def loss_delay(self) -> float:
        return max(9 / 8 * max(self.latest, self.smoothed), GRANULARITY)


class Congestion:
    def __init__(self, datagram_size: int):
        self._mss = datagram_size
        self.window = INITIAL_WINDOW * datagram_size
        self.in_flight = 0
        self._threshold: Optional[float] = None
        self._recovery_start: Optional[float] = None

    def room(self) -> int:
        return self.window - self.in_flight

    def on_ack(self, p: Sent, limited: bool) -> None:
        self.in_flight -= p.size
        if self._recovery_start is not None and p.time <= self._recovery_start:
            return
        if not limited:
            return            # pencere dolmuyorken büyütmek gerçek kapasiteyi göstermez (§7.8)
        if self._threshold is None or self.window < self._threshold:
            self.window += p.size
        else:
            self.window += max(1, self._mss * p.size // self.window)

    def on_lost(self, packets: "list[Sent]", now: float) -> None:
        self.in_flight -= sum(p.size for p in packets)
        latest = max(p.time for p in packets)
        if self._recovery_start is not None and latest <= self._recovery_start:
            return
        self._recovery_start = now
        self.window = max(self.window // 2, MINIMUM_WINDOW * self._mss)
        self._threshold = self.window

    def collapse(self) -> None:
        """Kalıcı tıkanıklık (§7.6)."""
        self.window = MINIMUM_WINDOW * self._mss
        self._recovery_start = None

    def discard(self, packets: "list[Sent]") -> None:
        self.in_flight -= sum(p.size for p in packets)
