"""Thread-safe connection pacing for the external host scanner."""

from __future__ import annotations

import random
import threading
import time


class RateLimiter:
    """Global pacing shared by port checks and service probes.

    Every TCP connection calls :meth:`acquire` first. Slots are spaced
    ``1 / rate`` seconds apart, with an optional random jitter added to the
    spacing so the traffic is less regular. ``count`` is the number of permits
    handed out (one per connection attempt).
    """

    def __init__(self, rate: float, *, jitter: float = 0.0, clock=None,
                 sleep=None, rand=None):
        self.rate = max(0.0, float(rate or 0.0))
        self.jitter = max(0.0, float(jitter or 0.0))
        self.interval = (1.0 / self.rate) if self.rate > 0 else 0.0
        self._clock = clock or time.monotonic
        self._sleep = sleep or time.sleep
        self._rand = rand or (lambda: random.uniform(0.0, self.jitter))
        self._lock = threading.Lock()
        self._next = None
        self.count = 0
        self.waited = 0.0

    def acquire(self) -> float:
        """Reserve one slot, sleep until it is due, and return the wait."""
        with self._lock:
            self.count += 1
            if self.interval <= 0:
                return 0.0
            now = self._clock()
            slot = now if self._next is None or self._next < now else self._next
            extra = self._rand() if self.jitter > 0 else 0.0
            self._next = slot + self.interval + extra
            wait = slot - now
        if wait > 0:
            self._sleep(wait)
            with self._lock:
                self.waited += wait
        return wait
