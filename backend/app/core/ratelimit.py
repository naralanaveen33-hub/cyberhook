"""Fixed-window in-process rate limiter.

ponytail: single-process counters, no Redis. Correct for a single backend
container; swap the store for Redis if the deployment ever scales horizontally.
"""
from __future__ import annotations

import time
from collections import defaultdict

from app.core.errors import RateLimited


class RateLimiter:
    def __init__(self) -> None:
        self._hits: dict[str, list[float]] = defaultdict(list)
        self._last_sweep = 0.0

    def check(self, key: str, limit: int, window: int = 60) -> tuple[int, int]:
        """Returns (remaining, reset_epoch). Raises RateLimited when exhausted."""
        now = time.time()
        self._sweep(now, window)
        bucket = self._hits[key]
        cutoff = now - window
        recent = [t for t in bucket if t > cutoff]
        if len(recent) >= limit:
            retry = int(recent[0] + window - now) + 1
            self._hits[key] = recent
            raise RateLimited(f"Rate limit of {limit}/{window}s exceeded", retry_after=retry)
        recent.append(now)
        self._hits[key] = recent
        return limit - len(recent), int(now + window)

    def _sweep(self, now: float, window: int) -> None:
        if now - self._last_sweep < 60:
            return
        self._last_sweep = now
        cutoff = now - window * 2
        for key in [k for k, v in self._hits.items() if not v or v[-1] < cutoff]:
            del self._hits[key]

    def reset(self) -> None:
        self._hits.clear()


limiter = RateLimiter()
