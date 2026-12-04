"""Configurable per-IP and per-account sliding-window rate limiter."""

from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Callable


@dataclass(frozen=True)
class RateLimitRule:
    """Sliding-window limit: allow at most `limit` events per `window_seconds`.

    A non-positive `limit` or `window_seconds` disables enforcement for that rule.
    """

    limit: int
    window_seconds: float


@dataclass(frozen=True)
class RateLimitConfig:
    """Per-endpoint per-IP and per-account rate-limit rules."""

    register_challenge_ip: RateLimitRule = field(default_factory=lambda: RateLimitRule(20, 60.0))
    register_challenge_account: RateLimitRule = field(default_factory=lambda: RateLimitRule(5, 60.0))

    register_ip: RateLimitRule = field(default_factory=lambda: RateLimitRule(20, 60.0))
    register_account: RateLimitRule = field(default_factory=lambda: RateLimitRule(5, 60.0))

    rotate_key_ip: RateLimitRule = field(default_factory=lambda: RateLimitRule(20, 60.0))
    rotate_key_account: RateLimitRule = field(default_factory=lambda: RateLimitRule(5, 300.0))

    contact_request_ip: RateLimitRule = field(default_factory=lambda: RateLimitRule(30, 60.0))
    contact_request_account: RateLimitRule = field(default_factory=lambda: RateLimitRule(20, 60.0))

    connect_offer_ip: RateLimitRule = field(default_factory=lambda: RateLimitRule(60, 60.0))
    connect_offer_account: RateLimitRule = field(default_factory=lambda: RateLimitRule(30, 60.0))


class SlidingWindowLimiter:
    """Thread-safe sliding-window rate limiter keyed by (bucket, key)."""

    def __init__(self, clock: Callable[[], float] = time.time) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._buckets: dict[tuple[str, str], deque[float]] = {}
        self._ops = 0

    def check(
        self,
        bucket: str,
        key: str,
        rule: RateLimitRule,
    ) -> tuple[bool, float]:
        """Check and record an event if allowed.

        Returns (allowed, retry_after_seconds).
        """
        if rule.limit <= 0 or rule.window_seconds <= 0:
            return True, 0.0

        now = self._clock()
        cutoff = now - rule.window_seconds
        map_key = (bucket, key)

        with self._lock:
            dq = self._buckets.get(map_key)
            if dq is None:
                dq = deque()
                self._buckets[map_key] = dq

            while dq and dq[0] <= cutoff:
                dq.popleft()

            if len(dq) >= rule.limit:
                retry_after = max(0.0, dq[0] + rule.window_seconds - now)
                return False, retry_after

            dq.append(now)
            self._ops += 1
            if self._ops % 1024 == 0:
                self._prune_empty()
            return True, 0.0

    def _prune_empty(self) -> None:
        empty_keys = [k for k, dq in self._buckets.items() if not dq]
        for k in empty_keys:
            del self._buckets[k]
