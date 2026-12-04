"""Tests for the sliding-window rate limiter."""

from __future__ import annotations

import unittest

from himeko_dir.ratelimit import RateLimitRule, SlidingWindowLimiter


class FakeClock:
    def __init__(self, now: float = 1000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class RateLimitTests(unittest.TestCase):
    def test_sliding_window_and_expiry(self) -> None:
        clock = FakeClock(1000.0)
        limiter = SlidingWindowLimiter(clock=clock)
        rule = RateLimitRule(limit=3, window_seconds=10.0)

        for _ in range(3):
            ok, retry = limiter.check("ip", "1.2.3.4", rule)
            self.assertTrue(ok)
            self.assertEqual(retry, 0.0)

        ok, retry = limiter.check("ip", "1.2.3.4", rule)
        self.assertFalse(ok)
        self.assertAlmostEqual(retry, 10.0)

        # Different key is independent.
        ok_other, _ = limiter.check("ip", "5.6.7.8", rule)
        self.assertTrue(ok_other)

        clock.advance(5.0)
        ok, retry = limiter.check("ip", "1.2.3.4", rule)
        self.assertFalse(ok)
        self.assertAlmostEqual(retry, 5.0)

        clock.advance(5.0)
        ok, _ = limiter.check("ip", "1.2.3.4", rule)
        self.assertTrue(ok)

    def test_disabled_rule(self) -> None:
        limiter = SlidingWindowLimiter()
        rule = RateLimitRule(limit=0, window_seconds=10.0)
        for _ in range(10):
            ok, _ = limiter.check("ip", "1.2.3.4", rule)
            self.assertTrue(ok)


if __name__ == "__main__":
    unittest.main()
