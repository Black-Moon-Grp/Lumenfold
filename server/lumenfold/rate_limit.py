"""In-memory sliding-window rate limits."""

from __future__ import annotations

import time
from collections import defaultdict

from fastapi import HTTPException


class RateLimiter:
    def __init__(self) -> None:
        self.buckets: dict[str, list[float]] = defaultdict(list)
        self.limits = {
            "login": (10, 60),
            "client": (30, 60),
        }

    def configure(self, name: str, max_calls: int, window_sec: int) -> None:
        self.limits[name] = (max_calls, window_sec)

    def check(self, name: str, key: str) -> None:
        max_calls, window = self.limits[name]
        now = time.monotonic()
        bucket = [stamp for stamp in self.buckets[key] if now - stamp < window]
        if len(bucket) >= max_calls:
            self.buckets[key] = bucket
            raise HTTPException(status_code=429, detail="Too many requests")
        bucket.append(now)
        self.buckets[key] = bucket
