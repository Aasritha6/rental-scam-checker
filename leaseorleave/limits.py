"""Limits for the public app, so one visitor can't use up the API keys."""
from __future__ import annotations

import time

MAX_INPUT_CHARS = 5000


class RateLimiter:
    """At most max_calls per caller in the last per_seconds. Kept in memory, so it
    resets on restart and each server process counts separately."""

    def __init__(self, max_calls: int, per_seconds: float):
        self.max_calls = max_calls
        self.per_seconds = per_seconds
        self.calls: dict[str, list[float]] = {}

    def allow(self, caller: str, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        recent = {}
        for name, times in self.calls.items():
            times = [t for t in times if now - t < self.per_seconds]
            if times:
                recent[name] = times
        self.calls = recent

        if len(recent.get(caller, [])) >= self.max_calls:
            return False
        recent.setdefault(caller, []).append(now)
        return True


# The Streamlit app has one shared limit: it can't tell visitors apart reliably.
app_limiter = RateLimiter(max_calls=20, per_seconds=60)
