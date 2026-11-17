"""
firewall/rate_limiter.py — In-memory sliding-window rate limiter.

Tracks the number of requests per client identifier within a time window.
Uses a simple dict of deques — appropriate for a single-process demo.
For production, use Redis or a database-backed approach.
"""
import time
from collections import deque
from typing import Dict, Deque


class RateLimiter:
    """
    Sliding-window rate limiter.

    Args:
        max_requests: Maximum allowed requests within the window.
        window_seconds: Size of the sliding window in seconds.
    """

    def __init__(self, max_requests: int = 60, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        # Maps client_id -> deque of request timestamps
        self._windows: Dict[str, Deque[float]] = {}

    def is_rate_limited(self, client_id: str) -> tuple[bool, int]:
        """
        Check if the client has exceeded the rate limit.

        Returns:
            (is_limited: bool, current_count: int)
        """
        now = time.monotonic()
        cutoff = now - self.window_seconds

        if client_id not in self._windows:
            self._windows[client_id] = deque()

        window = self._windows[client_id]

        # Remove timestamps older than the window
        while window and window[0] < cutoff:
            window.popleft()

        count = len(window)

        if count >= self.max_requests:
            return True, count

        window.append(now)
        return False, count + 1

    def get_request_count(self, client_id: str) -> int:
        """Return the current request count for a client (without incrementing)."""
        if client_id not in self._windows:
            return 0
        now = time.monotonic()
        cutoff = now - self.window_seconds
        return sum(1 for t in self._windows[client_id] if t >= cutoff)

    def update_limits(self, max_requests: int, window_seconds: int) -> None:
        """Update rate limit parameters (e.g., from config changes)."""
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._windows.clear()  # Reset all windows on config change


# Singleton instance shared across requests
rate_limiter = RateLimiter()
