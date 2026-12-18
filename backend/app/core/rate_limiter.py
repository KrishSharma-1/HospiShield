"""Pluggable sliding-window rate limiter with optional Redis RESP2 backend and in-memory fallback."""

from __future__ import annotations

import socket
import threading
from abc import ABC, abstractmethod
from collections import defaultdict, deque
from time import monotonic
from typing import Optional
from urllib.parse import urlparse

from app.core.config import get_settings


class RateLimiterBackend(ABC):
    """Abstract rate-limiter interface."""

    @abstractmethod
    def check_and_increment(self, key: str, limit: int, window_seconds: int = 60) -> tuple[bool, int]:
        """Return (allowed, current_count)."""

    @abstractmethod
    def clear(self) -> None:
        """Reset limiter state (primarily for tests)."""


class InMemoryRateLimiter(RateLimiterBackend):
    """Thread-safe in-memory sliding-window rate limiter."""

    def __init__(self) -> None:
        self._buckets: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check_and_increment(self, key: str, limit: int, window_seconds: int = 60) -> tuple[bool, int]:
        now = monotonic()
        with self._lock:
            bucket = self._buckets[key]
            while bucket and now - bucket[0] > float(window_seconds):
                bucket.popleft()
            if len(bucket) >= limit:
                return False, len(bucket)
            bucket.append(now)
            return True, len(bucket)

    def clear(self) -> None:
        with self._lock:
            self._buckets.clear()


class RedisRateLimiter(RateLimiterBackend):
    """
    Lightweight Redis RESP2 fixed-window rate limiter using raw sockets (no extra binary deps),
    with automatic fallback to an InMemoryRateLimiter if Redis is unreachable.
    """

    def __init__(self, redis_url: str, fallback: Optional[RateLimiterBackend] = None) -> None:
        self.redis_url = redis_url
        self.parsed = urlparse(redis_url)
        self.host = self.parsed.hostname or "127.0.0.1"
        self.port = self.parsed.port or 6379
        self.password = self.parsed.password
        self.fallback = fallback or InMemoryRateLimiter()

    def _send_resp(self, sock: socket.socket, *args: str) -> str:
        parts = [f"*{len(args)}\r\n".encode("utf-8")]
        for arg in args:
            b = arg.encode("utf-8")
            parts.append(f"${len(b)}\r\n".encode("utf-8") + b + b"\r\n")
        sock.sendall(b"".join(parts))
        return sock.recv(1024).decode("utf-8", errors="replace")

    def check_and_increment(self, key: str, limit: int, window_seconds: int = 60) -> tuple[bool, int]:
        rkey = f"hs:ratelimit:{key}"
        try:
            with socket.create_connection((self.host, self.port), timeout=1.0) as sock:
                if self.password:
                    self._send_resp(sock, "AUTH", self.password)
                resp = self._send_resp(sock, "INCR", rkey)
                if resp.startswith(":"):
                    count = int(resp[1:].strip())
                    if count == 1:
                        self._send_resp(sock, "EXPIRE", rkey, str(window_seconds))
                    return count <= limit, count
        except OSError:
            pass
        return self.fallback.check_and_increment(key, limit, window_seconds)

    def clear(self) -> None:
        self.fallback.clear()


_cached_limiter: Optional[RateLimiterBackend] = None
_limiter_lock = threading.Lock()


def get_rate_limiter() -> RateLimiterBackend:
    """Return configured rate-limiter backend (Redis when REDIS_URL is set, else in-memory)."""
    global _cached_limiter
    with _limiter_lock:
        if _cached_limiter is None:
            settings = get_settings()
            if settings.REDIS_URL.strip():
                _cached_limiter = RedisRateLimiter(settings.REDIS_URL.strip())
            else:
                _cached_limiter = InMemoryRateLimiter()
        return _cached_limiter


def reset_rate_limiter_cache() -> None:
    """Clear rate limiter state and cached instance (used in tests)."""
    global _cached_limiter
    with _limiter_lock:
        if _cached_limiter is not None:
            _cached_limiter.clear()
        _cached_limiter = None
