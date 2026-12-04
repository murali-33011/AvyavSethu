"""In-memory TTL idempotency cache keyed by requestId."""

from __future__ import annotations

import copy
import threading
import time
from typing import Any


class IdempotencyCache:
    """Thread-safe TTL cache retaining responses by requestId for at least 10 minutes."""

    def __init__(self, ttl_seconds: int = 900, max_entries: int = 10_000) -> None:
        if ttl_seconds < 600:
            raise ValueError("Idempotency TTL must be at least 600 seconds")
        self._ttl_seconds = ttl_seconds
        self._max_entries = max_entries
        self._lock = threading.Lock()
        self._entries: dict[str, tuple[float, dict[str, Any]]] = {}

    def get(self, request_id: str, now_monotonic: float | None = None) -> dict[str, Any] | None:
        """Return a deep copy of a cached response if present and unexpired."""
        now = time.monotonic() if now_monotonic is None else now_monotonic
        with self._lock:
            self._prune_expired_locked(now)
            item = self._entries.get(request_id)
            if item is None:
                return None
            expires_at, payload = item
            if expires_at <= now:
                del self._entries[request_id]
                return None
            return copy.deepcopy(payload)

    def set(
        self,
        request_id: str,
        payload: dict[str, Any],
        now_monotonic: float | None = None,
    ) -> None:
        """Store a deep copy of the response payload for ttl_seconds."""
        now = time.monotonic() if now_monotonic is None else now_monotonic
        with self._lock:
            self._prune_expired_locked(now)
            if request_id not in self._entries and len(self._entries) >= self._max_entries:
                oldest_key = min(self._entries, key=lambda key: self._entries[key][0])
                del self._entries[oldest_key]
            self._entries[request_id] = (now + self._ttl_seconds, copy.deepcopy(payload))

    def _prune_expired_locked(self, now: float) -> None:
        expired = [key for key, (expires_at, _) in self._entries.items() if expires_at <= now]
        for key in expired:
            del self._entries[key]

