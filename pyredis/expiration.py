"""Min-Heap Active & Passive Time-To-Live (TTL) Expiration Engine.

Uses a binary min-heap (`heapq`) of ``(expire_at, key)`` tuples paired with an
O(1) lookup table ``_expiries: dict[bytes, float]`` for lazy invalidation:
  - Peeking at the next expiring key is O(1).
  - Popping an expired key is O(log N).
  - Re-setting or removing a key's TTL is O(1) without O(N) heap rebuilds;
    stale heap entries are discarded when popped.
"""

from __future__ import annotations

import asyncio
import heapq
import time
from typing import Callable


class ExpirationManager:
    """Manages key TTLs via a min-heap priority queue and background sweeper."""

    def __init__(
        self,
        on_expire: Callable[[bytes], None],
        time_fn: Callable[[], float] = time.time,
    ) -> None:
        self._on_expire = on_expire
        self._time = time_fn
        self._heap: list[tuple[float, bytes]] = []
        self._expiries: dict[bytes, float] = {}
        self.expired_count: int = 0

    def set_expiry(self, key: bytes, expire_at: float) -> None:
        """Register or update an absolute Unix-epoch expiration timestamp (seconds)."""
        self._expiries[key] = expire_at
        heapq.heappush(self._heap, (expire_at, key))

    def set_ttl(self, key: bytes, ttl_seconds: float) -> float:
        """Set a relative TTL in seconds and return the absolute expire_at timestamp."""
        expire_at = self._time() + ttl_seconds
        self.set_expiry(key, expire_at)
        return expire_at

    def remove_expiry(self, key: bytes) -> bool:
        """Remove a key's TTL (e.g., PERSIST or DEL). Returns True if a TTL existed."""
        return self._expiries.pop(key, None) is not None

    def clear(self) -> None:
        """Clear all tracked TTLs (e.g., FLUSHDB)."""
        self._heap.clear()
        self._expiries.clear()

    def get_expiry(self, key: bytes) -> float | None:
        """Return the absolute expiration timestamp for ``key``, or None."""
        return self._expiries.get(key)

    def is_expired(self, key: bytes, now: float | None = None) -> bool:
        """Passive expiration check: return True if ``key`` has passed its TTL."""
        expire_at = self._expiries.get(key)
        if expire_at is None:
            return False
        current = self._time() if now is None else now
        if current >= expire_at:
            self._expiries.pop(key, None)
            self._on_expire(key)
            self.expired_count += 1
            return True
        return False

    def ttl_seconds(self, key: bytes) -> int | None:
        """Return remaining TTL in whole seconds, or None if no TTL is set."""
        expire_at = self._expiries.get(key)
        if expire_at is None:
            return None
        remaining = expire_at - self._time()
        return max(0, int(remaining))

    def pttl_milliseconds(self, key: bytes) -> int | None:
        """Return remaining TTL in milliseconds, or None if no TTL is set."""
        expire_at = self._expiries.get(key)
        if expire_at is None:
            return None
        remaining_ms = (expire_at - self._time()) * 1000.0
        return max(0, int(remaining_ms))

    def sweep_expired(self, max_batch: int = 100) -> int:
        """Actively pop and purge up to ``max_batch`` expired keys from the min-heap.

        Returns the number of keys actually expired in this sweep.
        """
        now = self._time()
        purged = 0
        processed = 0

        while self._heap and processed < max_batch:
            expire_at, key = self._heap[0]
            if expire_at > now:
                # Min-heap root is still in the future; nothing else is expired.
                break

            heapq.heappop(self._heap)
            processed += 1

            # Lazy invalidation: verify this heap entry is still the active TTL.
            active_ts = self._expiries.get(key)
            if active_ts is None or active_ts != expire_at:
                continue

            del self._expiries[key]
            self._on_expire(key)
            self.expired_count += 1
            purged += 1

        # Compact stale entries if the heap grows disproportionately large.
        if len(self._heap) > max(1024, len(self._expiries) * 4):
            self._compact_heap()

        return purged

    def _compact_heap(self) -> None:
        self._heap = [(ts, k) for k, ts in self._expiries.items()]
        heapq.heapify(self._heap)

    @property
    def tracked_keys(self) -> int:
        return len(self._expiries)

    async def run_active_loop(
        self,
        stop_event: asyncio.Event,
        interval: float = 0.1,
        max_batch: int = 100,
    ) -> None:
        """Background coroutine that periodically purges expired keys."""
        while not stop_event.is_set():
            self.sweep_expired(max_batch=max_batch)
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=interval)
            except asyncio.TimeoutError:
                continue
