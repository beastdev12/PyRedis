"""Core O(1) In-Memory Key-Value Storage Engine.

Backed by Python's C-optimized hash table (`dict`) and integrated with
`ExpirationManager` for passive expiration on read/write and active min-heap
eviction in the background. Includes lightweight key-level and full-store
snapshot/restore primitives to support atomic rollback on AOF write failures
and AOF compaction (`BGREWRITEAOF`).
"""

from __future__ import annotations

import fnmatch
import time
from typing import Callable, Iterable

from .expiration import ExpirationManager

# (existed, value, expire_at)
KeySnapshot = tuple[bool, bytes | None, float | None]


class StorageEngine:
    """In-memory key-value store with O(1) average-case operations."""

    def __init__(self, time_fn: Callable[[], float] = time.time) -> None:
        self._data: dict[bytes, bytes] = {}
        self._time = time_fn
        self.expiration = ExpirationManager(
            on_expire=self._purge_key,
            time_fn=time_fn,
        )
        self.keyspace_hits: int = 0
        self.keyspace_misses: int = 0

    def _purge_key(self, key: bytes) -> None:
        """Callback invoked by ExpirationManager when a key expires."""
        self._data.pop(key, None)

    def _check_passive_expiry(self, key: bytes) -> bool:
        """Return True if ``key`` exists and is not expired."""
        if key not in self._data:
            return False
        if self.expiration.is_expired(key):
            return False
        return True

    # ------------------------------------------------------------------
    # Snapshot / Rollback & AOF Compaction helpers
    # ------------------------------------------------------------------
    def snapshot_keys(self, keys: Iterable[bytes]) -> dict[bytes, KeySnapshot]:
        """Capture current value and TTL for a set of keys (O(1) per key)."""
        snap: dict[bytes, KeySnapshot] = {}
        for key in keys:
            if key in snap:
                continue
            if self._check_passive_expiry(key):
                snap[key] = (True, self._data[key], self.expiration.get_expiry(key))
            else:
                snap[key] = (False, None, None)
        return snap

    def restore_keys(self, snap: dict[bytes, KeySnapshot]) -> None:
        """Restore previously snapshotted keys and their TTLs."""
        for key, (existed, value, expire_at) in snap.items():
            if existed and value is not None:
                self._data[key] = value
                if expire_at is not None:
                    self.expiration.set_expiry(key, expire_at)
                else:
                    self.expiration.remove_expiry(key)
            else:
                self._data.pop(key, None)
                self.expiration.remove_expiry(key)

    def snapshot_all(self) -> tuple[dict[bytes, bytes], dict[bytes, float]]:
        """Capture a shallow copy of the entire keyspace (used for FLUSHDB rollback)."""
        self.expiration.sweep_expired(max_batch=10_000)
        return dict(self._data), {
            k: ts for k in self._data if (ts := self.expiration.get_expiry(k)) is not None
        }

    def restore_all(self, data: dict[bytes, bytes], expiries: dict[bytes, float]) -> None:
        """Restore a full keyspace snapshot."""
        self._data = dict(data)
        self.expiration.clear()
        for key, expire_at in expiries.items():
            self.expiration.set_expiry(key, expire_at)

    def export_aof_commands(self) -> list[list[bytes]]:
        """Generate the minimal set of RESP commands to reconstruct live state."""
        self.expiration.sweep_expired(max_batch=10_000)
        commands: list[list[bytes]] = []
        for key, value in list(self._data.items()):
            if not self._check_passive_expiry(key):
                continue
            commands.append([b"SET", key, value])
            expire_at = self.expiration.get_expiry(key)
            if expire_at is not None:
                expire_ms = str(int(expire_at * 1000)).encode("ascii")
                commands.append([b"PEXPIREAT", key, expire_ms])
        return commands

    # ------------------------------------------------------------------
    # Core Key-Value Operations
    # ------------------------------------------------------------------
    def get(self, key: bytes) -> bytes | None:
        if not self._check_passive_expiry(key):
            self.keyspace_misses += 1
            return None
        self.keyspace_hits += 1
        return self._data[key]

    def set(
        self,
        key: bytes,
        value: bytes,
        *,
        ex: int | None = None,
        px: int | None = None,
        nx: bool = False,
        xx: bool = False,
    ) -> tuple[bool, float | None]:
        """Store ``key`` -> ``value`` with optional TTL and conditional flags."""
        key_exists = self._check_passive_expiry(key)
        if nx and key_exists:
            return False, None
        if xx and not key_exists:
            return False, None

        self._data[key] = value
        self.expiration.remove_expiry(key)

        expire_at: float | None = None
        if ex is not None:
            expire_at = self.expiration.set_ttl(key, float(ex))
        elif px is not None:
            expire_at = self.expiration.set_ttl(key, px / 1000.0)

        return True, expire_at

    def delete(self, *keys: bytes) -> int:
        deleted = 0
        for key in keys:
            if self._check_passive_expiry(key):
                del self._data[key]
                self.expiration.remove_expiry(key)
                deleted += 1
        return deleted

    def exists(self, *keys: bytes) -> int:
        count = 0
        for key in keys:
            if self._check_passive_expiry(key):
                count += 1
        return count

    def expire(self, key: bytes, seconds: int) -> tuple[bool, float | None]:
        if not self._check_passive_expiry(key):
            return False, None
        if seconds <= 0:
            self.delete(key)
            return True, 0.0
        expire_at = self.expiration.set_ttl(key, float(seconds))
        return True, expire_at

    def pexpire(self, key: bytes, milliseconds: int) -> tuple[bool, float | None]:
        if not self._check_passive_expiry(key):
            return False, None
        if milliseconds <= 0:
            self.delete(key)
            return True, 0.0
        expire_at = self.expiration.set_ttl(key, milliseconds / 1000.0)
        return True, expire_at

    def pexpireat(self, key: bytes, timestamp_ms: int) -> bool:
        if not self._check_passive_expiry(key):
            return False
        expire_at = timestamp_ms / 1000.0
        if expire_at <= self._time():
            self.delete(key)
            return True
        self.expiration.set_expiry(key, expire_at)
        return True

    def ttl(self, key: bytes) -> int:
        if not self._check_passive_expiry(key):
            return -2
        remaining = self.expiration.ttl_seconds(key)
        return -1 if remaining is None else remaining

    def pttl(self, key: bytes) -> int:
        if not self._check_passive_expiry(key):
            return -2
        remaining = self.expiration.pttl_milliseconds(key)
        return -1 if remaining is None else remaining

    def persist(self, key: bytes) -> bool:
        if not self._check_passive_expiry(key):
            return False
        return self.expiration.remove_expiry(key)

    def incrby(self, key: bytes, delta: int = 1) -> int:
        if self._check_passive_expiry(key):
            raw = self._data[key]
            try:
                current = int(raw.decode("ascii"))
            except (UnicodeDecodeError, ValueError) as exc:
                raise ValueError("value is not an integer or out of range") from exc
        else:
            current = 0
        new_value = current + delta
        self._data[key] = str(new_value).encode("ascii")
        return new_value

    def mget(self, *keys: bytes) -> list[bytes | None]:
        return [self.get(k) for k in keys]

    def mset(self, pairs: list[tuple[bytes, bytes]]) -> None:
        for key, value in pairs:
            self._data[key] = value
            self.expiration.remove_expiry(key)

    def keys(self, pattern: bytes = b"*") -> list[bytes]:
        self.expiration.sweep_expired(max_batch=10_000)
        pat_str = pattern.decode("utf-8", errors="surrogateescape")
        matched: list[bytes] = []
        for key in list(self._data.keys()):
            if not self._check_passive_expiry(key):
                continue
            key_str = key.decode("utf-8", errors="surrogateescape")
            if fnmatch.fnmatchcase(key_str, pat_str):
                matched.append(key)
        return matched

    def dbsize(self) -> int:
        self.expiration.sweep_expired(max_batch=10_000)
        return len(self._data)

    def flushdb(self) -> None:
        self._data.clear()
        self.expiration.clear()

    def sweep_expired(self, max_batch: int = 100) -> int:
        return self.expiration.sweep_expired(max_batch=max_batch)
