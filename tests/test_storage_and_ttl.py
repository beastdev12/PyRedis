"""Unit tests for StorageEngine and min-heap ExpirationManager."""

from __future__ import annotations

import unittest

from pyredis.storage import StorageEngine


class FakeClock:
    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class TestStorageAndTTL(unittest.TestCase):
    def test_basic_crud_and_counters(self) -> None:
        store = StorageEngine()
        written, _ = store.set(b"project", b"PyRedis")
        self.assertTrue(written)
        self.assertEqual(store.get(b"project"), b"PyRedis")
        self.assertEqual(store.exists(b"project", b"missing"), 1)

        self.assertEqual(store.incrby(b"hits", 1), 1)
        self.assertEqual(store.incrby(b"hits", 4), 5)
        self.assertEqual(store.incrby(b"hits", -2), 3)

        self.assertEqual(store.delete(b"project", b"missing"), 1)
        self.assertIsNone(store.get(b"project"))

    def test_set_nx_and_xx_flags(self) -> None:
        store = StorageEngine()
        self.assertEqual(store.set(b"k", b"v1", xx=True)[0], False)
        self.assertEqual(store.set(b"k", b"v1", nx=True)[0], True)
        self.assertEqual(store.set(b"k", b"v2", nx=True)[0], False)
        self.assertEqual(store.get(b"k"), b"v1")
        self.assertEqual(store.set(b"k", b"v2", xx=True)[0], True)
        self.assertEqual(store.get(b"k"), b"v2")

    def test_active_min_heap_expiration(self) -> None:
        clock = FakeClock()
        store = StorageEngine(time_fn=clock)
        store.set(b"test", b"ephemeral")
        updated, _ = store.expire(b"test", 1)
        self.assertTrue(updated)
        self.assertEqual(store.get(b"test"), b"ephemeral")

        clock.advance(1.1)
        purged = store.sweep_expired()
        self.assertEqual(purged, 1)
        self.assertIsNone(store.get(b"test"))
        self.assertEqual(store.ttl(b"test"), -2)

    def test_passive_expiration_and_stale_heap_invalidation(self) -> None:
        clock = FakeClock()
        store = StorageEngine(time_fn=clock)
        store.set(b"session", b"abc", ex=2)
        # Extend TTL to 10 seconds — old 2s heap entry must be lazily ignored
        store.expire(b"session", 10)

        clock.advance(3.0)
        purged = store.sweep_expired()
        self.assertEqual(purged, 0)
        self.assertEqual(store.get(b"session"), b"abc")

        # Advance past 10s and verify passive expiration on GET
        clock.advance(8.0)
        self.assertIsNone(store.get(b"session"))

    def test_persist_removes_ttl(self) -> None:
        clock = FakeClock()
        store = StorageEngine(time_fn=clock)
        store.set(b"k", b"v", ex=5)
        self.assertGreaterEqual(store.ttl(b"k"), 4)
        self.assertTrue(store.persist(b"k"))
        self.assertEqual(store.ttl(b"k"), -1)
        clock.advance(10.0)
        store.sweep_expired()
        self.assertEqual(store.get(b"k"), b"v")

    def test_keys_mget_mset_and_flush(self) -> None:
        store = StorageEngine()
        store.mset([(b"user:1", b"alice"), (b"user:2", b"bob"), (b"cfg:mode", b"fast")])
        self.assertEqual(store.mget(b"user:1", b"user:3"), [b"alice", None])
        self.assertEqual(sorted(store.keys(b"user:*")), [b"user:1", b"user:2"])
        self.assertEqual(store.dbsize(), 3)
        store.flushdb()
        self.assertEqual(store.dbsize(), 0)


if __name__ == "__main__":
    unittest.main()
