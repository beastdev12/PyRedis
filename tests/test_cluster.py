"""Tests for PyRedis Auto-Scaling Cluster Proxy, Soak Scaling, and Process Recovery.

Verifies:
  1. ConsistentHashRing balanced key distribution and minimal remapping on add/remove.
  2. Atomic live key + TTL migration during automatic hyper-request scale-up
     and repeated scale-up / scale-down cycles under concurrent client writes.
  3. Failure-injection coverage (mid-migration failure, health recovery, degraded state).
  4. Multi-process shard AOF crash-recovery self-healing (cross-platform kill + replay).
  5. Multi-client soak & live scaling consistency test via ``pyredis.soak``.
"""

from __future__ import annotations

import asyncio
import collections
import signal
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from pyredis.client import AsyncPyRedisClient
from pyredis.cluster import ConsistentHashRing, PyRedisClusterProxy
from pyredis.protocol import RESPError
from pyredis.soak import run_soak


def _force_kill_process(proc) -> None:
    if hasattr(signal, "SIGKILL"):
        proc.send_signal(signal.SIGKILL)
    else:  # pragma: no cover - Windows path
        proc.kill()


class TestConsistentHashRing(unittest.TestCase):
    def test_balanced_distribution_and_minimal_movement(self) -> None:
        ring = ConsistentHashRing(vnodes=64)
        ring.add_node("shard-1")
        ring.add_node("shard-2")

        keys = [f"user:{i}".encode("ascii") for i in range(500)]
        before = {k: ring.get_node(k) for k in keys}
        counts = collections.Counter(before.values())
        self.assertGreater(counts["shard-1"], 150)
        self.assertGreater(counts["shard-2"], 150)

        ring.add_node("shard-3")
        after = {k: ring.get_node(k) for k in keys}
        moved = sum(1 for k in keys if before[k] != after[k])
        self.assertGreater(moved, 50)
        self.assertLess(moved, 300)


class TestPyRedisAutoScalingCluster(unittest.IsolatedAsyncioTestCase):
    async def test_auto_scale_up_on_hyper_requests_with_live_migration(self) -> None:
        cluster = PyRedisClusterProxy(
            host="127.0.0.1",
            port=0,
            min_shards=1,
            max_shards=3,
            shard_mode="inprocess",
            aof_enabled=False,
            scale_up_rps=25.0,
            scale_down_rps=2.0,
            scale_up_clients=100,
            autoscale_interval=0.05,
            scale_up_cooldown=0.05,
            scale_down_cooldown=0.5,
        )
        await cluster.start()
        try:
            self.assertEqual(len(cluster.shards), 1)
            async with AsyncPyRedisClient("127.0.0.1", cluster.bound_port) as client:
                for i in range(120):
                    self.assertEqual(await client.execute("SET", f"item:{i}", f"val:{i}"), "OK")
                await client.execute("SET", "expiring:key", "keepme", "EX", "120")

                for _ in range(40):
                    if len(cluster.shards) >= 2:
                        break
                    await asyncio.sleep(0.05)

                self.assertGreaterEqual(len(cluster.shards), 2)
                self.assertGreaterEqual(cluster.scale_up_events, 1)

                for i in range(120):
                    self.assertEqual(
                        await client.execute("GET", f"item:{i}"),
                        f"val:{i}".encode("ascii"),
                        msg=f"Missing or mismatched key item:{i} after autoscale",
                    )
                self.assertEqual(await client.execute("GET", "expiring:key"), b"keepme")
                self.assertGreater(await client.execute("TTL", "expiring:key"), 60)

                await client.execute("MSET", "mk:1", "a", "mk:2", "b", "mk:3", "c")
                self.assertEqual(
                    await client.execute("MGET", "mk:1", "mk:missing", "mk:3"),
                    [b"a", None, b"c"],
                )
                self.assertEqual(await client.execute("DBSIZE"), 124)

                info_raw = await client.execute("CLUSTER", "INFO")
                self.assertIn(b"cluster_enabled:1", info_raw)
                self.assertIn(b"cluster_state:ok", info_raw)

                nodes_raw = await client.execute("CLUSTER", "NODES")
                self.assertIn(b"shard-1", nodes_raw)
                self.assertIn(b"shard-2", nodes_raw)

                for target in (3, 1, 2, 1):
                    self.assertEqual(await client.execute("CLUSTER", "SCALE", str(target)), target)
                    self.assertEqual(await client.execute("DBSIZE"), 124)
                    for i in (0, 15, 59, 119):
                        self.assertEqual(
                            await client.execute("GET", f"item:{i}"),
                            f"val:{i}".encode("ascii"),
                        )
                    self.assertEqual(await client.execute("GET", "expiring:key"), b"keepme")
                    self.assertGreater(await client.execute("TTL", "expiring:key"), 60)
        finally:
            await cluster.stop()

    async def test_concurrent_writes_during_repeated_scaling(self) -> None:
        cluster = PyRedisClusterProxy(
            host="127.0.0.1",
            port=0,
            min_shards=1,
            max_shards=4,
            shard_mode="inprocess",
            aof_enabled=False,
            scale_up_rps=100_000.0,
            autoscale_interval=5.0,
        )
        await cluster.start()
        try:
            async def writer_task(worker_id: int) -> None:
                async with AsyncPyRedisClient("127.0.0.1", cluster.bound_port) as c:
                    for i in range(40):
                        res = await c.execute("SET", f"w{worker_id}:k{i}", f"v{worker_id}-{i}")
                        self.assertEqual(res, "OK")

            async def scaler_task() -> None:
                for target in (2, 3, 2, 4, 2):
                    await cluster.scale_to(target)
                    await asyncio.sleep(0.01)

            await asyncio.gather(
                writer_task(1),
                writer_task(2),
                writer_task(3),
                scaler_task(),
            )

            async with AsyncPyRedisClient("127.0.0.1", cluster.bound_port) as verifier:
                self.assertEqual(await verifier.execute("DBSIZE"), 120)
                for w in (1, 2, 3):
                    for i in range(40):
                        self.assertEqual(
                            await verifier.execute("GET", f"w{w}:k{i}"),
                            f"v{w}-{i}".encode("ascii"),
                        )
        finally:
            await cluster.stop()

    async def test_shard_failure_during_migration_aborts_without_data_loss(self) -> None:
        cluster = PyRedisClusterProxy(
            host="127.0.0.1",
            port=0,
            min_shards=1,
            max_shards=3,
            shard_mode="inprocess",
            aof_enabled=False,
            scale_up_rps=100_000.0,
            autoscale_interval=5.0,
        )
        await cluster.start()
        try:
            async with AsyncPyRedisClient("127.0.0.1", cluster.bound_port) as client:
                for i in range(30):
                    await client.execute("SET", f"safe:{i}", f"v{i}")

                with mock.patch.object(
                    cluster,
                    "_copy_keys_for_ring",
                    side_effect=ConnectionError("Simulated shard death mid-migration"),
                ):
                    err = await client.execute("CLUSTER", "SCALE", "2")
                    self.assertIsInstance(err, RESPError)
                    self.assertIn("CLUSTER SCALE failed", str(err))

                self.assertEqual(len(cluster.shards), 1)
                self.assertEqual(cluster.failed_migrations, 1)
                self.assertFalse(cluster.is_degraded)
                self.assertEqual(await client.execute("DBSIZE"), 30)
                for i in range(30):
                    self.assertEqual(
                        await client.execute("GET", f"safe:{i}"),
                        f"v{i}".encode("ascii"),
                    )
        finally:
            await cluster.stop()

    async def test_health_check_recovery_and_failed_replacement_degraded_state(self) -> None:
        cluster = PyRedisClusterProxy(
            host="127.0.0.1",
            port=0,
            min_shards=2,
            max_shards=3,
            shard_mode="inprocess",
            aof_enabled=False,
            scale_up_rps=100_000.0,
            autoscale_interval=5.0,
            health_check_interval=60.0,
        )
        await cluster.start()
        try:
            victim = cluster.shards["shard-2"]
            assert victim.inprocess_server is not None
            await victim.inprocess_server.stop()

            statuses = await cluster.check_shards_health_once()
            self.assertTrue(statuses["shard-2"])
            self.assertEqual(cluster.shards["shard-2"].restarts, 1)
            self.assertFalse(cluster.is_degraded)

            victim2 = cluster.shards["shard-2"]
            assert victim2.inprocess_server is not None
            await victim2.inprocess_server.stop()

            with mock.patch.object(
                cluster, "_spawn_shard", side_effect=OSError("Spawn failed")
            ):
                statuses = await cluster.check_shards_health_once()
                self.assertFalse(statuses["shard-2"])

            self.assertTrue(cluster.is_degraded)
            async with AsyncPyRedisClient("127.0.0.1", cluster.bound_port) as client:
                info = await client.execute("CLUSTER", "INFO")
                self.assertIn(b"cluster_state:degraded", info)

                scale_err = await client.execute("CLUSTER", "SCALE", "3")
                self.assertIsInstance(scale_err, RESPError)
                self.assertIn("degraded", str(scale_err))

                degraded_key = next(
                    f"k:{i}" for i in range(500) if cluster.ring.get_node(f"k:{i}") == "shard-2"
                )
                get_err = await client.execute("GET", degraded_key)
                self.assertIsInstance(get_err, RESPError)
                self.assertIn("degraded", str(get_err))
        finally:
            await cluster.stop()

    async def test_multiprocess_cluster_aof_crash_recovery_and_scaling(self) -> None:
        """Process-mode cluster: verify scaling + abrupt OS kill recovery with AOF replay."""
        with tempfile.TemporaryDirectory() as tmpdir:
            cluster = PyRedisClusterProxy(
                host="127.0.0.1",
                port=0,
                min_shards=2,
                max_shards=3,
                shard_mode="process",
                data_dir=Path(tmpdir),
                aof_enabled=True,
                appendfsync="always",
                scale_up_rps=10_000.0,
                autoscale_interval=5.0,
                health_check_interval=60.0,
            )
            await cluster.start()
            try:
                self.assertEqual(len(cluster.shards), 2)
                async with AsyncPyRedisClient("127.0.0.1", cluster.bound_port) as client:
                    for i in range(30):
                        self.assertEqual(await client.execute("SET", f"mp:{i}", f"v{i}"), "OK")
                    self.assertEqual(await client.execute("DBSIZE"), 30)

                    # Abruptly kill shard-2 OS process and verify self-heal replays its AOF
                    victim = cluster.shards["shard-2"]
                    assert victim.process is not None
                    _force_kill_process(victim.process)
                    await asyncio.to_thread(victim.process.wait, 5)

                    statuses = await cluster.check_shards_health_once()
                    self.assertTrue(statuses["shard-2"])
                    self.assertEqual(cluster.shards["shard-2"].restarts, 1)

                    # Every key on shard-2 must survive via AOF replay
                    for i in range(30):
                        self.assertEqual(
                            await client.execute("GET", f"mp:{i}"),
                            f"v{i}".encode("ascii"),
                        )

                    # Scale up to 3 OS worker processes and verify all 30 keys
                    self.assertEqual(await client.execute("CLUSTER", "SCALE", "3"), 3)
                    for i in range(30):
                        self.assertEqual(
                            await client.execute("GET", f"mp:{i}"),
                            f"v{i}".encode("ascii"),
                        )
            finally:
                await cluster.stop()

    async def test_soak_concurrent_clients_and_live_scaling(self) -> None:
        """Multi-client soak test: 6 clients x 80 keys x 2 rounds during live scale cycles."""
        cluster = PyRedisClusterProxy(
            host="127.0.0.1",
            port=0,
            min_shards=2,
            max_shards=4,
            shard_mode="inprocess",
            aof_enabled=False,
            scale_up_rps=100_000.0,
            autoscale_interval=5.0,
        )
        await cluster.start()
        try:
            report = await run_soak(
                "127.0.0.1",
                cluster.bound_port,
                num_clients=6,
                keys_per_client=80,
                rounds=2,
                scale_sequence=[3, 4, 2, 3],
            )
            self.assertEqual(report.errors, 0)
            self.assertEqual(report.mismatched_keys, 0)
            self.assertEqual(report.verified_keys, 480)
            self.assertGreaterEqual(report.scale_transitions, 1)
        finally:
            await cluster.stop()


if __name__ == "__main__":
    unittest.main()
