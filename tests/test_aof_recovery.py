"""AOF Persistence, Atomic Rollback, Compaction, and Crash Boundary Tests.

Covers:
  1. Platform-aware abrupt crash recovery (SIGKILL on POSIX, TerminateProcess
     via ``proc.kill()`` on Windows).
  2. Atomic AOF failure rollback: if AOF append raises an I/O error, in-memory
     state and TTLs are rolled back so memory and disk never diverge.
  3. Both persistence backends: ``aiofiles`` (when installed) and the zero-dep
     ``stdlib-thread`` fallback (``asyncio.to_thread``).
  4. Atomic AOF compaction via ``BGREWRITEAOF``.
  5. Crash boundaries: truncated AOF tail recovery, orphaned rewrite ``.tmp``
     cleanup on startup, and concurrent writes during active compaction.
"""

from __future__ import annotations

import asyncio
import os
import signal
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from pyredis.cli import AsyncPyRedisClient
from pyredis.commands import CommandRouter
from pyredis.persistence import AOFError, AOFManager, aiofiles as _aiofiles_mod
from pyredis.protocol import RESPError
from pyredis.server import PyRedisServer
from pyredis.storage import StorageEngine

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _force_kill_process(proc: subprocess.Popen) -> None:
    """Abruptly terminate a subprocess across POSIX (SIGKILL) and Windows."""
    if hasattr(signal, "SIGKILL"):
        proc.send_signal(signal.SIGKILL)
    else:  # pragma: no cover - Windows path
        proc.kill()


async def _wait_for_port(host: str, port: int, timeout: float = 5.0) -> None:
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        try:
            async with AsyncPyRedisClient(host, port) as client:
                if await client.execute("PING") == "PONG":
                    return
        except OSError:
            await asyncio.sleep(0.05)
    raise TimeoutError(f"PyRedis server did not start on {host}:{port} within {timeout}s")


class TestAOFCrashRecoveryAndAtomicity(unittest.IsolatedAsyncioTestCase):
    async def test_abrupt_crash_recovery_cross_platform(self) -> None:
        port = _find_free_port()
        with tempfile.TemporaryDirectory() as tmpdir:
            aof_file = Path(tmpdir) / "crash_recovery.aof"
            env = {**os.environ, "PYTHONPATH": str(PROJECT_ROOT)}
            cmd = [
                sys.executable,
                "-m",
                "pyredis",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--aof-path",
                str(aof_file),
                "--appendfsync",
                "always",
            ]

            proc1 = subprocess.Popen(
                cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )
            try:
                await _wait_for_port("127.0.0.1", port)
                async with AsyncPyRedisClient("127.0.0.1", port) as client:
                    for i in range(100):
                        await client.execute("SET", f"key:{i}", f"val:{i}")
                    await client.execute("SET", "ttl_key", "alive", "EX", "120")
                    await client.execute("DEL", "key:0")
            finally:
                _force_kill_process(proc1)
                proc1.wait(timeout=5)

            self.assertTrue(aof_file.exists())
            self.assertGreater(aof_file.stat().st_size, 0)

            proc2 = subprocess.Popen(
                cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )
            try:
                await _wait_for_port("127.0.0.1", port)
                async with AsyncPyRedisClient("127.0.0.1", port) as client:
                    self.assertIsNone(await client.execute("GET", "key:0"))
                    self.assertEqual(await client.execute("GET", "key:1"), b"val:1")
                    self.assertEqual(await client.execute("GET", "key:99"), b"val:99")
                    self.assertEqual(await client.execute("GET", "ttl_key"), b"alive")
                    ttl_remaining = await client.execute("TTL", "ttl_key")
                    self.assertGreater(ttl_remaining, 60)
                    self.assertEqual(await client.execute("DBSIZE"), 100)
            finally:
                proc2.terminate()
                proc2.wait(timeout=5)

    async def test_aof_failure_rolls_back_mutations_atomically(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            aof = AOFManager(
                Path(tmpdir) / "atomic.aof",
                enabled=True,
                fsync_policy="always",
                use_aiofiles=False,
            )
            await aof.open()
            storage = StorageEngine()
            router = CommandRouter(storage=storage, aof=aof)
            try:
                res = await router.execute([b"SET", b"acct", b"100", b"EX", b"300"])
                self.assertEqual(res.response, b"+OK\r\n")

                with mock.patch.object(
                    aof, "append_commands", side_effect=AOFError("No space left on device")
                ):
                    r_set = await router.execute([b"SET", b"acct", b"999"])
                    self.assertTrue(r_set.response.startswith(b"-ERR"))
                    self.assertEqual(storage.get(b"acct"), b"100")
                    self.assertGreater(storage.ttl(b"acct"), 200)

                    r_new = await router.execute([b"SET", b"ghost", b"value"])
                    self.assertTrue(r_new.response.startswith(b"-ERR"))
                    self.assertIsNone(storage.get(b"ghost"))

                    r_del = await router.execute([b"DEL", b"acct"])
                    self.assertTrue(r_del.response.startswith(b"-ERR"))
                    self.assertEqual(storage.get(b"acct"), b"100")

                    r_flush = await router.execute([b"FLUSHDB"])
                    self.assertTrue(r_flush.response.startswith(b"-ERR"))
                    self.assertEqual(storage.get(b"acct"), b"100")
            finally:
                await aof.close()

    async def test_both_aiofiles_and_stdlib_fallback_backends(self) -> None:
        backends = [False]
        if _aiofiles_mod is not None:
            backends.append(True)

        for use_aiofiles in backends:
            with self.subTest(use_aiofiles=use_aiofiles):
                with tempfile.TemporaryDirectory() as tmpdir:
                    aof_path = Path(tmpdir) / f"backend_{use_aiofiles}.aof"
                    srv1 = PyRedisServer(
                        host="127.0.0.1",
                        port=0,
                        aof_enabled=True,
                        aof_path=aof_path,
                        appendfsync="always",
                        use_aiofiles=use_aiofiles,
                    )
                    await srv1.start()
                    try:
                        expected_backend = "aiofiles" if use_aiofiles else "stdlib-thread"
                        self.assertEqual(srv1.aof.backend_name, expected_backend)
                        async with AsyncPyRedisClient("127.0.0.1", srv1.bound_port) as client:
                            await client.execute("SET", "mode", expected_backend)
                            await client.execute("INCR", "counter")
                            await client.execute("INCR", "counter")
                    finally:
                        await srv1.stop()

                    srv2 = PyRedisServer(
                        host="127.0.0.1",
                        port=0,
                        aof_enabled=True,
                        aof_path=aof_path,
                        appendfsync="always",
                        use_aiofiles=use_aiofiles,
                    )
                    await srv2.start()
                    try:
                        async with AsyncPyRedisClient("127.0.0.1", srv2.bound_port) as client:
                            self.assertEqual(
                                await client.execute("GET", "mode"),
                                expected_backend.encode("ascii"),
                            )
                            self.assertEqual(await client.execute("GET", "counter"), b"2")
                    finally:
                        await srv2.stop()

    async def test_bgrewriteaof_compaction_and_concurrent_writes(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            aof_path = Path(tmpdir) / "compact.aof"
            srv = PyRedisServer(
                host="127.0.0.1",
                port=0,
                aof_enabled=True,
                aof_path=aof_path,
                appendfsync="always",
            )
            await srv.start()
            try:
                async with AsyncPyRedisClient("127.0.0.1", srv.bound_port) as c1, \
                        AsyncPyRedisClient("127.0.0.1", srv.bound_port) as c2:
                    for i in range(50):
                        await c1.execute("SET", "hot", f"value-{i}")
                    await c1.execute("SET", "ephemeral", "stay", "EX", "120")

                    size_before = aof_path.stat().st_size

                    # Fire BGREWRITEAOF concurrently with active writes from a second client
                    async def _concurrent_writer() -> None:
                        for j in range(15):
                            await c2.execute("SET", f"concurrent:{j}", f"v{j}")

                    rewrite_reply, _ = await asyncio.gather(
                        c1.execute("BGREWRITEAOF"),
                        _concurrent_writer(),
                    )
                    self.assertNotIsInstance(rewrite_reply, RESPError)
                    # Compaction removed the 49 redundant overwrites of "hot"
                    self.assertLess(aof_path.stat().st_size, size_before)
            finally:
                await srv.stop()

            # Verify every concurrent write + compacted key replays intact
            srv2 = PyRedisServer(
                host="127.0.0.1",
                port=0,
                aof_enabled=True,
                aof_path=aof_path,
            )
            await srv2.start()
            try:
                async with AsyncPyRedisClient("127.0.0.1", srv2.bound_port) as client:
                    self.assertEqual(await client.execute("GET", "hot"), b"value-49")
                    self.assertEqual(await client.execute("GET", "ephemeral"), b"stay")
                    self.assertGreater(await client.execute("TTL", "ephemeral"), 60)
                    for j in range(15):
                        self.assertEqual(
                            await client.execute("GET", f"concurrent:{j}"),
                            f"v{j}".encode("ascii"),
                        )
            finally:
                await srv2.stop()

    async def test_truncated_aof_tail_and_orphaned_tmp_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            aof_path = Path(tmpdir) / "boundary.aof"
            tmp_orphan = Path(tmpdir) / "boundary.aof.tmp"

            # Write two valid commands followed by a simulated half-written crash tail
            aof_path.write_bytes(
                b"*3\r\n$3\r\nSET\r\n$2\r\nk1\r\n$2\r\nv1\r\n"
                b"*3\r\n$3\r\nSET\r\n$2\r\nk2\r\n$2\r\nv2\r\n"
                b"*3\r\n$3\r\nSET\r\n$7\r\npartial"  # truncated mid-frame
            )
            # Simulate leftover .tmp file from an interrupted BGREWRITEAOF
            tmp_orphan.write_bytes(b"incomplete-rewrite-junk")

            srv = PyRedisServer(
                host="127.0.0.1",
                port=0,
                aof_enabled=True,
                aof_path=aof_path,
            )
            await srv.start()
            try:
                # Orphaned .tmp must have been cleaned up on open()
                self.assertFalse(tmp_orphan.exists())
                # Truncated tail must be recorded while valid prefix replayed cleanly
                self.assertGreater(srv.aof.truncated_tail_bytes, 0)
                async with AsyncPyRedisClient("127.0.0.1", srv.bound_port) as client:
                    self.assertEqual(await client.execute("GET", "k1"), b"v1")
                    self.assertEqual(await client.execute("GET", "k2"), b"v2")
                    self.assertIsNone(await client.execute("GET", "partial"))
            finally:
                await srv.stop()


if __name__ == "__main__":
    unittest.main()
