"""End-to-end async TCP integration, security, resource-limit, and CLI tests."""

from __future__ import annotations

import asyncio
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from pyredis import __version__
from pyredis.benchmark import run_benchmark
from pyredis.client import AsyncPyRedisClient
from pyredis.protocol import RESPError
from pyredis.server import PyRedisServer

PROJECT_ROOT = Path(__file__).resolve().parents[1]


class TestPyRedisIntegration(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.aof_path = Path(self._tmpdir.name) / "test.aof"
        self.server = PyRedisServer(
            host="127.0.0.1",
            port=0,
            aof_enabled=True,
            aof_path=self.aof_path,
            appendfsync="everysec",
            active_expire_interval=0.05,
        )
        await self.server.start()
        self.port = self.server.bound_port

    async def asyncTearDown(self) -> None:
        await self.server.stop()
        self._tmpdir.cleanup()

    async def test_core_commands_over_tcp(self) -> None:
        async with AsyncPyRedisClient("127.0.0.1", self.port) as client:
            self.assertEqual(await client.execute("PING"), "PONG")
            self.assertEqual(await client.execute("ECHO", "hello"), b"hello")
            self.assertEqual(await client.execute("SET", "project", "PyRedis"), "OK")
            self.assertEqual(await client.execute("GET", "project"), b"PyRedis")
            self.assertEqual(await client.execute("EXISTS", "project"), 1)
            self.assertEqual(await client.execute("DEL", "project"), 1)
            self.assertIsNone(await client.execute("GET", "project"))

    async def test_active_ttl_over_tcp(self) -> None:
        async with AsyncPyRedisClient("127.0.0.1", self.port) as client:
            await client.execute("SET", "temp", "123", "PX", "150")
            self.assertEqual(await client.execute("GET", "temp"), b"123")
            await asyncio.sleep(0.25)
            self.assertIsNone(await client.execute("GET", "temp"))

    async def test_honest_info_version_and_error_handling(self) -> None:
        async with AsyncPyRedisClient("127.0.0.1", self.port) as client:
            err = await client.execute("NONEXISTENT")
            self.assertIsInstance(err, RESPError)
            self.assertIn("unknown command", str(err))

            info_bytes = await client.execute("INFO")
            info_text = info_bytes.decode("utf-8")
            self.assertIn(f"redis_version:{__version__}", info_text)
            self.assertIn(f"pyredis_version:{__version__}", info_text)
            self.assertNotIn("9.9.9", info_text)
            self.assertIn("# Clients", info_text)
            self.assertIn("# Memory", info_text)
            self.assertIn("# Stats", info_text)
            self.assertIn("# Persistence", info_text)

    async def test_malformed_client_does_not_crash_server(self) -> None:
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
        writer.write(b"*bad\r\n")
        await writer.drain()
        resp = await reader.read(1024)
        self.assertTrue(resp.startswith(b"-ERR Protocol error"))
        writer.close()
        await writer.wait_closed()

        async with AsyncPyRedisClient("127.0.0.1", self.port) as client:
            self.assertEqual(await client.execute("PING"), "PONG")

    async def test_concurrent_load_benchmark(self) -> None:
        set_res = await run_benchmark(
            "127.0.0.1", self.port, "SET", total_requests=1000, num_clients=20
        )
        get_res = await run_benchmark(
            "127.0.0.1", self.port, "GET", total_requests=1000, num_clients=20
        )
        self.assertEqual(set_res.errors, 0)
        self.assertEqual(get_res.errors, 0)
        self.assertGreater(set_res.rps, 0)
        self.assertGreater(get_res.rps, 0)

    async def test_cli_module_entrypoints_emit_no_runtime_warning(self) -> None:
        """Subprocess smoke test: python -m pyredis.cli (and sibling CLIs) emit zero RuntimeWarning."""
        env = {**os.environ, "PYTHONPATH": str(PROJECT_ROOT)}

        # Execute a live PING via `python -m pyredis.cli`
        proc = await asyncio.to_thread(
            subprocess.run,
            [
                sys.executable,
                "-m",
                "pyredis.cli",
                "-H",
                "127.0.0.1",
                "-p",
                str(self.port),
                "PING",
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertIn("PONG", proc.stdout)
        self.assertNotIn("RuntimeWarning", proc.stderr)

        # Verify sibling `-m` entrypoints also start cleanly without RuntimeWarning
        for mod in ("pyredis.cluster", "pyredis.benchmark", "pyredis.soak"):
            help_proc = await asyncio.to_thread(
                subprocess.run,
                [sys.executable, "-m", mod, "--help"],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(help_proc.returncode, 0, msg=help_proc.stderr)
            self.assertNotIn("RuntimeWarning", help_proc.stderr)


class TestPyRedisHardening(unittest.IsolatedAsyncioTestCase):
    async def test_requirepass_auth_enforcement(self) -> None:
        server = PyRedisServer(
            host="127.0.0.1",
            port=0,
            aof_enabled=False,
            requirepass="s3cr3t!",
        )
        await server.start()
        try:
            async with AsyncPyRedisClient("127.0.0.1", server.bound_port) as client:
                res = await client.execute("PING")
                self.assertIsInstance(res, RESPError)
                self.assertIn("NOAUTH", str(res))

                bad = await client.execute("AUTH", "wrong")
                self.assertIsInstance(bad, RESPError)
                self.assertIn("WRONGPASS", str(bad))

                ok = await client.execute("AUTH", "s3cr3t!")
                self.assertEqual(ok, "OK")
                self.assertEqual(await client.execute("PING"), "PONG")
                self.assertEqual(await client.execute("SET", "k", "v"), "OK")

            async with AsyncPyRedisClient(
                "127.0.0.1", server.bound_port, password="s3cr3t!"
            ) as authed:
                self.assertEqual(await authed.execute("GET", "k"), b"v")
        finally:
            await server.stop()

    async def test_max_clients_and_query_buffer_limits(self) -> None:
        server = PyRedisServer(
            host="127.0.0.1",
            port=0,
            aof_enabled=False,
            max_clients=2,
            max_query_buffer=2048,
        )
        await server.start()
        try:
            c1 = AsyncPyRedisClient("127.0.0.1", server.bound_port)
            c2 = AsyncPyRedisClient("127.0.0.1", server.bound_port)
            await c1.connect()
            await c2.connect()
            self.assertEqual(await c1.execute("PING"), "PONG")
            self.assertEqual(await c2.execute("PING"), "PONG")

            r3, w3 = await asyncio.open_connection("127.0.0.1", server.bound_port)
            err_reply = await r3.read(1024)
            self.assertIn(b"max number of clients reached", err_reply)
            w3.close()
            await w3.wait_closed()

            await c2.close()

            r4, w4 = await asyncio.open_connection("127.0.0.1", server.bound_port)
            w4.write(b"*" + b"1" * 4096)
            await w4.drain()
            buf_err = await r4.read(1024)
            self.assertIn(b"query buffer limit exceeded", buf_err)
            w4.close()
            await w4.wait_closed()

            self.assertEqual(await c1.execute("PING"), "PONG")
            await c1.close()
        finally:
            await server.stop()


if __name__ == "__main__":
    unittest.main()
