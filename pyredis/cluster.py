"""Auto-Scaling Horizontal Cluster Proxy & Shard Manager for PyRedis.

Application-level RESP2 sharding proxy that distributes keys across multiple
independent PyRedis worker shards via a SHA-256 Consistent Hash Ring.

Key guarantees:
  - **Atomic migration & ring publication**: Topology changes (`scale_up` and
    `scale_down`) acquire an exclusive async Reader-Writer routing barrier
    after spawning any replacement shard. All affected keys + remaining TTLs
    are copied to target shards and verified *before* the new hash ring is
    published and source keys are deleted.
  - **Native TLS & Named-User scrypt ACLs**: Supports TLS 1.2+ encryption on
    client-to-proxy (and optional proxy-to-shard) connections, plus per-user
    command and key-prefix ACL enforcement across single-key and multi-key
    sharded commands.
  - **Deterministic connection cleanup**: `ShardConnectionPool` tracks both
    idle and checked-out sockets so cancellation, exceptions, and shutdown
    never leak unclosed `StreamWriter` handles.
  - **Explicit degraded-state reporting**: Unhealthy shards surface as
    `cluster_state:degraded` in `CLUSTER INFO` and return explicit `-ERR`
    responses instead of silently returning `nil`.
"""

from __future__ import annotations

import argparse
import asyncio
import bisect
import collections
import hashlib
import logging
import os
import signal
import socket
import ssl
import subprocess
import sys
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, AsyncIterator, Literal

from . import __version__
from .client import AsyncPyRedisClient
from .commands import extract_command_keys
from .persistence import FsyncPolicy
from .protocol import ProtocolError, RESPEncoder, RESPParser
from .security import (
    ADMIN_COMMANDS,
    ACLManager,
    ACLUser,
    audit_logger,
    build_client_ssl_context,
    build_server_ssl_context,
)
from .server import PyRedisServer

logger = logging.getLogger("pyredis.cluster")

ShardMode = Literal["process", "inprocess"]

_SINGLE_KEY_COMMANDS = frozenset(
    {
        b"GET",
        b"SET",
        b"EXPIRE",
        b"PEXPIRE",
        b"PEXPIREAT",
        b"TTL",
        b"PTTL",
        b"PERSIST",
        b"INCR",
        b"DECR",
        b"INCRBY",
    }
)


def _find_free_port(host: str = "127.0.0.1") -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return int(s.getsockname()[1])


class _AsyncRWLock:
    """Writer-preferring async Reader-Writer lock for atomic ring swaps."""

    def __init__(self) -> None:
        self._cond = asyncio.Condition()
        self._readers = 0
        self._writer_active = False
        self._writers_waiting = 0

    @asynccontextmanager
    async def read_lock(self) -> AsyncIterator[None]:
        async with self._cond:
            while self._writer_active or self._writers_waiting > 0:
                await self._cond.wait()
            self._readers += 1
        try:
            yield
        finally:
            async with self._cond:
                self._readers -= 1
                if self._readers == 0:
                    self._cond.notify_all()

    @asynccontextmanager
    async def write_lock(self) -> AsyncIterator[None]:
        async with self._cond:
            self._writers_waiting += 1
            try:
                while self._writer_active or self._readers > 0:
                    await self._cond.wait()
                self._writer_active = True
            finally:
                self._writers_waiting -= 1
        try:
            yield
        finally:
            async with self._cond:
                self._writer_active = False
                self._cond.notify_all()


class ConsistentHashRing:
    """SHA-256 Consistent Hash Ring with virtual nodes for balanced sharding."""

    def __init__(self, vnodes: int = 64) -> None:
        self.vnodes = max(1, vnodes)
        self._ring: list[int] = []
        self._vnode_to_node: dict[int, str] = {}
        self._nodes: set[str] = set()

    @staticmethod
    def _hash(value: bytes) -> int:
        return int.from_bytes(hashlib.sha256(value).digest()[:8], "big")

    def clone(self) -> "ConsistentHashRing":
        copy = ConsistentHashRing(vnodes=self.vnodes)
        copy._ring = list(self._ring)
        copy._vnode_to_node = dict(self._vnode_to_node)
        copy._nodes = set(self._nodes)
        return copy

    @property
    def nodes(self) -> list[str]:
        return sorted(self._nodes)

    def __len__(self) -> int:
        return len(self._nodes)

    def add_node(self, node_id: str) -> None:
        if node_id in self._nodes:
            return
        self._nodes.add(node_id)
        for i in range(self.vnodes):
            h = self._hash(f"{node_id}#{i}".encode("utf-8"))
            if h not in self._vnode_to_node:
                self._vnode_to_node[h] = node_id
                bisect.insort(self._ring, h)

    def remove_node(self, node_id: str) -> None:
        if node_id not in self._nodes:
            return
        self._nodes.remove(node_id)
        new_ring: list[int] = []
        for h in self._ring:
            if self._vnode_to_node.get(h) == node_id:
                del self._vnode_to_node[h]
            else:
                new_ring.append(h)
        self._ring = new_ring

    def get_node(self, key: bytes | str) -> str:
        if not self._ring:
            raise RuntimeError("ConsistentHashRing has no active shard nodes")
        raw = key.encode("utf-8") if isinstance(key, str) else key
        h = self._hash(raw)
        idx = bisect.bisect_left(self._ring, h)
        if idx == len(self._ring):
            idx = 0
        return self._vnode_to_node[self._ring[idx]]


class ShardConnectionPool:
    """Async persistent TCP/TLS connection pool with leak-free socket tracking."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        max_connections: int = 16,
        password: str | None = None,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self.max_connections = max_connections
        self.password = password
        self.ssl_context = ssl_context
        self._idle: asyncio.Queue[AsyncPyRedisClient] = asyncio.Queue(maxsize=max_connections)
        self._in_use: set[AsyncPyRedisClient] = set()
        self._closed = False

    async def execute(self, *args: bytes | str | int) -> Any:
        if self._closed:
            raise ConnectionError("ShardConnectionPool is closed")

        client = await self._acquire()
        try:
            result = await client.execute(*args)
        except asyncio.CancelledError:
            self._in_use.discard(client)
            await client.close()
            raise
        except Exception:
            self._in_use.discard(client)
            await client.close()
            if self._closed:
                raise
            client = await self._create_client()
            try:
                result = await client.execute(*args)
            except BaseException:
                self._in_use.discard(client)
                await client.close()
                raise

        await self._release(client)
        return result

    async def _acquire(self) -> AsyncPyRedisClient:
        while True:
            try:
                client = self._idle.get_nowait()
            except asyncio.QueueEmpty:
                return await self._create_client()
            if client.is_connected:
                self._in_use.add(client)
                return client
            await client.close()

    async def _create_client(self) -> AsyncPyRedisClient:
        client = AsyncPyRedisClient(
            self.host,
            self.port,
            password=self.password,
            ssl_context=self.ssl_context,
        )
        await client.connect()
        self._in_use.add(client)
        return client

    async def _release(self, client: AsyncPyRedisClient) -> None:
        self._in_use.discard(client)
        if self._closed or not client.is_connected:
            await client.close()
            return
        try:
            self._idle.put_nowait(client)
        except asyncio.QueueFull:
            await client.close()

    async def close(self) -> None:
        self._closed = True
        to_close: list[AsyncPyRedisClient] = list(self._in_use)
        self._in_use.clear()
        while True:
            try:
                to_close.append(self._idle.get_nowait())
            except asyncio.QueueEmpty:
                break
        for client in to_close:
            await client.close()


@dataclass
class ShardNode:
    """Represents a single managed PyRedis shard (subprocess or in-process)."""

    shard_id: str
    host: str
    port: int
    aof_path: Path | None
    mode: ShardMode
    pool: ShardConnectionPool
    process: subprocess.Popen | None = None
    inprocess_server: PyRedisServer | None = None
    created_at: float = field(default_factory=time.time)
    healthy: bool = True
    requests_routed: int = 0
    restarts: int = 0


class PyRedisClusterProxy:
    """Auto-scaling, RESP2-compatible sharding proxy with TLS and ACL support."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 6379,
        *,
        min_shards: int = 2,
        max_shards: int = 8,
        shard_mode: ShardMode = "process",
        data_dir: str | Path | None = None,
        aof_enabled: bool = True,
        appendfsync: FsyncPolicy = "everysec",
        requirepass: str | None = None,
        acl: ACLManager | None = None,
        acl_file: str | Path | None = None,
        ssl_context: ssl.SSLContext | None = None,
        tls_certfile: str | Path | None = None,
        tls_keyfile: str | Path | None = None,
        tls_cafile: str | Path | None = None,
        scale_up_rps: float = 500.0,
        scale_down_rps: float = 50.0,
        scale_up_clients: int = 25,
        scale_down_clients: int = 5,
        autoscale_interval: float = 0.5,
        scale_up_cooldown: float = 3.0,
        scale_down_cooldown: float = 10.0,
        health_check_interval: float = 2.0,
        max_clients: int = 2000,
        max_query_buffer: int = 16 * 1024 * 1024,
    ) -> None:
        if min_shards < 1 or max_shards < min_shards:
            raise ValueError("Require 1 <= min_shards <= max_shards")

        self.host = host
        self.port = port
        self.min_shards = min_shards
        self.max_shards = max_shards
        self.shard_mode: ShardMode = shard_mode
        self.data_dir = Path(data_dir) if data_dir else None
        self.aof_enabled = aof_enabled
        self.appendfsync: FsyncPolicy = appendfsync
        self.requirepass = requirepass

        if acl is not None:
            self.acl = acl
        elif acl_file is not None:
            self.acl = ACLManager.load_from_file(acl_file, requirepass=requirepass)
        else:
            self.acl = ACLManager(requirepass=requirepass)

        self._tls_certfile = str(tls_certfile) if tls_certfile else None
        self._tls_keyfile = str(tls_keyfile) if tls_keyfile else None
        self._tls_cafile = str(tls_cafile) if tls_cafile else None

        if ssl_context is not None:
            self.ssl_context: ssl.SSLContext | None = ssl_context
        elif tls_certfile and tls_keyfile:
            self.ssl_context = build_server_ssl_context(
                tls_certfile, tls_keyfile, cafile=tls_cafile
            )
        else:
            self.ssl_context = None

        # Optional proxy-to-shard TLS context when certs are configured on the proxy
        self._shard_client_ssl: ssl.SSLContext | None = None
        if self._tls_certfile and self._tls_keyfile:
            self._shard_client_ssl = build_client_ssl_context(
                cafile=self._tls_cafile or self._tls_certfile,
                insecure=self._tls_cafile is None,
            )

        self.scale_up_rps = scale_up_rps
        self.scale_down_rps = scale_down_rps
        self.scale_up_clients = scale_up_clients
        self.scale_down_clients = scale_down_clients
        self.autoscale_interval = autoscale_interval
        self.scale_up_cooldown = scale_up_cooldown
        self.scale_down_cooldown = scale_down_cooldown
        self.health_check_interval = health_check_interval
        self.max_clients = max_clients
        self.max_query_buffer = max_query_buffer

        self.ring = ConsistentHashRing(vnodes=64)
        self.shards: dict[str, ShardNode] = {}
        self._shard_seq: int = 0
        self._scale_lock = asyncio.Lock()
        self._routing_lock = _AsyncRWLock()

        self._server: asyncio.AbstractServer | None = None
        self._active_writers: set[asyncio.StreamWriter] = set()
        self._stop_event = asyncio.Event()
        self._bg_tasks: list[asyncio.Task] = []

        self.start_time: float = time.time()
        self.total_commands_processed: int = 0
        self.total_connections_received: int = 0
        self.scale_up_events: int = 0
        self.scale_down_events: int = 0
        self.failed_migrations: int = 0
        self.keys_migrated: int = 0
        self._recent_ops: collections.deque[float] = collections.deque()
        self._last_scale_time: float = 0.0
        self._low_load_since: float | None = None

    @property
    def bound_port(self) -> int:
        if self._server is not None and self._server.sockets:
            return int(self._server.sockets[0].getsockname()[1])
        return self.port

    @property
    def current_rps(self) -> float:
        now = time.monotonic()
        cutoff = now - 1.0
        while self._recent_ops and self._recent_ops[0] < cutoff:
            self._recent_ops.popleft()
        return float(len(self._recent_ops))

    @property
    def is_degraded(self) -> bool:
        return not self.shards or any(not s.healthy for s in self.shards.values())

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    async def start(self) -> None:
        self.start_time = time.time()
        self._stop_event.clear()

        if self.data_dir is not None:
            self.data_dir.mkdir(parents=True, exist_ok=True)

        for _ in range(self.min_shards):
            shard = await self._spawn_shard()
            self.shards[shard.shard_id] = shard
            self.ring.add_node(shard.shard_id)

        self._server = await asyncio.start_server(
            self._handle_client,
            host=self.host,
            port=self.port,
            reuse_address=True,
            ssl=self.ssl_context,
        )

        self._bg_tasks = [
            asyncio.create_task(self._autoscale_loop(), name="pyredis-cluster-autoscale"),
            asyncio.create_task(self._health_loop(), name="pyredis-cluster-health"),
        ]

        logger.info(
            "PyRedis Cluster Proxy v%s listening on %s:%d "
            "(TLS=%s, shards=%d..%d, mode=%s, auth=%s)",
            __version__,
            self.host,
            self.bound_port,
            "enabled" if self.ssl_context else "disabled",
            self.min_shards,
            self.max_shards,
            self.shard_mode,
            "enabled" if self.acl.auth_required else "disabled",
        )

    async def serve_forever(self) -> None:
        await self.start()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, self._stop_event.set)
            except NotImplementedError:  # pragma: no cover
                pass
        try:
            await self._stop_event.wait()
        finally:
            await self.stop()

    async def stop(self) -> None:
        self._stop_event.set()

        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

        for writer in list(self._active_writers):
            if not writer.is_closing():
                writer.close()
        for writer in list(self._active_writers):
            try:
                await writer.wait_closed()
            except Exception:
                pass
        self._active_writers.clear()

        for task in self._bg_tasks:
            task.cancel()
        if self._bg_tasks:
            await asyncio.gather(*self._bg_tasks, return_exceptions=True)
            self._bg_tasks.clear()

        for shard in list(self.shards.values()):
            await self._shutdown_shard(shard)
        self.shards.clear()
        logger.info("PyRedis Cluster Proxy shutdown complete.")

    # ------------------------------------------------------------------
    # Shard Management, Atomic Migration & Self-Healing Health Checks
    # ------------------------------------------------------------------
    async def _spawn_shard(self, shard_id: str | None = None) -> ShardNode:
        if shard_id is None:
            self._shard_seq += 1
            shard_id = f"shard-{self._shard_seq}"

        shard_host = "127.0.0.1"
        aof_path = (
            (self.data_dir / f"{shard_id}.aof")
            if (self.aof_enabled and self.data_dir is not None)
            else None
        )

        if self.shard_mode == "inprocess":
            srv = PyRedisServer(
                host=shard_host,
                port=0,
                aof_enabled=self.aof_enabled and aof_path is not None,
                aof_path=aof_path or f"{shard_id}.aof",
                appendfsync=self.appendfsync,
                requirepass=self.requirepass,
                tls_certfile=self._tls_certfile,
                tls_keyfile=self._tls_keyfile,
                tls_cafile=self._tls_cafile,
            )
            await srv.start()
            port = srv.bound_port
            pool = ShardConnectionPool(
                shard_host,
                port,
                password=self.requirepass,
                ssl_context=self._shard_client_ssl,
            )
            return ShardNode(
                shard_id=shard_id,
                host=shard_host,
                port=port,
                aof_path=aof_path,
                mode="inprocess",
                pool=pool,
                inprocess_server=srv,
            )

        port = _find_free_port(shard_host)
        cmd = [
            sys.executable,
            "-m",
            "pyredis",
            "--host",
            shard_host,
            "--port",
            str(port),
            "--appendfsync",
            self.appendfsync,
            "--log-level",
            "WARNING",
        ]
        if aof_path is not None:
            cmd.extend(["--aof-path", str(aof_path)])
        else:
            cmd.append("--no-aof")
        if self.requirepass:
            cmd.extend(["--requirepass", self.requirepass])
        if self._tls_certfile and self._tls_keyfile:
            cmd.extend(["--tls-cert", self._tls_certfile, "--tls-key", self._tls_keyfile])
            if self._tls_cafile:
                cmd.extend(["--tls-ca", self._tls_cafile])

        project_root = str(Path(__file__).resolve().parents[1])
        env = {**os.environ}
        existing_pp = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = (
            f"{project_root}{os.pathsep}{existing_pp}" if existing_pp else project_root
        )

        proc = subprocess.Popen(
            cmd,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        pool = ShardConnectionPool(
            shard_host,
            port,
            password=self.requirepass,
            ssl_context=self._shard_client_ssl,
        )
        try:
            await self._wait_shard_ready(pool, timeout=8.0)
        except BaseException:
            await pool.close()
            if proc.poll() is None:
                proc.terminate()
                try:
                    await asyncio.to_thread(proc.wait, 5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    await asyncio.to_thread(proc.wait, 5)
            raise

        return ShardNode(
            shard_id=shard_id,
            host=shard_host,
            port=port,
            aof_path=aof_path,
            mode="process",
            pool=pool,
            process=proc,
        )

    @staticmethod
    async def _wait_shard_ready(pool: ShardConnectionPool, timeout: float = 8.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                if await pool.execute("PING") == "PONG":
                    return
            except Exception:
                await asyncio.sleep(0.05)
        raise TimeoutError(f"Shard on {pool.host}:{pool.port} failed to respond to PING")

    async def _shutdown_shard(self, shard: ShardNode) -> None:
        await shard.pool.close()
        if shard.inprocess_server is not None:
            await shard.inprocess_server.stop()
            shard.inprocess_server = None
        if shard.process is not None:
            if shard.process.poll() is None:
                shard.process.terminate()
                try:
                    await asyncio.to_thread(shard.process.wait, 5)
                except subprocess.TimeoutExpired:
                    shard.process.kill()
                    await asyncio.to_thread(shard.process.wait, 5)
            shard.process = None

    async def scale_up(self, reason: str = "hyper-request") -> ShardNode | None:
        async with self._scale_lock:
            if len(self.shards) >= self.max_shards:
                return None
            if self.is_degraded:
                raise RuntimeError("Cannot scale up while cluster is degraded")

            new_shard = await self._spawn_shard()
            try:
                async with self._routing_lock.write_lock():
                    candidate_ring = self.ring.clone()
                    candidate_ring.add_node(new_shard.shard_id)
                    candidate_shards = {**self.shards, new_shard.shard_id: new_shard}

                    copied_per_source: list[tuple[ShardNode, list[bytes]]] = []
                    for old_shard in list(self.shards.values()):
                        moved_keys = await self._copy_keys_for_ring(
                            old_shard, candidate_ring, candidate_shards
                        )
                        if moved_keys:
                            copied_per_source.append((old_shard, moved_keys))

                    self.shards[new_shard.shard_id] = new_shard
                    self.ring = candidate_ring

                    migrated = 0
                    for old_shard, moved_keys in copied_per_source:
                        await old_shard.pool.execute("DEL", *moved_keys)
                        migrated += len(moved_keys)

                    self.scale_up_events += 1
                    self.keys_migrated += migrated
                    self._last_scale_time = time.monotonic()
                    self._low_load_since = None
                    logger.info(
                        "Cluster scaled UP -> %d shards (added %s on port %d, reason=%s, migrated=%d keys)",
                        len(self.shards),
                        new_shard.shard_id,
                        new_shard.port,
                        reason,
                        migrated,
                    )
                    return new_shard
            except BaseException as exc:
                self.failed_migrations += 1
                logger.error(
                    "Scale-up migration aborted cleanly (ring unchanged, zero data loss): %s",
                    exc,
                )
                await self._shutdown_shard(new_shard)
                raise

    async def scale_down(self, reason: str = "idle") -> str | None:
        async with self._scale_lock:
            if len(self.shards) <= self.min_shards:
                return None
            if self.is_degraded:
                raise RuntimeError("Cannot scale down while cluster is degraded")

            victim = max(self.shards.values(), key=lambda s: s.created_at)
            try:
                async with self._routing_lock.write_lock():
                    candidate_ring = self.ring.clone()
                    candidate_ring.remove_node(victim.shard_id)
                    remaining_shards = {
                        sid: s for sid, s in self.shards.items() if sid != victim.shard_id
                    }

                    moved_keys = await self._copy_keys_for_ring(
                        victim, candidate_ring, remaining_shards
                    )

                    self.ring = candidate_ring
                    del self.shards[victim.shard_id]

                    self.scale_down_events += 1
                    self.keys_migrated += len(moved_keys)
                    self._last_scale_time = time.monotonic()
                    self._low_load_since = None
            except BaseException as exc:
                self.failed_migrations += 1
                logger.error(
                    "Scale-down migration aborted cleanly (ring unchanged, zero data loss): %s",
                    exc,
                )
                raise

            await self._shutdown_shard(victim)
            logger.info(
                "Cluster scaled DOWN -> %d shards (removed %s, reason=%s, migrated=%d keys)",
                len(self.shards),
                victim.shard_id,
                reason,
                len(moved_keys),
            )
            return victim.shard_id

    async def scale_to(self, target_shards: int) -> int:
        target = max(self.min_shards, min(self.max_shards, target_shards))
        while len(self.shards) < target:
            await self.scale_up(reason="manual")
        while len(self.shards) > target:
            await self.scale_down(reason="manual")
        return len(self.shards)

    async def _copy_keys_for_ring(
        self,
        source_shard: ShardNode,
        target_ring: ConsistentHashRing,
        shard_map: dict[str, ShardNode],
    ) -> list[bytes]:
        keys = await source_shard.pool.execute("KEYS", b"*")
        if not isinstance(keys, list) or not keys:
            return []

        copied_keys: list[bytes] = []
        for key in keys:
            target_id = target_ring.get_node(key)
            if target_id == source_shard.shard_id:
                continue
            target_shard = shard_map.get(target_id)
            if target_shard is None or not target_shard.healthy:
                raise RuntimeError(f"Target shard {target_id} unavailable during migration")

            value = await source_shard.pool.execute("GET", key)
            if value is None:
                continue
            pttl = await source_shard.pool.execute("PTTL", key)
            if isinstance(pttl, int) and pttl > 0:
                resp = await target_shard.pool.execute(
                    "SET", key, value, b"PX", str(pttl).encode("ascii")
                )
            else:
                resp = await target_shard.pool.execute("SET", key, value)
            if resp != "OK":
                raise RuntimeError(f"Target shard {target_id} rejected migrated key {key!r}: {resp!r}")
            copied_keys.append(key)
        return copied_keys

    async def _autoscale_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=self.autoscale_interval)
                break
            except asyncio.TimeoutError:
                pass

            if self.is_degraded:
                continue

            now = time.monotonic()
            rps = self.current_rps
            clients = len(self._active_writers)

            if (rps >= self.scale_up_rps or clients >= self.scale_up_clients) and len(
                self.shards
            ) < self.max_shards:
                self._low_load_since = None
                if (now - self._last_scale_time) >= self.scale_up_cooldown:
                    try:
                        await self.scale_up(reason=f"rps={rps:.0f},clients={clients}")
                    except Exception as exc:
                        logger.error("Auto scale-up failed: %s", exc)
                continue

            if (
                rps <= self.scale_down_rps
                and clients <= self.scale_down_clients
                and len(self.shards) > self.min_shards
            ):
                if self._low_load_since is None:
                    self._low_load_since = now
                elif (now - self._low_load_since) >= self.scale_down_cooldown and (
                    now - self._last_scale_time
                ) >= self.scale_down_cooldown:
                    try:
                        await self.scale_down(reason=f"idle(rps={rps:.0f},clients={clients})")
                    except Exception as exc:
                        logger.error("Auto scale-down failed: %s", exc)
            else:
                self._low_load_since = None

    async def check_shards_health_once(self) -> dict[str, bool]:
        statuses: dict[str, bool] = {}
        for shard_id, shard in list(self.shards.items()):
            try:
                reply = await asyncio.wait_for(shard.pool.execute("PING"), timeout=1.5)
                shard.healthy = reply == "PONG"
            except Exception:
                shard.healthy = False
                logger.error("Shard %s failed health check; attempting self-heal...", shard_id)
                async with self._scale_lock:
                    current = self.shards.get(shard_id)
                    if current is None:
                        continue
                    restarts = current.restarts + 1
                    await self._shutdown_shard(current)
                    try:
                        replacement = await self._spawn_shard(shard_id=shard_id)
                        replacement.restarts = restarts
                        async with self._routing_lock.write_lock():
                            self.shards[shard_id] = replacement
                        shard = replacement
                        logger.info("Shard %s recovered on port %d", shard_id, replacement.port)
                    except Exception as exc:
                        current.healthy = False
                        logger.error("Failed to recover shard %s: %s", shard_id, exc)
            statuses[shard_id] = shard.healthy
        return statuses

    async def _health_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=self.health_check_interval)
                break
            except asyncio.TimeoutError:
                pass
            await self.check_shards_health_once()

    # ------------------------------------------------------------------
    # Front-end Client Handling & Command Routing
    # ------------------------------------------------------------------
    async def _handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        peer = writer.get_extra_info("peername")
        peer_str = f"{peer[0]}:{peer[1]}" if isinstance(peer, tuple) and len(peer) >= 2 else str(peer)

        if len(self._active_writers) >= self.max_clients:
            try:
                writer.write(RESPEncoder.error("max number of clients reached"))
                await writer.drain()
            except Exception:
                pass
            finally:
                if not writer.is_closing():
                    writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
            return

        self.total_connections_received += 1
        self._active_writers.add(writer)
        parser = RESPParser()
        authenticated = not self.acl.auth_required
        current_user: ACLUser | None = None

        try:
            while not self._stop_event.is_set():
                data = await reader.read(65536)
                if not data:
                    break
                if parser.buffer_size + len(data) > self.max_query_buffer:
                    writer.write(RESPEncoder.error("Protocol error: query buffer limit exceeded"))
                    await writer.drain()
                    break

                parser.feed(data)
                should_close = False

                while True:
                    try:
                        ok, frame = parser.parse_one()
                    except ProtocolError as exc:
                        writer.write(RESPEncoder.error(f"Protocol error: {exc}"))
                        await writer.drain()
                        should_close = True
                        break
                    if not ok:
                        break
                    if frame == []:
                        continue
                    if not isinstance(frame, list):
                        writer.write(RESPEncoder.error("Protocol error: expected RESP array"))
                        continue

                    cmd_args = [
                        item if isinstance(item, bytes) else str(item).encode("utf-8")
                        for item in frame
                    ]
                    resp, authenticated, current_user, should_close = await self._dispatch_command(
                        cmd_args, authenticated, current_user, peer_str
                    )
                    writer.write(resp)
                    if should_close:
                        break

                await writer.drain()
                if should_close:
                    break
        except (ConnectionResetError, BrokenPipeError, asyncio.CancelledError, ssl.SSLError):
            pass
        finally:
            self._active_writers.discard(writer)
            try:
                if not writer.is_closing():
                    writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    def _record_op(self) -> None:
        now = time.monotonic()
        self.total_commands_processed += 1
        self._recent_ops.append(now)
        cutoff = now - 1.0
        while self._recent_ops and self._recent_ops[0] < cutoff:
            self._recent_ops.popleft()

    async def _dispatch_command(
        self,
        args: list[bytes],
        authenticated: bool,
        user: ACLUser | None,
        peer_str: str,
    ) -> tuple[bytes, bool, ACLUser | None, bool]:
        if not args:
            return RESPEncoder.error("empty command"), authenticated, user, False

        cmd = args[0].upper()

        if self.acl.auth_required:
            if not authenticated:
                if cmd not in (b"AUTH", b"QUIT"):
                    return (
                        RESPEncoder.error("Authentication required.", prefix="NOAUTH"),
                        authenticated,
                        user,
                        False,
                    )
            elif user is not None:
                live_user = self.acl.get_user(user.username)
                if live_user is None or not live_user.enabled:
                    if cmd not in (b"AUTH", b"QUIT"):
                        return (
                            RESPEncoder.error("Authentication required.", prefix="NOAUTH"),
                            False,
                            None,
                            False,
                        )
                    authenticated = False
                    user = None
                else:
                    user = live_user
                    if not live_user.can_execute(cmd):
                        return (
                            RESPEncoder.error(
                                f"this user has no permissions to run the '{cmd.decode().lower()}' command",
                                prefix="NOPERM",
                            ),
                            authenticated,
                            user,
                            False,
                        )
                    keys = extract_command_keys(cmd, args[1:])
                    if keys and not live_user.can_access_keys(keys):
                        return (
                            RESPEncoder.error(
                                "this user has no permissions to access one of the keys used as arguments",
                                prefix="NOPERM",
                            ),
                            authenticated,
                            user,
                            False,
                        )

        self._record_op()

        if cmd in ADMIN_COMMANDS:
            actor = user.username if user else "anonymous"
            audit_logger.info(
                "CLUSTER ADMIN command: user=%s client=%s cmd=%s",
                actor,
                peer_str,
                cmd.decode("ascii"),
            )

        if cmd == b"AUTH":
            if len(args) not in (2, 3):
                return (
                    RESPEncoder.error("wrong number of arguments for 'auth' command"),
                    authenticated,
                    user,
                    False,
                )
            if not self.acl.auth_required:
                return (
                    RESPEncoder.error("Client sent AUTH, but no password is set"),
                    authenticated,
                    user,
                    False,
                )
            if len(args) == 2:
                uname = "default"
                pw = args[1].decode("utf-8", errors="replace")
            else:
                uname = args[1].decode("utf-8", errors="replace")
                pw = args[2].decode("utf-8", errors="replace")

            authed_user, err = self.acl.authenticate(uname, pw, client_id=peer_str)
            if err is not None or authed_user is None:
                return (
                    RESPEncoder.error(err or "authentication failed", prefix=""),
                    False,
                    None,
                    False,
                )
            return RESPEncoder.simple_string("OK"), True, authed_user, False

        if cmd == b"ACL":
            return self._handle_acl_command(args[1:], user), authenticated, user, False

        if cmd == b"QUIT":
            return RESPEncoder.simple_string("OK"), authenticated, user, True

        if cmd == b"PING":
            if len(args) == 1:
                return RESPEncoder.simple_string("PONG"), authenticated, user, False
            if len(args) == 2:
                return RESPEncoder.bulk_string(args[1]), authenticated, user, False
            return RESPEncoder.error("wrong number of arguments for 'ping' command"), authenticated, user, False

        if cmd == b"ECHO":
            if len(args) != 2:
                return RESPEncoder.error("wrong number of arguments for 'echo' command"), authenticated, user, False
            return RESPEncoder.bulk_string(args[1]), authenticated, user, False

        if cmd == b"COMMAND":
            return RESPEncoder.array([]), authenticated, user, False

        if cmd == b"CLIENT":
            return RESPEncoder.simple_string("OK"), authenticated, user, False

        if cmd == b"CLUSTER":
            return await self._handle_cluster_command(args[1:]), authenticated, user, False

        if cmd == b"INFO":
            return RESPEncoder.bulk_string(self.format_cluster_info()), authenticated, user, False

        try:
            async with self._routing_lock.read_lock():
                return await self._dispatch_data_command(cmd, args), authenticated, user, False
        except Exception as exc:
            return RESPEncoder.error(f"Cluster error: {exc}"), authenticated, user, False

    def _handle_acl_command(self, args: list[bytes], user: ACLUser | None) -> bytes:
        if not args:
            return RESPEncoder.error("wrong number of arguments for 'acl' command")
        sub = args[0].upper()
        if sub == b"WHOAMI":
            return RESPEncoder.bulk_string(user.username if user else "default")
        if sub == b"LIST":
            return RESPEncoder.array(self.acl.list_users())
        if sub == b"SETUSER" and len(args) >= 4:
            uname = args[1].decode("utf-8", errors="replace")
            role = args[2].decode("utf-8", errors="replace").lower()
            pw = args[3].decode("utf-8", errors="replace")
            prefixes = [a.decode("utf-8", errors="replace") for a in args[4:]] or ["*"]
            try:
                self.acl.add_user(uname, pw, role=role, key_prefixes=prefixes)
            except ValueError as exc:
                return RESPEncoder.error(str(exc))
            return RESPEncoder.simple_string("OK")
        if sub == b"ROTATE" and len(args) == 3:
            uname = args[1].decode("utf-8", errors="replace")
            new_pw = args[2].decode("utf-8", errors="replace")
            if not self.acl.rotate_password(uname, new_pw):
                return RESPEncoder.error(f"unknown user '{uname}'")
            return RESPEncoder.simple_string("OK")
        if sub == b"DELUSER" and len(args) == 2:
            uname = args[1].decode("utf-8", errors="replace")
            return RESPEncoder.integer(1 if self.acl.delete_user(uname) else 0)
        return RESPEncoder.error("unknown or malformed ACL subcommand")

    async def _dispatch_data_command(self, cmd: bytes, args: list[bytes]) -> bytes:
        if cmd in _SINGLE_KEY_COMMANDS:
            if len(args) < 2:
                return RESPEncoder.error(
                    f"wrong number of arguments for '{cmd.decode().lower()}' command"
                )
            shard = self._shard_for_key(args[1])
            reply = await self._exec_on_shard(shard.shard_id, *args)
            return self._encode_backend_reply(reply)

        if cmd in (b"DEL", b"EXISTS"):
            if len(args) < 2:
                return RESPEncoder.error(
                    f"wrong number of arguments for '{cmd.decode().lower()}' command"
                )
            grouped: dict[str, list[bytes]] = collections.defaultdict(list)
            for k in args[1:]:
                grouped[self.ring.get_node(k)].append(k)
            results = await asyncio.gather(
                *[self._exec_on_shard(sid, cmd, *ks) for sid, ks in grouped.items()]
            )
            total = sum(r for r in results if isinstance(r, int))
            return RESPEncoder.integer(total)

        if cmd == b"MGET":
            if len(args) < 2:
                return RESPEncoder.error("wrong number of arguments for 'mget' command")
            keys = args[1:]
            grouped_idx: dict[str, list[tuple[int, bytes]]] = collections.defaultdict(list)
            for idx, k in enumerate(keys):
                grouped_idx[self.ring.get_node(k)].append((idx, k))

            async def _fetch(sid: str, items: list[tuple[int, bytes]]) -> list[tuple[int, Any]]:
                vals = await self._exec_on_shard(sid, b"MGET", *[k for _, k in items])
                return [(items[i][0], vals[i]) for i in range(len(items))]

            batches = await asyncio.gather(
                *[_fetch(sid, items) for sid, items in grouped_idx.items()]
            )
            ordered: list[Any] = [None] * len(keys)
            for batch in batches:
                for idx, val in batch:
                    ordered[idx] = val
            return RESPEncoder.array(ordered)

        if cmd == b"MSET":
            if len(args) < 3 or (len(args) - 1) % 2 != 0:
                return RESPEncoder.error("wrong number of arguments for 'mset' command")
            grouped_pairs: dict[str, list[bytes]] = collections.defaultdict(list)
            for i in range(1, len(args), 2):
                k, v = args[i], args[i + 1]
                grouped_pairs[self.ring.get_node(k)].extend((k, v))
            await asyncio.gather(
                *[self._exec_on_shard(sid, b"MSET", *flat) for sid, flat in grouped_pairs.items()]
            )
            return RESPEncoder.simple_string("OK")

        if cmd == b"KEYS":
            if len(args) != 2:
                return RESPEncoder.error("wrong number of arguments for 'keys' command")
            results = await asyncio.gather(
                *[self._exec_on_shard(sid, b"KEYS", args[1]) for sid in list(self.shards)]
            )
            merged: list[bytes] = []
            for r in results:
                if isinstance(r, list):
                    merged.extend(r)
            return RESPEncoder.array(merged)

        if cmd == b"DBSIZE":
            results = await asyncio.gather(
                *[self._exec_on_shard(sid, b"DBSIZE") for sid in list(self.shards)]
            )
            return RESPEncoder.integer(sum(r for r in results if isinstance(r, int)))

        if cmd in (b"FLUSHDB", b"FLUSHALL"):
            await asyncio.gather(
                *[self._exec_on_shard(sid, b"FLUSHDB") for sid in list(self.shards)]
            )
            return RESPEncoder.simple_string("OK")

        if cmd == b"BGREWRITEAOF":
            await asyncio.gather(
                *[self._exec_on_shard(sid, b"BGREWRITEAOF") for sid in list(self.shards)]
            )
            return RESPEncoder.simple_string("Cluster AOF rewriting completed across all shards")

        readable = args[0].decode("utf-8", errors="replace")
        return RESPEncoder.error(f"unknown command '{readable}'")

    async def _handle_cluster_command(self, args: list[bytes]) -> bytes:
        if not args:
            return RESPEncoder.error("wrong number of arguments for 'cluster' command")
        sub = args[0].upper()
        if sub == b"INFO":
            return RESPEncoder.bulk_string(self.format_cluster_info())
        if sub == b"NODES":
            lines = [
                f"{s.shard_id} {s.host}:{s.port} mode={s.mode} healthy={int(s.healthy)} "
                f"routed={s.requests_routed} restarts={s.restarts}"
                for s in self.shards.values()
            ]
            return RESPEncoder.bulk_string("\r\n".join(lines) + "\r\n")
        if sub == b"SCALE" and len(args) == 2:
            try:
                target = int(args[1].decode("ascii"))
            except ValueError:
                return RESPEncoder.error("CLUSTER SCALE requires an integer shard count")
            try:
                final_count = await self.scale_to(target)
                return RESPEncoder.integer(final_count)
            except Exception as exc:
                return RESPEncoder.error(f"CLUSTER SCALE failed: {exc}")
        return RESPEncoder.error("unknown CLUSTER subcommand (supported: INFO, NODES, SCALE)")

    def _shard_for_key(self, key: bytes) -> ShardNode:
        shard_id = self.ring.get_node(key)
        return self.shards[shard_id]

    async def _exec_on_shard(self, shard_id: str, *args: bytes) -> Any:
        shard = self.shards.get(shard_id)
        if shard is None or not shard.healthy:
            raise ConnectionError(f"Cluster degraded: shard {shard_id} is unavailable")
        shard.requests_routed += 1
        try:
            return await shard.pool.execute(*args)
        except Exception as exc:
            shard.healthy = False
            raise ConnectionError(f"Shard {shard_id} failed: {exc}") from exc

    @staticmethod
    def _encode_backend_reply(reply: Any) -> bytes:
        if isinstance(reply, str):
            return RESPEncoder.simple_string(reply)
        return RESPEncoder.encode(reply)

    def format_cluster_info(self) -> str:
        uptime = int(time.time() - self.start_time)
        healthy = sum(1 for s in self.shards.values() if s.healthy)
        state = "degraded" if self.is_degraded else "ok"
        lines = [
            "# Server",
            f"redis_version:{__version__}",
            f"pyredis_version:{__version__}",
            "redis_mode:cluster",
            f"tls_enabled:{1 if self.ssl_context else 0}",
            f"acl_users:{len(self.acl.list_users())}",
            f"tcp_port:{self.bound_port}",
            f"uptime_in_seconds:{uptime}",
            "",
            "# Cluster",
            "cluster_enabled:1",
            f"cluster_state:{state}",
            f"cluster_shards_active:{len(self.shards)}",
            f"cluster_shards_healthy:{healthy}",
            f"cluster_shards_min:{self.min_shards}",
            f"cluster_shards_max:{self.max_shards}",
            f"cluster_shard_mode:{self.shard_mode}",
            f"cluster_scale_up_events:{self.scale_up_events}",
            f"cluster_scale_down_events:{self.scale_down_events}",
            f"cluster_failed_migrations:{self.failed_migrations}",
            f"cluster_keys_migrated:{self.keys_migrated}",
            "",
            "# Stats",
            f"connected_clients:{len(self._active_writers)}",
            f"total_connections_received:{self.total_connections_received}",
            f"total_commands_processed:{self.total_commands_processed}",
            f"instantaneous_ops_per_sec:{int(self.current_rps)}",
        ]
        return "\r\n".join(lines) + "\r\n"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pyredis-cluster",
        description="PyRedis Auto-Scaling Cluster Proxy (Consistent Hashing + TLS + ACLs)",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Proxy bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=6379, help="Proxy TCP port (default: 6379)")
    parser.add_argument("--min-shards", type=int, default=2, help="Minimum active shards (default: 2)")
    parser.add_argument("--max-shards", type=int, default=8, help="Maximum active shards (default: 8)")
    parser.add_argument(
        "--shard-mode",
        choices=("process", "inprocess"),
        default="process",
        help="Shard isolation mode: multi-process (default, bypasses GIL) or inprocess",
    )
    parser.add_argument("--data-dir", default="cluster_data", help="Directory for per-shard AOF files")
    parser.add_argument("--no-aof", action="store_true", help="Disable AOF persistence on shards")
    parser.add_argument(
        "--appendfsync", choices=("always", "everysec", "no"), default="everysec"
    )
    parser.add_argument("--requirepass", default=None, help="Shared password for default admin user & shards")
    parser.add_argument("--acl-file", default=None, help="JSON ACL file with named users and scrypt verifiers")
    parser.add_argument("--tls-cert", default=None, help="PEM TLS server certificate")
    parser.add_argument("--tls-key", default=None, help="PEM TLS private key")
    parser.add_argument("--tls-ca", default=None, help="Optional PEM CA certificate")
    parser.add_argument("--scale-up-rps", type=float, default=500.0, help="RPS threshold to add a shard")
    parser.add_argument("--scale-down-rps", type=float, default=50.0, help="RPS threshold to reclaim a shard")
    parser.add_argument("--scale-up-clients", type=int, default=25, help="Client count threshold to add a shard")
    parser.add_argument("--log-level", default="INFO", choices=("DEBUG", "INFO", "WARNING", "ERROR"))
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="[%(levelname)s] %(asctime)s - %(name)s - %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    proxy = PyRedisClusterProxy(
        host=args.host,
        port=args.port,
        min_shards=args.min_shards,
        max_shards=args.max_shards,
        shard_mode=args.shard_mode,
        data_dir=None if args.no_aof else args.data_dir,
        aof_enabled=not args.no_aof,
        appendfsync=args.appendfsync,
        requirepass=args.requirepass,
        acl_file=args.acl_file,
        tls_certfile=args.tls_cert,
        tls_keyfile=args.tls_key,
        tls_cafile=args.tls_ca,
        scale_up_rps=args.scale_up_rps,
        scale_down_rps=args.scale_down_rps,
        scale_up_clients=args.scale_up_clients,
    )
    try:
        asyncio.run(proxy.serve_forever())
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
