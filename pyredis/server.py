"""Asynchronous TCP/TLS Server and Event Loop Manager for PyRedis.

Implements single-threaded I/O multiplexing via ``asyncio.start_server``,
native TLS 1.2+ transport encryption, named-user scrypt ACLs, resource limits
(``max_clients``, ``max_query_buffer``, ``client_idle_timeout``), truthful
cross-platform memory metrics (POSIX ``resource.getrusage`` + Windows
``GetProcessMemoryInfo``), and graceful shutdown on SIGINT / SIGTERM.
"""

from __future__ import annotations

import asyncio
import collections
import ctypes
import logging
import os
import platform
import signal
import ssl
import time
from pathlib import Path

try:
    import resource
except ImportError:  # pragma: no cover - Windows does not provide stdlib resource
    resource = None  # type: ignore[assignment]

from . import __version__
from .commands import CommandContext, CommandRouter
from .persistence import AOFManager, FsyncPolicy
from .protocol import ProtocolError, RESPEncoder, RESPParser
from .security import ACLManager, build_server_ssl_context
from .storage import StorageEngine

logger = logging.getLogger("pyredis.server")

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def _format_bytes(num_bytes: int) -> str:
    value = float(num_bytes)
    for unit in ("B", "K", "M", "G", "T"):
        if value < 1024.0 or unit == "T":
            return f"{value:.2f}{unit}"
        value /= 1024.0
    return f"{num_bytes}B"


def _get_windows_memory_bytes() -> tuple[int, int] | None:
    """Query current and peak working-set RSS on Windows via GetProcessMemoryInfo."""
    if os.name != "nt":
        return None
    try:  # pragma: no cover - executed on Windows hosts
        class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("cb", ctypes.c_uint32),
                ("PageFaultCount", ctypes.c_uint32),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        counters = PROCESS_MEMORY_COUNTERS()
        counters.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS)
        handle = ctypes.windll.kernel32.GetCurrentProcess()  # type: ignore[attr-defined]
        ok = ctypes.windll.psapi.GetProcessMemoryInfo(  # type: ignore[attr-defined]
            handle, ctypes.byref(counters), counters.cb
        )
        if ok:
            return int(counters.WorkingSetSize), int(counters.PeakWorkingSetSize)
    except Exception:
        return None
    return None


class PyRedisServer:
    """Asyncio single-threaded, RESP2-compatible in-memory key-value server."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 6379,
        *,
        aof_enabled: bool = True,
        aof_path: str | Path = "appendonly.aof",
        appendfsync: FsyncPolicy = "everysec",
        use_aiofiles: bool | None = None,
        requirepass: str | None = None,
        acl: ACLManager | None = None,
        acl_file: str | Path | None = None,
        ssl_context: ssl.SSLContext | None = None,
        tls_certfile: str | Path | None = None,
        tls_keyfile: str | Path | None = None,
        tls_cafile: str | Path | None = None,
        max_clients: int = 1000,
        max_query_buffer: int = 16 * 1024 * 1024,
        client_idle_timeout: float = 0.0,
        active_expire_interval: float = 0.1,
        read_chunk_size: int = 65536,
    ) -> None:
        self.host = host
        self.port = port
        self.requirepass = requirepass
        self.max_clients = max(1, max_clients)
        self.max_query_buffer = max(1024, max_query_buffer)
        self.client_idle_timeout = max(0.0, client_idle_timeout)
        self.active_expire_interval = active_expire_interval
        self.read_chunk_size = read_chunk_size

        if acl is not None:
            self.acl = acl
        elif acl_file is not None:
            self.acl = ACLManager.load_from_file(acl_file, requirepass=requirepass)
        else:
            self.acl = ACLManager(requirepass=requirepass)

        if ssl_context is not None:
            self.ssl_context: ssl.SSLContext | None = ssl_context
        elif tls_certfile and tls_keyfile:
            self.ssl_context = build_server_ssl_context(
                tls_certfile, tls_keyfile, cafile=tls_cafile
            )
        else:
            self.ssl_context = None

        self.storage = StorageEngine()
        self.aof = AOFManager(
            filepath=aof_path,
            enabled=aof_enabled,
            fsync_policy=appendfsync,
            use_aiofiles=use_aiofiles,
        )
        self.router = CommandRouter(
            storage=self.storage,
            aof=self.aof,
            server=self,
            requirepass=requirepass,
            acl=self.acl,
        )

        self._server: asyncio.AbstractServer | None = None
        self._active_writers: set[asyncio.StreamWriter] = set()
        self._stop_event = asyncio.Event()
        self._bg_tasks: list[asyncio.Task] = []

        self.start_time: float = time.time()
        self.total_connections_received: int = 0
        self.rejected_connections: int = 0
        self.total_commands_processed: int = 0
        self._next_client_id: int = 1
        self._recent_ops: collections.deque[float] = collections.deque()
        self._peak_rss_bytes: int = 0

    @property
    def bound_port(self) -> int:
        if self._server is not None and self._server.sockets:
            return int(self._server.sockets[0].getsockname()[1])
        return self.port

    async def start(self) -> None:
        """Replay AOF, start background tasks, and bind the TCP/TLS listener."""
        self.start_time = time.time()
        self._stop_event.clear()

        if self.host not in _LOOPBACK_HOSTS:
            if not self.acl.auth_required:
                logger.warning(
                    "Security warning: PyRedis is binding to non-loopback address %s "
                    "without authentication (--requirepass or --acl-file) enabled.",
                    self.host,
                )
            elif self.ssl_context is None:
                logger.warning(
                    "Security notice: PyRedis is binding to non-loopback address %s "
                    "without native TLS (--tls-cert/--tls-key). RESP AUTH is not "
                    "encrypted in transit — enable TLS or front with a TLS proxy.",
                    self.host,
                )

        if self.aof.enabled:
            await self.aof.replay(self._replay_command)
            await self.aof.open()

        self._server = await asyncio.start_server(
            self._handle_client,
            host=self.host,
            port=self.port,
            reuse_address=True,
            ssl=self.ssl_context,
        )

        self._bg_tasks = [
            asyncio.create_task(
                self.storage.expiration.run_active_loop(
                    self._stop_event,
                    interval=self.active_expire_interval,
                ),
                name="pyredis-active-ttl",
            ),
            asyncio.create_task(
                self.aof.run_fsync_loop(self._stop_event, interval=1.0),
                name="pyredis-aof-fsync",
            ),
        ]

        logger.info(
            "PyRedis v%s listening on %s:%d (TLS=%s, AOF=%s [%s], fsync=%s, auth=%s, max_clients=%d)",
            __version__,
            self.host,
            self.bound_port,
            "enabled" if self.ssl_context else "disabled",
            self.aof.filepath if self.aof.enabled else "disabled",
            self.aof.backend_name,
            self.aof.fsync_policy,
            "enabled" if self.acl.auth_required else "disabled",
            self.max_clients,
        )

    async def _replay_command(self, args: list[bytes]) -> bytes:
        res = await self.router.execute(args, record_aof=False)
        return res.response

    async def serve_forever(self) -> None:
        """Start the server and block until a shutdown signal is received."""
        await self.start()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, self._request_shutdown, sig)
            except NotImplementedError:  # pragma: no cover - Windows fallback
                pass

        try:
            await self._stop_event.wait()
        finally:
            await self.stop()

    def _request_shutdown(self, sig: signal.Signals) -> None:
        logger.info("Received signal %s; initiating graceful shutdown...", sig.name)
        self._stop_event.set()

    async def stop(self) -> None:
        """Gracefully close connections, stop background loops, and flush AOF."""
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

        await self.aof.close()
        logger.info("PyRedis shutdown complete.")

    async def _handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        peer = writer.get_extra_info("peername")
        peer_str = f"{peer[0]}:{peer[1]}" if isinstance(peer, tuple) and len(peer) >= 2 else str(peer)

        if len(self._active_writers) >= self.max_clients:
            self.rejected_connections += 1
            logger.warning("Rejected client %s: max_clients (%d) reached", peer, self.max_clients)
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

        client_id = self._next_client_id
        self._next_client_id += 1
        self.total_connections_received += 1
        self._active_writers.add(writer)

        parser = RESPParser()
        ctx = CommandContext(
            storage=self.storage,
            server=self,
            client_id=client_id,
            client_addr=peer_str,
            authenticated=not self.acl.auth_required,
        )

        try:
            while not self._stop_event.is_set():
                if self.client_idle_timeout > 0:
                    try:
                        data = await asyncio.wait_for(
                            reader.read(self.read_chunk_size),
                            timeout=self.client_idle_timeout,
                        )
                    except asyncio.TimeoutError:
                        logger.info("Closing idle client %s after %.1fs", peer, self.client_idle_timeout)
                        break
                else:
                    data = await reader.read(self.read_chunk_size)

                if not data:
                    break

                if parser.buffer_size + len(data) > self.max_query_buffer:
                    logger.error(
                        "Client %s exceeded max_query_buffer (%d bytes); closing connection",
                        peer,
                        self.max_query_buffer,
                    )
                    writer.write(RESPEncoder.error("Protocol error: query buffer limit exceeded"))
                    await writer.drain()
                    break

                parser.feed(data)
                should_close = False

                while True:
                    try:
                        ok, frame = parser.parse_one()
                    except ProtocolError as exc:
                        logger.error("ProtocolError: %s from client %s", exc, peer)
                        writer.write(RESPEncoder.error(f"Protocol error: {exc}"))
                        await writer.drain()
                        parser.clear()
                        should_close = True
                        break

                    if not ok:
                        break

                    if frame == []:
                        continue

                    if not isinstance(frame, list):
                        writer.write(
                            RESPEncoder.error("Protocol error: expected RESP array command")
                        )
                        await writer.drain()
                        continue

                    cmd_args = [
                        item if isinstance(item, bytes) else str(item).encode("utf-8")
                        for item in frame
                    ]
                    self._record_op()
                    result = await self.router.execute(cmd_args, ctx=ctx, record_aof=True)
                    writer.write(result.response)

                    if result.close_connection:
                        should_close = True
                        break

                await writer.drain()
                if should_close:
                    break

        except (ConnectionResetError, BrokenPipeError, asyncio.CancelledError, ssl.SSLError):
            pass
        except Exception as exc:  # pragma: no cover - defensive guard
            logger.exception("Unexpected error handling client %s: %s", peer, exc)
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

    def _get_memory_bytes(self) -> tuple[int, int] | None:
        if resource is not None:
            usage = resource.getrusage(resource.RUSAGE_SELF)
            rss = usage.ru_maxrss * 1024 if platform.system() != "Darwin" else usage.ru_maxrss
            if rss > self._peak_rss_bytes:
                self._peak_rss_bytes = rss
            return rss, self._peak_rss_bytes

        win_mem = _get_windows_memory_bytes()
        if win_mem is not None:
            rss, peak = win_mem
            self._peak_rss_bytes = max(self._peak_rss_bytes, peak)
            return rss, self._peak_rss_bytes

        return None

    def format_info(self, section: str | None = None) -> str:
        """Build a truthful, Redis-compatible INFO technical report."""
        now = time.monotonic()
        cutoff = now - 1.0
        while self._recent_ops and self._recent_ops[0] < cutoff:
            self._recent_ops.popleft()

        uptime = int(time.time() - self.start_time)
        mem = self._get_memory_bytes()
        uname = platform.uname()
        os_str = f"{uname.system} {uname.release} {uname.machine}"

        if mem is not None:
            rss, peak = mem
            memory_lines = [
                "# Memory",
                "used_memory_status:available",
                f"used_memory:{rss}",
                f"used_memory_human:{_format_bytes(rss)}",
                f"used_memory_peak:{peak}",
                f"used_memory_peak_human:{_format_bytes(peak)}",
            ]
        else:
            memory_lines = [
                "# Memory",
                "used_memory_status:unavailable",
                "used_memory:0",
                "used_memory_human:unavailable",
                "used_memory_peak:0",
                "used_memory_peak_human:unavailable",
            ]

        sections: dict[str, list[str]] = {
            "server": [
                "# Server",
                f"redis_version:{__version__}",
                f"pyredis_version:{__version__}",
                "redis_mode:standalone",
                f"tls_enabled:{1 if self.ssl_context else 0}",
                f"acl_users:{len(self.acl.list_users())}",
                f"os:{os_str}",
                f"process_id:{os.getpid()}",
                f"tcp_port:{self.bound_port}",
                f"uptime_in_seconds:{uptime}",
            ],
            "clients": [
                "# Clients",
                f"connected_clients:{len(self._active_writers)}",
                f"maxclients:{self.max_clients}",
                "blocked_clients:0",
            ],
            "memory": memory_lines,
            "stats": [
                "# Stats",
                f"total_connections_received:{self.total_connections_received}",
                f"rejected_connections:{self.rejected_connections}",
                f"total_commands_processed:{self.total_commands_processed}",
                f"instantaneous_ops_per_sec:{len(self._recent_ops)}",
                f"expired_keys:{self.storage.expiration.expired_count}",
                f"keyspace_hits:{self.storage.keyspace_hits}",
                f"keyspace_misses:{self.storage.keyspace_misses}",
            ],
            "persistence": [
                "# Persistence",
                f"aof_enabled:{1 if self.aof.enabled else 0}",
                f"aof_backend:{self.aof.backend_name}",
                f"aof_path:{self.aof.filepath}",
                f"aof_fsync:{self.aof.fsync_policy}",
                f"aof_commands_logged:{self.aof.commands_logged}",
                f"aof_commands_replayed:{self.aof.commands_replayed}",
                f"aof_rewrites_completed:{self.aof.rewrites_completed}",
            ],
            "keyspace": [
                "# Keyspace",
                f"db0:keys={self.storage.dbsize()},expires={self.storage.expiration.tracked_keys}",
            ],
        }

        if section and section in sections:
            chosen = [sections[section]]
        else:
            chosen = list(sections.values())

        return "\r\n\r\n".join("\r\n".join(lines) for lines in chosen) + "\r\n"
