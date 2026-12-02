"""Append-Only File (AOF) Non-Blocking Persistence Engine.

Uses ``aiofiles`` when installed, or automatically falls back to standard
library ``asyncio.to_thread`` so PyRedis works with zero mandatory third-party
dependencies. Appends state-mutating commands in standard RESP wire format
without blocking the main asyncio event loop, and supports atomic AOF
compaction via ``rewrite()`` with orphan temp-file cleanup on startup.

Supports three fsync policies matching Redis:
  - ``always``: fsync after every write (highest durability)
  - ``everysec``: background fsync every 1 second (balanced default)
  - ``no``: let the OS kernel flush dirty pages
"""

from __future__ import annotations

import asyncio
import logging
import os
from pathlib import Path
from typing import Awaitable, Callable, Literal, Sequence

from .protocol import ProtocolError, RESPEncoder, RESPParser

try:
    import aiofiles  # type: ignore[import-untyped]
except ImportError:  # pragma: no cover - fallback when aiofiles is absent
    aiofiles = None

FsyncPolicy = Literal["always", "everysec", "no"]

logger = logging.getLogger("pyredis.persistence")


class AOFError(IOError):
    """Raised when AOF disk writes fail and state mutations must halt."""


class AOFManager:
    """Manages non-blocking AOF logging, atomic compaction, and startup replay."""

    def __init__(
        self,
        filepath: str | Path = "appendonly.aof",
        *,
        enabled: bool = True,
        fsync_policy: FsyncPolicy = "everysec",
        use_aiofiles: bool | None = None,
    ) -> None:
        self.filepath = Path(filepath)
        self.enabled = enabled
        if fsync_policy not in ("always", "everysec", "no"):
            raise ValueError(f"Unsupported appendfsync policy: {fsync_policy!r}")
        self.fsync_policy: FsyncPolicy = fsync_policy

        if use_aiofiles is None:
            self._use_aiofiles = aiofiles is not None
        else:
            if use_aiofiles and aiofiles is None:
                raise RuntimeError("aiofiles was explicitly requested but is not installed")
            self._use_aiofiles = use_aiofiles

        self._file = None
        self._sync_file = None
        self._write_lock = asyncio.Lock()
        self._dirty = False
        self._replaying = False
        self._halted = False
        self.commands_logged: int = 0
        self.commands_replayed: int = 0
        self.rewrites_completed: int = 0
        self.truncated_tail_bytes: int = 0

    @property
    def tmp_filepath(self) -> Path:
        return self.filepath.with_suffix(self.filepath.suffix + ".tmp")

    @property
    def backend_name(self) -> str:
        return "aiofiles" if self._use_aiofiles else "stdlib-thread"

    @property
    def is_halted(self) -> bool:
        return self._halted

    async def open(self) -> None:
        """Open the AOF file for appending and clean up any orphaned rewrite temp file."""
        if not self.enabled:
            return
        self.filepath.parent.mkdir(parents=True, exist_ok=True)
        # Clean up any leftover temp file from a previously interrupted BGREWRITEAOF
        if self.tmp_filepath.exists():
            try:
                await asyncio.to_thread(self.tmp_filepath.unlink)
                logger.warning("Removed orphaned AOF rewrite temp file: %s", self.tmp_filepath)
            except OSError as exc:
                logger.warning("Could not remove orphaned temp file %s: %s", self.tmp_filepath, exc)
        await self._open_handle_unlocked()

    async def _open_handle_unlocked(self) -> None:
        if self._use_aiofiles:
            self._file = await aiofiles.open(self.filepath, mode="ab")
        else:
            self._sync_file = await asyncio.to_thread(open, self.filepath, "ab")

    async def _close_handle_unlocked(self) -> None:
        if self._file is not None:
            try:
                await self._file.flush()
                if self.fsync_policy != "no":
                    await asyncio.to_thread(os.fsync, self._file.fileno())
            finally:
                await self._file.close()
                self._file = None
        elif self._sync_file is not None:
            try:
                await asyncio.to_thread(
                    self._flush_and_sync_handle,
                    self._sync_file,
                    self.fsync_policy != "no",
                )
            finally:
                await asyncio.to_thread(self._sync_file.close)
                self._sync_file = None

    async def close(self) -> None:
        """Flush, fsync, and close the underlying AOF file handle."""
        if not self.enabled:
            return
        async with self._write_lock:
            await self._close_handle_unlocked()

    @staticmethod
    def _flush_and_sync_handle(handle, do_fsync: bool) -> None:
        handle.flush()
        if do_fsync:
            os.fsync(handle.fileno())

    async def append_commands(self, commands: Sequence[Sequence[bytes | str | int]]) -> None:
        """Atomically encode and append one or more RESP commands in a single write."""
        if not self.enabled or self._replaying or not commands:
            return
        if self._halted:
            raise AOFError(
                f"AOF writes are halted due to a previous I/O error on {self.filepath}"
            )

        payload = b"".join(RESPEncoder.command(*args) for args in commands)
        async with self._write_lock:
            try:
                if self._file is not None:
                    await self._file.write(payload)
                    await self._file.flush()
                    if self.fsync_policy == "always":
                        await asyncio.to_thread(os.fsync, self._file.fileno())
                    else:
                        self._dirty = True
                elif self._sync_file is not None:
                    await asyncio.to_thread(
                        self._write_sync_handle,
                        self._sync_file,
                        payload,
                        self.fsync_policy == "always",
                    )
                    if self.fsync_policy != "always":
                        self._dirty = True
                else:
                    raise AOFError(f"AOF file {self.filepath} is not open")
                self.commands_logged += len(commands)
            except AOFError:
                raise
            except OSError as exc:
                self._halted = True
                logger.error(
                    "IOError: Failed while appending to %s (%s). "
                    "Halting state mutations to prevent data inconsistency.",
                    self.filepath,
                    exc,
                )
                raise AOFError(f"Disk error while appending to {self.filepath}: {exc}") from exc

    async def append_command(self, args: Sequence[bytes | str | int]) -> None:
        """Encode ``args`` as a RESP array and append it to the AOF log."""
        await self.append_commands([args])

    @staticmethod
    def _write_sync_handle(handle, payload: bytes, do_fsync: bool) -> None:
        handle.write(payload)
        handle.flush()
        if do_fsync:
            os.fsync(handle.fileno())

    async def rewrite(self, commands: Sequence[Sequence[bytes | str | int]]) -> int:
        """Atomically compact the AOF file using a temporary file and ``os.replace``.

        Serialized with ``_write_lock`` so concurrent writes either commit
        cleanly before the snapshot swap or wait and append immediately after
        the new compacted handle is opened — guaranteeing zero lost writes.
        """
        if not self.enabled:
            return 0
        payload = b"".join(RESPEncoder.command(*args) for args in commands)
        tmp_path = self.tmp_filepath

        async with self._write_lock:
            try:
                self.filepath.parent.mkdir(parents=True, exist_ok=True)
                await asyncio.to_thread(self._write_atomic_temp, tmp_path, payload)
                await self._close_handle_unlocked()
                await asyncio.to_thread(os.replace, tmp_path, self.filepath)
                await self._open_handle_unlocked()
                self._dirty = False
                self._halted = False
                self.rewrites_completed += 1
                logger.info(
                    "Compacted AOF %s (%d live commands, %d bytes)",
                    self.filepath,
                    len(commands),
                    len(payload),
                )
                return len(commands)
            except OSError as exc:
                if tmp_path.exists():
                    try:
                        tmp_path.unlink()
                    except OSError:
                        pass
                # Ensure handle is reopened if it was closed before failure
                if self._file is None and self._sync_file is None:
                    try:
                        await self._open_handle_unlocked()
                    except OSError:
                        pass
                logger.error("IOError: AOF rewrite failed for %s: %s", self.filepath, exc)
                raise AOFError(f"AOF rewrite failed: {exc}") from exc

    @staticmethod
    def _write_atomic_temp(tmp_path: Path, payload: bytes) -> None:
        with open(tmp_path, "wb") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())

    async def fsync_now(self) -> None:
        """Force an fsync of pending AOF writes."""
        if not self.enabled or not self._dirty:
            return
        async with self._write_lock:
            if not self._dirty:
                return
            try:
                if self._file is not None:
                    await self._file.flush()
                    await asyncio.to_thread(os.fsync, self._file.fileno())
                elif self._sync_file is not None:
                    await asyncio.to_thread(self._flush_and_sync_handle, self._sync_file, True)
                self._dirty = False
            except OSError as exc:
                logger.error("IOError: Periodic fsync failed for %s: %s", self.filepath, exc)

    async def run_fsync_loop(self, stop_event: asyncio.Event, interval: float = 1.0) -> None:
        """Background coroutine implementing ``appendfsync everysec``."""
        if not self.enabled or self.fsync_policy != "everysec":
            return
        while not stop_event.is_set():
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=interval)
            except asyncio.TimeoutError:
                await self.fsync_now()

    async def replay(
        self,
        execute_fn: Callable[[list[bytes]], Awaitable[bytes]],
    ) -> int:
        """Sequentially read and replay commands from the AOF file on startup."""
        if not self.enabled or not self.filepath.exists():
            return 0

        self._replaying = True
        self.truncated_tail_bytes = 0
        replayed = 0
        parser = RESPParser()
        try:
            if self._use_aiofiles:
                async with aiofiles.open(self.filepath, mode="rb") as f:
                    while True:
                        chunk = await f.read(65536)
                        if not chunk:
                            break
                        parser.feed(chunk)
                        replayed += await self._drain_replay_frames(parser, execute_fn)
            else:
                data = await asyncio.to_thread(self.filepath.read_bytes)
                parser.feed(data)
                replayed += await self._drain_replay_frames(parser, execute_fn)

            if parser.buffer_size > 0:
                self.truncated_tail_bytes = parser.buffer_size
                logger.warning(
                    "Truncated trailing frame (%d bytes) ignored at end of AOF file %s",
                    parser.buffer_size,
                    self.filepath,
                )
        finally:
            self._replaying = False

        self.commands_replayed = replayed
        logger.info("Replayed %d commands from AOF file %s", replayed, self.filepath)
        return replayed

    @staticmethod
    async def _drain_replay_frames(
        parser: RESPParser,
        execute_fn: Callable[[list[bytes]], Awaitable[bytes]],
    ) -> int:
        count = 0
        while True:
            try:
                ok, frame = parser.parse_one()
            except ProtocolError as exc:
                logger.error("ProtocolError while replaying AOF: %s", exc)
                break
            if not ok:
                break
            if isinstance(frame, list) and frame:
                cmd_args = [
                    item if isinstance(item, bytes) else str(item).encode("utf-8")
                    for item in frame
                ]
                await execute_fn(cmd_args)
                count += 1
        return count
