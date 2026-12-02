"""Internal Async RESP2 TCP/TLS Client with deterministic socket cleanup.

Kept separate from ``pyredis.cli`` so internal modules (``cluster.py``,
``benchmark.py``, ``soak.py``) can import ``AsyncPyRedisClient`` without
pre-loading the executable ``pyredis.cli`` module into ``sys.modules``.
"""

from __future__ import annotations

import asyncio
import ssl
from typing import Any

from .protocol import RESPEncoder, RESPError, RESPParser


class AsyncPyRedisClient:
    """Minimal async RESP2 TCP/TLS client with deterministic socket cleanup."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 6379,
        *,
        username: str | None = None,
        password: str | None = None,
        ssl_context: ssl.SSLContext | None = None,
        server_hostname: str | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.ssl_context = ssl_context
        self.server_hostname = server_hostname
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._parser = RESPParser()

    @property
    def is_connected(self) -> bool:
        return self._writer is not None and not self._writer.is_closing()

    async def connect(self) -> None:
        conn_kwargs: dict[str, Any] = {}
        if self.ssl_context is not None:
            conn_kwargs["ssl"] = self.ssl_context
            if self.server_hostname is not None:
                conn_kwargs["server_hostname"] = self.server_hostname
        self._reader, self._writer = await asyncio.open_connection(
            self.host, self.port, **conn_kwargs
        )
        self._parser.clear()
        if self.password is not None:
            try:
                if self.username is not None:
                    reply = await self.execute("AUTH", self.username, self.password)
                else:
                    reply = await self.execute("AUTH", self.password)
                if isinstance(reply, RESPError):
                    await self.close()
                    raise reply
            except BaseException:
                await self.close()
                raise

    async def close(self) -> None:
        writer = self._writer
        self._writer = None
        self._reader = None
        if writer is not None:
            try:
                if not writer.is_closing():
                    writer.close()
                await writer.wait_closed()
            except BaseException:
                pass

    async def __aenter__(self) -> "AsyncPyRedisClient":
        await self.connect()
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self.close()

    async def execute(self, *args: bytes | str | int) -> Any:
        if self._writer is None or self._reader is None:
            raise ConnectionError("Client is not connected")
        try:
            self._writer.write(RESPEncoder.command(*args))
            await self._writer.drain()
            return await self._read_response()
        except BaseException:
            await self.close()
            raise

    async def _read_response(self) -> Any:
        assert self._reader is not None
        while True:
            ok, value = self._parser.parse_one()
            if ok:
                return value
            chunk = await self._reader.read(65536)
            if not chunk:
                raise ConnectionError("Server closed connection")
            self._parser.feed(chunk)
