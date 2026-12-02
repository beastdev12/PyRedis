"""Interactive & One-Shot CLI for PyRedis (`python -m pyredis.cli`).

Re-exports ``AsyncPyRedisClient`` from ``pyredis.client`` for backwards
compatibility while keeping executable CLI startup free of ``runpy`` warnings.
"""

from __future__ import annotations

import argparse
import asyncio
import shlex
import ssl
import sys
from typing import Any

from .client import AsyncPyRedisClient
from .protocol import RESPError
from .security import build_client_ssl_context

__all__ = ["AsyncPyRedisClient", "format_reply", "main"]


def format_reply(value: Any, indent: str = "") -> str:
    if value is None:
        return f"{indent}(nil)"
    if isinstance(value, RESPError):
        return f"{indent}(error) {value}"
    if isinstance(value, int):
        return f"{indent}(integer) {value}"
    if isinstance(value, bytes):
        text = value.decode("utf-8", errors="replace")
        if "\n" in text:
            return text
        return f'{indent}"{text}"'
    if isinstance(value, str):
        return f"{indent}{value}"
    if isinstance(value, list):
        if not value:
            return f"{indent}(empty array)"
        lines = []
        for idx, item in enumerate(value, start=1):
            lines.append(f"{indent}{idx}) {format_reply(item)}")
        return "\n".join(lines)
    return f"{indent}{value!r}"


async def _run_cli(
    host: str,
    port: int,
    username: str | None,
    password: str | None,
    ssl_context: ssl.SSLContext | None,
    command: list[str],
) -> int:
    try:
        async with AsyncPyRedisClient(
            host, port, username=username, password=password, ssl_context=ssl_context
        ) as client:
            if command:
                reply = await client.execute(*command)
                print(format_reply(reply))
                return 0

            prompt = f"{host}:{port}> "
            while True:
                try:
                    raw = input(prompt).strip()
                except (EOFError, KeyboardInterrupt):
                    print()
                    break
                if not raw:
                    continue
                try:
                    parts = shlex.split(raw)
                except ValueError as exc:
                    print(f"(error) {exc}")
                    continue
                if not parts:
                    continue
                reply = await client.execute(*parts)
                print(format_reply(reply))
                if parts[0].upper() == "QUIT":
                    break
    except RESPError as exc:
        print(f"(error) {exc}", file=sys.stderr)
        return 1
    except ConnectionRefusedError:
        print(f"Could not connect to PyRedis at {host}:{port}: Connection refused", file=sys.stderr)
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pyredis-cli", description="Interactive CLI for PyRedis")
    parser.add_argument("-H", "--host", default="127.0.0.1", help="Server host (default: 127.0.0.1)")
    parser.add_argument("-p", "--port", type=int, default=6379, help="Server port (default: 6379)")
    parser.add_argument("-u", "--user", default=None, help="Named ACL username for AUTH")
    parser.add_argument("-a", "--password", default=None, help="Password for AUTH")
    parser.add_argument("--tls", action="store_true", help="Enable TLS connection")
    parser.add_argument("--tls-ca", default=None, help="PEM CA certificate for verifying server")
    parser.add_argument("--tls-insecure", action="store_true", help="Skip TLS certificate verification")
    parser.add_argument("command", nargs="*", help="Optional single command to execute")
    args = parser.parse_args(argv)

    ssl_ctx = None
    if args.tls or args.tls_ca or args.tls_insecure:
        ssl_ctx = build_client_ssl_context(cafile=args.tls_ca, insecure=args.tls_insecure)

    return asyncio.run(_run_cli(args.host, args.port, args.user, args.password, ssl_ctx, args.command))


if __name__ == "__main__":
    sys.exit(main())
