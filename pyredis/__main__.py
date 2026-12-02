"""CLI Entrypoint for starting the PyRedis server (`python -m pyredis`)."""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys

from . import __version__
from .server import PyRedisServer


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pyredis-server",
        description="PyRedis — Asynchronous In-Memory Key-Value Store (RESP2)",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=6379, help="TCP port (default: 6379)")
    parser.add_argument(
        "--aof-path",
        default="appendonly.aof",
        help="Path to Append-Only File (default: appendonly.aof)",
    )
    parser.add_argument(
        "--no-aof",
        action="store_true",
        help="Disable AOF disk persistence (pure in-memory mode)",
    )
    parser.add_argument(
        "--appendfsync",
        choices=("always", "everysec", "no"),
        default="everysec",
        help="AOF fsync policy (default: everysec)",
    )
    parser.add_argument(
        "--requirepass",
        default=None,
        help="Require clients to authenticate as 'default' user with this password",
    )
    parser.add_argument(
        "--acl-file",
        default=None,
        help="Path to JSON ACL file storing named users and scrypt verifiers",
    )
    parser.add_argument("--tls-cert", default=None, help="Path to PEM TLS server certificate")
    parser.add_argument("--tls-key", default=None, help="Path to PEM TLS private key")
    parser.add_argument("--tls-ca", default=None, help="Optional PEM CA bundle for client cert verification")
    parser.add_argument(
        "--max-clients",
        type=int,
        default=1000,
        help="Maximum concurrent TCP client connections (default: 1000)",
    )
    parser.add_argument(
        "--max-query-buffer",
        type=int,
        default=16 * 1024 * 1024,
        help="Maximum per-client buffered bytes before disconnecting (default: 16777216)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=0.0,
        help="Close idle client connections after N seconds (0 disables timeout)",
    )
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=("DEBUG", "INFO", "WARNING", "ERROR"),
        help="Logging verbosity (default: INFO)",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"PyRedis {__version__}",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="[%(levelname)s] %(asctime)s - %(name)s - %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    server = PyRedisServer(
        host=args.host,
        port=args.port,
        aof_enabled=not args.no_aof,
        aof_path=args.aof_path,
        appendfsync=args.appendfsync,
        requirepass=args.requirepass,
        acl_file=args.acl_file,
        tls_certfile=args.tls_cert,
        tls_keyfile=args.tls_key,
        tls_cafile=args.tls_ca,
        max_clients=args.max_clients,
        max_query_buffer=args.max_query_buffer,
        client_idle_timeout=args.timeout,
    )
    try:
        asyncio.run(server.serve_forever())
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
