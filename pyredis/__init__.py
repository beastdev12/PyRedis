"""PyRedis — Asynchronous In-Memory Key-Value Store & Auto-Scaling Cluster (RESP2).

Uses PEP 562 lazy module-level ``__getattr__`` for server/cluster/security
exports so invoking any ``python -m pyredis.<tool>`` entrypoint never triggers
a ``runpy`` RuntimeWarning.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

__version__ = "0.4.0"

from .protocol import ProtocolError, RESPEncoder, RESPError, RESPParser

if TYPE_CHECKING:
    from .client import AsyncPyRedisClient
    from .cluster import ConsistentHashRing, PyRedisClusterProxy
    from .crypto import ClientEnvelopeCipher
    from .security import ACLManager, ACLUser
    from .server import PyRedisServer

__all__ = [
    "__version__",
    "ACLManager",
    "ACLUser",
    "AsyncPyRedisClient",
    "ClientEnvelopeCipher",
    "ConsistentHashRing",
    "ProtocolError",
    "PyRedisClusterProxy",
    "PyRedisServer",
    "RESPEncoder",
    "RESPError",
    "RESPParser",
]


def __getattr__(name: str) -> Any:
    if name == "AsyncPyRedisClient":
        from .client import AsyncPyRedisClient

        return AsyncPyRedisClient
    if name == "PyRedisServer":
        from .server import PyRedisServer

        return PyRedisServer
    if name in ("ConsistentHashRing", "PyRedisClusterProxy"):
        from . import cluster

        return getattr(cluster, name)
    if name in ("ACLManager", "ACLUser"):
        from . import security

        return getattr(security, name)
    if name == "ClientEnvelopeCipher":
        from .crypto import ClientEnvelopeCipher

        return ClientEnvelopeCipher
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
