"""Security primitives for PyRedis: scrypt ACLs, rate limiting, audit logs, and TLS.

Design principles:
  - **Password storage**: Uses stdlib ``hashlib.scrypt`` (salted, memory-hard)
    with ``hmac.compare_digest`` constant-time comparison. Raw passwords and
    fast SHA-256 digests are never stored.
  - **Least-privilege ACLs**: Named users with command allow/deny sets and
    key-prefix restrictions enforced on both single-key and multi-key commands.
  - **Secret-safe auditing**: Logs authentication events, ACL changes, and
    privileged administrative commands without ever recording passwords or
    stored values.
  - **Native TLS**: Builds TLS 1.2+ server and client ``ssl.SSLContext`` objects
    using Python's standard ``ssl`` module.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import secrets
import ssl
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Mapping

audit_logger = logging.getLogger("pyredis.audit")

# Default scrypt parameters (RFC 7914 interactive baseline)
_SCRYPT_N = 16384
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32

ADMIN_COMMANDS: frozenset[bytes] = frozenset(
    {
        b"ACL",
        b"BGREWRITEAOF",
        b"CLUSTER",
        b"FLUSHALL",
        b"FLUSHDB",
        b"KEYS",
    }
)

READONLY_COMMANDS: frozenset[bytes] = frozenset(
    {
        b"CLIENT",
        b"COMMAND",
        b"DBSIZE",
        b"ECHO",
        b"EXISTS",
        b"GET",
        b"INFO",
        b"MGET",
        b"PING",
        b"PTTL",
        b"QUIT",
        b"TTL",
    }
)

APP_COMMANDS: frozenset[bytes] = READONLY_COMMANDS | frozenset(
    {
        b"DECR",
        b"DEL",
        b"EXPIRE",
        b"INCR",
        b"INCRBY",
        b"MSET",
        b"PERSIST",
        b"PEXPIRE",
        b"PEXPIREAT",
        b"SET",
    }
)

ROLE_PRESETS: dict[str, frozenset[bytes] | None] = {
    "admin": None,  # None == unrestricted (all commands)
    "app": APP_COMMANDS,
    "readonly": READONLY_COMMANDS,
}


def hash_password_scrypt(
    password: str,
    *,
    n: int = _SCRYPT_N,
    r: int = _SCRYPT_R,
    p: int = _SCRYPT_P,
) -> str:
    """Create a salted scrypt password verifier string."""
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=n,
        r=r,
        p=p,
        dklen=_SCRYPT_DKLEN,
    )
    salt_b64 = base64.b64encode(salt).decode("ascii")
    dk_b64 = base64.b64encode(dk).decode("ascii")
    return f"scrypt${n}${r}${p}${salt_b64}${dk_b64}"


def verify_password_scrypt(password: str, verifier: str) -> bool:
    """Verify ``password`` against a stored scrypt verifier in constant time."""
    try:
        scheme, n_s, r_s, p_s, salt_b64, dk_b64 = verifier.split("$", 5)
        if scheme != "scrypt":
            return False
        salt = base64.b64decode(salt_b64.encode("ascii"))
        expected = base64.b64decode(dk_b64.encode("ascii"))
        candidate = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=int(n_s),
            r=int(r_s),
            p=int(p_s),
            dklen=len(expected),
        )
        return hmac.compare_digest(candidate, expected)
    except Exception:
        return False


@dataclass
class ACLUser:
    """Represents a named PyRedis user with role and key-prefix permissions."""

    username: str
    password_verifier: str
    role: str = "app"
    key_prefixes: tuple[str, ...] = ("*",)
    enabled: bool = True
    allowed_commands: frozenset[bytes] | None = None
    denied_commands: frozenset[bytes] = field(default_factory=frozenset)

    def __post_init__(self) -> None:
        if self.allowed_commands is None and self.role in ROLE_PRESETS:
            self.allowed_commands = ROLE_PRESETS[self.role]

    def can_execute(self, command: bytes) -> bool:
        cmd = command.upper()
        if cmd in (b"AUTH", b"QUIT"):
            return True
        if cmd in self.denied_commands:
            return False
        if self.allowed_commands is None:
            return True
        return cmd in self.allowed_commands

    def can_access_key(self, key: bytes) -> bool:
        if "*" in self.key_prefixes:
            return True
        key_str = key.decode("utf-8", errors="surrogateescape")
        return any(key_str.startswith(prefix) for prefix in self.key_prefixes)

    def can_access_keys(self, keys: Iterable[bytes]) -> bool:
        return all(self.can_access_key(k) for k in keys)

    def to_summary(self) -> str:
        status = "on" if self.enabled else "off"
        prefixes = " ".join(f"~{p}" for p in self.key_prefixes)
        return f"user {self.username} {status} role={self.role} {prefixes}"

    def to_dict(self) -> dict[str, object]:
        return {
            "username": self.username,
            "password_verifier": self.password_verifier,
            "role": self.role,
            "key_prefixes": list(self.key_prefixes),
            "enabled": self.enabled,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> "ACLUser":
        role = str(data.get("role", "app"))
        prefixes_raw = data.get("key_prefixes", ["*"])
        prefixes = tuple(str(p) for p in prefixes_raw) if isinstance(prefixes_raw, list) else ("*",)
        return cls(
            username=str(data["username"]),
            password_verifier=str(data["password_verifier"]),
            role=role,
            key_prefixes=prefixes,
            enabled=bool(data.get("enabled", True)),
        )


class AuthRateLimiter:
    """Sliding-window failed-AUTH rate limiter keyed by client IP/identity."""

    def __init__(self, max_failures: int = 5, window_seconds: float = 60.0) -> None:
        self.max_failures = max(1, max_failures)
        self.window_seconds = max(1.0, window_seconds)
        self._failures: dict[str, list[float]] = {}

    def is_limited(self, client_key: str) -> bool:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        recent = [t for t in self._failures.get(client_key, ()) if t >= cutoff]
        if recent:
            self._failures[client_key] = recent
        else:
            self._failures.pop(client_key, None)
        return len(recent) >= self.max_failures

    def record_failure(self, client_key: str) -> None:
        now = time.monotonic()
        self._failures.setdefault(client_key, []).append(now)

    def reset(self, client_key: str) -> None:
        self._failures.pop(client_key, None)


class ACLManager:
    """Manages named users, scrypt authentication, rate limiting, and auditing."""

    def __init__(
        self,
        *,
        requirepass: str | None = None,
        users: Iterable[ACLUser] = (),
        max_auth_failures: int = 5,
        auth_window_seconds: float = 60.0,
    ) -> None:
        self._users: dict[str, ACLUser] = {}
        self.rate_limiter = AuthRateLimiter(
            max_failures=max_auth_failures,
            window_seconds=auth_window_seconds,
        )
        if requirepass is not None:
            self.add_user(
                "default",
                requirepass,
                role="admin",
                key_prefixes=("*",),
            )
        for user in users:
            self._users[user.username] = user

    @property
    def auth_required(self) -> bool:
        return bool(self._users)

    def add_user(
        self,
        username: str,
        password: str,
        *,
        role: str = "app",
        key_prefixes: Iterable[str] = ("*",),
        enabled: bool = True,
    ) -> ACLUser:
        if role not in ROLE_PRESETS:
            raise ValueError(f"Unknown ACL role {role!r}; choose from {sorted(ROLE_PRESETS)}")
        verifier = hash_password_scrypt(password)
        user = ACLUser(
            username=username,
            password_verifier=verifier,
            role=role,
            key_prefixes=tuple(key_prefixes) or ("*",),
            enabled=enabled,
        )
        self._users[username] = user
        audit_logger.info("ACL user configured: username=%s role=%s prefixes=%s", username, role, user.key_prefixes)
        return user

    def rotate_password(self, username: str, new_password: str) -> bool:
        user = self._users.get(username)
        if user is None:
            return False
        user.password_verifier = hash_password_scrypt(new_password)
        audit_logger.info("ACL password rotated: username=%s", username)
        return True

    def delete_user(self, username: str) -> bool:
        removed = self._users.pop(username, None) is not None
        if removed:
            audit_logger.info("ACL user revoked/deleted: username=%s", username)
        return removed

    def get_user(self, username: str) -> ACLUser | None:
        return self._users.get(username)

    def list_users(self) -> list[str]:
        return [u.to_summary() for u in self._users.values()]

    def authenticate(
        self,
        username: str,
        password: str,
        *,
        client_id: str = "unknown",
    ) -> tuple[ACLUser | None, str | None]:
        """Authenticate a user with rate limiting and constant-time scrypt check.

        Returns ``(user, None)`` on success or ``(None, error_message)`` on failure.
        """
        if self.rate_limiter.is_limited(client_id):
            audit_logger.warning("AUTH rate-limited: client=%s username=%s", client_id, username)
            return None, "ERR too many authentication attempts; try again later"

        user = self._users.get(username)
        if user is None or not user.enabled:
            self.rate_limiter.record_failure(client_id)
            audit_logger.warning("AUTH failed (unknown/disabled): client=%s username=%s", client_id, username)
            return None, "WRONGPASS invalid username-password pair or user is disabled."

        if not verify_password_scrypt(password, user.password_verifier):
            self.rate_limiter.record_failure(client_id)
            audit_logger.warning("AUTH failed (bad credentials): client=%s username=%s", client_id, username)
            return None, "WRONGPASS invalid username-password pair or user is disabled."

        self.rate_limiter.reset(client_id)
        audit_logger.info("AUTH succeeded: client=%s username=%s role=%s", client_id, username, user.role)
        return user, None

    def save_to_file(self, path: str | Path) -> None:
        """Persist ACL users (scrypt verifiers only, never plaintext) to JSON."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = {"users": [u.to_dict() for u in self._users.values()]}
        target.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    @classmethod
    def load_from_file(cls, path: str | Path, *, requirepass: str | None = None) -> "ACLManager":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        users = [ACLUser.from_dict(u) for u in data.get("users", [])]
        return cls(requirepass=requirepass, users=users)


def build_server_ssl_context(
    certfile: str | Path,
    keyfile: str | Path,
    *,
    cafile: str | Path | None = None,
    require_client_cert: bool = False,
) -> ssl.SSLContext:
    """Create a hardened TLS 1.2+ server SSLContext."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=str(certfile), keyfile=str(keyfile))
    if cafile is not None:
        ctx.load_verify_locations(cafile=str(cafile))
        ctx.verify_mode = ssl.CERT_REQUIRED if require_client_cert else ssl.CERT_OPTIONAL
    return ctx


def build_client_ssl_context(
    *,
    cafile: str | Path | None = None,
    certfile: str | Path | None = None,
    keyfile: str | Path | None = None,
    insecure: bool = False,
) -> ssl.SSLContext:
    """Create a TLS 1.2+ client SSLContext."""
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(cafile) if cafile else None)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if certfile is not None:
        ctx.load_cert_chain(certfile=str(certfile), keyfile=str(keyfile) if keyfile else None)
    return ctx
