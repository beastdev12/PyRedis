"""Modular Command Routing Engine for PyRedis.

Durability & Security guarantees:
  - **Atomic AOF persistence**: Every state-mutating handler attaches a
    lightweight rollback closure. If AOF persistence fails (e.g., disk full or
    I/O error), the in-memory mutation is rolled back immediately so memory
    and disk never diverge.
  - **Named-user scrypt ACLs**: When an ``ACLManager`` (or ``requirepass``) is
    active, unauthenticated clients receive ``-NOAUTH``. Authenticated users
    are checked for both command permissions and key-prefix permissions across
    single-key and multi-key commands, returning ``-NOPERM`` on violations.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Callable

from .persistence import AOFError, AOFManager
from .protocol import RESPEncoder
from .security import ADMIN_COMMANDS, ACLManager, ACLUser, audit_logger
from .storage import StorageEngine

if TYPE_CHECKING:
    from .server import PyRedisServer


@dataclass
class CommandResult:
    """Outcome of executing a single Redis command."""

    response: bytes
    aof_commands: list[list[bytes]] = field(default_factory=list)
    rollback: Callable[[], None] | None = None
    close_connection: bool = False
    trigger_aof_rewrite: bool = False


CommandHandler = Callable[["CommandContext", list[bytes]], CommandResult]


@dataclass
class CommandContext:
    storage: StorageEngine
    server: "PyRedisServer | None" = None
    client_name: str = ""
    client_id: int = 0
    client_addr: str = "local"
    authenticated: bool = True
    user: ACLUser | None = None


_UNAUTH_ALLOWED = frozenset({b"AUTH", b"QUIT"})

_SINGLE_KEY_ACL_CMDS = frozenset(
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


def extract_command_keys(cmd_name: bytes, args: list[bytes]) -> list[bytes]:
    """Extract all key arguments accessed by ``cmd_name`` for ACL key-prefix checks."""
    if cmd_name in _SINGLE_KEY_ACL_CMDS and args:
        return [args[0]]
    if cmd_name in (b"DEL", b"EXISTS", b"MGET"):
        return list(args)
    if cmd_name == b"MSET":
        return [args[i] for i in range(0, len(args), 2)]
    if cmd_name == b"KEYS" and args:
        return [args[0]]
    return []


class CommandRouter:
    """Routes parsed RESP command arrays to registered handler functions."""

    def __init__(
        self,
        storage: StorageEngine,
        aof: AOFManager | None = None,
        server: "PyRedisServer | None" = None,
        requirepass: str | None = None,
        acl: ACLManager | None = None,
    ) -> None:
        self.storage = storage
        self.aof = aof
        self.server = server
        self.acl = acl if acl is not None else ACLManager(requirepass=requirepass)
        self.requirepass = requirepass
        self._handlers: dict[bytes, CommandHandler] = {}
        self._register_builtin_commands()

    def register(self, name: str) -> Callable[[CommandHandler], CommandHandler]:
        """Decorator to register a command handler (case-insensitive)."""
        key = name.upper().encode("ascii")

        def decorator(fn: CommandHandler) -> CommandHandler:
            self._handlers[key] = fn
            return fn

        return decorator

    @property
    def supported_commands(self) -> list[str]:
        return sorted(k.decode("ascii") for k in self._handlers)

    async def execute(
        self,
        args: list[bytes],
        *,
        ctx: CommandContext | None = None,
        record_aof: bool = True,
    ) -> CommandResult:
        if not args:
            return CommandResult(response=RESPEncoder.error("empty command"))

        cmd_name = args[0].upper()
        context = ctx or CommandContext(
            storage=self.storage,
            server=self.server,
            authenticated=not self.acl.auth_required,
        )

        # Enforce AUTH and per-user ACLs (skip during startup AOF replay)
        if record_aof and self.acl.auth_required:
            if not context.authenticated:
                if cmd_name not in _UNAUTH_ALLOWED:
                    return CommandResult(
                        response=RESPEncoder.error("Authentication required.", prefix="NOAUTH")
                    )
            elif context.user is not None:
                # Re-verify user still exists and is enabled (handles live revocation)
                live_user = self.acl.get_user(context.user.username)
                if live_user is None or not live_user.enabled:
                    context.authenticated = False
                    context.user = None
                    if cmd_name not in _UNAUTH_ALLOWED:
                        return CommandResult(
                            response=RESPEncoder.error("Authentication required.", prefix="NOAUTH")
                        )
                else:
                    context.user = live_user
                    if not live_user.can_execute(cmd_name):
                        return CommandResult(
                            response=RESPEncoder.error(
                                f"this user has no permissions to run the '{cmd_name.decode().lower()}' command",
                                prefix="NOPERM",
                            )
                        )
                    keys = extract_command_keys(cmd_name, args[1:])
                    if keys and not live_user.can_access_keys(keys):
                        return CommandResult(
                            response=RESPEncoder.error(
                                "this user has no permissions to access one of the keys used as arguments",
                                prefix="NOPERM",
                            )
                        )

        handler = self._handlers.get(cmd_name)
        if handler is None:
            readable = args[0].decode("utf-8", errors="replace")
            return CommandResult(
                response=RESPEncoder.error(f"unknown command '{readable}'")
            )

        if record_aof and cmd_name in ADMIN_COMMANDS:
            actor = context.user.username if context.user else "anonymous"
            audit_logger.info(
                "ADMIN command: user=%s client=%s cmd=%s",
                actor,
                context.client_addr,
                cmd_name.decode("ascii"),
            )

        try:
            result = handler(context, args[1:])
        except ValueError as exc:
            return CommandResult(response=RESPEncoder.error(str(exc)))
        except Exception as exc:  # pragma: no cover - defensive guard
            return CommandResult(response=RESPEncoder.error(f"internal error: {exc}"))

        if result.trigger_aof_rewrite:
            if self.aof is None or not self.aof.enabled:
                return CommandResult(
                    response=RESPEncoder.error("AOF persistence is disabled")
                )
            try:
                await self.aof.rewrite(self.storage.export_aof_commands())
            except AOFError as exc:
                return CommandResult(response=RESPEncoder.error(str(exc)))
            return CommandResult(
                response=RESPEncoder.simple_string("Background append only file rewriting completed")
            )

        if record_aof and self.aof is not None and result.aof_commands:
            try:
                await self.aof.append_commands(result.aof_commands)
            except AOFError as exc:
                if result.rollback is not None:
                    result.rollback()
                return CommandResult(response=RESPEncoder.error(str(exc)))

        return result

    def _register_builtin_commands(self) -> None:
        @self.register("AUTH")
        def _auth(ctx: CommandContext, args: list[bytes]) -> CommandResult:
            if len(args) not in (1, 2):
                return CommandResult(
                    RESPEncoder.error("wrong number of arguments for 'auth' command")
                )
            if not self.acl.auth_required:
                return CommandResult(
                    RESPEncoder.error("Client sent AUTH, but no password is set")
                )
            if len(args) == 1:
                username = "default"
                password = args[0].decode("utf-8", errors="replace")
            else:
                username = args[0].decode("utf-8", errors="replace")
                password = args[1].decode("utf-8", errors="replace")

            user, err = self.acl.authenticate(
                username, password, client_id=ctx.client_addr
            )
            if err is not None or user is None:
                return CommandResult(RESPEncoder.error(err or "authentication failed", prefix=""))
            ctx.authenticated = True
            ctx.user = user
            return CommandResult(RESPEncoder.simple_string("OK"))

        @self.register("ACL")
        def _acl(ctx: CommandContext, args: list[bytes]) -> CommandResult:
            if not args:
                return CommandResult(
                    RESPEncoder.error("wrong number of arguments for 'acl' command")
                )
            sub = args[0].upper()
            if sub == b"WHOAMI":
                name = ctx.user.username if ctx.user else "default"
                return CommandResult(RESPEncoder.bulk_string(name))
            if sub == b"LIST":
                return CommandResult(RESPEncoder.array(self.acl.list_users()))
            if sub == b"SETUSER" and len(args) >= 4:
                uname = args[1].decode("utf-8", errors="replace")
                role = args[2].decode("utf-8", errors="replace").lower()
                pw = args[3].decode("utf-8", errors="replace")
                prefixes = [a.decode("utf-8", errors="replace") for a in args[4:]] or ["*"]
                self.acl.add_user(uname, pw, role=role, key_prefixes=prefixes)
                return CommandResult(RESPEncoder.simple_string("OK"))
            if sub == b"ROTATE" and len(args) == 3:
                uname = args[1].decode("utf-8", errors="replace")
                new_pw = args[2].decode("utf-8", errors="replace")
                if not self.acl.rotate_password(uname, new_pw):
                    return CommandResult(RESPEncoder.error(f"unknown user '{uname}'"))
                return CommandResult(RESPEncoder.simple_string("OK"))
            if sub == b"DELUSER" and len(args) == 2:
                uname = args[1].decode("utf-8", errors="replace")
                removed = self.acl.delete_user(uname)
                return CommandResult(RESPEncoder.integer(1 if removed else 0))
            return CommandResult(
                RESPEncoder.error("unknown or malformed ACL subcommand (WHOAMI, LIST, SETUSER, ROTATE, DELUSER)")
            )

        @self.register("PING")
        def _ping(ctx: CommandContext, args: list[bytes]) -> CommandResult:
            if len(args) == 0:
                return CommandResult(RESPEncoder.simple_string("PONG"))
            if len(args) == 1:
                return CommandResult(RESPEncoder.bulk_string(args[0]))
            return CommandResult(
                RESPEncoder.error("wrong number of arguments for 'ping' command")
            )

        @self.register("ECHO")
        def _echo(ctx: CommandContext, args: list[bytes]) -> CommandResult:
            if len(args) != 1:
                return CommandResult(
                    RESPEncoder.error("wrong number of arguments for 'echo' command")
                )
            return CommandResult(RESPEncoder.bulk_string(args[0]))

        @self.register("SET")
        def _set(ctx: CommandContext, args: list[bytes]) -> CommandResult:
            if len(args) < 2:
                return CommandResult(
                    RESPEncoder.error("wrong number of arguments for 'set' command")
                )
            key, value = args[0], args[1]
            ex: int | None = None
            px: int | None = None
            nx = False
            xx = False

            i = 2
            while i < len(args):
                opt = args[i].upper()
                if opt == b"EX":
                    if i + 1 >= len(args):
                        return CommandResult(RESPEncoder.error("syntax error"))
                    ex = _parse_positive_int(args[i + 1], "invalid expire time in 'set' command")
                    i += 2
                elif opt == b"PX":
                    if i + 1 >= len(args):
                        return CommandResult(RESPEncoder.error("syntax error"))
                    px = _parse_positive_int(args[i + 1], "invalid expire time in 'set' command")
                    i += 2
                elif opt == b"NX":
                    nx = True
                    i += 1
                elif opt == b"XX":
                    xx = True
                    i += 1
                else:
                    return CommandResult(RESPEncoder.error("syntax error"))

            if ex is not None and px is not None:
                return CommandResult(RESPEncoder.error("syntax error"))
            if nx and xx:
                return CommandResult(RESPEncoder.error("syntax error"))

            snap = ctx.storage.snapshot_keys((key,))
            written, expire_at = ctx.storage.set(
                key, value, ex=ex, px=px, nx=nx, xx=xx
            )
            if not written:
                return CommandResult(RESPEncoder.bulk_string(None))

            aof_cmds: list[list[bytes]] = [[b"SET", key, value]]
            if expire_at is not None:
                expire_ms = str(int(expire_at * 1000)).encode("ascii")
                aof_cmds.append([b"PEXPIREAT", key, expire_ms])
            return CommandResult(
                response=RESPEncoder.simple_string("OK"),
                aof_commands=aof_cmds,
                rollback=lambda: ctx.storage.restore_keys(snap),
            )

        @self.register("GET")
        def _get(ctx: CommandContext, args: list[bytes]) -> CommandResult:
            if len(args) != 1:
                return CommandResult(
                    RESPEncoder.error("wrong number of arguments for 'get' command")
                )
            val = ctx.storage.get(args[0])
            return CommandResult(RESPEncoder.bulk_string(val))

        @self.register("DEL")
        def _del(ctx: CommandContext, args: list[bytes]) -> CommandResult:
            if len(args) < 1:
                return CommandResult(
                    RESPEncoder.error("wrong number of arguments for 'del' command")
                )
            snap = ctx.storage.snapshot_keys(args)
            deleted = ctx.storage.delete(*args)
            aof_cmds = [[b"DEL", *args]] if deleted > 0 else []
            return CommandResult(
                response=RESPEncoder.integer(deleted),
                aof_commands=aof_cmds,
                rollback=(lambda: ctx.storage.restore_keys(snap)) if deleted > 0 else None,
            )

        @self.register("EXISTS")
        def _exists(ctx: CommandContext, args: list[bytes]) -> CommandResult:
            if len(args) < 1:
                return CommandResult(
                    RESPEncoder.error("wrong number of arguments for 'exists' command")
                )
            count = ctx.storage.exists(*args)
            return CommandResult(RESPEncoder.integer(count))

        @self.register("EXPIRE")
        def _expire(ctx: CommandContext, args: list[bytes]) -> CommandResult:
            if len(args) != 2:
                return CommandResult(
                    RESPEncoder.error("wrong number of arguments for 'expire' command")
                )
            seconds = _parse_int(args[1])
            snap = ctx.storage.snapshot_keys((args[0],))
            updated, expire_at = ctx.storage.expire(args[0], seconds)
            aof_cmds: list[list[bytes]] = []
            if updated:
                if expire_at == 0.0:
                    aof_cmds.append([b"DEL", args[0]])
                elif expire_at is not None:
                    aof_cmds.append(
                        [b"PEXPIREAT", args[0], str(int(expire_at * 1000)).encode("ascii")]
                    )
            return CommandResult(
                response=RESPEncoder.integer(1 if updated else 0),
                aof_commands=aof_cmds,
                rollback=(lambda: ctx.storage.restore_keys(snap)) if updated else None,
            )

        @self.register("PEXPIRE")
        def _pexpire(ctx: CommandContext, args: list[bytes]) -> CommandResult:
            if len(args) != 2:
                return CommandResult(
                    RESPEncoder.error("wrong number of arguments for 'pexpire' command")
                )
            ms = _parse_int(args[1])
            snap = ctx.storage.snapshot_keys((args[0],))
            updated, expire_at = ctx.storage.pexpire(args[0], ms)
            aof_cmds: list[list[bytes]] = []
            if updated:
                if expire_at == 0.0:
                    aof_cmds.append([b"DEL", args[0]])
                elif expire_at is not None:
                    aof_cmds.append(
                        [b"PEXPIREAT", args[0], str(int(expire_at * 1000)).encode("ascii")]
                    )
            return CommandResult(
                response=RESPEncoder.integer(1 if updated else 0),
                aof_commands=aof_cmds,
                rollback=(lambda: ctx.storage.restore_keys(snap)) if updated else None,
            )

        @self.register("PEXPIREAT")
        def _pexpireat(ctx: CommandContext, args: list[bytes]) -> CommandResult:
            if len(args) != 2:
                return CommandResult(
                    RESPEncoder.error("wrong number of arguments for 'pexpireat' command")
                )
            ts_ms = _parse_int(args[1])
            snap = ctx.storage.snapshot_keys((args[0],))
            updated = ctx.storage.pexpireat(args[0], ts_ms)
            aof_cmds = [[b"PEXPIREAT", args[0], args[1]]] if updated else []
            return CommandResult(
                response=RESPEncoder.integer(1 if updated else 0),
                aof_commands=aof_cmds,
                rollback=(lambda: ctx.storage.restore_keys(snap)) if updated else None,
            )

        @self.register("TTL")
        def _ttl(ctx: CommandContext, args: list[bytes]) -> CommandResult:
            if len(args) != 1:
                return CommandResult(
                    RESPEncoder.error("wrong number of arguments for 'ttl' command")
                )
            return CommandResult(RESPEncoder.integer(ctx.storage.ttl(args[0])))

        @self.register("PTTL")
        def _pttl(ctx: CommandContext, args: list[bytes]) -> CommandResult:
            if len(args) != 1:
                return CommandResult(
                    RESPEncoder.error("wrong number of arguments for 'pttl' command")
                )
            return CommandResult(RESPEncoder.integer(ctx.storage.pttl(args[0])))

        @self.register("PERSIST")
        def _persist(ctx: CommandContext, args: list[bytes]) -> CommandResult:
            if len(args) != 1:
                return CommandResult(
                    RESPEncoder.error("wrong number of arguments for 'persist' command")
                )
            snap = ctx.storage.snapshot_keys((args[0],))
            removed = ctx.storage.persist(args[0])
            aof_cmds = [[b"PERSIST", args[0]]] if removed else []
            return CommandResult(
                response=RESPEncoder.integer(1 if removed else 0),
                aof_commands=aof_cmds,
                rollback=(lambda: ctx.storage.restore_keys(snap)) if removed else None,
            )

        @self.register("INCR")
        def _incr(ctx: CommandContext, args: list[bytes]) -> CommandResult:
            if len(args) != 1:
                return CommandResult(
                    RESPEncoder.error("wrong number of arguments for 'incr' command")
                )
            snap = ctx.storage.snapshot_keys((args[0],))
            val = ctx.storage.incrby(args[0], 1)
            return CommandResult(
                response=RESPEncoder.integer(val),
                aof_commands=[[b"INCR", args[0]]],
                rollback=lambda: ctx.storage.restore_keys(snap),
            )

        @self.register("DECR")
        def _decr(ctx: CommandContext, args: list[bytes]) -> CommandResult:
            if len(args) != 1:
                return CommandResult(
                    RESPEncoder.error("wrong number of arguments for 'decr' command")
                )
            snap = ctx.storage.snapshot_keys((args[0],))
            val = ctx.storage.incrby(args[0], -1)
            return CommandResult(
                response=RESPEncoder.integer(val),
                aof_commands=[[b"DECR", args[0]]],
                rollback=lambda: ctx.storage.restore_keys(snap),
            )

        @self.register("INCRBY")
        def _incrby(ctx: CommandContext, args: list[bytes]) -> CommandResult:
            if len(args) != 2:
                return CommandResult(
                    RESPEncoder.error("wrong number of arguments for 'incrby' command")
                )
            delta = _parse_int(args[1])
            snap = ctx.storage.snapshot_keys((args[0],))
            val = ctx.storage.incrby(args[0], delta)
            return CommandResult(
                response=RESPEncoder.integer(val),
                aof_commands=[[b"INCRBY", args[0], args[1]]],
                rollback=lambda: ctx.storage.restore_keys(snap),
            )

        @self.register("MGET")
        def _mget(ctx: CommandContext, args: list[bytes]) -> CommandResult:
            if len(args) < 1:
                return CommandResult(
                    RESPEncoder.error("wrong number of arguments for 'mget' command")
                )
            values = ctx.storage.mget(*args)
            return CommandResult(RESPEncoder.array(values))

        @self.register("MSET")
        def _mset(ctx: CommandContext, args: list[bytes]) -> CommandResult:
            if len(args) < 2 or len(args) % 2 != 0:
                return CommandResult(
                    RESPEncoder.error("wrong number of arguments for 'mset' command")
                )
            pairs = [(args[i], args[i + 1]) for i in range(0, len(args), 2)]
            snap = ctx.storage.snapshot_keys(k for k, _ in pairs)
            ctx.storage.mset(pairs)
            return CommandResult(
                response=RESPEncoder.simple_string("OK"),
                aof_commands=[[b"MSET", *args]],
                rollback=lambda: ctx.storage.restore_keys(snap),
            )

        @self.register("KEYS")
        def _keys(ctx: CommandContext, args: list[bytes]) -> CommandResult:
            if len(args) != 1:
                return CommandResult(
                    RESPEncoder.error("wrong number of arguments for 'keys' command")
                )
            matched = ctx.storage.keys(args[0])
            return CommandResult(RESPEncoder.array(matched))

        @self.register("DBSIZE")
        def _dbsize(ctx: CommandContext, args: list[bytes]) -> CommandResult:
            if args:
                return CommandResult(
                    RESPEncoder.error("wrong number of arguments for 'dbsize' command")
                )
            return CommandResult(RESPEncoder.integer(ctx.storage.dbsize()))

        @self.register("FLUSHDB")
        @self.register("FLUSHALL")
        def _flush(ctx: CommandContext, args: list[bytes]) -> CommandResult:
            data_snap, exp_snap = ctx.storage.snapshot_all()
            ctx.storage.flushdb()
            return CommandResult(
                response=RESPEncoder.simple_string("OK"),
                aof_commands=[[b"FLUSHDB"]],
                rollback=lambda: ctx.storage.restore_all(data_snap, exp_snap),
            )

        @self.register("BGREWRITEAOF")
        def _bgrewriteaof(ctx: CommandContext, args: list[bytes]) -> CommandResult:
            if args:
                return CommandResult(
                    RESPEncoder.error("wrong number of arguments for 'bgrewriteaof' command")
                )
            return CommandResult(response=b"", trigger_aof_rewrite=True)

        @self.register("INFO")
        def _info(ctx: CommandContext, args: list[bytes]) -> CommandResult:
            section = args[0].decode("ascii", errors="ignore").lower() if args else None
            if ctx.server is not None:
                report = ctx.server.format_info(section=section)
            else:
                report = (
                    f"# Keyspace\r\ndb0:keys={ctx.storage.dbsize()},"
                    f"expires={ctx.storage.expiration.tracked_keys}\r\n"
                )
            return CommandResult(RESPEncoder.bulk_string(report))

        @self.register("COMMAND")
        def _command(ctx: CommandContext, args: list[bytes]) -> CommandResult:
            return CommandResult(RESPEncoder.array([]))

        @self.register("CLIENT")
        def _client(ctx: CommandContext, args: list[bytes]) -> CommandResult:
            if not args:
                return CommandResult(
                    RESPEncoder.error("wrong number of arguments for 'client' command")
                )
            sub = args[0].upper()
            if sub == b"SETNAME" and len(args) == 2:
                ctx.client_name = args[1].decode("utf-8", errors="replace")
                return CommandResult(RESPEncoder.simple_string("OK"))
            if sub == b"GETNAME" and len(args) == 1:
                return CommandResult(RESPEncoder.bulk_string(ctx.client_name or None))
            if sub == b"ID" and len(args) == 1:
                return CommandResult(RESPEncoder.integer(ctx.client_id))
            if sub == b"SETINFO":
                return CommandResult(RESPEncoder.simple_string("OK"))
            return CommandResult(RESPEncoder.error("unknown CLIENT subcommand"))

        @self.register("QUIT")
        def _quit(ctx: CommandContext, args: list[bytes]) -> CommandResult:
            return CommandResult(
                response=RESPEncoder.simple_string("OK"),
                close_connection=True,
            )


def _parse_int(raw: bytes) -> int:
    try:
        return int(raw.decode("ascii"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError("value is not an integer or out of range") from exc


def _parse_positive_int(raw: bytes, error_msg: str) -> int:
    try:
        val = int(raw.decode("ascii"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError(error_msg) from exc
    if val <= 0:
        raise ValueError(error_msg)
    return val
