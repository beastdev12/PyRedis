"""RESP2 (Redis Serialization Protocol) incremental parser and encoder.

Implements all five RESP2 data types using Python 3.10+ structural pattern
matching (`match` / `case`) and a mutable `bytearray` buffer for zero-copy
fragmented TCP packet reassembly:
  - Simple Strings (+)
  - Errors (-)
  - Integers (:)
  - Bulk Strings ($)
  - Arrays (*)
Also supports inline commands (e.g., ``PING\\r\\n``) for telnet/redis-cli compatibility.
"""

from __future__ import annotations

from typing import Any, Sequence

CRLF = b"\r\n"
MAX_BULK_LEN = 512 * 1024 * 1024  # 512 MB (Redis default limit)
MAX_ARRAY_LEN = 1_000_000


class ProtocolError(Exception):
    """Raised when a client sends malformed RESP bytes."""


class RESPError(Exception):
    """Represents a RESP Error frame (prefix `-`)."""


class _IncompleteFrame(Exception):
    """Internal control-flow signal when more TCP bytes are required."""


class RESPParser:
    """Incremental, streaming RESP2 parser backed by a mutable `bytearray`."""

    def __init__(self) -> None:
        self._buffer = bytearray()

    @property
    def buffer_size(self) -> int:
        return len(self._buffer)

    def feed(self, data: bytes | bytearray | memoryview) -> None:
        """Append incoming raw TCP bytes to the internal buffer."""
        if data:
            self._buffer.extend(data)

    def clear(self) -> None:
        """Reset the internal buffer (e.g., after a fatal protocol error)."""
        self._buffer.clear()

    def parse_one(self) -> tuple[bool, Any]:
        """Attempt to parse a single complete RESP frame from the buffer.

        Returns:
            ``(True, value)`` if a complete frame was parsed and consumed.
            ``(False, None)`` if more bytes are needed (buffer remains intact).

        Raises:
            ProtocolError: If the buffered bytes violate RESP syntax.
        """
        if not self._buffer:
            return False, None

        try:
            value, next_pos = self._parse_at(0)
        except _IncompleteFrame:
            return False, None

        del self._buffer[:next_pos]
        return True, value

    def parse_all(self) -> list[Any]:
        """Parse and return all complete RESP frames currently buffered."""
        frames: list[Any] = []
        while True:
            ok, value = self.parse_one()
            if not ok:
                break
            frames.append(value)
        return frames

    def _read_line(self, pos: int) -> tuple[bytes, int]:
        """Read bytes from ``pos`` up to the next ``\\r\\n``."""
        idx = self._buffer.find(CRLF, pos)
        if idx == -1:
            raise _IncompleteFrame()
        return bytes(self._buffer[pos:idx]), idx + 2

    def _parse_at(self, pos: int) -> tuple[Any, int]:
        if pos >= len(self._buffer):
            raise _IncompleteFrame()

        prefix = self._buffer[pos : pos + 1]
        match bytes(prefix):
            case b"+":
                line, next_pos = self._read_line(pos + 1)
                return line.decode("utf-8", errors="replace"), next_pos

            case b"-":
                line, next_pos = self._read_line(pos + 1)
                return RESPError(line.decode("utf-8", errors="replace")), next_pos

            case b":":
                line, next_pos = self._read_line(pos + 1)
                try:
                    return int(line), next_pos
                except ValueError as exc:
                    raise ProtocolError(f"Invalid RESP integer: {line!r}") from exc

            case b"$":
                line, next_pos = self._read_line(pos + 1)
                try:
                    length = int(line)
                except ValueError as exc:
                    raise ProtocolError(f"Invalid bulk string length: {line!r}") from exc

                if length == -1:
                    return None, next_pos
                if length < -1 or length > MAX_BULK_LEN:
                    raise ProtocolError(f"Bulk string length out of range: {length}")

                end_pos = next_pos + length
                if end_pos + 2 > len(self._buffer):
                    raise _IncompleteFrame()

                if self._buffer[end_pos : end_pos + 2] != CRLF:
                    raise ProtocolError("Bulk string missing trailing CRLF terminator")

                payload = bytes(self._buffer[next_pos:end_pos])
                return payload, end_pos + 2

            case b"*":
                line, next_pos = self._read_line(pos + 1)
                try:
                    count = int(line)
                except ValueError as exc:
                    raise ProtocolError(f"Invalid RESP array length: {line!r}") from exc

                if count == -1:
                    return None, next_pos
                if count < -1 or count > MAX_ARRAY_LEN:
                    raise ProtocolError(f"RESP array length out of range: {count}")

                items: list[Any] = []
                cursor = next_pos
                for _ in range(count):
                    item, cursor = self._parse_at(cursor)
                    items.append(item)
                return items, cursor

            case _:
                # Inline command support (only valid at the top level of a frame)
                if pos != 0:
                    raise ProtocolError(f"Unexpected RESP prefix byte: {prefix!r}")
                line, next_pos = self._read_line(pos)
                stripped = line.strip()
                if not stripped:
                    # Ignore bare empty lines between inline commands
                    return [], next_pos
                parts = self._split_inline(stripped)
                return parts, next_pos

    @staticmethod
    def _split_inline(line: bytes) -> list[bytes]:
        """Split an inline Redis command supporting basic double-quoted tokens."""
        tokens: list[bytes] = []
        current = bytearray()
        in_quotes = False
        i = 0
        n = len(line)
        while i < n:
            ch = line[i : i + 1]
            if in_quotes:
                if ch == b"\\" and i + 1 < n:
                    current.append(line[i + 1])
                    i += 2
                    continue
                if ch == b'"':
                    in_quotes = False
                    i += 1
                    continue
                current.extend(ch)
                i += 1
            else:
                if ch in (b" ", b"\t"):
                    if current:
                        tokens.append(bytes(current))
                        current.clear()
                    i += 1
                elif ch == b'"':
                    in_quotes = True
                    i += 1
                else:
                    current.extend(ch)
                    i += 1
        if in_quotes:
            raise ProtocolError("Unbalanced quotes in inline command")
        if current:
            tokens.append(bytes(current))
        return tokens


class RESPEncoder:
    """Encodes Python objects into wire-format RESP2 byte strings."""

    @staticmethod
    def simple_string(value: str | bytes) -> bytes:
        raw = value.encode("utf-8") if isinstance(value, str) else value
        if b"\r" in raw or b"\n" in raw:
            raise ValueError("Simple string cannot contain CR or LF characters")
        return b"+" + raw + CRLF

    @staticmethod
    def error(message: str, prefix: str = "ERR") -> bytes:
        clean = message.replace("\r", " ").replace("\n", " ")
        if prefix and not clean.startswith(f"{prefix} "):
            payload = f"{prefix} {clean}".encode("utf-8")
        else:
            payload = clean.encode("utf-8")
        return b"-" + payload + CRLF

    @staticmethod
    def integer(value: int) -> bytes:
        return f":{int(value)}\r\n".encode("ascii")

    @staticmethod
    def bulk_string(value: bytes | str | None) -> bytes:
        if value is None:
            return b"$-1\r\n"
        raw = value.encode("utf-8") if isinstance(value, str) else value
        return f"${len(raw)}\r\n".encode("ascii") + raw + CRLF

    @staticmethod
    def array(items: Sequence[Any] | None) -> bytes:
        if items is None:
            return b"*-1\r\n"
        parts = [f"*{len(items)}\r\n".encode("ascii")]
        for item in items:
            parts.append(RESPEncoder.encode(item))
        return b"".join(parts)

    @staticmethod
    def command(*args: bytes | str | int) -> bytes:
        """Encode a command and its arguments as a RESP Array of Bulk Strings."""
        parts = [f"*{len(args)}\r\n".encode("ascii")]
        for arg in args:
            if isinstance(arg, bytes):
                raw = arg
            elif isinstance(arg, str):
                raw = arg.encode("utf-8")
            else:
                raw = str(arg).encode("ascii")
            parts.append(f"${len(raw)}\r\n".encode("ascii") + raw + CRLF)
        return b"".join(parts)

    @classmethod
    def encode(cls, value: Any) -> bytes:
        """Automatically encode a Python value to its corresponding RESP2 frame."""
        if value is None:
            return cls.bulk_string(None)
        if isinstance(value, RESPError):
            return cls.error(str(value), prefix="")
        if isinstance(value, bool):
            return cls.integer(1 if value else 0)
        if isinstance(value, int):
            return cls.integer(value)
        if isinstance(value, bytes):
            return cls.bulk_string(value)
        if isinstance(value, str):
            return cls.bulk_string(value)
        if isinstance(value, (list, tuple)):
            return cls.array(value)
        raise TypeError(f"Unsupported RESP value type: {type(value).__name__}")
