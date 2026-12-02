"""Optional Client-Side Authenticated Envelope Encryption (AES-256-GCM).

Keeps encryption keys strictly outside PyRedis and its AOF files. Clients
encrypt sensitive values (tokens, passkeys, secrets) into versioned envelopes
before calling ``SET``, so PyRedis only stores, migrates, and persists opaque
ciphertext. Supports multi-key rotation for zero-downtime re-encryption.

Requires the optional ``cryptography`` package (``pip install ".[crypto]"``).
"""

from __future__ import annotations

import base64
import secrets
from typing import Mapping

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:  # pragma: no cover - optional dependency
    AESGCM = None  # type: ignore[assignment,misc]

ENVELOPE_PREFIX = b"pyredis-enc:v1:"


class ClientEnvelopeCipher:
    """Client-side AES-256-GCM envelope cipher with key-version rotation."""

    def __init__(
        self,
        keyring: Mapping[str, bytes],
        *,
        active_key_id: str,
    ) -> None:
        if AESGCM is None:
            raise RuntimeError(
                "ClientEnvelopeCipher requires the optional 'cryptography' package "
                "(install with: pip install '.[crypto]')"
            )
        if active_key_id not in keyring:
            raise ValueError(f"active_key_id {active_key_id!r} not found in keyring")
        for kid, key in keyring.items():
            if len(key) != 32:
                raise ValueError(f"Key {kid!r} must be exactly 32 bytes (256-bit AES key)")

        self._keys: dict[str, bytes] = dict(keyring)
        self.active_key_id = active_key_id

    @staticmethod
    def generate_key() -> bytes:
        """Generate a cryptographically secure 256-bit AES key."""
        return secrets.token_bytes(32)

    def add_key(self, key_id: str, key: bytes, *, make_active: bool = True) -> None:
        if len(key) != 32:
            raise ValueError("AES-256 key must be exactly 32 bytes")
        self._keys[key_id] = key
        if make_active:
            self.active_key_id = key_id

    def encrypt(self, plaintext: bytes, *, aad: bytes | None = None) -> bytes:
        """Encrypt ``plaintext`` with the active 256-bit key and optional AAD (e.g. Redis key)."""
        key = self._keys[self.active_key_id]
        nonce = secrets.token_bytes(12)
        ct = AESGCM(key).encrypt(nonce, plaintext, aad)
        kid_bytes = self.active_key_id.encode("ascii")
        nonce_b64 = base64.urlsafe_b64encode(nonce)
        ct_b64 = base64.urlsafe_b64encode(ct)
        return ENVELOPE_PREFIX + kid_bytes + b":" + nonce_b64 + b":" + ct_b64

    def decrypt(self, envelope: bytes, *, aad: bytes | None = None) -> bytes:
        """Decrypt a versioned envelope using the key_id embedded in its header."""
        if not envelope.startswith(ENVELOPE_PREFIX):
            raise ValueError("Value is not a valid PyRedis v1 encrypted envelope")
        body = envelope[len(ENVELOPE_PREFIX) :]
        parts = body.split(b":", 2)
        if len(parts) != 3:
            raise ValueError("Malformed encrypted envelope header")
        kid = parts[0].decode("ascii")
        key = self._keys.get(kid)
        if key is None:
            raise KeyError(f"Decryption key {kid!r} not present in keyring")
        nonce = base64.urlsafe_b64decode(parts[1])
        ct = base64.urlsafe_b64decode(parts[2])
        return AESGCM(key).decrypt(nonce, ct, aad)

    def needs_rotation(self, envelope: bytes) -> bool:
        """Return True if ``envelope`` was encrypted under a non-active key ID."""
        if not envelope.startswith(ENVELOPE_PREFIX):
            return False
        body = envelope[len(ENVELOPE_PREFIX) :]
        kid = body.split(b":", 1)[0].decode("ascii")
        return kid != self.active_key_id
