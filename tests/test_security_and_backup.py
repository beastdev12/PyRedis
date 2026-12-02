"""Security, TLS, Named-User ACL, Envelope Encryption, and Backup/Restore Tests."""

from __future__ import annotations

import shutil
import ssl
import subprocess
import tempfile
import unittest
from pathlib import Path

from pyredis.backup import create_backup, restore_backup, verify_backup
from pyredis.client import AsyncPyRedisClient
from pyredis.cluster import PyRedisClusterProxy
from pyredis.crypto import AESGCM, ClientEnvelopeCipher
from pyredis.protocol import RESPError
from pyredis.security import (
    ACLManager,
    build_client_ssl_context,
    hash_password_scrypt,
    verify_password_scrypt,
)
from pyredis.server import PyRedisServer


def _generate_self_signed_cert(directory: Path) -> tuple[Path, Path]:
    cert = directory / "server.crt"
    key = directory / "server.key"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost,IP:127.0.0.1",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return cert, key


class TestSecurityACLsAndTLS(unittest.IsolatedAsyncioTestCase):
    def test_scrypt_password_verifier_is_salted_and_verified(self) -> None:
        v1 = hash_password_scrypt("StrongPass!123")
        v2 = hash_password_scrypt("StrongPass!123")
        self.assertTrue(v1.startswith("scrypt$"))
        self.assertNotEqual(v1, v2)  # unique random salt per hash
        self.assertNotIn("StrongPass!123", v1)
        self.assertTrue(verify_password_scrypt("StrongPass!123", v1))
        self.assertFalse(verify_password_scrypt("WrongPass", v1))

    async def test_named_user_acls_key_prefixes_rotation_and_rate_limiting(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            acl = ACLManager(max_auth_failures=3, auth_window_seconds=60.0)
            acl.add_user("admin", "AdminPass#1", role="admin", key_prefixes=("*",))
            acl.add_user("svc_app", "AppPass#1", role="app", key_prefixes=("app:",))
            acl.add_user("reader", "ReadPass#1", role="readonly", key_prefixes=("app:",))

            # Persist ACL file and confirm zero plaintext passwords on disk
            acl_file = Path(tmpdir) / "acls.json"
            acl.save_to_file(acl_file)
            raw_json = acl_file.read_text(encoding="utf-8")
            self.assertNotIn("AdminPass#1", raw_json)
            self.assertNotIn("AppPass#1", raw_json)
            self.assertIn("scrypt$", raw_json)

            loaded_acl = ACLManager.load_from_file(acl_file)
            loaded_acl.rate_limiter.max_failures = 3

            server = PyRedisServer(
                host="127.0.0.1",
                port=0,
                aof_enabled=False,
                acl=loaded_acl,
            )
            await server.start()
            try:
                # 1. Unauthenticated client rejected with NOAUTH
                async with AsyncPyRedisClient("127.0.0.1", server.bound_port) as anon:
                    res = await anon.execute("GET", "app:k1")
                    self.assertIsInstance(res, RESPError)
                    self.assertIn("NOAUTH", str(res))

                # 2. App user allowed on app:*, denied on secret:* and admin commands
                async with AsyncPyRedisClient(
                    "127.0.0.1", server.bound_port, username="svc_app", password="AppPass#1"
                ) as app_client:
                    self.assertEqual(await app_client.execute("SET", "app:k1", "ok"), "OK")
                    self.assertEqual(await app_client.execute("GET", "app:k1"), b"ok")

                    # Key outside prefix -> NOPERM
                    denied_key = await app_client.execute("SET", "secret:tok", "nope")
                    self.assertIsInstance(denied_key, RESPError)
                    self.assertIn("NOPERM", str(denied_key))

                    # Multi-key with one disallowed key -> NOPERM
                    denied_multi = await app_client.execute("MSET", "app:a", "1", "secret:b", "2")
                    self.assertIsInstance(denied_multi, RESPError)
                    self.assertIn("NOPERM", str(denied_multi))

                    # Admin commands denied -> NOPERM
                    for admin_cmd in (("KEYS", "*"), ("FLUSHDB",), ("BGREWRITEAOF",)):
                        r = await app_client.execute(*admin_cmd)
                        self.assertIsInstance(r, RESPError)
                        self.assertIn("NOPERM", str(r))

                # 3. Readonly user can GET app:k1, denied SET
                async with AsyncPyRedisClient(
                    "127.0.0.1", server.bound_port, username="reader", password="ReadPass#1"
                ) as ro_client:
                    self.assertEqual(await ro_client.execute("GET", "app:k1"), b"ok")
                    ro_set = await ro_client.execute("SET", "app:k1", "mutate")
                    self.assertIsInstance(ro_set, RESPError)
                    self.assertIn("NOPERM", str(ro_set))

                # 4. Admin rotates svc_app password & revokes reader live
                async with AsyncPyRedisClient(
                    "127.0.0.1", server.bound_port, username="admin", password="AdminPass#1"
                ) as admin_client:
                    self.assertEqual(await admin_client.execute("ACL", "WHOAMI"), b"admin")
                    self.assertEqual(
                        await admin_client.execute("ACL", "ROTATE", "svc_app", "AppPass#2"), "OK"
                    )
                    self.assertEqual(await admin_client.execute("ACL", "DELUSER", "reader"), 1)

                # Old svc_app password fails; new password succeeds
                with self.assertRaises(RESPError):
                    async with AsyncPyRedisClient(
                        "127.0.0.1", server.bound_port, username="svc_app", password="AppPass#1"
                    ):
                        pass

                async with AsyncPyRedisClient(
                    "127.0.0.1", server.bound_port, username="svc_app", password="AppPass#2"
                ) as rotated:
                    self.assertEqual(await rotated.execute("GET", "app:k1"), b"ok")

                # 5. Auth rate limiting triggers after 3 failed attempts on same connection
                async with AsyncPyRedisClient("127.0.0.1", server.bound_port) as brute:
                    for _ in range(3):
                        r = await brute.execute("AUTH", "admin", "badpass")
                        self.assertIsInstance(r, RESPError)
                        self.assertIn("WRONGPASS", str(r))
                    limited = await brute.execute("AUTH", "admin", "AdminPass#1")
                    self.assertIsInstance(limited, RESPError)
                    self.assertIn("too many authentication attempts", str(limited))
            finally:
                await server.stop()

    async def test_cluster_proxy_enforces_acls_across_shards(self) -> None:
        acl = ACLManager()
        acl.add_user("admin", "ClusterAdmin#1", role="admin", key_prefixes=("*",))
        acl.add_user("tenant1", "TenantPass#1", role="app", key_prefixes=("t1:",))

        cluster = PyRedisClusterProxy(
            host="127.0.0.1",
            port=0,
            min_shards=2,
            max_shards=3,
            shard_mode="inprocess",
            aof_enabled=False,
            acl=acl,
            scale_up_rps=100_000.0,
            autoscale_interval=5.0,
        )
        await cluster.start()
        try:
            async with AsyncPyRedisClient(
                "127.0.0.1", cluster.bound_port, username="tenant1", password="TenantPass#1"
            ) as t1:
                self.assertEqual(await t1.execute("MSET", "t1:a", "1", "t1:b", "2"), "OK")
                self.assertEqual(await t1.execute("MGET", "t1:a", "t1:b"), [b"1", b"2"])
                self.assertIsInstance(await t1.execute("GET", "t2:secret"), RESPError)
                self.assertIsInstance(await t1.execute("CLUSTER", "SCALE", "3"), RESPError)

            async with AsyncPyRedisClient(
                "127.0.0.1", cluster.bound_port, username="admin", password="ClusterAdmin#1"
            ) as adm:
                self.assertEqual(await adm.execute("CLUSTER", "SCALE", "3"), 3)
        finally:
            await cluster.stop()

    @unittest.skipIf(shutil.which("openssl") is None, "openssl CLI not available")
    async def test_native_tls_handshake_and_cert_verification(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cert, key = _generate_self_signed_cert(Path(tmpdir))
            server = PyRedisServer(
                host="127.0.0.1",
                port=0,
                aof_enabled=False,
                requirepass="TlsSecret#1",
                tls_certfile=cert,
                tls_keyfile=key,
            )
            await server.start()
            try:
                # Valid CA-verified TLS connection succeeds
                good_ctx = build_client_ssl_context(cafile=cert)
                async with AsyncPyRedisClient(
                    "127.0.0.1",
                    server.bound_port,
                    password="TlsSecret#1",
                    ssl_context=good_ctx,
                    server_hostname="localhost",
                ) as client:
                    self.assertEqual(await client.execute("PING"), "PONG")
                    info = (await client.execute("INFO")).decode("utf-8")
                    self.assertIn("tls_enabled:1", info)

                # Untrusted default CA store must reject the self-signed certificate
                strict_ctx = build_client_ssl_context()
                with self.assertRaises(ssl.SSLCertVerificationError):
                    async with AsyncPyRedisClient(
                        "127.0.0.1",
                        server.bound_port,
                        password="TlsSecret#1",
                        ssl_context=strict_ctx,
                        server_hostname="localhost",
                    ):
                        pass
            finally:
                await server.stop()

    @unittest.skipIf(AESGCM is None, "optional cryptography package not installed")
    async def test_client_envelope_encryption_and_ciphertext_only_aof(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            aof_path = Path(tmpdir) / "encrypted_values.aof"
            srv = PyRedisServer(
                host="127.0.0.1",
                port=0,
                aof_enabled=True,
                aof_path=aof_path,
                appendfsync="always",
            )
            await srv.start()
            try:
                k1 = ClientEnvelopeCipher.generate_key()
                k2 = ClientEnvelopeCipher.generate_key()
                cipher = ClientEnvelopeCipher({"k1": k1}, active_key_id="k1")

                secret_plaintext = b"synthetic-test-token-do-not-leak-987654"
                envelope = cipher.encrypt(secret_plaintext, aad=b"vault:tok1")

                async with AsyncPyRedisClient("127.0.0.1", srv.bound_port) as client:
                    self.assertEqual(await client.execute("SET", "vault:tok1", envelope), "OK")
                    stored = await client.execute("GET", "vault:tok1")

                # Rotate active key to k2; old envelope must still decrypt & flag needs_rotation
                cipher.add_key("k2", k2, make_active=True)
                self.assertTrue(cipher.needs_rotation(stored))
                self.assertEqual(cipher.decrypt(stored, aad=b"vault:tok1"), secret_plaintext)

                # Re-encrypt under k2
                rotated_env = cipher.encrypt(secret_plaintext, aad=b"vault:tok1")
                self.assertFalse(cipher.needs_rotation(rotated_env))
                self.assertEqual(cipher.decrypt(rotated_env, aad=b"vault:tok1"), secret_plaintext)
            finally:
                await srv.stop()

            # AOF on disk must NEVER contain the plaintext secret
            aof_raw = aof_path.read_bytes()
            self.assertNotIn(secret_plaintext, aof_raw)
            self.assertIn(b"pyredis-enc:v1:", aof_raw)


class TestPerShardBackupAndRestore(unittest.IsolatedAsyncioTestCase):
    async def test_cluster_aof_backup_verify_restore_and_restart(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            data_dir = root / "cluster_data"
            backup_archive = root / "backups" / "cluster_snap.tar.gz"
            restored_dir = root / "cluster_data_restored"

            # 1. Start persistent 2-shard cluster and write keys + TTL
            c1 = PyRedisClusterProxy(
                host="127.0.0.1",
                port=0,
                min_shards=2,
                max_shards=3,
                shard_mode="inprocess",
                data_dir=data_dir,
                aof_enabled=True,
                appendfsync="always",
                scale_up_rps=100_000.0,
                autoscale_interval=5.0,
            )
            await c1.start()
            try:
                async with AsyncPyRedisClient("127.0.0.1", c1.bound_port) as client:
                    for i in range(40):
                        await client.execute("SET", f"bk:{i}", f"val-{i}")
                    await client.execute("SET", "bk:ttl", "alive", "EX", "180")
            finally:
                await c1.stop()

            # 2. Backup & verify SHA-256 manifest
            manifest = create_backup(data_dir, backup_archive)
            self.assertEqual(len(manifest["files"]), 2)
            verified = verify_backup(backup_archive)
            self.assertEqual(len(verified["files"]), 2)

            # 3. Restore into a fresh directory and boot a brand-new cluster on it
            restore_backup(backup_archive, restored_dir)

            c2 = PyRedisClusterProxy(
                host="127.0.0.1",
                port=0,
                min_shards=2,
                max_shards=3,
                shard_mode="inprocess",
                data_dir=restored_dir,
                aof_enabled=True,
                appendfsync="always",
                scale_up_rps=100_000.0,
                autoscale_interval=5.0,
            )
            await c2.start()
            try:
                async with AsyncPyRedisClient("127.0.0.1", c2.bound_port) as client:
                    self.assertEqual(await client.execute("DBSIZE"), 41)
                    for i in range(40):
                        self.assertEqual(
                            await client.execute("GET", f"bk:{i}"),
                            f"val-{i}".encode("ascii"),
                        )
                    self.assertEqual(await client.execute("GET", "bk:ttl"), b"alive")
                    self.assertGreater(await client.execute("TTL", "bk:ttl"), 100)
            finally:
                await c2.stop()


if __name__ == "__main__":
    unittest.main()
