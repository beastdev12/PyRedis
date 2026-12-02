# PyRedis — Asynchronous In-Memory Key-Value Store & Auto-Scaling Cluster (v0.4.0)

**PyRedis** is a lightweight, event-driven in-memory key-value store and **auto-scaling horizontal sharding proxy** written in Python 3.10+ using `asyncio`. It natively implements the **Redis Serialization Protocol (RESP2)**, with native **TLS 1.2+**, **named-user `scrypt` ACLs**, optional **client-side AES-256-GCM envelope encryption**, **per-shard AOF backup/restore**, and **soak/baseline characterization tooling**.

## Architecture Overview

| Module | Responsibility | Core Data Structure / Mechanism |
| :--- | :--- | :--- |
| `pyredis/server.py` | Non-blocking TCP/TLS server, connection pool, cross-platform `INFO` memory metrics (POSIX + Windows `GetProcessMemoryInfo`), resource limits | `asyncio.start_server`, native `ssl.SSLContext`, active writer `set` |
| `pyredis/cluster.py` | **Auto-Scaling Sharding Proxy** for hyper-request workloads: consistent hashing, leak-free per-shard pools, atomic RWLock key+TTL migration, TLS & ACLs, self-healing | SHA-256 `ConsistentHashRing` (64 vnodes/shard), multi-process worker shards |
| `pyredis/security.py` | Named-user `scrypt` password verifiers, role & key-prefix ACLs, failed-AUTH rate limiter, secret-safe audit logger, TLS 1.2+ context builders | Stdlib `hashlib.scrypt`, `hmac.compare_digest`, `ssl` |
| `pyredis/crypto.py` | Optional client-side authenticated envelope encryption with key-version rotation | Optional `cryptography` (`AES-256-GCM`), zero plaintext in PyRedis/AOF |
| `pyredis/backup.py` | Per-shard AOF backup, SHA-256 manifest verification, and atomic restore (`python -m pyredis.backup`) | Checksummed `.tar.gz` archives + `manifest.json` |
| `pyredis/protocol.py` | Incremental RESP2 parser & encoder (`+`, `-`, `:`, `$`, `*`, inline commands) | Mutable `bytearray` buffer + Python 3.10+ `match`/`case` |
| `pyredis/storage.py` | Core key-value engine, passive expiry, key-level snapshot/rollback | Python `dict` ($O(1)$ average lookup/insert/delete) |
| `pyredis/expiration.py` | Active & passive TTL expiration engine with lazy invalidation | Binary min-heap (`heapq`, $O(1)$ peek / $O(\log N)$ pop) |
| `pyredis/persistence.py` | Non-blocking AOF durability, atomic `BGREWRITEAOF` compaction, truncated-tail & orphan `.tmp` recovery | Optional `aiofiles` with tested `asyncio.to_thread` stdlib fallback |
| `pyredis/commands.py` | Modular decorator-based command router, atomic AOF rollback, ACL & key-prefix checks | Extensible handler registry |
| `pyredis/client.py` / `cli.py` | Internal leak-free TCP/TLS client & warning-free CLI (`-u`, `-a`, `--tls`, `--tls-ca`) | Zero-dependency `asyncio` client |
| `pyredis/soak.py` / `benchmark.py` | Soak & capacity characterization (`smoke`, `standard`, `heavy` profiles + hardware metadata) | Full post-soak key/value/TTL audit |

## Installation & Dependencies

- **Base installation (zero third-party dependencies, Python 3.10+ on Linux, macOS, Windows):**
  ```bash
  pip install .
  ```
- **Optional extras:**
  - `pip install ".[async-io]"` — enables `aiofiles` disk backend (otherwise uses tested `asyncio.to_thread` fallback).
  - `pip install ".[crypto]"` — enables `ClientEnvelopeCipher` (`AES-256-GCM`) in `pyredis/crypto.py`.

## Security: TLS, Named-User ACLs & Secret Protection

### 1. Native TLS 1.2+ In-Transit Encryption
Never send `AUTH` credentials or sensitive data over untrusted networks without TLS. Keep `--host 127.0.0.1` by default, and enable TLS whenever exposing beyond localhost:
```bash
python3 -m pyredis.cluster \
  --host 127.0.0.1 --port 6379 \
  --tls-cert ./certs/server.crt --tls-key ./certs/server.key \
  --acl-file ./acls.json --data-dir ./cluster_data
```
Connect with the CLI over TLS:
```bash
python3 -m pyredis.cli -H localhost -p 6379 --tls --tls-ca ./certs/server.crt -u svc_app -a "AppPass#1" PING
```

### 2. Named Users, Roles & Key-Prefix ACLs (`scrypt`)
PyRedis stores only **salted, memory-hard `scrypt` verifiers** (never plaintext passwords or fast SHA-256 hashes), enforces failed-AUTH rate limiting, and writes secret-safe audit logs (`pyredis.audit`):
- Built-in roles:
  - `admin`: full command access including `ACL`, `KEYS`, `FLUSHDB`, `BGREWRITEAOF`, `CLUSTER`.
  - `app`: data-plane CRUD & TTL commands; administrative commands are denied (`-NOPERM`).
  - `readonly`: read/diagnostic commands only (`GET`, `MGET`, `EXISTS`, `TTL`, `PING`, `INFO`).
- Per-user key-prefix restrictions (e.g., `app:`) are enforced on both single-key and multi-key commands (`MSET`, `MGET`, `DEL`, `EXISTS`).
- Manage users live (admin-only): `ACL LIST`, `ACL WHOAMI`, `ACL SETUSER <user> <role> <pass> [prefix...]`, `ACL ROTATE <user> <new_pass>`, `ACL DELUSER <user>`.

### 3. Client-Side Envelope Encryption for Sensitive Values
Because AOF files and RAM store values as received, sensitive secrets (tokens, passkeys) should be encrypted **client-side** using `pyredis.crypto.ClientEnvelopeCipher` (`AES-256-GCM`) with keys held outside PyRedis (e.g., KMS/HSM). PyRedis stores, migrates, and persists only opaque `pyredis-enc:v1:...` ciphertext.

## Per-Shard AOF Backup & Restore Runbook

1. **Create a checksummed backup** (prefer after `BGREWRITEAOF` or graceful stop for a quiescent point-in-time snapshot):
   ```bash
   python3 -m pyredis.backup backup --data-dir ./cluster_data --output ./backups/snap.tar.gz
   ```
2. **Verify archive integrity** (validates SHA-256 of every shard `.aof` against `manifest.json`):
   ```bash
   python3 -m pyredis.backup verify --archive ./backups/snap.tar.gz
   ```
3. **Restore into a clean directory and restart the cluster:**
   ```bash
   python3 -m pyredis.backup restore --archive ./backups/snap.tar.gz --target-dir ./cluster_data_restored
   python3 -m pyredis.cluster --data-dir ./cluster_data_restored --min-shards 2
   ```

## Soak & Capacity Characterization

Run repeatable soak profiles with hardware/runtime metadata:
```bash
python3 -m pyredis.soak -H 127.0.0.1 -p 6379 --profile standard --scale-sequence 3,4,2
python3 -m pyredis.soak -H 127.0.0.1 -p 6379 --profile heavy --scale-sequence 3,4,2
```

## Cluster Architecture & Limitations

- **Application-level sharding proxy (not Redis Cluster protocol):** Presents a single RESP2 endpoint; does **not** implement native Redis Cluster 16,384 hash slots or `MOVED`/`ASK` client redirections.
- **Atomic live migration (`scale_up` / `scale_down`):** Uses an exclusive async Reader-Writer routing barrier to copy keys + remaining millisecond TTLs (`PTTL`) before atomically flipping the hash ring. Failed migrations abort cleanly with zero data loss.
- **Cross-shard multi-key operations:** `MSET`, `MGET`, multi-key `DEL`/`EXISTS`, `KEYS`, `DBSIZE`, and `FLUSHDB` execute via scatter-gather and are not cross-shard ACID transactions.

## AOF Durability Guarantees (`--appendfsync`)

| Policy | Flush / `fsync` Behavior | Durability Guarantee | Performance |
| :--- | :--- | :--- | :--- |
| `always` | `fsync()` after every mutating command | Strongest — zero acknowledged writes lost on power loss | Lowest write throughput |
| `everysec` *(default)* | Background `fsync()` once per second | Balanced — at most ~1 second of recent writes at risk | High throughput |
| `no` | Relies on OS kernel page-cache flushing | Process-crash safe once flushed to OS | Fastest write throughput |

## Running Tests

```bash
python3 -W error::ResourceWarning -W error::RuntimeWarning -m unittest discover -s tests -v
```
