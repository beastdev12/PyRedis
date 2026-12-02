# PyRedis Project Progress Report

**Report date:** 2026-11-27  
**Reviewed version:** 0.3.4  
**Scope reference:** `PyRedis Synopsis.txt`

## Executive summary

PyRedis has implemented the Synopsis's central in-memory database objectives: an asyncio TCP server, RESP2 framing, dict-backed key/value storage, TTL expiration, and AOF durability. The current project has expanded materially beyond the original six-week prototype scope: it now includes an application-level sharding proxy, process-based workers, online key/TTL migration, health recovery, AOF rewrite/recovery, and concurrent soak tooling.

The latest recorded verification is strong for functional correctness: **35 unit/integration tests passed** with runtime and resource warnings promoted to errors. A live soak recorded **14,400 operations across 2,400 keys, three scale transitions, zero errors, and zero mismatches**. These results establish a solid functional baseline, but they are not a production performance certification or a substitute for security review.

## Scope analysis

The Synopsis frames PyRedis as an educational, lightweight Redis-like in-memory key-value store. Its core objectives are asynchronous network I/O, RESP parsing, O(1)-average key access, heap-based TTL expiration, and AOF durability. Those objectives are present in the current codebase and are supported by unit and integration tests.

The project has evolved into a broader service. The v0.3.4 README correctly describes clustering as an **application-level sharding proxy**, not native Redis Cluster protocol support. This distinction matters: clients connect to one PyRedis endpoint, but native 16,384-slot routing and MOVED/ASK redirections are not implemented. The README also documents that cross-shard multi-key operations are scatter-gather, not ACID transactions.

The Synopsis's future enhancements—complex data types, RDB snapshots, primary/replica streaming, and LRU eviction—remain future scope. Current authentication is a shared password; it is not a named-user ACL system. TLS and secret-at-rest key management are also not currently part of the documented implementation.

## Capability status

| Area | Status | Evidence / notes |
|---|---|---|
| Async TCP server and RESP2 subset | Implemented | Parser/integration tests cover RESP types, fragments, malformed frames, and client commands. |
| Core key/value commands | Implemented | Storage and TCP tests cover CRUD, counters, multi-key operations, and diagnostics. |
| TTL expiration | Implemented | Passive and active expiry tests use the min-heap expiration manager. |
| AOF persistence and recovery | Implemented | Tests cover replay, crash recovery, rollback on append failure, fsync backends, truncated tails, and rewrite. |
| CLI and client | Implemented | Warning-free module entrypoint is tested. |
| Application-level sharding | Implemented | Consistent hashing, process/in-process modes, and cluster commands are available. |
| Live resharding | Implemented | Tests verify key/TTL migration, concurrent writes, and failed migration behavior. |
| Health recovery/degraded reporting | Implemented | Cluster tests exercise replacement success/failure and degraded state. |
| Benchmark and soak tooling | Implemented | Latest soak: 14.4k operations, 2.4k keys, 0 errors/mismatches. |
| Native Redis Cluster protocol | Out of scope currently | No native hash-slot/MOVED/ASK behavior; see README limitations. |
| RDB, replication, complex types, eviction | Future work | Listed in the Synopsis roadmap; no current implementation evidence. |
| TLS and per-user ACLs | Security gap / future work | Shared password only; no documented TLS or key-prefix/command role system. |

## Verification record

- **Automated tests:** `python -W error::ResourceWarning -W error::RuntimeWarning -m unittest discover -s tests -v` — 35 passed.
- **Live cluster soak:** `python -m pyredis.soak -H 127.0.0.1 -p 6379 -c 12 -k 200 -r 3 --scale-sequence 3,4,2` — 14,400 ops, 0 errors, 3 scale transitions, 2,400 keys verified, 0 mismatches. Recorded p95 4.899 ms and p99 22.873 ms on this local run; hardware and runtime context should accompany any comparison.
- **Deployment:** v0.3.4 process-mode cluster at localhost:6379, AOF enabled in `cluster_data`; two shards healthy after the soak. This data directory contains live deployment data and should be preserved unless an intentional reset is planned.

## Risks and gaps

1. **Security boundary:** A shared AUTH password does not provide user isolation. TLS, named users, command/key-prefix ACLs, credential rotation, and auditing are not implemented/documented as current capabilities.
2. **Sensitive values:** AOF and memory contain values as written. If PyRedis stores passkeys or tokens, add authenticated envelope encryption with keys outside the AOF/process boundary; if operators must not see plaintext, use client-side encryption or a separately controlled decryption service. SHA-256 is a hash, not encryption, and a fast SHA-256 digest is not suitable for password storage.
3. **Cluster semantics:** The sharding proxy is not native Redis Cluster and multi-key commands are not transactional across shards. Client and application expectations must match this.
4. **Performance claims:** The Synopsis mentions microsecond operations and very large datasets, but current benchmark numbers are local smoke/soak measurements, not controlled evidence for those claims. Establish repeatable baselines and memory/load limits before making capacity commitments.
5. **Operations:** Per-shard AOF backup/restore, disaster recovery objectives, and long-duration stability should be validated and documented.

## Recommended next milestones

1. **Security design:** decide whether PyRedis is localhost-only/educational or intended to handle sensitive production data. For the latter, implement TLS plus named identities and least-privilege ACLs before remote exposure.
2. **Durability operations:** document backup/restore and validate recovery across all shard AOFs, including replacement and interrupted migration scenarios.
3. **Performance characterization:** run repeatable longer tests at increasing key and client counts; report hardware, throughput, latency percentiles, memory, and error rates.
4. **Protocol/product decision:** explicitly decide if native Redis Cluster interoperability is required. If yes, scope slots and redirections as a separate major feature; otherwise maintain the current proxy limitation in all user docs.
5. **Future features:** evaluate RDB, replication, data types, and eviction only after the target use case and acceptance criteria are set.

## Overall assessment

**Project status: Core prototype complete; expanded cluster functionality implemented and passing current tests; operational/security hardening and production validation remain in progress.** The code is a useful educational and local deployment project with meaningful correctness coverage. Avoid positioning it as a production Redis replacement until security controls, recovery operations, and sustained performance have been independently validated.
