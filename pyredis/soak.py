"""Concurrent Soak & Capacity Characterization Runner (`python -m pyredis.soak`).

Drives sustained concurrent client traffic (SET, GET, TTL) across configurable
profiles (`smoke`, `standard`, `heavy`, or custom flags), supports TLS and
named-user AUTH, records hardware/runtime metadata for repeatable baselines,
and verifies 100% of expected keys, values, and remaining TTLs afterward.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import platform
import ssl
import sys
import time
from dataclasses import dataclass

from . import __version__
from .client import AsyncPyRedisClient
from .protocol import RESPError
from .security import build_client_ssl_context

SOAK_PROFILES: dict[str, dict[str, int]] = {
    "smoke": {"clients": 4, "keys_per_client": 50, "rounds": 2},
    "standard": {"clients": 12, "keys_per_client": 200, "rounds": 3},
    "heavy": {"clients": 24, "keys_per_client": 400, "rounds": 4},
}


@dataclass
class SoakReport:
    total_ops: int
    errors: int
    verified_keys: int
    mismatched_keys: int
    scale_transitions: int
    elapsed_seconds: float
    latencies_ms: list[float]
    profile: str = "custom"

    @property
    def rps(self) -> float:
        return self.total_ops / self.elapsed_seconds if self.elapsed_seconds > 0 else 0.0

    def percentile(self, pct: float) -> float:
        if not self.latencies_ms:
            return 0.0
        s = sorted(self.latencies_ms)
        return s[min(len(s) - 1, int(len(s) * (pct / 100.0)))]

    def format_summary(self) -> str:
        return (
            "====== PyRedis Soak & Baseline Report ======\n"
            f"  pyredis_version:   {__version__}\n"
            f"  python_version:    {platform.python_version()}\n"
            f"  platform:          {platform.system()} {platform.release()} ({platform.machine()})\n"
            f"  cpu_count:         {os.cpu_count()}\n"
            f"  profile:           {self.profile}\n"
            f"  elapsed:           {self.elapsed_seconds:.2f}s\n"
            f"  total_ops:         {self.total_ops} ({self.rps:.1f} ops/sec)\n"
            f"  errors:            {self.errors}\n"
            f"  scale_transitions: {self.scale_transitions}\n"
            f"  verified_keys:     {self.verified_keys}\n"
            f"  mismatched_keys:   {self.mismatched_keys}\n"
            f"  p50_latency_ms:    {self.percentile(50.0):.3f}\n"
            f"  p95_latency_ms:    {self.percentile(95.0):.3f}\n"
            f"  p99_latency_ms:    {self.percentile(99.0):.3f}\n"
            f"  max_latency_ms:    {self.percentile(100.0):.3f}\n"
        )


async def run_soak(
    host: str,
    port: int,
    *,
    num_clients: int = 8,
    keys_per_client: int = 60,
    rounds: int = 2,
    scale_sequence: list[int] | None = None,
    username: str | None = None,
    password: str | None = None,
    ssl_context: ssl.SSLContext | None = None,
    key_prefix: str = "soak",
    profile: str = "custom",
) -> SoakReport:
    """Run concurrent SET/GET/TTL workload with optional live cluster scaling."""
    expected: dict[str, bytes] = {}
    ttl_keys: set[str] = set()
    latencies: list[float] = []
    total_ops = 0
    errors = 0
    scale_transitions = 0

    stop_scaling = asyncio.Event()

    async def worker(worker_id: int) -> tuple[int, int, list[float]]:
        ops = 0
        errs = 0
        local_lat: list[float] = []
        async with AsyncPyRedisClient(
            host, port, username=username, password=password, ssl_context=ssl_context
        ) as client:
            for r in range(rounds):
                for i in range(keys_per_client):
                    k = f"{key_prefix}:w{worker_id}:k{i}"
                    v = f"val-w{worker_id}-k{i}-r{r}".encode("ascii")
                    t0 = time.perf_counter()
                    try:
                        if i % 10 == 0:
                            res = await client.execute("SET", k, v, "EX", "180")
                            ttl_keys.add(k)
                        else:
                            res = await client.execute("SET", k, v)
                        if res != "OK":
                            errs += 1
                        else:
                            expected[k] = v
                        ops += 1

                        got = await client.execute("GET", k)
                        ops += 1
                        if got != v:
                            errs += 1
                    except Exception:
                        errs += 1
                    local_lat.append((time.perf_counter() - t0) * 1000.0)
        return ops, errs, local_lat

    async def scaler() -> int:
        if not scale_sequence:
            return 0
        transitions = 0
        async with AsyncPyRedisClient(
            host, port, username=username, password=password, ssl_context=ssl_context
        ) as admin:
            idx = 0
            while not stop_scaling.is_set() and idx < len(scale_sequence):
                target = scale_sequence[idx]
                idx += 1
                res = await admin.execute("CLUSTER", "SCALE", str(target))
                if not isinstance(res, RESPError):
                    transitions += 1
                await asyncio.sleep(0.05)
        return transitions

    t_start = time.perf_counter()
    scaler_task = asyncio.create_task(scaler())
    worker_results = await asyncio.gather(*[worker(w) for w in range(num_clients)])
    stop_scaling.set()
    scale_transitions = await scaler_task
    elapsed = time.perf_counter() - t_start

    for ops, errs, lats in worker_results:
        total_ops += ops
        errors += errs
        latencies.extend(lats)

    verified = 0
    mismatched = 0
    async with AsyncPyRedisClient(
        host, port, username=username, password=password, ssl_context=ssl_context
    ) as verifier:
        for k, exp_v in expected.items():
            got = await verifier.execute("GET", k)
            if got != exp_v:
                mismatched += 1
                continue
            if k in ttl_keys:
                ttl = await verifier.execute("TTL", k)
                if not isinstance(ttl, int) or ttl <= 0:
                    mismatched += 1
                    continue
            verified += 1

    return SoakReport(
        total_ops=total_ops,
        errors=errors,
        verified_keys=verified,
        mismatched_keys=mismatched,
        scale_transitions=scale_transitions,
        elapsed_seconds=elapsed,
        latencies_ms=latencies,
        profile=profile,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pyredis-soak",
        description="Concurrent soak & baseline characterization runner for PyRedis",
    )
    parser.add_argument("-H", "--host", default="127.0.0.1")
    parser.add_argument("-p", "--port", type=int, default=6379)
    parser.add_argument("-u", "--user", default=None)
    parser.add_argument("-a", "--password", default=None)
    parser.add_argument("--tls", action="store_true")
    parser.add_argument("--tls-ca", default=None)
    parser.add_argument("--tls-insecure", action="store_true")
    parser.add_argument("--profile", choices=tuple(SOAK_PROFILES), default=None)
    parser.add_argument("-c", "--clients", type=int, default=None, help="Concurrent worker clients")
    parser.add_argument("-k", "--keys-per-client", type=int, default=None, help="Keys per worker")
    parser.add_argument("-r", "--rounds", type=int, default=None, help="Write/read rounds per worker")
    parser.add_argument(
        "--scale-sequence",
        default="",
        help="Optional comma-separated CLUSTER SCALE targets during soak (e.g. 3,4,2)",
    )
    args = parser.parse_args(argv)

    preset = SOAK_PROFILES[args.profile] if args.profile else {"clients": 8, "keys_per_client": 100, "rounds": 2}
    clients = args.clients if args.clients is not None else preset["clients"]
    keys = args.keys_per_client if args.keys_per_client is not None else preset["keys_per_client"]
    rounds = args.rounds if args.rounds is not None else preset["rounds"]

    ssl_ctx = None
    if args.tls or args.tls_ca or args.tls_insecure:
        ssl_ctx = build_client_ssl_context(cafile=args.tls_ca, insecure=args.tls_insecure)

    seq = [int(x.strip()) for x in args.scale_sequence.split(",") if x.strip()] or None
    report = asyncio.run(
        run_soak(
            args.host,
            args.port,
            num_clients=clients,
            keys_per_client=keys,
            rounds=rounds,
            scale_sequence=seq,
            username=args.user,
            password=args.password,
            ssl_context=ssl_ctx,
            profile=args.profile or "custom",
        )
    )
    print(report.format_summary())
    return 0 if (report.errors == 0 and report.mismatched_keys == 0) else 1


if __name__ == "__main__":
    sys.exit(main())
