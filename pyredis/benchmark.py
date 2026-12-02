"""Built-in Async Load & Latency Benchmark Tool (`python -m pyredis.benchmark`).

Generates analytical reports modeled after `redis-benchmark` (requests/sec,
p50/p95/p99/max latency in milliseconds, and error counts) across concurrent
TCP clients.
"""

from __future__ import annotations

import argparse
import asyncio
import sys
import time
from dataclasses import dataclass

from .client import AsyncPyRedisClient


@dataclass
class BenchmarkResult:
    operation: str
    requests: int
    clients: int
    payload_bytes: int
    elapsed_seconds: float
    latencies_ms: list[float]
    errors: int

    @property
    def rps(self) -> float:
        return self.requests / self.elapsed_seconds if self.elapsed_seconds > 0 else 0.0

    def percentile(self, pct: float) -> float:
        if not self.latencies_ms:
            return 0.0
        sorted_lat = sorted(self.latencies_ms)
        idx = min(len(sorted_lat) - 1, int(len(sorted_lat) * (pct / 100.0)))
        return sorted_lat[idx]

    def format_report(self, host: str, port: int) -> str:
        lines = [
            f"====== {self.operation} ======",
            f"  {self.requests} requests completed in {self.elapsed_seconds:.2f} seconds",
            f"  {self.clients} parallel clients",
            f"  {self.payload_bytes} bytes payload",
            f"  errors: {self.errors}",
            f'  host configuration "tcp://{host}:{port}"',
            "",
            f"  50.00% <= {self.percentile(50.0):.3f} milliseconds",
            f"  95.00% <= {self.percentile(95.0):.3f} milliseconds",
            f"  99.00% <= {self.percentile(99.0):.3f} milliseconds",
            f"  100.00% <= {self.percentile(100.0):.3f} milliseconds",
            f"  {self.rps:.2f} requests per second",
        ]
        return "\n".join(lines)


async def run_benchmark(
    host: str,
    port: int,
    operation: str,
    total_requests: int = 10_000,
    num_clients: int = 50,
    payload_bytes: int = 16,
    password: str | None = None,
) -> BenchmarkResult:
    op = operation.upper()
    payload = b"x" * payload_bytes
    per_client = total_requests // num_clients
    remainder = total_requests % num_clients

    latencies: list[float] = []
    errors = 0

    async def worker(worker_id: int, count: int) -> tuple[list[float], int]:
        local_lat: list[float] = []
        local_err = 0
        key = f"bench:{worker_id}".encode("ascii")
        async with AsyncPyRedisClient(host, port, password=password) as client:
            if op == "GET":
                await client.execute("SET", key, payload)
            for i in range(count):
                t0 = time.perf_counter()
                try:
                    if op == "SET":
                        await client.execute("SET", f"bench:{worker_id}:{i % 100}", payload)
                    elif op == "GET":
                        await client.execute("GET", key)
                    elif op == "PING":
                        await client.execute("PING")
                    else:
                        raise ValueError(f"Unsupported benchmark operation: {op}")
                except Exception:
                    local_err += 1
                local_lat.append((time.perf_counter() - t0) * 1000.0)
        return local_lat, local_err

    t_start = time.perf_counter()
    tasks = [
        asyncio.create_task(worker(w, per_client + (1 if w < remainder else 0)))
        for w in range(num_clients)
    ]
    results = await asyncio.gather(*tasks)
    elapsed = time.perf_counter() - t_start

    for local_lat, local_err in results:
        latencies.extend(local_lat)
        errors += local_err

    return BenchmarkResult(
        operation=op,
        requests=total_requests,
        clients=num_clients,
        payload_bytes=payload_bytes,
        elapsed_seconds=elapsed,
        latencies_ms=latencies,
        errors=errors,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pyredis-benchmark",
        description="Async load & latency benchmark for PyRedis",
    )
    parser.add_argument("-H", "--host", default="127.0.0.1")
    parser.add_argument("-p", "--port", type=int, default=6379)
    parser.add_argument("-a", "--password", default=None)
    parser.add_argument("-n", "--requests", type=int, default=10_000, help="Total requests per test")
    parser.add_argument("-c", "--clients", type=int, default=50, help="Concurrent TCP clients")
    parser.add_argument("-d", "--data-size", type=int, default=16, help="Payload size in bytes")
    parser.add_argument("-t", "--tests", default="set,get", help="Comma-separated ops (set,get,ping)")
    args = parser.parse_args(argv)

    async def _run() -> None:
        for op in [t.strip() for t in args.tests.split(",") if t.strip()]:
            res = await run_benchmark(
                args.host,
                args.port,
                op,
                total_requests=args.requests,
                num_clients=args.clients,
                payload_bytes=args.data_size,
                password=args.password,
            )
            print(res.format_report(args.host, args.port))
            print()

    asyncio.run(_run())
    return 0


if __name__ == "__main__":
    sys.exit(main())
