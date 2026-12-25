"""Reproducible cold-cache vs warm-cache latency & hit-ratio benchmark for DepTrace.

Usage (against running Docker/Uvicorn server with Redis):
    python scripts/benchmark_cache.py --base-url http://localhost:8000 --iterations 25

Usage (in-process ASGI benchmark without external server):
    python scripts/benchmark_cache.py --in-process --iterations 20
"""

import argparse
import asyncio
import os
import statistics
import sys
import time
from typing import Any

import httpx

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))


async def _run_benchmark(
    client: httpx.AsyncClient,
    username: str,
    password: str,
    ecosystem: str,
    iterations: int,
) -> dict[str, Any]:
    login_resp = await client.post(
        "/api/v1/auth/login",
        json={"username_or_email": username, "password": password},
    )
    if login_resp.status_code != 200:
        raise RuntimeError(f"Login failed ({login_resp.status_code}): {login_resp.text}")
    token = login_resp.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # Warm-up login check and discover a target version node for blast radius
    topo_probe = await client.get(f"/api/v1/graph/topology?ecosystem={ecosystem}&limit=100")
    topo_probe.raise_for_status()
    nodes = topo_probe.json().get("nodes", [])
    target_id = nodes[-1]["id"] if nodes else None

    # Clear Redis/memory cache before cold run (best-effort if admin/super_admin, else skip)
    await client.post("/api/v1/admin/cache/flush", headers=headers)

    # Cold cache pass
    cold_topo_start = time.perf_counter()
    cold_topo = await client.get(f"/api/v1/graph/topology?ecosystem={ecosystem}&limit=100")
    cold_topo.raise_for_status()
    cold_topo_ms = (time.perf_counter() - cold_topo_start) * 1000

    cold_blast_ms: float | None = None
    if target_id:
        cold_blast_start = time.perf_counter()
        cold_blast = await client.get(
            f"/api/v1/graph/blast-radius/{target_id}?max_depth=6&algorithm=bfs",
            headers=headers,
        )
        cold_blast.raise_for_status()
        cold_blast_ms = (time.perf_counter() - cold_blast_start) * 1000

    # Warm cache passes
    warm_topo_samples: list[float] = []
    warm_blast_samples: list[float] = []
    for _ in range(iterations):
        t0 = time.perf_counter()
        r = await client.get(f"/api/v1/graph/topology?ecosystem={ecosystem}&limit=100")
        r.raise_for_status()
        warm_topo_samples.append((time.perf_counter() - t0) * 1000)

        if target_id:
            t1 = time.perf_counter()
            rb = await client.get(
                f"/api/v1/graph/blast-radius/{target_id}?max_depth=6&algorithm=bfs",
                headers=headers,
            )
            rb.raise_for_status()
            warm_blast_samples.append((time.perf_counter() - t1) * 1000)

    stats_resp = await client.get("/api/v1/admin/cache/stats", headers=headers)
    stats = stats_resp.json() if stats_resp.status_code == 200 else {}

    return {
        "ecosystem": ecosystem,
        "target_node": target_id,
        "iterations": iterations,
        "topology_cold_ms": round(cold_topo_ms, 2),
        "topology_warm_median_ms": round(statistics.median(warm_topo_samples), 2),
        "topology_warm_p95_ms": round(
            sorted(warm_topo_samples)[max(0, int(len(warm_topo_samples) * 0.95) - 1)], 2
        ),
        "blast_cold_ms": round(cold_blast_ms, 2) if cold_blast_ms is not None else None,
        "blast_warm_median_ms": (
            round(statistics.median(warm_blast_samples), 2) if warm_blast_samples else None
        ),
        "cache_stats": stats,
    }


async def main() -> None:
    parser = argparse.ArgumentParser(description="DepTrace cold-vs-warm cache benchmark")
    parser.add_argument("--base-url", default="http://localhost:8000", help="Target server base URL")
    parser.add_argument("--in-process", action="store_true", help="Run against in-process FastAPI ASGI app")
    parser.add_argument("--username", default="admin", help="Username (admin gives cache stats & clear)")
    parser.add_argument("--password", default="admin123", help="Password")
    parser.add_argument("--ecosystem", default="pypi", help="Ecosystem to benchmark")
    parser.add_argument("--iterations", type=int, default=20, help="Warm-cache iterations")
    args = parser.parse_args()

    if args.in_process:
        from app.db.database import close_db, init_db
        from app.main import app
        from app.redis.client import cache_manager

        await init_db()
        await cache_manager.init()
        try:
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://benchmark") as client:
                result = await _run_benchmark(
                    client, args.username, args.password, args.ecosystem, args.iterations
                )
        finally:
            await cache_manager.close()
            await close_db()
    else:
        async with httpx.AsyncClient(base_url=args.base_url, timeout=30.0) as client:
            result = await _run_benchmark(
                client, args.username, args.password, args.ecosystem, args.iterations
            )

    print("=== DepTrace Cache Benchmark (Measured) ===")
    for k, v in result.items():
        print(f"  {k}: {v}")


if __name__ == "__main__":
    asyncio.run(main())
