# DepTrace — Version-Aware Software Supply-Chain & Blast-Radius Platform

DepTrace is a FastAPI, PostgreSQL, and Redis dependency-intelligence platform for analyzing software manifests and lockfiles, building **version-aware** dependency graphs (`PackageVersion` nodes), verifying version-scoped CVEs via Google OSV, quantifying downstream blast radius, computing a deterministic project health score, and generating evidence-grounded plain-English remediation reports.

---

## Key Capabilities

- **Version-Aware Dependency Graph (`PackageVersion` Nodes):** Models exact releases (`fastapi@0.100.0` vs `fastapi@0.115.0`) rather than collapsing packages by name alone, preserving multi-edges (`runtime`, `dev`, `optional`), version constraints, and environment markers.
- **PEP 440, SemVer & Lockfile Resolution:** Parses `requirements.txt`, `pyproject.toml` (PEP 621 / Poetry), `package.json`, and lockfiles (`poetry.lock`, `uv.lock`, `package-lock.json`). Distinguishes exact lockfile/pinned versions (`resolved`) from registry range inferences (`inferred`) and unresolved/incompatible constraints.
- **O(V + E) Dual-Engine Traversal:**
  - **Python In-Memory Engine:** Single reverse-BFS pass with parent tracking (`reconstruct_path_from_parents`) to build shortest dependency paths without per-node reruns, plus iterative cycle detection and Tarjan SCCs.
  - **PostgreSQL Recursive CTE:** `WITH RECURSIVE` over `package_versions` and `dependency_declarations.target_version_id` with cycle-safe path guards and separate graph-load vs traversal timing.
- **Durable Asynchronous Ingestion (`202 Accepted`):** `POST /api/v1/ingestion/start` persists a durable job in PostgreSQL and returns `202 Accepted`. A dedicated worker process (`app.workers.ingestion_worker`) claims jobs via `FOR UPDATE SKIP LOCKED`, enforces bounded concurrency/depth, applies exponential backoff on transient failures, recovers stale jobs after worker crashes, and bumps monotonic `GraphRevision` counters.
- **Measurable Redis Cache-Aside & Stampede Protection:** Revisioned cache keys (`graph:snapshot:{ecosystem}:rev{revision}:...`), per-key `asyncio.Lock` singleflight deduplication, hit/miss/error/latency tracking (`/api/v1/admin/cache/stats`), and automatic in-memory fallback when Redis is unavailable.
- **Deterministic 4-Dimension Health Score (`v2.0.0`):** Scores projects `0–100` across Security (40%), Dependency Integrity (25%), Version Freshness (20%), and Graph Stability (15% heuristic), with explicit coverage `%` and `provisional` marking if an OSV scan or resolution is incomplete.
- **Evidence-Grounded AI Remediation Layer:** Builds a strictly verified evidence catalog first, optionally invokes OpenAI or Gemini (`AI_PROVIDER`, `AI_API_KEY`), validates output against Pydantic schemas (rejecting hallucinated `evidence_id`s or unverified versions), and falls back cleanly to a deterministic plain-English report when unconfigured or on provider failure.
- **Granular DB-Backed RBAC & Step-Up Auth:** Enforces central `require_permission(...)` checks (`user`, `analyst`, `admin`, `super_admin`), strict `owner_id` project isolation, refresh-token rotation with family revocation on reuse, step-up authentication (`X-Step-Up-Token` or `current_password`) for role assignments, rate limiting, and non-secret `audit_logs`.

---

## Architecture Overview

### Graph Direction Convention
Every directed edge follows consumer-to-supplier flow:

$$\text{Dependent (Consumer)} \longrightarrow \text{Dependency (Supplier)}$$

Example across exact releases:
- `fastapi@0.115.0` $\longrightarrow$ `starlette@0.38.0` $\longrightarrow$ `anyio@4.4.0`
- `fastapi@0.100.0` $\longrightarrow$ `starlette@0.27.0`

- **Forward traversal** answers: *"What exact package versions does `fastapi@0.115.0` require?"*
- **Reverse traversal (Blast Radius)** answers: *"If `starlette@0.27.0` has a CVE or breaking regression, which exact releases (`fastapi@0.100.0`, excluding `fastapi@0.115.0`) and user projects break?"*

---

## Health Score Model (`v2.0.0`)

| Dimension | Weight | Basis | What It Evaluates |
|---|---:|---|---|
| Security | 40% | Verified facts | Version-matched OSV advisories weighted by severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`); incomplete OSV scans cap security score at `75` and mark the report `provisional` |
| Dependency Integrity | 25% | Verified facts | Broken/404 packages, incompatible constraints, unresolved or constraint-only dependencies |
| Version Freshness | 20% | Verified facts | PEP 440 / SemVer major, minor, and patch lag vs available stable releases |
| Graph Stability & Structural Risk | 15% | Heuristic | Circular dependency cycles, deep dependency chains, and peak blast-radius score |

Score bands: **90–100** `Excellent` · **75–89** `Good` · **60–74** `Needs Attention` · **40–59** `Poor` · **0–39** `Critical`.

---

## Granular RBAC Permission Matrix

Project ownership (`project.owner_id == current_user.id`) is enforced independently of RBAC permissions (`super_admin` is reserved for system administration).

| Role | Key Permissions |
|---|---|
| `guest` | `graph:read`, `vulnerability:read` |
| `user` | `guest` + `project:create`, `project:read_own`, `project:update_own`, `project:delete_own`, `analysis:run` |
| `analyst` | `user` + `graph:blast_radius`, `graph:compare_traversal`, `vulnerability:scan`, `report:export`, `ingestion:read` |
| `admin` | `analyst` + `ingestion:manage`, `user:manage`, `role:assign` (lower roles with step-up auth), `audit:read`, `cache:manage` |
| `super_admin` | `admin` + `role:assign_admin` (grant/revoke `admin` and `super_admin` with step-up auth; seeded only via env bootstrap) |

---

## Running Locally (Python + PostgreSQL)

1. Copy environment variables from [`.env.example`](.env.example) to `backend/.env` and configure `DATABASE_URL`, `DATABASE_URL_SYNC`, and a strong random `SECRET_KEY`.
2. Apply migrations and seed version-aware demo data:
   ```bash
   cd backend
   pip install -r requirements.txt
   alembic upgrade head
   python scripts/seed_demo_data.py
   ```
3. Start the API server and (in a second terminal) the ingestion worker:
   ```bash
   # Terminal 1 — API & SPA UI
   python -m uvicorn app.main:app --host 127.0.0.1 --port 8000

   # Terminal 2 — Durable background worker
   python -m app.workers.ingestion_worker
   ```
4. Open [http://localhost:8000](http://localhost:8000) (do not navigate to `0.0.0.0:8000` in browsers) or [http://localhost:8000/docs](http://localhost:8000/docs) for OpenAPI docs.

Demo accounts created by `scripts/seed_demo_data.py`:
- `developer` / `dev123` (`user`)
- `analyst` / `analyst123` (`analyst`)
- `admin` / `admin123` (`admin`)
- `superadmin` / `superadmin123` (`super_admin`, development demo only; use `SUPER_ADMIN_*` env vars in production)

---

## Running with Docker Compose

`docker-compose.yml` starts PostgreSQL 16, Redis 7, the FastAPI backend (`alembic upgrade head`, optional demo seeding, Uvicorn), and the durable ingestion `worker` using a non-root container (`backend/Dockerfile`):

```bash
docker compose up --build
```

For production deployments, set `ENVIRONMENT=production`, a strong `SECRET_KEY` (>= 32 chars), explicit `CORS_ORIGINS`, `SEED_DEMO_DATA=false`, and `POSTGRES_PASSWORD`.

---

## Deploying to Vercel (Serverless)

Vercel deployment uses [`vercel.json`](vercel.json), [`api/index.py`](api/index.py), and root [`requirements.txt`](requirements.txt):

1. Provision a managed PostgreSQL database (e.g., **Neon** or **Supabase**; Vercel Functions cannot connect to `localhost:5432`) and optionally **Upstash Redis** (`rediss://...`). If Redis is omitted, DepTrace falls back automatically to in-memory TTL caching.
2. Run Alembic migrations and optional seed data once from your local terminal against the cloud database:
   ```powershell
   cd backend
   $env:DATABASE_URL="postgresql://user:pass@your-cloud-host/neondb?sslmode=require"
   alembic upgrade head
   python scripts/seed_demo_data.py
   ```
3. Import the GitHub repository into **Vercel** (or run `vercel --prod`) and set Environment Variables in Vercel Project Settings:
   - `ENVIRONMENT=production`
   - `DATABASE_URL` (your Neon/Supabase/Vercel Postgres connection string; `postgres://` and `?sslmode=require` are normalized automatically for `asyncpg` + `NullPool`)
   - `SECRET_KEY` (strong random secret, 32+ characters)
   - `REDIS_URL` *(optional Upstash `rediss://...` URL)*
   - `AI_PROVIDER`, `AI_API_KEY`, `AI_MODEL` *(optional)*
   - `SUPER_ADMIN_USERNAME`, `SUPER_ADMIN_EMAIL`, `SUPER_ADMIN_PASSWORD` *(optional bootstrap)*
4. Because Vercel Serverless has no background worker daemon, DepTrace automatically switches `INGESTION_EXECUTION_MODE` to `inline` when `VERCEL=1`, executing queued ingestion jobs within the request and recording durable rows in PostgreSQL.

---

## Load Testing (Locust) & Cache Benchmarking

`locustfile.py` models read-heavy `PublicExplorerUser`, `DeveloperUser`, and `SecurityAnalystUser` profiles without firing destructive admin or unbounded ingestion mutations.

Run via Docker Compose `loadtest` profile or local CLI:
```bash
# Docker Compose profile (UI at http://localhost:8089)
docker compose --profile loadtest up

# Headless CLI example (50 users, 5/s spawn rate, 60s)
DEPTRACE_DEV_USER=developer DEPTRACE_DEV_PASS=dev123 \
DEPTRACE_ANALYST_USER=analyst DEPTRACE_ANALYST_PASS=analyst123 \
locust -f locustfile.py --host http://localhost:8000 --headless -u 50 -r 5 -t 60s
```

Reproduce cold-cache vs warm-cache latency & hit-ratio telemetry:
```bash
cd backend
python scripts/benchmark_cache.py --base-url http://localhost:8000 --iterations 20
```

---

## CI/CD & Docker Hub Publishing

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs on pull requests and pushes to `main`:
1. Static compilation & `ruff` checks (`backend/app`, `backend/scripts`, `backend/tests`, `locustfile.py`).
2. Clean PostgreSQL migration (`alembic upgrade head`) + seed verification.
3. Full `pytest` suite + PostgreSQL/Redis smoke verification.
4. Docker Buildx build check (no push on PRs).
5. On pushes to `main`, builds and pushes to Docker Hub tagged with `sha-<commit-sha>` and `latest`.

Configure these GitHub repository settings under **Settings → Secrets and variables → Actions**:
- Secret `DOCKERHUB_USERNAME`: Your Docker Hub username.
- Secret `DOCKERHUB_TOKEN`: A Docker Hub Personal Access Token with Read & Write permissions.
- Optional variable `DOCKERHUB_IMAGE`: Custom `namespace/repo` override (defaults to `<DOCKERHUB_USERNAME>/deptrace`).

Pull a published image later with:
```bash
docker pull <dockerhub-username>/deptrace:latest
```

---

## Automated Tests

Run the full test suite (119 tests across graph algorithms, version resolution, lockfiles, ingestion worker/retries, RBAC anti-escalation, step-up auth, token reuse revocation, Redis fallback, OSV matching, Health Score v2, and AI schema/evidence fallback):

```bash
cd backend
python -m pytest tests/ -v
```

---

## Current Operational Notes & Boundaries

- Lockfile parsing supports `poetry.lock`, `uv.lock`, and `package-lock.json`; range-only manifests use registry inference (`inferred`) and mark resolution coverage transparently rather than guessing installed state.
- Google OAuth step-up re-authentication verifies ID tokens via Google's `tokeninfo` endpoint (`GOOGLE_CLIENT_ID` required). External OSV, PyPI, npm, and AI provider calls depend on outbound network access / API keys (`AI_API_KEY` optional; deterministic fallback stays active when unset).
- Automated container deployment to a cloud host is outside the CI scope (CI builds and publishes tagged images to Docker Hub).
