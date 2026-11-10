# DepTrace — Open-Source Dependency Intelligence & Software Supply-Chain Blast Radius Analyzer

DepTrace is an open-source dependency intelligence and software supply-chain observability platform. It allows engineers, security analysts, and platform teams to upload dependency manifests, pinpoint broken packages, detect security advisories via Google OSV, and simulate cascading failure blast radii across downstream systems.

---

## 🚀 Key Highlights & Architectural Strengths

- **Unified Multi-Format Manifest Ingestion:** Automatically parses and validates `requirements.txt` (PEP 508), `pyproject.toml` (PEP 621 & Poetry), and Node.js `package.json`.
- **Broken Dependency Triage:** Detects missing registry packages (PyPI / npm 404s), invalid version constraints, and unresolvable dependencies with actionable remediation advice.
- **Dual-Engine Graph Traversal:** 
  - **Database Layer:** PostgreSQL Recursive Common Table Expressions (`WITH RECURSIVE`) with cycle prevention via array path checks.
  - **Application Layer:** Pure in-memory adjacency list with Breadth-First Search (BFS), Depth-First Search (DFS), Tarjan's Strongly Connected Components (SCC) for circular loop detection, and Kahn's topological sort.
- **Systemic Blast Radius Simulation:** Quantifies the downstream blast radius score ($0.0 - 1.0$) of any compromised component, listing all direct and transitive downstream microservices impacted.
- **Live Google OSV Vulnerability Scanner:** Asynchronously queries the Google Open Source Vulnerabilities (OSV) database for CVE / GHSA advisories with CVSS scores, affected releases, and fixed version recommendations.
- **Enterprise Authentication & RBAC:** Production-grade bcrypt password hashing with short-lived JWT access tokens and long-lived refresh tokens.
- **Resilient Redis Caching:** Redis caching layer featuring automatic, graceful in-memory TTL degradation—the backend never crashes if Redis is offline in local development.
- **Futuristic Cyber-Observability Dashboard:** Built-in interactive SVG/Canvas graph viewer, live telemetry status, and drag-and-drop manifest analyzer served directly at `http://localhost:8000`.

---

## ⚠️ Important Note: Accessing the Web Application

When starting Uvicorn with `--host 0.0.0.0`, the terminal outputs `Uvicorn running on http://0.0.0.0:8000`. 
`0.0.0.0` is a network bind address (meaning "listen on all network interfaces"), but modern web browsers (Chrome, Edge, Firefox, Brave) **block direct navigation to `http://0.0.0.0:8000`** with:
```
Failed to Load Page: ERR_ADDRESS_INVALID (-108)
```
### ✅ Correct URLs to open in your browser:
- **Interactive Cyber Dashboard:** [http://localhost:8000](http://localhost:8000) or [http://127.0.0.1:8000](http://127.0.0.1:8000)
- **Interactive Swagger OpenAPI Docs:** [http://localhost:8000/docs](http://localhost:8000/docs)
- **ReDoc Documentation:** [http://localhost:8000/redoc](http://localhost:8000/redoc)

---

## 🛠️ Technology Stack

- **Language:** Python 3.12+
- **Framework:** FastAPI (v0.115+)
- **Database:** PostgreSQL (with `asyncpg` async driver & `psycopg2` sync migrations)
- **ORM & Migrations:** SQLAlchemy 2.0 & Alembic
- **Caching & Queues:** Redis (with `redis.asyncio` & in-memory graceful fallback)
- **Security:** PyJWT & bcrypt (Argon2-ready, RFC 7519 compliant)
- **External Integrations:** Google OSV REST API & PyPI JSON API
- **Testing:** Pytest (89 tests, 100% passing across unit, repository, and API suites)
- **Frontend:** Responsive Cyberpunk-Observability SPA (Zero-build ES modules, interactive SVG canvas graph, live telemetry)
- **Containerization:** Docker & Docker Compose (PostgreSQL 16, Redis 7, DepTrace Backend)

---

## 💻 How to Run

### Option 1: Run Locally with Python & PostgreSQL

1. **Activate your Python environment:**
   ```powershell
   cd backend
   ```

2. **Verify `.env` configuration:**
   Ensure `backend/.env` has your PostgreSQL connection string:
   ```env
   DATABASE_URL=postgresql+asyncpg://postgres:<your_password>@localhost:5432/deptrace
   DATABASE_URL_SYNC=postgresql+psycopg2://postgres:<your_password>@localhost:5432/deptrace
   SECRET_KEY=change-me-to-a-random-secret-key
   REDIS_URL=redis://localhost:6379/0
   ```

3. **Apply Database Migrations:**
   ```powershell
   alembic upgrade head
   ```

4. **Seed Demonstration Data (19 packages & 20 dependency declarations):**
   ```powershell
   python scripts/seed_demo_data.py
   ```

5. **Start the DepTrace Server:**
   ```powershell
   python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
   ```

6. **Open in Browser:**
   Navigate to [http://localhost:8000](http://localhost:8000) for the futuristic dashboard, or [http://localhost:8000/docs](http://localhost:8000/docs) for the API documentation.

---

### Option 2: Run with Docker Compose (Zero Configuration)

Run PostgreSQL, Redis, database migrations, seed data, and the backend with a single command:
```bash
docker-compose up --build
```
Once booted, visit [http://localhost:8000](http://localhost:8000).

---

## 🧪 Running Automated Tests

Run the complete 89-test suite:
```powershell
cd backend
python -m pytest tests/ -v
```

All 89 tests execute in under 35 seconds, covering:
- Authentication & JWT token issuance/refresh (`test_auth.py`)
- In-memory graph algorithms & cycle detection (`test_graph_engine.py`)
- Graph API endpoints & CTE traversals (`test_graph_api.py`)
- Project manifest parsers (`test_parsers.py`)
- Project upload, broken dependency triage, & graph responses (`test_projects_api.py`)
- Redis cache & graceful degradation (`test_redis_cache.py`)
- Google OSV vulnerability scanning (`test_vulnerabilities.py`)
- Package search & ingestion idempotency (`test_packages.py`, `test_ingestion.py`)

---

## 📊 Architectural Conventions

### Edge Direction
Relationships follow the software dependency flow:
$$\text{Dependent (Consumer)} \longrightarrow \text{Dependency (Supplier)}$$
*Example:* `fastapi` $\longrightarrow$ `starlette` $\longrightarrow$ `anyio` $\longrightarrow$ `idna`
- **Forward Traversal:** Answers *"What does this component need to function?"*
- **Reverse Traversal (Blast Radius):** Answers *"If this package is backdoored or deprecated, which customer-facing systems break?"*

### PostgreSQL Recursive CTE vs Python In-Memory BFS
DepTrace implements both traversal models and includes a live benchmarking endpoint (`GET /api/v1/graph/compare/{package_id}`):
1. **PostgreSQL Recursive CTE:** Runs entirely inside the database engine using SQL `WITH RECURSIVE`, keeping data transfers minimal. Uses array concatenation (`ARRAY[id]`) to prevent infinite recursion on cyclic loops.
2. **In-Memory Graph Engine:** Uses custom adjacency lists with double-ended queues (`collections.deque`), optimized for high-throughput in-memory evaluations.
