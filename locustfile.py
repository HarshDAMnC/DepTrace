"""Locust load testing suite for DepTrace.

User profiles model realistic read-heavy platform traffic without firing
destructive administrative or unbounded ingestion mutations at high frequency:
1. PublicExplorerUser  - Unauthenticated reads (health, topology, suggest, OSV).
2. DeveloperUser       - Authenticated developer listing own projects and graphs.
3. SecurityAnalystUser - Analyst running versioned traversals & blast radius (BFS/CTE).

Environment variables:
    DEPTRACE_DEV_USER       Developer username/email (default: developer)
    DEPTRACE_DEV_PASS       Developer password (default: dev123)
    DEPTRACE_ANALYST_USER   Analyst username/email (default: analyst)
    DEPTRACE_ANALYST_PASS   Analyst password (default: analyst123)
    DEPTRACE_ECOSYSTEM      Target ecosystem filter (default: pypi)
"""

import os
import random
from locust import HttpUser, between, task

DEV_USER = os.getenv("DEPTRACE_DEV_USER", "developer")
DEV_PASS = os.getenv("DEPTRACE_DEV_PASS", "dev123")
ANALYST_USER = os.getenv("DEPTRACE_ANALYST_USER", "analyst")
ANALYST_PASS = os.getenv("DEPTRACE_ANALYST_PASS", "analyst123")
ECOSYSTEM = os.getenv("DEPTRACE_ECOSYSTEM", "pypi")


class PublicExplorerUser(HttpUser):
    """Unauthenticated traffic hitting public topology, autocomplete, and OSV endpoints."""

    weight = 3
    wait_time = between(0.4, 1.5)

    @task(2)
    def health_check(self):
        self.client.get("/health", name="GET /health")

    @task(5)
    def get_topology(self):
        self.client.get(
            f"/api/v1/graph/topology?ecosystem={ECOSYSTEM}&limit=100",
            name="GET /api/v1/graph/topology",
        )

    @task(4)
    def suggest_packages(self):
        prefix = random.choice(["fa", "st", "an", "req", "ur", "py"])
        self.client.get(
            f"/api/v1/packages/suggest?q={prefix}&ecosystem={ECOSYSTEM}",
            name="GET /api/v1/packages/suggest",
        )

    @task(3)
    def search_packages(self):
        self.client.get(
            f"/api/v1/packages/search?ecosystem={ECOSYSTEM}&page=1&page_size=20",
            name="GET /api/v1/packages/search",
        )

    @task(2)
    def lookup_osv_cached(self):
        pkg, ver = random.choice(
            [
                ("urllib3", "1.26.4"),
                ("fastapi", "0.115.0"),
                ("requests", "2.32.3"),
                ("starlette", "0.38.0"),
            ]
        )
        self.client.get(
            f"/api/v1/vulnerabilities/package/{pkg}?ecosystem=PyPI&version={ver}",
            name="GET /api/v1/vulnerabilities/package/{pkg}",
        )


class DeveloperUser(HttpUser):
    """Authenticated developer viewing projects, project graphs, and summary metrics."""

    weight = 2
    wait_time = between(0.8, 2.5)
    token: str | None = None
    project_ids: list[str] = []

    def on_start(self):
        resp = self.client.post(
            "/api/v1/auth/login",
            json={"username_or_email": DEV_USER, "password": DEV_PASS},
            name="POST /api/v1/auth/login [user]",
        )
        if resp.status_code == 200:
            self.token = resp.json().get("access_token")
            proj_resp = self.client.get(
                "/api/v1/projects?limit=20",
                headers={"Authorization": f"Bearer {self.token}"},
                name="GET /api/v1/projects [seed]",
            )
            if proj_resp.status_code == 200:
                self.project_ids = [
                    item["id"] for item in proj_resp.json().get("items", []) if item.get("id")
                ]

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"} if self.token else {}

    @task(4)
    def list_projects(self):
        if not self.token:
            return
        self.client.get("/api/v1/projects?limit=20", headers=self._headers(), name="GET /api/v1/projects")

    @task(3)
    def project_summary(self):
        if not self.token:
            return
        self.client.get(
            "/api/v1/projects/summary",
            headers=self._headers(),
            name="GET /api/v1/projects/summary",
        )

    @task(4)
    def read_project_analysis_and_graph(self):
        if not self.token or not self.project_ids:
            return
        pid = random.choice(self.project_ids)
        self.client.get(
            f"/api/v1/projects/{pid}",
            headers=self._headers(),
            name="GET /api/v1/projects/{id}",
        )
        self.client.get(
            f"/api/v1/projects/{pid}/graph",
            headers=self._headers(),
            name="GET /api/v1/projects/{id}/graph",
        )


class SecurityAnalystUser(HttpUser):
    """Authenticated analyst executing version-aware blast radius & traversal benchmarks."""

    weight = 2
    wait_time = between(0.8, 2.0)
    token: str | None = None
    version_nodes: list[str] = []

    def on_start(self):
        resp = self.client.post(
            "/api/v1/auth/login",
            json={"username_or_email": ANALYST_USER, "password": ANALYST_PASS},
            name="POST /api/v1/auth/login [analyst]",
        )
        if resp.status_code == 200:
            self.token = resp.json().get("access_token")

        topo = self.client.get(
            f"/api/v1/graph/topology?ecosystem={ECOSYSTEM}&limit=50",
            name="GET /api/v1/graph/topology [seed]",
        )
        if topo.status_code == 200:
            self.version_nodes = [
                n["id"] for n in topo.json().get("nodes", []) if n.get("id")
            ]

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"} if self.token else {}

    @task(3)
    def package_version_graph(self):
        if not self.token or not self.version_nodes:
            return
        nid = random.choice(self.version_nodes)
        self.client.get(
            f"/api/v1/graph/package/{nid}?max_depth=4",
            headers=self._headers(),
            name="GET /api/v1/graph/package/{id}",
        )

    @task(4)
    def blast_radius_bfs(self):
        if not self.token or not self.version_nodes:
            return
        nid = random.choice(self.version_nodes)
        self.client.get(
            f"/api/v1/graph/blast-radius/{nid}?max_depth=6&algorithm=bfs",
            headers=self._headers(),
            name="GET /api/v1/graph/blast-radius/{id}?algorithm=bfs",
        )

    @task(4)
    def blast_radius_cte(self):
        if not self.token or not self.version_nodes:
            return
        nid = random.choice(self.version_nodes)
        self.client.get(
            f"/api/v1/graph/blast-radius/{nid}?max_depth=6&algorithm=cte",
            headers=self._headers(),
            name="GET /api/v1/graph/blast-radius/{id}?algorithm=cte",
        )

    @task(2)
    def compare_traversal(self):
        if not self.token or not self.version_nodes:
            return
        nid = random.choice(self.version_nodes)
        self.client.get(
            f"/api/v1/graph/compare-traversal/{nid}?max_depth=6",
            headers=self._headers(),
            name="GET /api/v1/graph/compare-traversal/{id}",
        )
