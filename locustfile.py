"""Locust load testing suite for DepTrace Blast Radius Analyzer.

Run locally against Docker/Uvicorn:
    locust -f locustfile.py --host http://localhost:8000

Or headless benchmark (50 users, spawn rate 10/s, 60s):
    locust -f locustfile.py --host http://localhost:8000 --headless -u 50 -r 10 -t 60s

Or via Docker Compose loadtest profile:
    docker compose --profile loadtest up
"""

import random
from locust import HttpUser, between, task


class PublicExplorerUser(HttpUser):
    """Simulates unauthenticated users browsing topology, autocomplete, and cached OSV lookups."""

    weight = 3
    wait_time = between(0.5, 2.0)

    @task(3)
    def health_check(self):
        self.client.get("/health", name="/health")

    @task(5)
    def get_topology(self):
        self.client.get("/api/v1/graph/topology?ecosystem=pypi", name="/api/v1/graph/topology")

    @task(4)
    def suggest_packages(self):
        prefix = random.choice(["fa", "req", "cry", "ur", "any", "cyc"])
        self.client.get(
            f"/api/v1/packages/suggest?q={prefix}&ecosystem=pypi",
            name="/api/v1/packages/suggest",
        )

    @task(3)
    def lookup_osv_cached(self):
        pkg = random.choice(["urllib3", "requests", "fastapi", "jinja2"])
        self.client.get(
            f"/api/v1/vulnerabilities/package/{pkg}?ecosystem=PyPI",
            name="/api/v1/vulnerabilities/package/{pkg}",
        )


class DeveloperUser(HttpUser):
    """Simulates authenticated 'user' role scanning manifests and viewing project graphs."""

    weight = 2
    wait_time = between(1.0, 3.0)
    token: str | None = None

    def on_start(self):
        resp = self.client.post(
            "/api/v1/auth/login",
            json={"username_or_email": "developer", "password": "dev123"},
            name="/api/v1/auth/login [user]",
        )
        if resp.status_code == 200:
            self.token = resp.json().get("access_token")

    @task(3)
    def list_my_projects(self):
        if not self.token:
            return
        self.client.get(
            "/api/v1/projects?limit=20",
            headers={"Authorization": f"Bearer {self.token}"},
            name="/api/v1/projects",
        )

    @task(2)
    def analyze_manifest(self):
        if not self.token:
            return
        resp = self.client.post(
            "/api/v1/projects/analyze-text",
            headers={"Authorization": f"Bearer {self.token}"},
            json={
                "project_name": f"loadtest-svc-{random.randint(1, 1000)}",
                "manifest_filename": "requirements.txt",
                "manifest_content": "fastapi>=0.115.0\nrequests>=2.32.0\npydantic>=2.9.0",
                "ecosystem": "pypi",
            },
            name="/api/v1/projects/analyze-text",
        )
        if resp.status_code == 201:
            pid = resp.json().get("id")
            if pid:
                self.client.get(
                    f"/api/v1/projects/{pid}/graph",
                    headers={"Authorization": f"Bearer {self.token}"},
                    name="/api/v1/projects/{id}/graph",
                )


class SecurityAnalystUser(HttpUser):
    """Simulates authenticated 'analyst' role running BFS/CTE blast radius & traversal benchmarks."""

    weight = 2
    wait_time = between(1.0, 2.5)
    token: str | None = None
    package_ids: list[str] = []

    def on_start(self):
        resp = self.client.post(
            "/api/v1/auth/login",
            json={"username_or_email": "analyst", "password": "analyst123"},
            name="/api/v1/auth/login [analyst]",
        )
        if resp.status_code == 200:
            self.token = resp.json().get("access_token")

        pkg_resp = self.client.get("/api/v1/packages/search?page_size=20")
        if pkg_resp.status_code == 200:
            self.package_ids = [item["id"] for item in pkg_resp.json().get("items", [])]

    @task(4)
    def blast_radius_bfs(self):
        if not self.token or not self.package_ids:
            return
        pid = random.choice(self.package_ids)
        self.client.get(
            f"/api/v1/graph/blast-radius/{pid}?max_depth=6&algorithm=bfs",
            headers={"Authorization": f"Bearer {self.token}"},
            name="/api/v1/graph/blast-radius/{id}?algorithm=bfs",
        )

    @task(4)
    def blast_radius_cte(self):
        if not self.token or not self.package_ids:
            return
        pid = random.choice(self.package_ids)
        self.client.get(
            f"/api/v1/graph/blast-radius/{pid}?max_depth=6&algorithm=cte",
            headers={"Authorization": f"Bearer {self.token}"},
            name="/api/v1/graph/blast-radius/{id}?algorithm=cte",
        )

    @task(2)
    def compare_traversal(self):
        if not self.token or not self.package_ids:
            return
        pid = random.choice(self.package_ids)
        self.client.get(
            f"/api/v1/graph/compare-traversal/{pid}?max_depth=6",
            headers={"Authorization": f"Bearer {self.token}"},
            name="/api/v1/graph/compare-traversal/{id}",
        )
