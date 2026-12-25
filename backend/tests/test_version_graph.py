"""Tests for version-aware dependency graph, lockfiles, OSV ranges, and Health Score v2."""

import json
import uuid
from datetime import datetime, timezone
from unittest.mock import AsyncMock, patch

import pytest
from httpx import AsyncClient

from app.db.models.dependency import DependencyDeclaration
from app.db.models.package import Package, PackageVersion
from app.graph.adjacency_list import DependencyGraph
from app.graph.blast_radius import calculate_blast_radius
from app.graph.cycle_detection import detect_cycles
from app.graph.traversal import (
    bfs_traversal,
    find_shortest_path,
    reconstruct_path_from_parents,
)
from app.integrations.osv_client import (
    OSVQueryResult,
    VulnerabilityRecord,
    is_version_in_affected_ranges,
)
from app.parsers.lockfiles import (
    parse_package_lock_json,
    parse_poetry_lock,
    parse_uv_lock,
)
from app.parsers.version_resolver import resolve_dependency_version
from app.services.health_scoring import HEALTH_MODEL_VERSION, compute_project_health


class TestVersionResolutionAndLockfiles:
    """Tests PEP 440, SemVer, lockfile parsing, and resolution metadata."""

    def test_pep440_resolution_selects_highest_matching_version(self):
        res = resolve_dependency_version(
            constraint=">=0.27.0,<0.39.0",
            available_versions=["0.27.0", "0.37.2", "0.38.0", "0.41.0"],
            ecosystem="pypi",
        )
        assert res.resolved_version == "0.38.0"
        assert res.resolution_status == "inferred"
        assert res.resolution_source == "registry_metadata"

    def test_exact_pinned_resolution_status(self):
        res = resolve_dependency_version(
            constraint="==0.27.0",
            available_versions=["0.27.0", "0.38.0"],
            ecosystem="pypi",
        )
        assert res.resolved_version == "0.27.0"
        assert res.resolution_status == "resolved"
        assert res.resolution_source == "pinned"

    def test_semver_caret_and_tilde_resolution(self):
        res = resolve_dependency_version(
            constraint="^4.17.20",
            available_versions=["4.17.19", "4.17.21", "5.0.0"],
            ecosystem="npm",
        )
        assert res.resolved_version == "4.17.21"
        assert res.resolution_status == "inferred"

        incompatible = resolve_dependency_version(
            constraint=">=9.0.0",
            available_versions=["4.17.21", "5.0.0"],
            ecosystem="npm",
        )
        assert incompatible.resolved_version is None
        assert incompatible.resolution_status == "incompatible"

    def test_poetry_lock_parser_extracts_exact_versions_and_edges(self):
        content = """
[[package]]
name = "fastapi"
version = "0.115.0"
category = "main"

[package.dependencies]
starlette = ">=0.37.2,<0.39.0"

[[package]]
name = "starlette"
version = "0.38.0"
category = "main"
"""
        parsed = parse_poetry_lock(content)
        assert parsed.ecosystem == "pypi"
        assert parsed.packages["fastapi"].version == "0.115.0"
        assert parsed.packages["fastapi"].dependencies == [("starlette", ">=0.37.2,<0.39.0")]
        assert parsed.packages["starlette"].version == "0.38.0"

    def test_uv_lock_and_package_lock_parsers(self):
        uv_content = """
version = 1
[[package]]
name = "anyio"
version = "4.6.0"
dependencies = [{ name = "sniffio" }]

[[package]]
name = "sniffio"
version = "1.3.1"
"""
        uv_parsed = parse_uv_lock(uv_content)
        assert uv_parsed.packages["anyio"].version == "4.6.0"
        assert uv_parsed.packages["anyio"].dependencies == [("sniffio", "*")]

        npm_lock = json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "demo-web"},
                    "node_modules/express": {
                        "version": "4.21.1",
                        "dependencies": {"accepts": "~1.3.8"},
                    },
                    "node_modules/accepts": {"version": "1.3.8"},
                },
            }
        )
        npm_parsed = parse_package_lock_json(npm_lock)
        assert npm_parsed.ecosystem == "npm"
        assert npm_parsed.packages["express"].version == "4.21.1"
        assert npm_parsed.packages["accepts"].version == "1.3.8"


class TestVersionAwareGraphAlgorithms:
    """Tests release-specific nodes, multi-edges, parent-tracked reverse BFS, and cycles."""

    def test_multiple_releases_stay_isolated_in_graph(self):
        g = DependencyGraph()
        # Same package 'fastapi' at 0.100.0 vs 0.115.0 pointing to different Starlette versions
        v100 = "ver-fastapi-0.100.0"
        v115 = "ver-fastapi-0.115.0"
        st27 = "ver-starlette-0.27.0"
        st38 = "ver-starlette-0.38.0"

        g.add_node(v100, label="fastapi@0.100.0", name="fastapi", version="0.100.0", ecosystem="pypi")
        g.add_node(v115, label="fastapi@0.115.0", name="fastapi", version="0.115.0", ecosystem="pypi")
        g.add_node(st27, label="starlette@0.27.0", name="starlette", version="0.27.0", ecosystem="pypi")
        g.add_node(st38, label="starlette@0.38.0", name="starlette", version="0.38.0", ecosystem="pypi")

        # Multi-edges between same endpoints (runtime + dev extra)
        g.add_edge(v100, st27, version_constraint="==0.27.0", dependency_type="runtime")
        g.add_edge(v100, st27, version_constraint="==0.27.0", dependency_type="optional")
        g.add_edge(v115, st38, version_constraint=">=0.37.2,<0.39.0", dependency_type="runtime")

        assert len(g.forward_adj[v100][st27]) == 2
        assert g.get_dependencies(v100) == [st27]
        assert g.get_dependencies(v115) == [st38]

        # Compromise on starlette@0.27.0 impacts ONLY fastapi@0.100.0, NOT fastapi@0.115.0
        br = calculate_blast_radius(g, st27, max_depth=5)
        affected_ids = {item["id"] for item in br.affected_packages}
        assert v100 in affected_ids
        assert v115 not in affected_ids
        assert br.paths_to_root[v100] == [v100, st27]

    def test_reverse_bfs_parents_reconstructs_exact_path(self):
        g = DependencyGraph()
        for n in ("a@1", "b@1", "c@1", "d@1"):
            g.add_node(n, label=n, name=n)
        g.add_edge("a@1", "b@1")
        g.add_edge("b@1", "c@1")
        g.add_edge("c@1", "d@1")

        res = bfs_traversal(g, "d@1", max_depth=6, reverse=True)
        assert res["node_depths"]["c@1"] == 1
        assert res["node_depths"]["b@1"] == 2
        assert res["node_depths"]["a@1"] == 3
        assert res["parents"]["a@1"] == "b@1"
        assert reconstruct_path_from_parents(res["parents"], "a@1", reverse_direction=True) == [
            "a@1",
            "b@1",
            "c@1",
            "d@1",
        ]
        assert find_shortest_path(g, "a@1", "d@1") == ["a@1", "b@1", "c@1", "d@1"]

    def test_iterative_cycle_detection_deep_cycle(self):
        g = DependencyGraph()
        for i in range(10):
            g.add_node(f"n{i}", label=f"pkg-{i}@1.0.0", name=f"pkg-{i}")
        for i in range(9):
            g.add_edge(f"n{i}", f"n{i+1}")
        g.add_edge("n9", "n0")

        has_cycles, cycles = detect_cycles(g)
        assert has_cycles is True
        assert len(cycles) >= 1
        assert len(cycles[0]) == 11


class TestOSVRangeAndHealthScoreV2:
    """Tests OSV affected-range verification and Health Score v2.0.0."""

    def test_osv_affected_range_exact_matching(self):
        ranges = [{"type": "ECOSYSTEM", "events": [{"introduced": "1.25.0"}, {"fixed": "1.26.5"}]}]
        assert is_version_in_affected_ranges("1.26.4", [], ranges, ecosystem="pypi") is True
        assert is_version_in_affected_ranges("1.26.5", [], ranges, ecosystem="pypi") is False
        assert is_version_in_affected_ranges("2.2.2", [], ranges, ecosystem="pypi") is False
        assert is_version_in_affected_ranges("1.24.0", [], ranges, ecosystem="pypi") is False

    def test_health_score_deterministic_weights_and_incomplete_osv_cap(self):
        clean_deps = [
            {
                "package_name": "fastapi",
                "resolved_version": "0.115.0",
                "latest_available_version": "0.115.0",
                "resolution_status": "resolved",
                "is_broken": False,
                "is_outdated": False,
                "vulnerabilities_json": [],
            }
        ]
        report_clean = compute_project_health(clean_deps, ecosystem="pypi", security_scan_complete=True)
        assert report_clean.health_model_version == HEALTH_MODEL_VERSION
        assert report_clean.overall_score == 100.0
        assert report_clean.label == "Excellent"
        assert report_clean.analysis_status == "complete"
        assert report_clean.coverage_percent == 100.0

        # OSV outage must NOT report 100/100 complete clean score
        report_incomplete = compute_project_health(
            clean_deps,
            ecosystem="pypi",
            security_scan_complete=False,
            security_scan_errors=["timeout"],
        )
        assert report_incomplete.analysis_status == "provisional"
        assert report_incomplete.dimensions["security"].score <= 75.0
        assert report_incomplete.overall_score < 100.0
        assert report_incomplete.coverage_percent < 100.0

        # Vulnerable + unresolved dependency lowers score deterministically
        risky_deps = [
            {
                "package_name": "urllib3",
                "resolved_version": "1.26.4",
                "latest_available_version": "2.2.2",
                "resolution_status": "resolved",
                "is_broken": False,
                "is_outdated": True,
                "vulnerabilities_json": [{"vuln_id": "GHSA-1", "severity": "CRITICAL"}],
            },
            {
                "package_name": "mystery-pkg",
                "resolved_version": None,
                "resolution_status": "unresolved",
                "is_broken": True,
                "is_outdated": False,
                "vulnerabilities_json": [],
            },
        ]
        r1 = compute_project_health(risky_deps, ecosystem="pypi", cycles_count=1)
        r2 = compute_project_health(risky_deps, ecosystem="pypi", cycles_count=1)
        assert r1.overall_score == r2.overall_score
        assert r1.overall_score < 80.0
        assert r1.analysis_status == "provisional"
        assert len(r1.deduction_reasons) >= 2


@pytest.mark.asyncio
async def test_api_versioned_graph_isolation_and_lockfile_project_analysis(
    client: AsyncClient, test_session, user_headers, analyst_headers
):
    """End-to-end DB + API verification: separate PackageVersion nodes & lockfile project scan."""
    now = datetime.now(timezone.utc)
    fastapi = Package(id=uuid.uuid4(), name="fastapi", ecosystem="pypi", latest_version="0.115.0", created_at=now, updated_at=now)
    starlette = Package(id=uuid.uuid4(), name="starlette", ecosystem="pypi", latest_version="0.38.0", created_at=now, updated_at=now)
    test_session.add_all([fastapi, starlette])
    await test_session.flush()

    f100 = PackageVersion(id=uuid.uuid4(), package_id=fastapi.id, version="0.100.0", created_at=now)
    f115 = PackageVersion(id=uuid.uuid4(), package_id=fastapi.id, version="0.115.0", created_at=now)
    s27 = PackageVersion(id=uuid.uuid4(), package_id=starlette.id, version="0.27.0", created_at=now)
    s38 = PackageVersion(id=uuid.uuid4(), package_id=starlette.id, version="0.38.0", created_at=now)
    test_session.add_all([f100, f115, s27, s38])
    await test_session.flush()

    test_session.add_all(
        [
            DependencyDeclaration(
                id=uuid.uuid4(),
                source_version_id=f100.id,
                target_package_id=starlette.id,
                target_version_id=s27.id,
                version_constraint="==0.27.0",
                resolution_status="resolved",
                resolution_source="pinned",
                created_at=now,
            ),
            DependencyDeclaration(
                id=uuid.uuid4(),
                source_version_id=f115.id,
                target_package_id=starlette.id,
                target_version_id=s38.id,
                version_constraint=">=0.37.2,<0.39.0",
                resolution_status="inferred",
                resolution_source="registry_inferred",
                created_at=now,
            ),
        ]
    )
    await test_session.commit()

    # Topology exposes distinct PackageVersion nodes
    topo_resp = await client.get("/api/v1/graph/topology?ecosystem=pypi")
    assert topo_resp.status_code == 200
    topo = topo_resp.json()
    labels = {n["label"] for n in topo["nodes"]}
    assert "fastapi@0.100.0" in labels
    assert "fastapi@0.115.0" in labels
    assert "starlette@0.27.0" in labels
    assert "starlette@0.38.0" in labels

    # Blast radius on starlette@0.27.0 impacts ONLY fastapi@0.100.0
    br_resp = await client.get(
        f"/api/v1/graph/blast-radius/{s27.id}?algorithm=bfs",
        headers=analyst_headers,
    )
    assert br_resp.status_code == 200
    affected_labels = {
        f"{item['name']}@{item['version']}" for item in br_resp.json()["affected_packages"]
    }
    assert affected_labels == {"fastapi@0.100.0"}

    # Upload poetry.lock directly to verify lockfile-resolved accuracy vs inferred guesses
    lock_content = """
[[package]]
name = "fastapi"
version = "0.100.0"

[package.dependencies]
starlette = "==0.27.0"

[[package]]
name = "starlette"
version = "0.27.0"
"""
    vuln = VulnerabilityRecord(
        vuln_id="GHSA-starlette-27",
        package_name="starlette",
        ecosystem="PyPI",
        summary="Starlette 0.27.0 advisory",
        details="Affects 0.27.0",
        severity="HIGH",
        cvss_score=7.8,
        affected_versions=["0.27.0"],
        fixed_versions=["0.38.0"],
        references=[],
        affected_ranges=[{"type": "ECOSYSTEM", "events": [{"introduced": "0.20.0"}, {"fixed": "0.38.0"}]}],
    )

    async def _fake_osv(packages, ecosystem="PyPI"):
        out = {}
        for pkg, ver in packages:
            vulns = [vuln] if (pkg.lower() == "starlette" and ver == "0.27.0") else []
            qr = OSVQueryResult(pkg, ecosystem, ver, vulns, scan_complete=True)
            out[f"{pkg.lower()}@{ver or ''}"] = qr
            out[pkg.lower()] = qr
        return out

    with patch("app.services.project_service.OSVClient.query_batch_detailed", new=AsyncMock(side_effect=_fake_osv)):
        upload_resp = await client.post(
            "/api/v1/projects/upload",
            data={"project_name": "Locked Poetry Svc", "ecosystem": "pypi"},
            files={"file": ("poetry.lock", lock_content.encode("utf-8"), "text/plain")},
            headers=user_headers,
        )
    assert upload_resp.status_code == 201
    proj = upload_resp.json()
    assert proj["resolved_dependencies_count"] >= 2
    assert proj["inferred_dependencies_count"] == 0
    assert proj["vulnerabilities_count"] >= 1
    assert any(d["resolution_source"] == "lockfile" for d in proj["dependencies"])
