"""Tests for evidence-grounded AI analysis & safe remediation service."""

import uuid
from datetime import datetime, timezone
from unittest.mock import AsyncMock

import pytest

from app.db.models.project import Project, ProjectDependency
from app.integrations.ai_client import AIClient, AIProviderError
from app.redis.client import cache_manager
from app.services.ai_analysis_service import AIAnalysisService


def _sample_project_with_vuln() -> Project:
    now = datetime.now(timezone.utc)
    proj_id = uuid.uuid4()
    owner_id = uuid.uuid4()
    dep = ProjectDependency(
        id=uuid.uuid4(),
        project_id=proj_id,
        package_name="urllib3",
        version_specifier="==1.26.4",
        resolved_version="1.26.4",
        latest_available_version="2.2.2",
        resolution_status="resolved",
        resolution_source="lockfile",
        dependency_type="runtime",
        is_direct=True,
        is_broken=False,
        is_outdated=True,
        vulnerabilities_count=1,
        blast_radius_score=0.45,
        dependency_path=["my-service", "urllib3@1.26.4"],
        vulnerabilities_json=[
            {
                "vuln_id": "GHSA-test-urllib3",
                "severity": "HIGH",
                "summary": "Cookie header leak on cross-origin redirect",
                "affected_versions": ["1.26.4"],
                "fixed_versions": ["1.26.5"],
                "affected_ranges": [
                    {"type": "ECOSYSTEM", "events": [{"introduced": "1.26.0"}, {"fixed": "1.26.5"}]}
                ],
            }
        ],
        created_at=now,
    )
    return Project(
        id=proj_id,
        owner_id=owner_id,
        name="ai-test-svc",
        ecosystem="pypi",
        manifest_filename="poetry.lock",
        health_score=64.0,
        health_model_version="2.0.0",
        coverage_percent=100.0,
        analysis_status="complete",
        total_dependencies=1,
        resolved_dependencies_count=1,
        inferred_dependencies_count=0,
        unresolved_dependencies_count=0,
        broken_dependencies_count=0,
        vulnerabilities_count=1,
        max_blast_radius_score=0.45,
        analysis_summary={
            "security_scan_complete": True,
            "lockfile_used": True,
            "health_breakdown": {"label": "Needs Attention", "overall_score": 64.0},
        },
        dependencies=[dep],
        created_at=now,
        updated_at=now,
    )


@pytest.mark.asyncio
class TestAIAnalysisService:
    """Tests deterministic fallback, valid structured AI responses, and hallucination rejection."""

    async def test_missing_api_key_uses_deterministic_fallback(self):
        cache_manager._memory_cache.clear()
        project = _sample_project_with_vuln()
        client = AIClient(provider="openai", api_key="", model="gpt-4o-mini")
        service = AIAnalysisService(ai_client=client)

        report = await service.generate_report(project)
        assert report.is_ai_generated is False
        assert report.report_source == "deterministic_fallback"
        assert "1.26.4" in report.vulnerable_dependencies_summary
        assert len(report.evidence_catalog) >= 1
        assert any(s.recommended_version == "1.26.5" and s.verified_safe for s in report.remediation_steps)

    async def test_valid_ai_structured_response_accepted_and_cached(self):
        cache_manager._memory_cache.clear()
        project = _sample_project_with_vuln()
        client = AIClient(provider="openai", api_key="test-key", model="gpt-4o-mini")
        service = AIAnalysisService(ai_client=client)
        ctx = service.build_deterministic_context(project)
        first_ev_id = ctx["evidence_catalog"][0]["evidence_id"]

        client.generate_structured_json = AsyncMock(
            return_value={
                "project_summary": "ai-test-svc uses vulnerable urllib3@1.26.4.",
                "critical_issues_summary": "1 high-severity advisory in urllib3.",
                "vulnerable_dependencies_summary": "urllib3@1.26.4 matched GHSA-test-urllib3.",
                "broken_or_unresolved_summary": "No broken dependencies.",
                "dependency_impact_summary": "Direct dependency with blast radius 0.45.",
                "recommended_fixes_summary": "Upgrade urllib3 cleanly from 1.26.4 to 1.26.5.",
                "improvement_plan": {
                    "urgent_actions": ["Upgrade urllib3 to 1.26.5."],
                    "scheduled_maintenance": ["Keep poetry.lock refreshed."],
                },
                "prioritized_issues": [
                    {
                        "priority_rank": 1,
                        "severity": "HIGH",
                        "title": "GHSA-test-urllib3 in urllib3",
                        "package_name": "urllib3",
                        "affected_version": "1.26.4",
                        "problem_description": "Cookie leak in 1.26.4.",
                        "why_it_matters": "Exposes auth headers on redirects.",
                        "impacted_components": ["my-service"],
                        "evidence_ids": [first_ev_id],
                    }
                ],
                "remediation_steps": [
                    {
                        "order": 1,
                        "action_type": "upgrade_version",
                        "package_name": "urllib3",
                        "current_version": "1.26.4",
                        "recommended_version": "1.26.5",
                        "verified_safe": True,
                        "rationale": "Minimal patch upgrade fixing GHSA-test-urllib3.",
                        "evidence_ids": [first_ev_id],
                    }
                ],
                "caveats": [],
            }
        )

        report = await service.generate_report(project)
        assert report.is_ai_generated is True
        assert report.report_source == "ai_enhanced"
        assert report.prioritized_issues[0].evidence_ids == [first_ev_id]
        assert report.remediation_steps[0].recommended_version == "1.26.5"

        # Second call served from cache without calling provider again
        report2 = await service.generate_report(project)
        assert report2.is_ai_generated is True
        assert client.generate_structured_json.await_count == 1

    async def test_rejects_hallucinated_evidence_id_or_unverified_version(self):
        cache_manager._memory_cache.clear()
        project = _sample_project_with_vuln()
        client = AIClient(provider="openai", api_key="test-key", model="gpt-4o-mini")
        service = AIAnalysisService(ai_client=client)

        client.generate_structured_json = AsyncMock(
            return_value={
                "project_summary": "Summary",
                "critical_issues_summary": "Crit",
                "vulnerable_dependencies_summary": "Vuln",
                "broken_or_unresolved_summary": "None",
                "dependency_impact_summary": "Impact",
                "recommended_fixes_summary": "Fix",
                "improvement_plan": {"urgent_actions": [], "scheduled_maintenance": []},
                "prioritized_issues": [
                    {
                        "priority_rank": 1,
                        "severity": "HIGH",
                        "title": "Fake CVE",
                        "package_name": "urllib3",
                        "problem_description": "Invented",
                        "why_it_matters": "Invented",
                        "evidence_ids": ["EV-NONEXISTENT-999"],
                    }
                ],
                "remediation_steps": [],
                "caveats": [],
            }
        )

        report = await service.generate_report(project)
        assert report.is_ai_generated is False
        assert report.report_source == "deterministic_fallback"
        assert any("unavailable" in c.lower() for c in report.caveats)

    async def test_provider_timeout_and_invalid_schema_fall_back_gracefully(self):
        cache_manager._memory_cache.clear()
        project = _sample_project_with_vuln()
        client = AIClient(provider="openai", api_key="test-key", model="gpt-4o-mini")
        service = AIAnalysisService(ai_client=client)

        # Timeout
        client.generate_structured_json = AsyncMock(side_effect=AIProviderError("Timed out after 25s"))
        r_timeout = await service.generate_report(project, force_refresh=True)
        assert r_timeout.is_ai_generated is False
        assert r_timeout.report_source == "deterministic_fallback"

        # Invalid schema JSON missing required keys
        client.generate_structured_json = AsyncMock(return_value={"bad_key": "not a report"})
        r_invalid = await service.generate_report(project, force_refresh=True)
        assert r_invalid.is_ai_generated is False
        assert r_invalid.report_source == "deterministic_fallback"
