"""Pydantic schemas for deterministic evidence and AI-generated project remediation reports."""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field


class EvidenceItem(BaseModel):
    """Verified deterministic fact extracted from DepTrace analysis."""

    evidence_id: str
    category: Literal["vulnerability", "broken", "unresolved", "outdated", "blast_radius", "cycle", "health"]
    package_name: str | None = None
    version: str | None = None
    summary: str


class PrioritizedIssue(BaseModel):
    """Actionable issue ranked by severity and downstream impact."""

    priority_rank: int
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    title: str
    package_name: str
    affected_version: str | None = None
    problem_description: str
    why_it_matters: str
    impacted_components: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)


class RemediationStep(BaseModel):
    """Concrete, evidence-backed fix recommendation for developer review."""

    order: int
    action_type: Literal["upgrade_version", "pin_version", "add_lockfile", "replace_or_remove", "investigate"]
    package_name: str
    current_version: str | None = None
    recommended_version: str | None = None
    verified_safe: bool = False
    manifest_snippet: str | None = None
    compatibility_warning: str | None = None
    rationale: str
    evidence_ids: list[str] = Field(default_factory=list)


class ImprovementPlan(BaseModel):
    urgent_actions: list[str] = Field(default_factory=list)
    scheduled_maintenance: list[str] = Field(default_factory=list)


class AIProjectReport(BaseModel):
    """Structured developer-friendly explanation & remediation report."""

    project_id: UUID
    project_name: str
    is_ai_generated: bool
    report_source: Literal["ai_enhanced", "deterministic_fallback"]
    model_name: str
    generated_at: datetime

    project_summary: str
    critical_issues_summary: str
    vulnerable_dependencies_summary: str
    broken_or_unresolved_summary: str
    dependency_impact_summary: str
    recommended_fixes_summary: str
    improvement_plan: ImprovementPlan

    prioritized_issues: list[PrioritizedIssue] = Field(default_factory=list)
    remediation_steps: list[RemediationStep] = Field(default_factory=list)
    evidence_catalog: list[EvidenceItem] = Field(default_factory=list)
    caveats: list[str] = Field(default_factory=list)
