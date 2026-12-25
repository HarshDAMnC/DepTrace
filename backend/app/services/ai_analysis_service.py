"""Evidence-grounded AI explanation and safe remediation report service."""

from __future__ import annotations

import hashlib
import json
import logging
from datetime import datetime, timezone
from typing import Any

from pydantic import ValidationError

from app.db.models.project import Project, ProjectDependency
from app.integrations.ai_client import AIClient, AIProviderError
from app.integrations.osv_client import is_version_safe_for_advisories
from app.parsers.version_resolver import compare_versions, sort_versions_desc
from app.redis.client import cache_manager
from app.schemas.ai_report import (
    AIProjectReport,
    EvidenceItem,
    ImprovementPlan,
    PrioritizedIssue,
    RemediationStep,
)

logger = logging.getLogger(__name__)

AI_REPORT_SYSTEM_PROMPT = """You are DepTrace's Supply-Chain Remediation Explainer.
You will receive a JSON payload containing ONLY verified deterministic facts (`evidence_catalog`,
`prioritized_issues`, `verified_remediations`, and `health_breakdown`).
Rules:
1. NEVER invent CVE/GHSA IDs, package versions, fixed versions, or dependency edges.
2. Every issue or remediation you return MUST cite existing `evidence_id` values from `evidence_catalog`.
3. Only suggest a `recommended_version` if it appears in `verified_remediations` with `verified_safe=true`.
4. Explain dependency concepts (transitive paths, lockfiles vs inferred versions, blast radius) in plain English.
5. Return ONLY a JSON object matching the keys:
   project_summary, critical_issues_summary, vulnerable_dependencies_summary,
   broken_or_unresolved_summary, dependency_impact_summary, recommended_fixes_summary,
   improvement_plan ({urgent_actions, scheduled_maintenance}),
   prioritized_issues, remediation_steps, caveats.
"""


class AIAnalysisService:
    """Converts deterministic project analysis into plain-English explanations & safe fixes."""

    def __init__(self, ai_client: AIClient | None = None) -> None:
        self.ai_client = ai_client or AIClient()

    def build_deterministic_context(self, project: Project) -> dict[str, Any]:
        """Extract strictly verified facts and safe remediation candidates from a Project."""
        evidence: list[EvidenceItem] = []
        issues: list[PrioritizedIssue] = []
        remediations: list[RemediationStep] = []
        caveats: list[str] = []

        summary = project.analysis_summary or {}
        health_bd = summary.get("health_breakdown") or {}
        sec_complete = summary.get("security_scan_complete", True)

        if not sec_complete:
            caveats.append(
                "OSV vulnerability scan was incomplete during analysis; security status is provisional until re-scanned."
            )
        if project.unresolved_dependencies_count > 0:
            caveats.append(
                f"{project.unresolved_dependencies_count} dependency(ies) could not be resolved to an exact version; version-specific CVEs for those items cannot be verified."
            )
        if project.inferred_dependencies_count > 0 and not summary.get("lockfile_used"):
            caveats.append(
                f"{project.inferred_dependencies_count} dependency(ies) were inferred from manifest ranges because no lockfile was provided."
            )

        # Health score evidence
        ev_health = EvidenceItem(
            evidence_id="EV-HEALTH-1",
            category="health",
            summary=(
                f"Health score {project.health_score}/100 ({health_bd.get('label', 'N/A')}), "
                f"model v{project.health_model_version}, coverage {project.coverage_percent}%, status={project.analysis_status}."
            ),
        )
        evidence.append(ev_health)

        deps: list[ProjectDependency] = list(project.dependencies or [])
        ev_idx = 1
        step_order = 1

        # 1. Broken / Incompatible / Unresolved dependencies
        for dep in deps:
            if dep.is_broken or dep.resolution_status in ("incompatible", "unresolved", "constraint_only"):
                ev_id = f"EV-INT-{ev_idx}"
                ev_idx += 1
                cat = "broken" if dep.is_broken else "unresolved"
                reason = dep.broken_reason or f"Resolution status is '{dep.resolution_status}' for specifier '{dep.version_specifier or '*'}'."
                evidence.append(
                    EvidenceItem(
                        evidence_id=ev_id,
                        category=cat,
                        package_name=dep.package_name,
                        version=dep.resolved_version,
                        summary=reason,
                    )
                )
                sev = "CRITICAL" if dep.is_broken else ("HIGH" if dep.resolution_status == "incompatible" else "MEDIUM")
                issues.append(
                    PrioritizedIssue(
                        priority_rank=1 if sev == "CRITICAL" else 2,
                        severity=sev,
                        title=f"{'Missing/Broken' if dep.is_broken else 'Unresolved'} dependency: {dep.package_name}",
                        package_name=dep.package_name,
                        affected_version=dep.resolved_version,
                        problem_description=reason,
                        why_it_matters=(
                            "Builds or deployments may fail or install unverified releases when a package cannot be resolved cleanly."
                        ),
                        impacted_components=dep.dependency_path or [project.name, dep.package_name],
                        evidence_ids=[ev_id],
                    )
                )
                action = "replace_or_remove" if dep.is_broken else ("pin_version" if dep.latest_available_version else "investigate")
                rec_ver = dep.latest_available_version if (not dep.is_broken and dep.latest_available_version) else None
                snippet = (
                    f"{dep.package_name}=={rec_ver}" if (rec_ver and project.ecosystem == "pypi")
                    else (f'"{dep.package_name}": "{rec_ver}"' if rec_ver else None)
                )
                remediations.append(
                    RemediationStep(
                        order=step_order,
                        action_type=action,
                        package_name=dep.package_name,
                        current_version=dep.resolved_version or dep.version_specifier or None,
                        recommended_version=rec_ver,
                        verified_safe=bool(rec_ver and not dep.is_broken),
                        manifest_snippet=snippet,
                        compatibility_warning="Verify API compatibility before pinning or removing.",
                        rationale=reason,
                        evidence_ids=[ev_id],
                    )
                )
                step_order += 1

        # 2. Vulnerable dependencies (OSV)
        for dep in deps:
            vulns = dep.vulnerabilities_json or []
            if not vulns:
                continue

            dep_ev_ids: list[str] = []
            all_fixed: list[str] = []
            highest_sev = "LOW"
            sev_order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}

            for v in vulns:
                ev_id = f"EV-VULN-{ev_idx}"
                ev_idx += 1
                dep_ev_ids.append(ev_id)
                vsev = str(v.get("severity", "MEDIUM")).upper()
                if sev_order.get(vsev, 0) > sev_order.get(highest_sev, 0):
                    highest_sev = vsev
                fixed_list = [str(fv) for fv in (v.get("fixed_versions") or []) if fv]
                all_fixed.extend(fixed_list)
                evidence.append(
                    EvidenceItem(
                        evidence_id=ev_id,
                        category="vulnerability",
                        package_name=dep.package_name,
                        version=dep.resolved_version,
                        summary=f"{v.get('vuln_id')} ({vsev}) affects {dep.package_name}@{dep.resolved_version or 'unknown'}. Fixed in: {', '.join(fixed_list) or 'unverified'}. {v.get('summary') or ''}",
                    )
                )

            # Pick minimal safe upgrade version verified outside every advisory's affected range
            safe_rec: str | None = None
            candidate_pool = sort_versions_desc(all_fixed, ecosystem=project.ecosystem)
            if dep.latest_available_version and dep.latest_available_version not in candidate_pool:
                candidate_pool.append(dep.latest_available_version)

            # Prefer the minimal version >= current that satisfies all advisory ranges
            valid_safe = [
                cand
                for cand in reversed(sort_versions_desc(candidate_pool, ecosystem=project.ecosystem))
                if (not dep.resolved_version or compare_versions(cand, dep.resolved_version, ecosystem=project.ecosystem) > 0)
                and is_version_safe_for_advisories(cand, vulns, ecosystem=project.ecosystem)
            ]
            if valid_safe:
                safe_rec = valid_safe[0]

            path_str = " -> ".join(dep.dependency_path) if dep.dependency_path else f"{project.name} -> {dep.package_name}"
            issues.append(
                PrioritizedIssue(
                    priority_rank=1 if highest_sev in ("CRITICAL", "HIGH") else 2,
                    severity=highest_sev if highest_sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW") else "MEDIUM",
                    title=f"{len(vulns)} known advisory(ies) in {dep.package_name}@{dep.resolved_version or '?'}",
                    package_name=dep.package_name,
                    affected_version=dep.resolved_version,
                    problem_description=(
                        f"{'Direct' if dep.is_direct else 'Transitive'} dependency {dep.package_name}@{dep.resolved_version or 'unresolved'} "
                        f"matches {len(vulns)} OSV advisory(ies) along path: {path_str}."
                    ),
                    why_it_matters="Exploitable vulnerabilities in direct or transitive dependencies can compromise application security.",
                    impacted_components=dep.dependency_path or [project.name, dep.package_name],
                    evidence_ids=dep_ev_ids,
                )
            )

            snippet = None
            if safe_rec:
                snippet = (
                    f"{dep.package_name}>={safe_rec}"
                    if project.ecosystem == "pypi"
                    else f'"{dep.package_name}": "^{safe_rec}"'
                )
            remediations.append(
                RemediationStep(
                    order=step_order,
                    action_type="upgrade_version" if safe_rec else "investigate",
                    package_name=dep.package_name,
                    current_version=dep.resolved_version,
                    recommended_version=safe_rec,
                    verified_safe=bool(safe_rec),
                    manifest_snippet=snippet,
                    compatibility_warning=(
                        "Check release notes for breaking changes before applying upgrade."
                        if safe_rec
                        else "No verified safe version could be confirmed from OSV fixed ranges; review advisories manually."
                    ),
                    rationale=(
                        f"Upgrading to minimal verified safe release {safe_rec} resolves {len(vulns)} advisory(ies)."
                        if safe_rec
                        else f"Advisory metadata did not yield a verified fixed version above {dep.resolved_version or 'current'}."
                    ),
                    evidence_ids=dep_ev_ids,
                )
            )
            step_order += 1

        # 3. Blast radius & cycles evidence
        for dep in sorted(deps, key=lambda d: -d.blast_radius_score)[:3]:
            if dep.blast_radius_score > 0:
                ev_id = f"EV-BLAST-{ev_idx}"
                ev_idx += 1
                evidence.append(
                    EvidenceItem(
                        evidence_id=ev_id,
                        category="blast_radius",
                        package_name=dep.package_name,
                        version=dep.resolved_version,
                        summary=(
                            f"{dep.package_name}@{dep.resolved_version or '*'} has blast_radius_score={dep.blast_radius_score} "
                            f"affecting {dep.impacted_nodes_count} downstream package version(s)."
                        ),
                    )
                )

        if summary.get("has_cycles"):
            ev_id = f"EV-CYCLE-{ev_idx}"
            evidence.append(
                EvidenceItem(
                    evidence_id=ev_id,
                    category="cycle",
                    summary=f"{summary.get('cycles_count', 1)} circular dependency loop(s) detected in project subgraph.",
                )
            )

        if project.inferred_dependencies_count > 0 and not summary.get("lockfile_used"):
            remediations.append(
                RemediationStep(
                    order=step_order,
                    action_type="add_lockfile",
                    package_name=project.name,
                    current_version=None,
                    recommended_version=None,
                    verified_safe=True,
                    manifest_snippet=None,
                    compatibility_warning=None,
                    rationale="Generate and upload a lockfile (poetry.lock, uv.lock, or package-lock.json) to eliminate inferred-version uncertainty.",
                    evidence_ids=["EV-HEALTH-1"],
                )
            )

        issues.sort(key=lambda i: (i.priority_rank, 0 if i.severity == "CRITICAL" else 1))
        return {
            "project_id": str(project.id),
            "project_name": project.name,
            "ecosystem": project.ecosystem,
            "health_score": project.health_score,
            "health_model_version": project.health_model_version,
            "analysis_status": project.analysis_status,
            "coverage_percent": project.coverage_percent,
            "counts": {
                "total": project.total_dependencies,
                "direct": project.direct_dependencies,
                "transitive": project.transitive_dependencies,
                "broken": project.broken_dependencies_count,
                "vulnerabilities": project.vulnerabilities_count,
                "resolved": project.resolved_dependencies_count,
                "inferred": project.inferred_dependencies_count,
                "unresolved": project.unresolved_dependencies_count,
            },
            "health_breakdown": health_bd,
            "evidence_catalog": [e.model_dump() for e in evidence],
            "prioritized_issues": [i.model_dump() for i in issues],
            "verified_remediations": [r.model_dump() for r in remediations],
            "caveats": caveats,
        }

    def generate_deterministic_report(
        self,
        project: Project,
        context: dict[str, Any],
        extra_caveat: str | None = None,
    ) -> AIProjectReport:
        """Build a clear plain-English developer report purely from verified deterministic facts."""
        counts = context["counts"]
        issues = [PrioritizedIssue(**i) for i in context["prioritized_issues"]]
        remediations = [RemediationStep(**r) for r in context["verified_remediations"]]
        evidence = [EvidenceItem(**e) for e in context["evidence_catalog"]]
        caveats = list(context["caveats"])
        if extra_caveat:
            caveats.append(extra_caveat)

        health_label = (context.get("health_breakdown") or {}).get("label", "")
        proj_summary = (
            f"Project '{project.name}' ({project.ecosystem}) scored {project.health_score}/100 ({health_label or project.analysis_status}) "
            f"across {counts['direct']} direct and {counts['transitive']} transitive dependencies "
            f"({counts['resolved']} lockfile/pinned, {counts['inferred']} inferred, {counts['unresolved']} unresolved). "
            f"Data coverage is {project.coverage_percent}%."
        )

        critical_list = [i for i in issues if i.severity in ("CRITICAL", "HIGH")]
        crit_summary = (
            f"Found {len(critical_list)} high/critical issue(s): "
            + "; ".join(i.title for i in critical_list[:4])
            if critical_list
            else "No critical or high-severity issues were detected in verified dependencies."
        )

        vuln_issues = [i for i in issues if "advisory" in i.title.lower()]
        vuln_summary = (
            f"{counts['vulnerabilities']} version-matched OSV advisory(ies) across {len(vuln_issues)} package(s). "
            + ("; ".join(f"{i.package_name}@{i.affected_version or '?'}" for i in vuln_issues[:5]))
            if vuln_issues
            else "No verified OSV vulnerabilities matched the resolved package versions."
        )

        broken_issues = [i for i in issues if "Broken" in i.title or "Unresolved" in i.title]
        broken_summary = (
            f"{len(broken_issues)} broken or unresolved dependency(ies): "
            + "; ".join(i.problem_description for i in broken_issues[:3])
            if broken_issues
            else "All parsed dependencies resolved against lockfile or registry metadata."
        )

        blast_ev = [e for e in evidence if e.category == "blast_radius"]
        impact_summary = (
            " ".join(e.summary for e in blast_ev)
            if blast_ev
            else f"Peak downstream blast radius score is {project.max_blast_radius_score:.3f}."
        )

        rec_summary = (
            f"{len(remediations)} concrete remediation step(s) prepared in priority order. "
            + (
                f"Start with: {remediations[0].action_type} on {remediations[0].package_name}"
                + (f" -> {remediations[0].recommended_version}." if remediations[0].recommended_version else ".")
                if remediations
                else ""
            )
        )

        urgent = [
            f"[{i.severity}] {i.title}: {remediations[idx].rationale if idx < len(remediations) else i.problem_description}"
            for idx, i in enumerate(critical_list[:5])
        ]
        maintenance = [
            f"{r.package_name}: {r.rationale}"
            for r in remediations
            if r.action_type in ("add_lockfile", "pin_version", "investigate")
        ][:5]
        if not urgent:
            urgent = ["No urgent security or broken-package blockers found."]
        if not maintenance:
            maintenance = ["Keep lockfiles updated and re-scan periodically for new OSV advisories."]

        return AIProjectReport(
            project_id=project.id,
            project_name=project.name,
            is_ai_generated=False,
            report_source="deterministic_fallback",
            model_name="deptrace-deterministic-v2",
            generated_at=datetime.now(timezone.utc),
            project_summary=proj_summary,
            critical_issues_summary=crit_summary,
            vulnerable_dependencies_summary=vuln_summary,
            broken_or_unresolved_summary=broken_summary,
            dependency_impact_summary=impact_summary,
            recommended_fixes_summary=rec_summary,
            improvement_plan=ImprovementPlan(
                urgent_actions=urgent,
                scheduled_maintenance=maintenance,
            ),
            prioritized_issues=issues,
            remediation_steps=remediations,
            evidence_catalog=evidence,
            caveats=caveats,
        )

    async def generate_report(
        self, project: Project, force_refresh: bool = False
    ) -> AIProjectReport:
        """Generate or retrieve cached AI/deterministic report for a project."""
        context = self.build_deterministic_context(project)
        ctx_hash = hashlib.sha256(
            json.dumps(context, sort_keys=True, default=str).encode("utf-8")
        ).hexdigest()[:16]
        model_tag = self.ai_client.model if self.ai_client.is_configured else "deterministic"
        owner_tag = str(project.owner_id) if project.owner_id else "anon"
        cache_key = f"ai_report:{project.id}:owner:{owner_tag}:{ctx_hash}:{model_tag}"

        if not force_refresh:
            cached = await cache_manager.get(cache_key)
            if cached is not None:
                return AIProjectReport.model_validate(cached)

        if not self.ai_client.is_configured:
            report = self.generate_deterministic_report(
                project,
                context,
                extra_caveat="External AI provider is not configured (AI_API_KEY unset); generated using deterministic DepTrace analyzer.",
            )
            await cache_manager.set(cache_key, report.model_dump(), ttl_seconds=600)
            return report

        valid_ev_ids = {e["evidence_id"] for e in context["evidence_catalog"]}
        try:
            raw = await self.ai_client.generate_structured_json(
                AI_REPORT_SYSTEM_PROMPT, context
            )
            merged = {
                "project_id": project.id,
                "project_name": project.name,
                "is_ai_generated": True,
                "report_source": "ai_enhanced",
                "model_name": self.ai_client.model,
                "generated_at": datetime.now(timezone.utc),
                "evidence_catalog": context["evidence_catalog"],
                **raw,
            }
            report = AIProjectReport.model_validate(merged)

            # Enforce strict evidence grounding: reject hallucinated evidence_ids or unverified fixed versions
            for issue in report.prioritized_issues:
                if not issue.evidence_ids or not set(issue.evidence_ids).issubset(valid_ev_ids):
                    raise AIProviderError("AI output cited unknown or missing evidence_id")
            for step in report.remediation_steps:
                if not step.evidence_ids or not set(step.evidence_ids).issubset(valid_ev_ids):
                    raise AIProviderError("AI remediation cited unknown or missing evidence_id")
                if step.recommended_version:
                    # Verify against verified_remediations pool
                    allowed_versions = {
                        r["recommended_version"]
                        for r in context["verified_remediations"]
                        if r["package_name"] == step.package_name and r.get("recommended_version")
                    }
                    if step.recommended_version not in allowed_versions:
                        raise AIProviderError(
                            f"AI recommended unverified version '{step.recommended_version}' for '{step.package_name}'"
                        )

            await cache_manager.set(cache_key, report.model_dump(), ttl_seconds=600)
            return report

        except (AIProviderError, ValidationError, Exception) as exc:
            logger.warning("AI explanation failed for project %s, falling back: %s", project.id, exc)
            report = self.generate_deterministic_report(
                project,
                context,
                extra_caveat=f"AI enhancement unavailable ({exc}); deterministic DepTrace report returned.",
            )
            return report
