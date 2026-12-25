"""Deterministic, transparent, versioned project health scoring engine (v2.0.0)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from app.parsers.version_resolver import parse_pep440_version, parse_semver

HEALTH_MODEL_VERSION = "2.0.0"

WEIGHTS = {
    "security": 0.40,
    "dependency_integrity": 0.25,
    "version_freshness": 0.20,
    "graph_stability": 0.15,
}


@dataclass
class DimensionScore:
    name: str
    weight: float
    score: float
    weighted_contribution: float
    is_heuristic: bool
    summary: str
    deductions: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "weight": self.weight,
            "score": round(self.score, 2),
            "weighted_contribution": round(self.weighted_contribution, 2),
            "is_heuristic": self.is_heuristic,
            "summary": self.summary,
            "deductions": self.deductions,
        }


@dataclass
class HealthScoreReport:
    overall_score: float
    label: str
    health_model_version: str
    analysis_status: str  # complete | provisional
    coverage_percent: float
    dimensions: dict[str, DimensionScore]
    deduction_reasons: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "overall_score": self.overall_score,
            "label": self.label,
            "health_model_version": self.health_model_version,
            "analysis_status": self.analysis_status,
            "coverage_percent": self.coverage_percent,
            "dimensions": {k: v.to_dict() for k, v in self.dimensions.items()},
            "deduction_reasons": self.deduction_reasons,
        }


def score_label(score: float) -> str:
    if score >= 90:
        return "Excellent"
    if score >= 75:
        return "Good"
    if score >= 60:
        return "Needs Attention"
    if score >= 40:
        return "Poor"
    return "Critical"


def _major_minor_patch_lag(
    current: str | None, latest: str | None, ecosystem: str
) -> tuple[int, int, int]:
    """Return (major_behind, minor_behind, patch_behind) non-negative deltas."""
    if not current or not latest:
        return (0, 0, 0)
    if ecosystem.lower() == "npm":
        sc, sl = parse_semver(current), parse_semver(latest)
        if sc and sl:
            if sl[0] > sc[0]:
                return (sl[0] - sc[0], 0, 0)
            if sl[0] == sc[0] and sl[1] > sc[1]:
                return (0, sl[1] - sc[1], 0)
            if sl[0] == sc[0] and sl[1] == sc[1] and sl[2] > sc[2]:
                return (0, 0, sl[2] - sc[2])
        return (0, 0, 0)

    vc, vl = parse_pep440_version(current), parse_pep440_version(latest)
    if vc and vl and vl > vc:
        rc = vc.release + (0, 0, 0)
        rl = vl.release + (0, 0, 0)
        if rl[0] > rc[0]:
            return (rl[0] - rc[0], 0, 0)
        if rl[1] > rc[1]:
            return (0, rl[1] - rc[1], 0)
        if rl[2] > rc[2]:
            return (0, 0, rl[2] - rc[2])
    return (0, 0, 0)


def compute_project_health(
    dependencies: list[dict[str, Any]],
    *,
    ecosystem: str = "pypi",
    cycles_count: int = 0,
    max_blast_radius_score: float = 0.0,
    max_dependency_depth: int = 1,
    security_scan_complete: bool = True,
    security_scan_errors: list[str] | None = None,
) -> HealthScoreReport:
    """Compute DepTrace's deterministic 4-dimension project health score (0-100).

    Dimensions:
      - Security (40%): Verified OSV advisories matched to exact/inferred versions.
      - Dependency Integrity (25%): Broken, incompatible, unresolved, or constraint-only deps.
      - Version Freshness (20%): Release lag vs latest stable release.
      - Graph Stability & Structural Risk (15%): Cycles, concentration, and blast radius heuristics.
    """
    reasons: list[str] = []
    total_deps = len(dependencies)

    # ------------------------------------------------------------------
    # 1. Security (40%)
    # ------------------------------------------------------------------
    sec_score = 100.0
    sec_deductions: list[dict[str, Any]] = []
    seen_vulns: dict[str, dict[str, Any]] = {}

    for dep in dependencies:
        for v in dep.get("vulnerabilities_json") or []:
            vid = str(v.get("vuln_id") or "")
            key = f"{vid}:{dep.get('package_name')}@{dep.get('resolved_version') or '*'}"
            if vid and key not in seen_vulns:
                seen_vulns[key] = {**v, "package_name": dep.get("package_name"), "version": dep.get("resolved_version")}

    severity_penalty = {"CRITICAL": 28.0, "HIGH": 18.0, "MEDIUM": 9.0, "LOW": 4.0}
    for item in seen_vulns.values():
        sev = str(item.get("severity", "MEDIUM")).upper()
        pen = severity_penalty.get(sev, 8.0)
        sec_score -= pen
        msg = f"[{sev}] {item.get('vuln_id')} affecting {item.get('package_name')}@{item.get('version') or 'unresolved'} (-{pen:.0f} security pts)"
        sec_deductions.append({"reason": msg, "penalty": pen, "verified": True})
        reasons.append(msg)

    if not security_scan_complete:
        # Never present an incomplete OSV scan as verified clean
        sec_score = min(sec_score, 75.0)
        err_msg = "OSV vulnerability scan was incomplete; security score capped at 75 until full advisory verification succeeds."
        sec_deductions.append({"reason": err_msg, "penalty": 25.0, "verified": False})
        reasons.append(err_msg)
        if security_scan_errors:
            reasons.append(f"OSV scan error(s): {security_scan_errors[0]}")

    sec_score = max(0.0, min(100.0, sec_score))

    # ------------------------------------------------------------------
    # 2. Dependency Integrity (25%)
    # ------------------------------------------------------------------
    int_score = 100.0
    int_deductions: list[dict[str, Any]] = []
    resolvable_count = 0

    for dep in dependencies:
        pkg = dep.get("package_name", "unknown")
        status = dep.get("resolution_status", "unresolved")
        is_broken = bool(dep.get("is_broken"))

        if is_broken:
            pen = 30.0
            int_score -= pen
            msg = f"Broken dependency '{pkg}': {dep.get('broken_reason') or 'package missing or unresolvable'} (-{pen:.0f} integrity pts)"
            int_deductions.append({"reason": msg, "penalty": pen, "verified": True})
            reasons.append(msg)
        elif status == "incompatible":
            pen = 25.0
            int_score -= pen
            msg = f"Incompatible constraint on '{pkg}' ({dep.get('version_specifier') or '*'}) (-{pen:.0f} integrity pts)"
            int_deductions.append({"reason": msg, "penalty": pen, "verified": True})
            reasons.append(msg)
        elif status == "unresolved":
            pen = 15.0
            int_score -= pen
            msg = f"Unresolved dependency version for '{pkg}' (-{pen:.0f} integrity pts)"
            int_deductions.append({"reason": msg, "penalty": pen, "verified": True})
            reasons.append(msg)
        elif status == "constraint_only":
            pen = 8.0
            int_score -= pen
            msg = f"Constraint-only dependency '{pkg}' ({dep.get('version_specifier') or '*'}) without exact version (-{pen:.0f} integrity pts)"
            int_deductions.append({"reason": msg, "penalty": pen, "verified": True})
            reasons.append(msg)
        else:
            resolvable_count += 1
            if status == "inferred":
                # Mild uncertainty penalty when no lockfile pins the exact version
                pen = 2.0
                int_score -= pen
                int_deductions.append({
                    "reason": f"'{pkg}@{dep.get('resolved_version')}' inferred from registry metadata (no lockfile)",
                    "penalty": pen,
                    "verified": False,
                })

    int_score = max(0.0, min(100.0, int_score))

    # ------------------------------------------------------------------
    # 3. Version Freshness (20%)
    # ------------------------------------------------------------------
    fresh_score = 100.0
    fresh_deductions: list[dict[str, Any]] = []
    fresh_evaluated = 0

    for dep in dependencies:
        cur = dep.get("resolved_version")
        latest = dep.get("latest_available_version")
        if not cur or not latest:
            continue
        fresh_evaluated += 1
        maj, min_, pat = _major_minor_patch_lag(cur, latest, ecosystem)
        if maj > 0:
            pen = min(22.0, 12.0 + (maj - 1) * 5.0)
            fresh_score -= pen
            msg = f"'{dep.get('package_name')}@{cur}' is {maj} major release(s) behind stable {latest} (-{pen:.0f} freshness pts)"
            fresh_deductions.append({"reason": msg, "penalty": pen, "verified": True})
            reasons.append(msg)
        elif min_ > 0:
            pen = min(10.0, 3.0 + (min_ - 1) * 1.5)
            fresh_score -= pen
            msg = f"'{dep.get('package_name')}@{cur}' is {min_} minor release(s) behind stable {latest} (-{pen:.0f} freshness pts)"
            fresh_deductions.append({"reason": msg, "penalty": pen, "verified": True})
        elif pat > 0:
            pen = 1.5
            fresh_score -= pen

    if total_deps > 0 and fresh_evaluated == 0:
        fresh_score = 70.0
        msg = "Version freshness could not be verified for unresolved dependencies (provisional cap at 70)."
        fresh_deductions.append({"reason": msg, "penalty": 30.0, "verified": False})
        reasons.append(msg)

    fresh_score = max(0.0, min(100.0, fresh_score))

    # ------------------------------------------------------------------
    # 4. Graph Stability & Structural Risk (15%) — Heuristic indicators
    # ------------------------------------------------------------------
    stab_score = 100.0
    stab_deductions: list[dict[str, Any]] = []

    if cycles_count > 0:
        pen = min(45.0, cycles_count * 15.0)
        stab_score -= pen
        msg = f"Heuristic: {cycles_count} circular dependency cycle(s) detected in subgraph (-{pen:.0f} stability pts)"
        stab_deductions.append({"reason": msg, "penalty": pen, "verified": False})
        reasons.append(msg)

    if max_blast_radius_score >= 0.6:
        pen = 18.0
        stab_score -= pen
        msg = f"Heuristic: High dependency hub concentration (max blast radius {max_blast_radius_score:.2f}) (-{pen:.0f} stability pts)"
        stab_deductions.append({"reason": msg, "penalty": pen, "verified": False})
        reasons.append(msg)
    elif max_blast_radius_score >= 0.35:
        pen = 8.0
        stab_score -= pen
        stab_deductions.append({
            "reason": f"Heuristic: Moderate dependency hub concentration (max blast radius {max_blast_radius_score:.2f})",
            "penalty": pen,
            "verified": False,
        })

    if max_dependency_depth > 5:
        pen = min(15.0, (max_dependency_depth - 5) * 3.0)
        stab_score -= pen
        msg = f"Heuristic: Deep transitive chain (depth {max_dependency_depth}) increases upgrade coupling (-{pen:.0f} stability pts)"
        stab_deductions.append({"reason": msg, "penalty": pen, "verified": False})
        reasons.append(msg)

    stab_score = max(0.0, min(100.0, stab_score))

    # ------------------------------------------------------------------
    # Coverage & Overall Weighted Score
    # ------------------------------------------------------------------
    if total_deps == 0:
        coverage = 100.0
    else:
        dep_cov = (resolvable_count / total_deps) * 100.0
        sec_cov = 100.0 if security_scan_complete else 50.0
        coverage = round((dep_cov * 0.6) + (sec_cov * 0.4), 1)

    overall = round(
        sec_score * WEIGHTS["security"]
        + int_score * WEIGHTS["dependency_integrity"]
        + fresh_score * WEIGHTS["version_freshness"]
        + stab_score * WEIGHTS["graph_stability"],
        1,
    )

    analysis_status = (
        "complete"
        if security_scan_complete and (total_deps == 0 or resolvable_count == total_deps)
        else "provisional"
    )
    if not security_scan_complete:
        overall = min(overall, 85.0)

    dimensions = {
        "security": DimensionScore(
            name="Security",
            weight=WEIGHTS["security"],
            score=sec_score,
            weighted_contribution=sec_score * WEIGHTS["security"],
            is_heuristic=False,
            summary=f"{len(seen_vulns)} verified advisory finding(s) matched to exact/inferred versions."
            + ("" if security_scan_complete else " (Partial OSV scan coverage)"),
            deductions=sec_deductions,
        ),
        "dependency_integrity": DimensionScore(
            name="Dependency Integrity",
            weight=WEIGHTS["dependency_integrity"],
            score=int_score,
            weighted_contribution=int_score * WEIGHTS["dependency_integrity"],
            is_heuristic=False,
            summary=f"{resolvable_count}/{total_deps} dependencies resolved or inferred.",
            deductions=int_deductions,
        ),
        "version_freshness": DimensionScore(
            name="Version Freshness",
            weight=WEIGHTS["version_freshness"],
            score=fresh_score,
            weighted_contribution=fresh_score * WEIGHTS["version_freshness"],
            is_heuristic=False,
            summary=f"Evaluated release currency across {fresh_evaluated} resolved dependencies.",
            deductions=fresh_deductions,
        ),
        "graph_stability": DimensionScore(
            name="Graph Stability & Structural Risk",
            weight=WEIGHTS["graph_stability"],
            score=stab_score,
            weighted_contribution=stab_score * WEIGHTS["graph_stability"],
            is_heuristic=True,
            summary=f"Cycles: {cycles_count}, max depth: {max_dependency_depth}, peak blast score: {max_blast_radius_score:.2f}.",
            deductions=stab_deductions,
        ),
    }

    return HealthScoreReport(
        overall_score=overall,
        label=score_label(overall),
        health_model_version=HEALTH_MODEL_VERSION,
        analysis_status=analysis_status,
        coverage_percent=coverage,
        dimensions=dimensions,
        deduction_reasons=reasons,
    )
