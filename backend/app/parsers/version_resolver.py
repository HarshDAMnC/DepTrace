"""Ecosystem-aware version resolution and constraint matching (PEP 440 & SemVer)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

SEMVER_RE = re.compile(
    r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?$"
)


@dataclass(frozen=True)
class ResolutionOutcome:
    """Result of resolving a dependency constraint against candidate versions."""

    resolved_version: str | None
    resolution_status: str  # resolved | inferred | constraint_only | unresolved | incompatible
    resolution_source: str  # lockfile | pinned | registry_metadata | unavailable
    latest_stable: str | None = None
    is_outdated: bool = False
    reason: str | None = None


def parse_pep440_version(ver: str | None) -> Version | None:
    if not ver:
        return None
    try:
        return Version(ver.strip())
    except InvalidVersion:
        return None


def parse_semver(ver: str | None) -> tuple[int, int, int, str] | None:
    """Parse a SemVer string into (major, minor, patch, prerelease)."""
    if not ver:
        return None
    match = SEMVER_RE.match(ver.strip())
    if not match:
        return None
    major = int(match.group(1))
    minor = int(match.group(2) or 0)
    patch = int(match.group(3) or 0)
    pre = match.group(4) or ""
    return (major, minor, patch, pre)


def compare_versions(a: str, b: str, ecosystem: str = "pypi") -> int:
    """Compare two version strings (-1 if a < b, 0 if equal, 1 if a > b)."""
    if ecosystem.lower() == "npm":
        sa, sb = parse_semver(a), parse_semver(b)
        if sa and sb:
            ta, tb = sa[:3], sb[:3]
            if ta != tb:
                return -1 if ta < tb else 1
            # Stable (empty pre) > prerelease
            if sa[3] == sb[3]:
                return 0
            if not sa[3]:
                return 1
            if not sb[3]:
                return -1
            return -1 if sa[3] < sb[3] else 1
    va, vb = parse_pep440_version(a), parse_pep440_version(b)
    if va and vb:
        if va < vb:
            return -1
        if va > vb:
            return 1
        return 0
    return -1 if a < b else (1 if a > b else 0)


def sort_versions_desc(versions: Iterable[str], ecosystem: str = "pypi") -> list[str]:
    """Return versions sorted newest-first using ecosystem version semantics."""
    unique = list(dict.fromkeys(v for v in versions if v))
    if ecosystem.lower() == "npm":
        def _npm_key(v: str):
            s = parse_semver(v)
            if not s:
                return (-1, -1, -1, 0, "")
            return (s[0], s[1], s[2], 1 if not s[3] else 0, s[3])

        return sorted(unique, key=_npm_key, reverse=True)

    def _pep_key(v: str):
        pv = parse_pep440_version(v)
        return (1, pv) if pv else (0, Version("0"))

    return sorted(unique, key=_pep_key, reverse=True)


def latest_stable_version(versions: Iterable[str], ecosystem: str = "pypi") -> str | None:
    """Return the newest non-prerelease version, falling back to newest available."""
    ordered = sort_versions_desc(versions, ecosystem=ecosystem)
    for v in ordered:
        if ecosystem.lower() == "npm":
            sv = parse_semver(v)
            if sv and not sv[3]:
                return v
        else:
            pv = parse_pep440_version(v)
            if pv and not pv.is_prerelease and not pv.is_devrelease:
                return v
    return ordered[0] if ordered else None


def _match_npm_comparator(ver_tuple: tuple[int, int, int, str], comp: str) -> bool:
    comp = comp.strip()
    if not comp or comp in ("*", "latest", "x", "X"):
        return True

    if comp.startswith("^"):
        base = parse_semver(comp[1:])
        if not base:
            return False
        maj, min_, pat, _ = base
        if maj > 0:
            upper = (maj + 1, 0, 0)
        elif min_ > 0:
            upper = (0, min_ + 1, 0)
        else:
            upper = (0, 0, pat + 1)
        cur = ver_tuple[:3]
        return cur >= (maj, min_, pat) and cur < upper and (not ver_tuple[3] or cur == (maj, min_, pat))

    if comp.startswith("~"):
        base = parse_semver(comp[1:])
        if not base:
            return False
        maj, min_, pat, _ = base
        cur = ver_tuple[:3]
        return cur >= (maj, min_, pat) and cur < (maj, min_ + 1, 0) and not ver_tuple[3]

    for op in (">=", "<=", "!=", ">", "<", "="):
        if comp.startswith(op):
            target = parse_semver(comp[len(op):])
            if not target:
                return False
            cmp_val = 0
            if ver_tuple[:3] != target[:3]:
                cmp_val = -1 if ver_tuple[:3] < target[:3] else 1
            elif ver_tuple[3] != target[3]:
                if not ver_tuple[3]:
                    cmp_val = 1
                elif not target[3]:
                    cmp_val = -1
                else:
                    cmp_val = -1 if ver_tuple[3] < target[3] else 1
            if op == ">=":
                return cmp_val >= 0
            if op == "<=":
                return cmp_val <= 0
            if op == ">":
                return cmp_val > 0
            if op == "<":
                return cmp_val < 0
            if op == "!=":
                return cmp_val != 0
            if op == "=":
                return cmp_val == 0

    exact = parse_semver(comp)
    if exact:
        return ver_tuple[:3] == exact[:3] and ver_tuple[3] == exact[3]
    return False


def version_satisfies_constraint(
    version: str, constraint: str | None, ecosystem: str = "pypi"
) -> bool:
    """Check whether `version` satisfies `constraint` under PEP 440 or SemVer."""
    if not constraint or not constraint.strip() or constraint.strip() in ("*", "latest"):
        return True

    clean = constraint.strip()
    if ecosystem.lower() == "npm":
        sv = parse_semver(version)
        if not sv:
            return False
        # Support OR clauses (||) and space/comma-separated AND comparators
        for or_branch in clean.split("||"):
            branch = or_branch.strip()
            if not branch:
                continue
            parts = [p for p in re.split(r"[\s,]+", branch) if p]
            if parts and all(_match_npm_comparator(sv, part) for part in parts):
                return True
        return False

    pv = parse_pep440_version(version)
    if not pv:
        return False
    # Handle Poetry-style caret in pyproject.toml (e.g. ^1.2.3)
    if clean.startswith("^"):
        sv = parse_semver(clean[1:])
        pv_cur = parse_semver(version)
        if sv and pv_cur:
            return _match_npm_comparator(pv_cur, clean)
    try:
        spec = SpecifierSet(clean)
        return spec.contains(pv, prereleases=True)
    except InvalidSpecifier:
        return False


def extract_exact_pin(constraint: str | None, ecosystem: str = "pypi") -> str | None:
    """Return exact version string if constraint is an unambiguous pin."""
    if not constraint:
        return None
    clean = constraint.strip()
    if ecosystem.lower() == "npm":
        if re.match(r"^=?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$", clean):
            return clean.lstrip("=")
        return None
    if clean.startswith("==") and "," not in clean and "*" not in clean:
        ver = clean[2:].strip()
        if parse_pep440_version(ver):
            return ver
    return None


def is_version_outdated(
    current_version: str | None,
    latest_version: str | None,
    ecosystem: str = "pypi",
) -> bool:
    if not current_version or not latest_version:
        return False
    return compare_versions(current_version, latest_version, ecosystem=ecosystem) < 0


def resolve_dependency_version(
    constraint: str | None,
    available_versions: Iterable[str],
    ecosystem: str = "pypi",
    lockfile_version: str | None = None,
) -> ResolutionOutcome:
    """Resolve a dependency version following strict DepTrace priority:
    1. Exact lockfile version
    2. Explicit pinned version in manifest
    3. Ecosystem-specific resolver over available registry metadata (inferred)
    4. Constraint-only / unresolved / incompatible
    """
    avail_list = list(dict.fromkeys(v for v in available_versions if v))
    stable_latest = latest_stable_version(avail_list, ecosystem=ecosystem)

    # 1. Lockfile resolution
    if lockfile_version:
        outdated = is_version_outdated(lockfile_version, stable_latest, ecosystem=ecosystem)
        if avail_list and lockfile_version not in avail_list and ecosystem.lower() == "pypi":
            # Lockfile version might still be valid even if local DB lacks full release list
            pass
        if constraint and not version_satisfies_constraint(lockfile_version, constraint, ecosystem):
            return ResolutionOutcome(
                resolved_version=lockfile_version,
                resolution_status="incompatible",
                resolution_source="lockfile",
                latest_stable=stable_latest,
                is_outdated=outdated,
                reason=f"Locked version {lockfile_version} does not satisfy constraint '{constraint}'",
            )
        return ResolutionOutcome(
            resolved_version=lockfile_version,
            resolution_status="resolved",
            resolution_source="lockfile",
            latest_stable=stable_latest,
            is_outdated=outdated,
        )

    # 2. Explicit pin
    pinned = extract_exact_pin(constraint, ecosystem=ecosystem)
    if pinned:
        if avail_list and pinned not in avail_list:
            # Verify normalized PEP 440 equality before marking missing
            matched = next(
                (v for v in avail_list if compare_versions(v, pinned, ecosystem=ecosystem) == 0),
                None,
            )
            if not matched:
                return ResolutionOutcome(
                    resolved_version=None,
                    resolution_status="incompatible",
                    resolution_source="pinned",
                    latest_stable=stable_latest,
                    reason=f"Pinned version {pinned} not found in available releases",
                )
            pinned = matched
        return ResolutionOutcome(
            resolved_version=pinned,
            resolution_status="resolved",
            resolution_source="pinned",
            latest_stable=stable_latest,
            is_outdated=is_version_outdated(pinned, stable_latest, ecosystem=ecosystem),
        )

    # 3. Registry metadata inference
    if not avail_list:
        status = "constraint_only" if constraint else "unresolved"
        return ResolutionOutcome(
            resolved_version=None,
            resolution_status=status,
            resolution_source="unavailable",
            latest_stable=None,
            reason="No release metadata available to resolve constraint" if constraint else "Package version unresolved",
        )

    # Validate specifier syntax first for PyPI
    if ecosystem.lower() == "pypi" and constraint and not constraint.strip().startswith("^"):
        try:
            SpecifierSet(constraint.strip())
        except InvalidSpecifier:
            return ResolutionOutcome(
                resolved_version=None,
                resolution_status="incompatible",
                resolution_source="registry_metadata",
                latest_stable=stable_latest,
                reason=f"Invalid PEP 440 version specifier '{constraint}'",
            )

    ordered = sort_versions_desc(avail_list, ecosystem=ecosystem)
    # Prefer stable releases first when inferring from range
    stable_candidates = []
    pre_candidates = []
    for v in ordered:
        if not version_satisfies_constraint(v, constraint, ecosystem=ecosystem):
            continue
        if ecosystem.lower() == "npm":
            sv = parse_semver(v)
            if sv and not sv[3]:
                stable_candidates.append(v)
            else:
                pre_candidates.append(v)
        else:
            pv = parse_pep440_version(v)
            if pv and not pv.is_prerelease and not pv.is_devrelease:
                stable_candidates.append(v)
            else:
                pre_candidates.append(v)

    chosen = stable_candidates[0] if stable_candidates else (pre_candidates[0] if pre_candidates else None)
    if chosen:
        return ResolutionOutcome(
            resolved_version=chosen,
            resolution_status="inferred",
            resolution_source="registry_metadata",
            latest_stable=stable_latest,
            is_outdated=is_version_outdated(chosen, stable_latest, ecosystem=ecosystem),
            reason=f"Inferred {chosen} from constraint '{constraint or '*'}' (no lockfile provided)",
        )

    return ResolutionOutcome(
        resolved_version=None,
        resolution_status="incompatible",
        resolution_source="registry_metadata",
        latest_stable=stable_latest,
        reason=f"No available release satisfies constraint '{constraint}'",
    )
