"""Unified manifest parser detecting and parsing requirements.txt, pyproject.toml, and package.json."""

from dataclasses import dataclass, field
from typing import Literal

from app.parsers.lockfiles import (
    LockfileParseResult,
    parse_package_lock_json,
    parse_poetry_lock,
    parse_uv_lock,
)
from app.parsers.package_json import parse_package_json
from app.parsers.pyproject_toml import parse_pyproject_toml
from app.parsers.requirements_txt import ParsedRequirementItem, parse_requirements_txt


@dataclass
class ManifestAnalysis:
    ecosystem: Literal["pypi", "npm"]
    filename: str
    dependencies: list[ParsedRequirementItem]
    lockfile: LockfileParseResult | None = field(default=None)


def parse_manifest(
    filename: str,
    content: str,
    lockfile_filename: str | None = None,
    lockfile_content: str | None = None,
) -> ManifestAnalysis:
    """Detect format from filename or content structure and parse dependencies (plus optional lockfile)."""
    lower_fn = (filename or "").lower()
    parsed_lockfile: LockfileParseResult | None = None

    if lockfile_content and lockfile_content.strip():
        lfn = (lockfile_filename or "").lower()
        try:
            if "package-lock.json" in lfn or lockfile_content.strip().startswith("{"):
                parsed_lockfile = parse_package_lock_json(lockfile_content)
            elif "uv.lock" in lfn or "[[package]]" in lockfile_content and "uv" in lfn:
                parsed_lockfile = parse_uv_lock(lockfile_content)
            else:
                parsed_lockfile = parse_poetry_lock(lockfile_content)
        except Exception:
            parsed_lockfile = None

    # Allow uploading a lockfile directly as the primary file
    if "poetry.lock" in lower_fn:
        lf = parse_poetry_lock(content)
        items = [
            ParsedRequirementItem(
                name=p.name,
                specifier=f"=={p.version}",
                is_dev=p.is_dev,
                raw_line=f"{p.name}=={p.version}",
                dependency_type="dev" if p.is_dev else "runtime",
            )
            for p in lf.packages.values()
        ]
        return ManifestAnalysis(ecosystem="pypi", filename=filename, dependencies=items, lockfile=lf)

    if "uv.lock" in lower_fn:
        lf = parse_uv_lock(content)
        items = [
            ParsedRequirementItem(
                name=p.name,
                specifier=f"=={p.version}",
                is_dev=p.is_dev,
                raw_line=f"{p.name}=={p.version}",
                dependency_type="runtime",
            )
            for p in lf.packages.values()
        ]
        return ManifestAnalysis(ecosystem="pypi", filename=filename, dependencies=items, lockfile=lf)

    if "package-lock.json" in lower_fn:
        lf = parse_package_lock_json(content)
        items = [
            ParsedRequirementItem(
                name=p.name,
                specifier=p.version,
                is_dev=p.is_dev,
                raw_line=f"{p.name}@{p.version}",
                dependency_type="dev" if p.is_dev else "runtime",
            )
            for p in lf.packages.values()
        ]
        return ManifestAnalysis(ecosystem="npm", filename=filename, dependencies=items, lockfile=lf)

    if "package.json" in lower_fn or (content.strip().startswith("{") and '"dependencies"' in content):
        return ManifestAnalysis(
            ecosystem="npm",
            filename=filename or "package.json",
            dependencies=parse_package_json(content),
            lockfile=parsed_lockfile,
        )

    if "pyproject.toml" in lower_fn or "[project]" in content or "[tool.poetry]" in content:
        return ManifestAnalysis(
            ecosystem="pypi",
            filename=filename or "pyproject.toml",
            dependencies=parse_pyproject_toml(content),
            lockfile=parsed_lockfile,
        )

    # Default to requirements.txt (PyPI)
    return ManifestAnalysis(
        ecosystem="pypi",
        filename=filename or "requirements.txt",
        dependencies=parse_requirements_txt(content),
        lockfile=parsed_lockfile,
    )
