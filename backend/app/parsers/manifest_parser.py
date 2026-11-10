"""Unified manifest parser detecting and parsing requirements.txt, pyproject.toml, and package.json."""

from dataclasses import dataclass
from typing import Literal

from app.parsers.package_json import parse_package_json
from app.parsers.pyproject_toml import parse_pyproject_toml
from app.parsers.requirements_txt import ParsedRequirementItem, parse_requirements_txt


@dataclass
class ManifestAnalysis:
    ecosystem: Literal["pypi", "npm"]
    filename: str
    dependencies: list[ParsedRequirementItem]


def parse_manifest(filename: str, content: str) -> ManifestAnalysis:
    """Detect format from filename or content structure and parse dependencies."""
    lower_fn = filename.lower()

    if "package.json" in lower_fn or (content.strip().startswith("{") and '"dependencies"' in content):
        return ManifestAnalysis(
            ecosystem="npm",
            filename=filename or "package.json",
            dependencies=parse_package_json(content),
        )

    if "pyproject.toml" in lower_fn or "[project]" in content or "[tool.poetry]" in content:
        return ManifestAnalysis(
            ecosystem="pypi",
            filename=filename or "pyproject.toml",
            dependencies=parse_pyproject_toml(content),
        )

    # Default to requirements.txt (PyPI)
    return ManifestAnalysis(
        ecosystem="pypi",
        filename=filename or "requirements.txt",
        dependencies=parse_requirements_txt(content),
    )
