"""Parser for pyproject.toml manifests (PEP 621 & Poetry)."""

import tomllib
from typing import Any

from app.parsers.requirements_txt import ParsedRequirementItem, parse_requirements_txt


def parse_pyproject_toml(content: str) -> list[ParsedRequirementItem]:
    """Parse pyproject.toml string content into a list of dependencies."""
    try:
        data = tomllib.loads(content)
    except Exception:
        # Fallback to line-based parsing if TOML is malformed
        return parse_requirements_txt(content)

    items: list[ParsedRequirementItem] = []

    # 1. PEP 621 [project.dependencies]
    project = data.get("project", {})
    deps = project.get("dependencies", [])
    if isinstance(deps, list):
        for dep in deps:
            if isinstance(dep, str):
                parsed = parse_requirements_txt(dep)
                items.extend(parsed)

    # Optional dependencies [project.optional-dependencies]
    optional = project.get("optional-dependencies", {})
    if isinstance(optional, dict):
        for group, group_deps in optional.items():
            if isinstance(group_deps, list):
                for dep in group_deps:
                    if isinstance(dep, str):
                        for p in parse_requirements_txt(dep):
                            p.is_dev = True
                            p.dependency_type = "optional"
                            items.append(p)

    # 2. Poetry [tool.poetry.dependencies]
    tool = data.get("tool", {})
    poetry = tool.get("poetry", {})
    p_deps = poetry.get("dependencies", {})
    if isinstance(p_deps, dict):
        for name, constraint in p_deps.items():
            if name.lower() == "python":
                continue
            spec = ""
            if isinstance(constraint, str):
                spec = constraint
            elif isinstance(constraint, dict):
                spec = constraint.get("version", "")

            items.append(
                ParsedRequirementItem(
                    name=name.lower().replace("_", "-"),
                    specifier=spec,
                    is_dev=False,
                    raw_line=f"{name}={spec}",
                )
            )

    # Poetry dev dependencies [tool.poetry.group.dev.dependencies]
    group = poetry.get("group", {})
    dev_group = group.get("dev", {}).get("dependencies", {})
    if isinstance(dev_group, dict):
        for name, constraint in dev_group.items():
            spec = constraint if isinstance(constraint, str) else ""
            items.append(
                ParsedRequirementItem(
                    name=name.lower().replace("_", "-"),
                    specifier=spec,
                    is_dev=True,
                    raw_line=f"{name}={spec}",
                    dependency_type="dev",
                )
            )

    return items
