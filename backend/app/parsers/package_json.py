"""Parser for Node.js package.json manifests."""

import json
from app.parsers.requirements_txt import ParsedRequirementItem


def parse_package_json(content: str) -> list[ParsedRequirementItem]:
    """Parse package.json string into a list of dependencies."""
    try:
        data = json.loads(content)
    except Exception:
        return []

    items: list[ParsedRequirementItem] = []

    deps = data.get("dependencies", {})
    if isinstance(deps, dict):
        for name, ver in deps.items():
            items.append(
                ParsedRequirementItem(
                    name=name.lower(),
                    specifier=str(ver),
                    is_dev=False,
                    raw_line=f"{name}@{ver}",
                )
            )

    dev_deps = data.get("devDependencies", {})
    if isinstance(dev_deps, dict):
        for name, ver in dev_deps.items():
            items.append(
                ParsedRequirementItem(
                    name=name.lower(),
                    specifier=str(ver),
                    is_dev=True,
                    raw_line=f"{name}@{ver}",
                    dependency_type="dev",
                )
            )

    return items
