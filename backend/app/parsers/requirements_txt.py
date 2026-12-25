"""Parser for Python requirements.txt manifest files."""

import re
from dataclasses import dataclass


@dataclass
class ParsedRequirementItem:
    name: str
    specifier: str
    is_dev: bool = False
    raw_line: str = ""
    environment_marker: str | None = None
    dependency_type: str = "runtime"


# PEP 508 / requirements pattern
REQ_PATTERN = re.compile(
    r"^\s*([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*([=><~^!].*?)?(?:\s*;\s*(.*))?$",
    re.IGNORECASE,
)


def parse_requirements_txt(content: str) -> list[ParsedRequirementItem]:
    """Parse the text content of a requirements.txt file.

    Skips comments, blank lines, and pip flags like -r, -i, --extra-index-url.
    """
    items: list[ParsedRequirementItem] = []

    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue

        # Skip pip flags
        if line.startswith(("-r", "-f", "-i", "--index-url", "--extra-index-url", "-e", "--editable")):
            continue

        # Remove inline comments
        if " #" in line:
            line = line.split(" #", 1)[0].strip()

        match = REQ_PATTERN.match(line)
        if match:
            pkg_name = match.group(1).lower().replace("_", "-")
            spec = (match.group(2) or "").strip()
            marker = (match.group(3) or "").strip() or None
            items.append(
                ParsedRequirementItem(
                    name=pkg_name,
                    specifier=spec,
                    is_dev=False,
                    raw_line=line,
                    environment_marker=marker,
                    dependency_type="runtime",
                )
            )

    return items
