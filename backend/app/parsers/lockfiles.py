"""Lockfile parsers for exact dependency version and transitive edge extraction.

Supports:
- poetry.lock (TOML)
- uv.lock (TOML)
- package-lock.json (npm v1, v2, v3 JSON)
"""

from __future__ import annotations

import json
import tomllib
from dataclasses import dataclass, field


@dataclass
class LockedPackage:
    """Exact package version entry parsed from a lockfile."""

    name: str
    version: str
    ecosystem: str
    is_dev: bool = False
    dependencies: list[tuple[str, str]] = field(default_factory=list)  # (dep_name, constraint)


@dataclass
class LockfileParseResult:
    ecosystem: str
    lockfile_format: str
    packages: dict[str, LockedPackage]  # lower(name) -> LockedPackage


def parse_poetry_lock(content: str) -> LockfileParseResult:
    """Parse poetry.lock TOML content."""
    data = tomllib.loads(content)
    packages: dict[str, LockedPackage] = {}

    for pkg in data.get("package", []):
        name = str(pkg.get("name", "")).strip().lower().replace("_", "-")
        version = str(pkg.get("version", "")).strip()
        if not name or not version:
            continue
        category = str(pkg.get("category", "main"))
        groups = pkg.get("groups", [])
        is_dev = category == "dev" or (isinstance(groups, list) and "dev" in groups and "main" not in groups)

        deps: list[tuple[str, str]] = []
        raw_deps = pkg.get("dependencies", {})
        if isinstance(raw_deps, dict):
            for dep_name, constraint in raw_deps.items():
                norm_dep = str(dep_name).strip().lower().replace("_", "-")
                if isinstance(constraint, str):
                    c_str = constraint
                elif isinstance(constraint, dict):
                    c_str = str(constraint.get("version", "*"))
                else:
                    c_str = "*"
                deps.append((norm_dep, c_str))

        packages[name] = LockedPackage(
            name=name,
            version=version,
            ecosystem="pypi",
            is_dev=is_dev,
            dependencies=deps,
        )

    return LockfileParseResult(ecosystem="pypi", lockfile_format="poetry.lock", packages=packages)


def parse_uv_lock(content: str) -> LockfileParseResult:
    """Parse uv.lock TOML content."""
    data = tomllib.loads(content)
    packages: dict[str, LockedPackage] = {}

    for pkg in data.get("package", []):
        name = str(pkg.get("name", "")).strip().lower().replace("_", "-")
        version = str(pkg.get("version", "")).strip()
        if not name or not version:
            continue

        deps: list[tuple[str, str]] = []
        for dep in pkg.get("dependencies", []):
            if isinstance(dep, dict) and dep.get("name"):
                dep_name = str(dep["name"]).strip().lower().replace("_", "-")
                deps.append((dep_name, "*"))

        packages[name] = LockedPackage(
            name=name,
            version=version,
            ecosystem="pypi",
            is_dev=False,
            dependencies=deps,
        )

    return LockfileParseResult(ecosystem="pypi", lockfile_format="uv.lock", packages=packages)


def parse_package_lock_json(content: str) -> LockfileParseResult:
    """Parse npm package-lock.json (v1/v2/v3)."""
    data = json.loads(content)
    packages: dict[str, LockedPackage] = {}

    # lockfileVersion >= 2 uses "packages" map keyed by "node_modules/<name>"
    pkg_map = data.get("packages")
    if isinstance(pkg_map, dict):
        for path_key, meta in pkg_map.items():
            if not path_key or path_key == "" or not isinstance(meta, dict):
                continue
            if "node_modules/" not in path_key:
                continue
            name = path_key.split("node_modules/")[-1].lower()
            version = str(meta.get("version", "")).strip()
            if not name or not version:
                continue
            is_dev = bool(meta.get("dev", False))
            deps: list[tuple[str, str]] = []
            for d_name, d_ver in (meta.get("dependencies") or {}).items():
                deps.append((str(d_name).lower(), str(d_ver)))
            packages.setdefault(
                name,
                LockedPackage(
                    name=name,
                    version=version,
                    ecosystem="npm",
                    is_dev=is_dev,
                    dependencies=deps,
                ),
            )

    # Fallback / v1 "dependencies" tree
    if not packages and isinstance(data.get("dependencies"), dict):
        def _walk(dep_dict: dict) -> None:
            for name, meta in dep_dict.items():
                if not isinstance(meta, dict):
                    continue
                norm = str(name).lower()
                version = str(meta.get("version", "")).strip()
                if norm and version:
                    reqs = [
                        (str(k).lower(), str(v))
                        for k, v in (meta.get("requires") or {}).items()
                    ]
                    packages.setdefault(
                        norm,
                        LockedPackage(
                            name=norm,
                            version=version,
                            ecosystem="npm",
                            is_dev=bool(meta.get("dev", False)),
                            dependencies=reqs,
                        ),
                    )
                if isinstance(meta.get("dependencies"), dict):
                    _walk(meta["dependencies"])

        _walk(data["dependencies"])

    return LockfileParseResult(
        ecosystem="npm", lockfile_format="package-lock.json", packages=packages
    )
