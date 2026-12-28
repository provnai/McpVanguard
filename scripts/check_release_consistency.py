#!/usr/bin/env python3
"""Fail release validation when package metadata or current install docs drift."""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def fail(message: str) -> None:
    print(f"Release consistency check failed: {message}", file=sys.stderr)
    raise SystemExit(1)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", help="Release tag to verify; it must match project.version.")
    args = parser.parse_args()

    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    version = project.get("project", {}).get("version")
    if not isinstance(version, str) or not re.fullmatch(r"\d+\.\d+\.\d+", version):
        fail("pyproject.toml must define a numeric project.version")

    core_text = (ROOT / "core/__init__.py").read_text(encoding="utf-8")
    core_match = re.search(r'^__version__\s*=\s*["\']([^"\']+)["\']', core_text, re.MULTILINE)
    if not core_match:
        fail("core/__init__.py must define __version__")
    version_sources = [("core/__init__.py", core_match.group(1))]

    for relative in ("package.json", "manifest.json"):
        metadata = json.loads((ROOT / relative).read_text(encoding="utf-8"))
        version_sources.append((relative, metadata.get("version")))

    lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
    locked_packages = [
        package.get("version")
        for package in lock.get("package", [])
        if package.get("name") == "mcp-vanguard"
    ]
    if len(locked_packages) != 1:
        fail("uv.lock must contain exactly one mcp-vanguard package entry")
    version_sources.append(("uv.lock", locked_packages[0]))

    for source, source_version in version_sources:
        if source_version != version:
            fail(
                f"{source} version {source_version!r} does not match "
                f"pyproject.toml version {version!r}"
            )

    if args.tag and args.tag != f"v{version}":
        fail(f"release tag {args.tag!r} does not match project version v{version}")

    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    released = re.search(r"^## \[(\d+\.\d+\.\d+)\] - ", changelog, re.MULTILINE)
    if not released:
        fail("CHANGELOG.md has no dated package release heading")
    if released.group(1) != version:
        fail(
            "the newest dated package changelog entry "
            f"{released.group(1)} does not match project version {version}"
        )

    ordering = (
        (
            "README.md",
            "## Optional package smoke check",
            "## Try the native-versus-gateway comparison",
        ),
        (
            "docs/SELF_SERVICE_EVALUATION.md",
            "## Start here: synthetic package smoke check",
            "## Optional deeper evaluation: native versus gateway filesystem comparison",
        ),
    )
    for relative, first, second in ordering:
        content = (ROOT / relative).read_text(encoding="utf-8")
        first_position = content.find(first)
        second_position = content.find(second)
        if first_position < 0 or second_position < 0 or first_position >= second_position:
            fail(f"{relative} must put the smoke check before the deeper evaluation")

    for relative in ("README.md", "docs/SELF_SERVICE_EVALUATION.md"):
        content = (ROOT / relative).read_text(encoding="utf-8")
        if "Set-Location mcpvanguard-smoke" not in content or "cd mcpvanguard-smoke" not in content:
            fail(f"{relative} must show how to enter an isolated smoke-check directory")
        if "python -m pip install mcp-vanguard" not in content:
            fail(f"{relative} must show the versionless current-package install command")
        if re.search(r"python -m pip install mcp-vanguard==", content):
            fail(f"{relative} must not pin its current-package install example")
        if "python -m core.demo_verify" not in content:
            fail(f"{relative} must show the synthetic smoke-check command")
        if "py -3 -m venv .venv" not in content or "python3 -m venv .venv" not in content:
            fail(f"{relative} must use the generic Python 3 launchers")
        if "python --version" not in content or "reports 3.11 or newer" not in content:
            fail(f"{relative} must document the Python 3.11+ version check")

    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    intro = readme.split("## Optional package smoke check", 1)[0]
    if readme.count("## Start here:") != 1 or "## Start here: label an issue without closing it" not in intro:
        fail("README.md must identify the issue demo as the single starting point")
    if "cd examples/issue-write-demo\nuv run --python 3.12 demo.py" not in intro:
        fail("README.md must show the issue demo commands before the optional package check")
    if "https://github.com/provnai/McpVanguard/releases/latest" not in readme:
        fail("README.md must include the stable latest-release link")

    print(f"Release metadata and current install docs agree for v{version}.")


if __name__ == "__main__":
    main()
