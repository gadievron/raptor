#!/usr/bin/env python3
"""Print one CI tool's exact requirement from pyproject.toml."""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys
import tomllib


GROUPS = {"pytest": "test", "ruff": "lint", "pyyaml": None}


def requirement(repo: Path, tool: str) -> str:
    group_name = GROUPS[tool]
    data = tomllib.loads((repo / "pyproject.toml").read_text(encoding="utf-8"))
    section = data.get('dependency-groups' if group_name else 'project', {})
    key = group_name or 'dependencies'
    label = f"dependency group {group_name!r}" if group_name else 'project dependencies'
    if not isinstance(section, dict) or not isinstance(section.get(key), list):
        raise ValueError(f"missing {label}")
    entries = section[key]
    if any(not isinstance(item, str) for item in entries):
        raise ValueError(f"{label} must declare direct string requirements")
    # Match the package name, not pytest-cov/pytest-xdist or comments and
    # examples elsewhere in the TOML document. Do not truncate rc/local pins.
    candidates = [
        item.strip() for item in entries
        if re.match(rf"{tool}(?![A-Za-z0-9_.-])", item.strip(), re.IGNORECASE)
    ]
    if len(candidates) != 1 or not re.fullmatch(
        rf"{tool}[ \t]*==[ \t]*[A-Za-z0-9][A-Za-z0-9.!+_-]*", candidates[0], re.IGNORECASE
    ):
        raise ValueError(f"expected one exact {tool} pin in {label}")
    return candidates[0]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool", choices=GROUPS)
    args = parser.parse_args(argv)
    try:
        value = requirement(Path.cwd(), args.tool)
    except (OSError, ValueError) as exc:
        print(f"[ci-tool-requirement] {exc}", file=sys.stderr)
        return 1
    print(value)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
