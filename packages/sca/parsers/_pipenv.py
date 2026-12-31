"""Shared Pipenv manifest and lockfile parsing."""

from __future__ import annotations

from collections.abc import Mapping


def git_selector(entry: Mapping[str, object]) -> str | None:
    """Return the first nonblank Git selector verbatim."""
    for key in ("ref", "rev", "tag", "branch"):
        value = entry.get(key)
        if isinstance(value, str) and value.strip():
            return value
    return None
