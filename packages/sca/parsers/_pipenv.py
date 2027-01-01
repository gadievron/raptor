"""Shared Pipenv manifest and lockfile parsing."""

from __future__ import annotations

from collections.abc import Mapping
from urllib.parse import quote

from ..models import PinStyle
from ._base import build_purl


def git_selector(entry: Mapping[str, object]) -> str | None:
    """Return the first nonblank Git selector verbatim."""
    for key in ("ref", "rev", "tag", "branch"):
        value = entry.get(key)
        if isinstance(value, str) and value.strip():
            return value
    return None


def pipenv_purl(name: str, version: str | None, pin_style: PinStyle) -> str:
    """Encode a raw Git selector only when rendering the PURL version."""
    if pin_style is PinStyle.GIT and version is not None:
        version = quote(version, safe="")
    return build_purl("pypi", name, version)
