"""The ``package.json`` a JavaScript package manager gets to see.

npm, pnpm and yarn resolve from a scratch copy of the project's
``package.json``. Some of its fields make them run or download programs the
project names: lifecycle ``scripts``, and ``packageManager`` /
``devEngines`` / ``pnpm.executionEnv``, for which pnpm, Berry and corepack
fetch and start another package manager or Node version. ``engines`` can
refuse RAPTOR's own Node version. None of these fields changes which
packages are resolved, so the copy goes without them.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

from ._safe_io import copy_regular_file, read_regular_bytes

if TYPE_CHECKING:
    from pathlib import Path

_DROPPED = ("scripts", "packageManager", "devEngines", "engines")
_DROPPED_PNPM = ("executionEnv", "configDependencies", "patchedDependencies",
                 "requiredScripts")


def copy_package_json(src: Path, dst: Path) -> None:
    """Copy ``src`` without the fields above; as it is when it is not a
    JSON object, so the tool reports what is wrong with it."""
    raw = read_regular_bytes(src)
    if raw is None:
        return
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):
        data = None
    if not isinstance(data, dict):
        copy_regular_file(src, dst)
        return
    for key in _DROPPED:
        data.pop(key, None)
    if isinstance(data.get("pnpm"), dict):
        for key in _DROPPED_PNPM:
            data["pnpm"].pop(key, None)
    dst.write_text(json.dumps(data), encoding="utf-8")


__all__ = ["copy_package_json"]
