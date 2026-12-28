"""The ``Cargo.toml`` files Cargo gets to see.

Cargo refuses a manifest without a build target, and the scratch copy has
no source files. Each manifest is therefore rewritten to what decides the
resolution (identity, dependencies, features, workspace, patches) plus one
empty library. Build scripts, proc-macro targets, profiles, lints and
nightly switches are left out: Cargo does not learn about code it must
never run.
"""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

from ._safe_io import copy_regular_file, find_manifests, read_regular_text

try:
    import tomllib                # Python 3.11+
except ImportError:               # pragma: no cover
    import tomli as tomllib       # type: ignore[no-redef]

_PACKAGE_KEYS = ("name", "version", "edition", "rust-version", "resolver",
                 "workspace")
_DEPENDENCY_KEYS = ("dependencies", "dev-dependencies", "dev_dependencies",
                    "build-dependencies", "build_dependencies")
_WORKSPACE_KEYS = ("members", "exclude", "default-members", "resolver",
                   "dependencies")
_STUB = "raptor_stub.rs"


def _toml(value: Any) -> str:
    """One TOML value; tables are written inline."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        # A JSON string is a TOML basic string, except for a raw DEL.
        return json.dumps(value, ensure_ascii=False).replace("\x7f", "\\u007f")
    if isinstance(value, int) or (
            isinstance(value, float) and math.isfinite(value)):
        return repr(value)
    if isinstance(value, list):
        return "[" + ", ".join(map(_toml, value)) + "]"
    if isinstance(value, dict):
        return "{" + ", ".join(
            f"{_toml(key)} = {_toml(item)}" for key, item in value.items()) + "}"
    raise ValueError(f"no TOML form for {type(value).__name__}")


def _pick(table: Any, keys: tuple[str, ...]) -> dict[str, Any]:
    if not isinstance(table, dict):
        return {}
    return {key: table[key] for key in keys if key in table}


def resolution_manifest(text: str) -> str:
    """``text`` reduced to what Cargo's resolver needs. Raises
    ``ValueError`` (also ``TOMLDecodeError``) for anything else."""
    data = tomllib.loads(text)
    out: dict[str, Any] = _pick(
        data, (*_DEPENDENCY_KEYS, "features", "patch", "replace"))
    package = data.get("package", data.get("project"))
    if isinstance(package, dict):
        out["package"] = {**_pick(package, _PACKAGE_KEYS), "build": False}
        # A fixed name, because the default (the package's) may be a word
        # rustc does not accept as a library name.
        out["lib"] = {"name": "raptor_stub", "path": _STUB}
    if isinstance(data.get("target"), dict):
        out["target"] = {cfg: _pick(table, _DEPENDENCY_KEYS)
                         for cfg, table in data["target"].items()}
    if isinstance(data.get("workspace"), dict):
        workspace = _pick(data["workspace"], _WORKSPACE_KEYS)
        shared = _pick(data["workspace"].get("package"),
                       ("version", "edition", "rust-version"))
        if shared:
            workspace["package"] = shared
        out["workspace"] = workspace
    return "".join(f"{key} = {_toml(value)}\n" for key, value in out.items())


def copy_cargo_manifests(project_dir: Path, dest: Path) -> None:
    """Write the reduced form of every ``Cargo.toml`` of the project below
    ``dest``: workspace members and path dependencies need theirs."""
    root = project_dir.resolve()
    for rel in find_manifests(project_dir, "Cargo.toml"):
        if _STUB in Path(rel).parts:
            continue        # a folder where the stub file goes
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        text = read_regular_text(root / rel)
        if text is None:
            continue
        try:
            target.write_text(resolution_manifest(text), encoding="utf-8")
            (target.parent / _STUB).touch()
        except (ValueError, RecursionError):
            # Cargo reports what is wrong with it.
            copy_regular_file(root / rel, target)


__all__ = ["copy_cargo_manifests", "resolution_manifest"]
