"""Settings for pip-compile that a project keeps in its own files.

pip-compile reads ``[tool.pip-tools]`` from ``.pip-tools.toml`` or
``pyproject.toml`` beside the requirements. RAPTOR reads that table instead and
gives pip-compile the settings that shape the result. An index must be on a
host that RAPTOR may contact. Settings that name programs, further options for
pip or other certificates are not used.
"""

from __future__ import annotations

import logging
import tomllib
from collections.abc import Collection
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from core.security.log_sanitisation import sanitise_for_terminal

from ._safe_io import read_regular_text

logger = logging.getLogger(__name__)

# ``--name`` and ``--no-name``.
_SWITCHES = frozenset({
    "allow-unsafe", "annotate", "emit-find-links", "emit-index-url",
    "emit-options", "emit-trusted-host", "header", "reuse-hashes",
    "strip-extras", "upgrade",
})
_FLAGS = frozenset({"all-extras", "generate-hashes", "no-index", "pre"})
_VALUES = frozenset({
    "annotation-style", "constraint", "extra", "max-rounds", "newline",
    "resolver", "unsafe-package", "upgrade-package",
})
_SOURCES = frozenset({"extra-index-url", "find-links", "index-url"})
# They only concern how a person runs pip-compile by hand.
_WITHOUT_EFFECT = frozenset({
    "ask", "cache-dir", "color", "dry-run", "force", "output-file", "quiet",
    "rebuild", "user", "verbose",
})


class SettingRefused(ValueError):
    """The project needs a setting that RAPTOR does not use."""


def compile_options(project_dir: Path, hosts: Collection[str]) -> list[str]:
    """Options for pip-compile from the settings of *project_dir*.

    Empty when the project has none. :class:`SettingRefused` names an index
    outside *hosts*: without it the versions could come from another package
    of the same name.
    """
    found = _settings(project_dir)
    if found is None:
        return []
    name, table = found
    options = ["--no-config"]
    unused = []
    for raw_key, value in table.items():
        key = raw_key.replace("_", "-")
        if key.startswith("no-") and key[3:] in _SWITCHES and isinstance(value, bool):
            key, value = key[3:], not value
        if key in _SWITCHES and isinstance(value, bool):
            options.append(f"--{key}" if value else f"--no-{key}")
        elif key in _FLAGS and isinstance(value, bool):
            options.extend([f"--{key}"] if value else [])
        elif key in _VALUES | _SOURCES and (values := _texts(value)) is not None:
            if key in _SOURCES:
                for text in values:
                    _check_source(name, key, text, hosts)
            options.extend(f"--{key}={text}" for text in values)
        elif key not in _WITHOUT_EFFECT:
            unused.append(raw_key)
    if unused:
        logger.warning(
            "sca.pip: settings in %s of %s are not used: %s", name,
            sanitise_for_terminal(str(project_dir)),
            sanitise_for_terminal(", ".join(sorted(unused)), max_len=300))
    return options


def has_settings(project_dir: Path) -> bool:
    """Whether the project has settings for pip-compile."""
    return _settings(project_dir) is not None


def _settings(project_dir: Path) -> tuple[str, dict[str, Any]] | None:
    """The file that pip-compile would read, and its settings."""
    for name in (".pip-tools.toml", "pyproject.toml"):
        path = project_dir / name
        if path.is_file() or path.is_symlink():
            break
    else:
        return None
    text = read_regular_text(path)
    if text is None:
        return name, {}
    try:
        table = tomllib.loads(text).get("tool", {}).get("pip-tools")
        if table is None:
            return None
        settings = {**table, **table.get("compile", {})}
    except (ValueError, AttributeError, TypeError, RecursionError):
        logger.warning("sca.pip: cannot read the pip-tools settings in %s of %s",
                       name, sanitise_for_terminal(str(project_dir)))
        return name, {}
    return name, {key: value for key, value in settings.items()
                  if key not in ("compile", "sync")}


def _texts(value: object) -> list[str] | None:
    values = value if isinstance(value, list) else [value]
    if any(isinstance(item, bool) or not isinstance(item, (str, int)) for item in values):
        return None
    texts = [str(item) for item in values]
    return None if any("\0" in text for text in texts) else texts


def _check_source(name: str, key: str, text: str, hosts: Collection[str]) -> None:
    """A folder for find-links is fine, and a page or index on a known host."""
    try:
        url = urlsplit(text)
        host, scheme = url.hostname or "", url.scheme
    except ValueError:
        host, scheme = "", "unknown"
    if scheme == "https" and host in hosts:
        return
    if key == "find-links" and text and not scheme and not host:
        return
    shown = sanitise_for_terminal(host or text, max_len=200)
    if not text:
        reason = "is empty. Remove it or name an index"
    elif scheme == "http" and host in hosts:
        reason = f"names {shown} with http. RAPTOR uses only https, change it to https"
    elif scheme in ("http", "https") and host:
        reason = (
            f"names {shown}, which RAPTOR may not contact. To allow an https host, "
            'add it to "pip" in ~/.config/raptor/sca-proxy-hosts.json')
    elif scheme == "file" and key == "find-links":
        reason = "names a file address. Give the folder as a plain path instead"
    else:
        reason = f"names {shown}, which is no https address"
    raise SettingRefused(f"{key} in {name} {reason}")


__all__ = ["SettingRefused", "compile_options", "has_settings"]
