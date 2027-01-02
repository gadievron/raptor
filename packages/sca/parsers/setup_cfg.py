"""``setup.cfg`` parser — declarative setuptools metadata (INI).

Reads the dependency-bearing keys of the ``[options]`` family:

    [options]
    install_requires =
        requests>=2.0
        packaging
    setup_requires =
        setuptools-scm

    [options.extras_require]
    dev =
        pytest>=7

Each value is a newline- (or ``;``-) separated list of PEP 508
requirement lines, so per-line parsing is delegated to the
requirements.txt parser's line handler — one grammar, no drift.

Discovery has always classified ``setup.cfg`` as a PyPI manifest;
before this parser existed the file was silently dropped at
dispatch (0 deps, no warning).
"""

from __future__ import annotations

import configparser
import logging
from typing import TYPE_CHECKING

from ..models import Dependency
from . import _safe_read, register

if TYPE_CHECKING:
    from pathlib import Path

logger = logging.getLogger(__name__)

ECOSYSTEM = "PyPI"

# (option key, scope) inside ``[options]``.
_OPTION_KEYS: tuple[tuple[str, str], ...] = (
    ("install_requires", "main"),
    ("setup_requires", "build"),
    ("tests_require", "test"),
)


@register(filenames=["setup.cfg"])
def parse(path: Path) -> list[Dependency]:
    text = _safe_read.read_bounded(path, follow_symlinks=False)
    if text is None:
        # ``read_bounded`` already logged the underlying reason.
        return []
    # ``interpolation=None``: setup.cfg values legitimately contain
    # ``%`` (version pins like ``foo==1.0%2Blocal`` are rare but the
    # default BasicInterpolation would raise on any stray ``%``).
    cfg = configparser.ConfigParser(interpolation=None)
    try:
        cfg.read_string(text)
    except configparser.Error as e:
        logger.warning(
            "sca.parsers.setup_cfg: INI parse failed for %s: %s", path, e,
        )
        return []

    from .requirements import _AVAILABLE, _parse_requirement_line
    if not _AVAILABLE:
        logger.warning(
            "sca.parsers.setup_cfg: skipping %s — 'packaging' not installed",
            path,
        )
        return []

    deps: list[Dependency] = []

    def _extend(raw_value: str, scope: str) -> None:
        for line in _split_requirement_list(raw_value):
            d = _parse_requirement_line(
                line, declared_in=path, editable=False,
            )
            if d is not None:
                d.scope = scope
                deps.append(d)

    if cfg.has_section("options"):
        for key, scope in _OPTION_KEYS:
            value = cfg.get("options", key, fallback=None)
            if value:
                _extend(value, scope)
    if cfg.has_section("options.extras_require"):
        for _extra, value in cfg.items("options.extras_require"):
            if value:
                _extend(value, "optional")
    return deps


def _split_requirement_list(value: str) -> list[str]:
    """Split single-line lists only when each item is a separate requirement."""
    lines = [line.strip() for line in value.splitlines() if line.strip()]
    if "\n" in value or ";" not in value or "@" in value or "#" in value:
        return lines

    from .requirements import _MAX_SPEC_LEN

    # Bounding the complete value also bounds each candidate below.
    if len(value) > _MAX_SPEC_LEN:
        return lines

    from packaging.requirements import InvalidRequirement, Requirement

    # A complete marker takes precedence over list syntax.
    try:
        Requirement(value)
    except InvalidRequirement:
        pass
    except ValueError:
        return lines
    else:
        return lines

    parts = [part.strip() for part in value.split(";")]
    try:
        for index, part in enumerate(parts):
            requirement = Requirement(part)
            # A malformed marker such as python_version<3.11 can also
            # parse as a package. Keep the original line for rejection.
            if index and requirement.name in _MARKER_NAMES:
                return lines
    except (InvalidRequirement, ValueError):
        return lines
    return parts


_MARKER_NAMES = frozenset({
    "python_version", "python_full_version", "os_name", "os.name",
    "sys_platform", "sys.platform", "platform_release", "platform_system",
    "platform_version", "platform.version", "platform_machine",
    "platform.machine", "platform_python_implementation",
    "platform.python_implementation", "python_implementation",
    "implementation_name", "implementation_version", "extra", "extras",
    "dependency_groups",
})


__all__ = ["parse"]
