"""Tell the user when Coccinelle is missing and rules for their project did not run."""

from __future__ import annotations

import os
from collections.abc import Iterable
from pathlib import Path

# An audit leaves this file in its run folder, so that its report can say it too.
RUN_NOTE = "coccinelle-not-found.json"


def reads_any(names: Iterable[str], endings: Iterable[str]) -> bool:
    """Whether a file has one of the endings that the command gives to Coccinelle."""
    wanted = tuple(endings)
    return any(name.endswith(wanted) for name in names)


def reads_any_in(folder: Path, endings: Iterable[str],
                 skip: frozenset[str] = frozenset()) -> bool:
    """The same for a folder, without hidden folders and those named in ``skip``."""
    wanted = tuple(endings)
    for _place, folders, names in os.walk(folder):
        if reads_any(names, wanted):
            return True
        folders[:] = [name for name in folders if name not in skip and not name.startswith(".")]
    return False


def not_found_line() -> str:
    """One line for the screen and for the report, with the install command."""
    from packages.describe.package_manager import format_install_advice

    return ("RAPTOR's C/C++ semantic rules did not run, because Coccinelle (spatch) "
            f"was not found. How to install it: {format_install_advice('spatch')}")
