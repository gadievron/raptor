"""Load a purpose key that may first be needed after a guarded launch."""

from __future__ import annotations

from collections.abc import Callable
import os
from pathlib import Path
import sys

from core.security import mac_key


def _a_launch_has_begun() -> bool:
    # Preparing: another thread is starting the first launch right now.
    return (mac_key._NORMAL_DENIAL_SEALED or mac_key._NORMAL_DENIAL_PREPARING
            or mac_key._NORMAL_DENIAL_ACTIVE is not None)


def _is_registered(path: Path) -> bool:
    """Whether the file at *path* is a key the launch guard already excludes.

    Only chooses between refusing now and asking the plain loader, which
    repeats the check on the file it opens.
    """
    try:
        found = os.stat(path, follow_symlinks=False)
    except OSError:
        return False
    return mac_key._retained_fd_identity(found) in mac_key._NORMAL_DENIAL_RECORDS


def load_under_launch_custody(
        path: Path, load: Callable[[Path], bytes | None]) -> bytes | None:
    """Call *load* for the key at *path*, under the launch custody if possible.

    After a guarded launch, a new key may be registered only by the holder of
    the custody, and only if the retirement check accepts every earlier
    launch. *load* must go through :func:`core.security.mac_key.load_or_create_key`,
    which makes that check; nothing here repeats, weakens or resets it.

    The custody refuses at once while a launch is live. A key registered
    earlier is excluded from every child, so the plain loader may wait for
    that launch and use it. A key that is not registered stays refused here:
    waiting could not admit it without the custody, and the refused attempt
    would stop every later launch as well.
    """
    if sys.platform != "linux":
        return load(path)
    entered = False
    try:
        with mac_key._original_normal_custody():
            entered = True
            return load(path)
    except mac_key.ParentDataExclusionRefused:
        if entered or (_a_launch_has_begun() and not _is_registered(path)):
            raise
    return load(path)
