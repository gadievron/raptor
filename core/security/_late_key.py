"""Load a purpose key that may first be needed after a guarded launch."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
import os
from pathlib import Path
import sys

from core.security import mac_key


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


@contextmanager
def refuse_if_busy(path: Path) -> Iterator[None]:
    """Refuse a first use of the key at *path* beside a live launch.

    Raises :class:`core.security.mac_key.KeyBusyRefused` if a launch is live or
    being prepared: no key file was touched. Load the key inside the block: no
    launch can start or end there. Nothing else is decided here. The loader
    judges the history and refuses as always, which bars every later launch.
    """
    if sys.platform != "linux" or _is_registered(path):
        yield
        return
    with mac_key._original_late_key_custody():
        yield


def load_under_launch_custody(
        path: Path, load: Callable[[Path], bytes | None]) -> bytes | None:
    """Call *load* for the key at *path*, under the launch custody if needed.

    After a guarded launch, a new key may be registered only by the holder of
    the custody, and only if the retirement check accepts every earlier
    launch. *load* must go through :func:`core.security.mac_key.load_or_create_key`,
    which makes that check; nothing here repeats, weakens or resets it.

    A key registered earlier is excluded from every child, so the plain loader
    may wait for a live launch and use it. For any other key,
    :class:`core.security.mac_key.KeyBusyRefused` means a launch is live or
    being prepared: nothing was opened or created, and the process is not
    marked failed. Callers report that as unavailable. No refusal is caught here.
    """
    if sys.platform != "linux" or _is_registered(path):
        return load(path)
    with mac_key._original_late_key_custody():
        return load(path)
