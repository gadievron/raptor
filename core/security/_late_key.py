"""Load a purpose key that may first be needed after a guarded launch."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
import os
from pathlib import Path
import shlex
import stat
import sys

from core.security import mac_key
from core.security._journal_refusal import JournalProtectionRefused
from core.security.file_policy import FilePermissionRefused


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


# Keys whose feature this process does without, see prepare_optional_key.
_SWITCHED_OFF: set[str] = set()


def is_switched_off(path: Path) -> bool:
    """Whether this process decided before its first launch not to use the key."""
    return str(path) in _SWITCHED_OFF


def reader_for(path: Path, own: Callable, default: Callable) -> Callable | None:
    """The reader to pass to ``load_or_create_key`` for a loader with its *own*.

    After a launch the guard enters no reader it does not know, not even for a
    key in use, which every child excludes. The shared reader (None) checks the
    opened file against that registration, so it may serve such a key. It does
    the same as *default*, the loader's original reader; a replaced one stays in
    place. For any other key nothing changes: a first use after a launch is
    refused, and that does not stop later launches.
    """
    return None if own is default and _is_registered(path) else own


def _unreadable(place: Path, error: OSError) -> tuple[str, str]:
    return (f"{place} cannot be examined ({error.strerror})",
            f"give your account access to the folders of {place}")


def registration_problem(path: Path) -> tuple[str, str] | None:
    """(what is wrong, what to do) if loading the key now would stop later launches.

    A launch must exclude every loaded key from its child, and it is refused
    if it cannot. The guard pins a key by walking its real path, by a private
    folder and by a single name, so these are the states it cannot protect. A
    bad key FILE (open to others, a link, a wrong length) is not one of them:
    the loader refuses it by itself, without a trace.

    Nothing here approves a key: the loader repeats every check.
    """
    folder = path.parent
    for place in (folder, *folder.parents):
        if os.path.islink(place):
            real = Path(os.path.realpath(folder)).parent
            return (f"its folder is reached through the symbolic link {place}",
                    "name the real folder when you start RAPTOR: "
                    f"XDG_DATA_HOME={shlex.quote(str(real))}"
                    if os.path.basename(os.path.realpath(folder)) == folder.name
                    else f"replace the link {place} by a real folder")
    try:
        found = os.lstat(folder)
    except FileNotFoundError:
        return None  # The loader creates it private.
    except OSError as error:
        return _unreadable(folder, error)
    if not stat.S_ISDIR(found.st_mode) or found.st_uid != os.geteuid():
        return f"{folder} is not a folder of this user", f"move {folder} away"
    if found.st_mode & 0o077:
        return (f"{folder} is open to other users",
                f"run: chmod 700 {shlex.quote(str(folder))}")
    try:
        key = os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError as error:
        return _unreadable(path, error)
    if stat.S_ISREG(key.st_mode) and key.st_nlink > 1:
        return ("the file has a second name (hard link)",
                "remove the other names; to look for them, run: "
                f"find {shlex.quote(str(folder.parent))} -samefile {shlex.quote(str(path))}")
    return None


def prepare_optional_key(path: Path, load: Callable[[], object],
                         warn: Callable[[Path, str, str], None]) -> bool:
    """Load the key of an optional feature before the first launch.

    A key the guard could not protect is not loaded, now or later in this
    process: its feature is off, *warn* says why, and launches go on. The same
    holds for a key that cannot be loaded now, for instance on a full disk or
    beside another process that holds its lock. Asked for again after a launch,
    it would be refused, and that would end every later launch. Returns whether
    the feature can be used.
    """
    problem = registration_problem(path)
    if problem is None:
        reason = "it could not be loaded before the first sandboxed command"
        try:
            if load():
                return True
        except (mac_key.ExistingKeyRefused, mac_key.ParentDataExclusionRefused,
                FilePermissionRefused, JournalProtectionRefused, OSError) as error:
            reason += f" ({error})"
        problem = reason, "remove the cause, then start RAPTOR again"
    _SWITCHED_OFF.add(str(path))
    warn(path, *problem)  # Quiet if the loader already gave its own reason.
    return False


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
    if is_switched_off(path):
        return None
    if sys.platform != "linux" or _is_registered(path):
        return load(path)
    with mac_key._original_late_key_custody():
        return load(path)
