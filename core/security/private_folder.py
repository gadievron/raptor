"""Creation of RAPTOR's own config, key and registry folders.

``mkdir(mode=0o700, parents=True)`` makes only the last folder private. The
folders above it get the process umask, so ``~/.local/share/raptor`` ended up
readable, or group-writable, by the first command that made something below it.

Standard library only: the installation guard loads this file by path.
"""

from __future__ import annotations

import os
import shlex
import stat
from pathlib import Path


def ensure_private_folder(path: str | os.PathLike[str]) -> None:
    """Create *path* and its missing parents, each with mode 0700.

    A folder that exists already is left as it is, whatever its mode: it can
    be shared, like ``~/.local/share``, and the code that uses a private folder
    refuses a wide one itself. Links in the existing part are followed as
    before. A name that appears during creation must be a real folder that
    belongs to this user. Every failure is an ``OSError``.
    """
    existing = Path(path)
    if not existing.is_absolute():
        existing = Path.cwd() / existing
    walk = os.O_DIRECTORY | os.O_CLOEXEC
    missing: list[str] = []
    while True:
        try:
            # O_PATH: a parent can be searchable without being readable.
            descriptor = os.open(existing, walk | getattr(os, "O_PATH", os.O_RDONLY))
            break
        except FileNotFoundError:
            if existing.name in ("", ".."):
                raise
            missing.append(existing.name)
            existing = existing.parent
    try:
        for name in reversed(missing):
            try:
                os.mkdir(name, 0o700, dir_fd=descriptor)
                created = True
            except FileExistsError:
                created = False  # Another process was faster, or it is a link.
            child = os.open(name, walk | os.O_RDONLY | os.O_NOFOLLOW, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
            existing /= name
            info = os.fstat(descriptor)
            if info.st_uid != os.geteuid():
                raise PermissionError(f"{existing} has a foreign owner")
            if created and stat.S_IMODE(info.st_mode) != 0o700:
                # A default ACL or a set-group-ID parent changed the mode.
                os.fchmod(descriptor, 0o700)
                if stat.S_IMODE(os.fstat(descriptor).st_mode) != 0o700:
                    raise PermissionError(f"{existing} cannot be made private")
    finally:
        os.close(descriptor)


def open_folder_remedy(path: str | os.PathLike[str], info: os.stat_result, *,
                       shared: bool = False) -> str:
    """What the user has to do about a folder that was refused.

    ``shared`` is for a folder above RAPTOR's own, which others may read.
    """
    name = os.fspath(path)
    if info.st_uid != os.geteuid():
        return f"{name} belongs to another user"
    change = "go-w" if shared else "700"
    if info.st_mode & (stat.S_ISUID | stat.S_ISGID):
        # chmod with a number keeps these bits on a folder.
        change = "ug-s,go-w" if shared else "ug-s,u=rwx,go="
    return (f"{name} is open to other users (mode {stat.S_IMODE(info.st_mode):04o}). "
            f"Run: chmod {change} {shlex.quote(name)}")


def open_key_folder(key_path: Path) -> str:
    """What to do about a folder that stops the key; empty if none is known.

    The key folder must be private. The user's folders above it may be read by
    others, but the journal lock refuses one that others can write to.
    """
    for folder, refused in ((key_path.parent, 0o6077),
                            *((parent, 0o6022) for parent in key_path.parent.parents)):
        try:
            info = folder.lstat()
        except OSError:
            continue
        if (stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
                and info.st_mode & refused):
            return open_folder_remedy(folder, info, shared=folder != key_path.parent)
    return ""
