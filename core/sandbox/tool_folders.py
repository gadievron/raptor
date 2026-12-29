"""Folders that a tool may read in the sandbox: its own, never a shared one.

Tools are installed in many ways: a link in ``~/.local/bin`` to an unpacked
distribution, pipx, ``pip --user``, opam, a Python environment in the home
folder. A folder next to a tool is part of its installation only if nothing
else lives there. The home folder, ``~/.local`` and the like never qualify.
"""

from __future__ import annotations

import os
import re
import shutil
from pathlib import Path

from . import python_paths
from .python_paths import PythonRuntimeAlias, _under_system_prefix

__all__ = ["is_shared_folder", "own_folder", "tool_command", "tool_folders",
           "with_user_packages"]

# Folders in the home that hold the files of many programs, but no login data.
_COMMON_IN_HOME = ("lib", "share", ".local/lib")
# Support folders whose name differs from the program's.
_SUPPORT_NAMES = {"spatch": ("coccinelle",)}
_PYTHON = re.compile(r"python\d*(?:\.\d+)*")


def is_shared_folder(folder: str | os.PathLike[str]) -> bool:
    """Whether *folder* is or holds the home, a place protected there, or one
    that many programs share."""
    from core.security.operator_folders import _protected_locations
    path = Path(os.path.realpath(folder))
    homes = [str(home) for home in python_paths._home_roots()]
    places = [*homes, *_protected_locations(homes),
              *(os.path.join(home, name) for home in homes for name in _COMMON_IN_HOME)]
    return any(Path(spelling).is_relative_to(path)
               for place in places for spelling in (place, os.path.realpath(place)))


def own_folder(program: str | os.PathLike[str]) -> str:
    """The folder of *program* after links, or only its file in a shared folder."""
    resolved = os.path.realpath(program)
    folder = os.path.dirname(resolved)
    return resolved if is_shared_folder(folder) else folder


def tool_command(program: str) -> str:
    """*program* without its links, so that a link's folder need not be visible.

    Kept as it is when the name would change (some programs act on their name)
    and for Python itself, which finds its environment through the link.
    """
    selected = shutil.which(program) or program
    resolved = os.path.realpath(selected)
    if (not os.path.isabs(selected) or not os.path.isfile(resolved)
            or resolved == selected
            or os.path.basename(resolved) != os.path.basename(program)
            or _PYTHON.fullmatch(os.path.basename(program))):
        return program
    return resolved


def _support_folders(program: Path) -> list[Path]:
    """``lib`` and ``share`` beside the ``bin`` folder that holds *program*.

    A Python environment in a folder of its own belongs to it as a whole.
    """
    if program.parent.name != "bin":
        return []
    prefix = program.parent.parent
    if (prefix / "pyvenv.cfg").is_file() and not is_shared_folder(prefix):
        return [prefix]
    names = (program.name, *_SUPPORT_NAMES.get(program.name, ()))
    found = []
    for kind in ("lib", "share"):
        folder = prefix / kind
        # A prefix that is shared holds the support folders of every tool.
        wanted = ([folder / name for name in names] if is_shared_folder(prefix)
                  else [folder])
        found += [item for item in wanted if item.is_dir() and not is_shared_folder(item)]
    return found


def _user_packages(program: Path) -> list[Path]:
    """The packages of a program that ``pip install --user`` installed."""
    prefix = program.parent.parent
    if (program.parent.name != "bin" or not is_shared_folder(prefix)
            or (prefix / "pyvenv.cfg").exists()):
        return []
    from core.source.contained import open_regular
    stream = open_regular(program, "rb")
    if stream is None:
        return []
    with stream:
        first = stream.readline(4096)
    if not (first.startswith(b"#!") and b"python" in first):
        return []
    return [item for item in (prefix / "lib").glob("python3*/site-packages")
            if item.is_dir() and not is_shared_folder(item)]


def with_user_packages(command: list[str]) -> list[str]:
    """Let a program of ``pip install --user`` find its packages.

    Python looks for them below ``HOME``, which is another folder in the
    sandbox, so their place stands in the command.
    """
    from .settings import bind_settings
    if not command:
        return command
    program = Path(os.path.realpath(shutil.which(command[0]) or command[0]))
    if not _user_packages(program):
        return command
    return bind_settings(command, {"PYTHONUSERBASE": str(program.parent.parent)},
                         ["PYTHONUSERBASE"])


def tool_folders(program: str) -> list[str | PythonRuntimeAlias]:
    """Folders and files that *program* needs; nothing the sandbox shows anyway."""
    links = tool_command(program)
    program = shutil.which(program) or program
    if not os.path.isabs(program):
        return []
    found: list[str | PythonRuntimeAlias] = [
        path for path in python_paths.python_tool_paths(program) if not is_shared_folder(path)]
    resolved = Path(os.path.realpath(program))
    extra: list[Path] = [Path(own_folder(program)), *_support_folders(resolved)]
    if links == str(resolved) != program:
        # Started without its link: the link's folder holds other programs.
        link = os.path.dirname(program)
        if link != str(resolved.parent):
            found = [path for path in found if str(path) != link]
    elif os.path.islink(program):
        extra.append(Path(program).parent)
    extra += _user_packages(resolved)
    for path in extra:
        if path.exists() and not is_shared_folder(path) and not _under_system_prefix(str(path)):
            if str(path) not in found:
                found.append(str(path))
    return found
