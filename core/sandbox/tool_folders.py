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
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from . import python_paths
from ._pathpin import _HAVE_O_PATH, ExecutableFile
from .errors import SandboxSetupError
from .python_paths import PythonRuntimeAlias, _under_system_prefix

__all__ = ["file_folder", "input_grant", "is_shared_folder", "own_folder",
           "program_folder", "tool_command", "tool_folders", "with_user_packages"]

# Folders in the home that hold the files of many programs, but no login data.
_COMMON_IN_HOME = ("lib", "share", ".local/lib")
# Support folders whose name differs from the program's.
_SUPPORT_NAMES = {"spatch": ("coccinelle",)}
_ENVIRONMENT_PARTS = ("bin", "lib", "lib64", "share", "pyvenv.cfg")
_VISIBLE_ANYWAY = "/usr/share"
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


def _program_file(program: str) -> str | PythonRuntimeAlias:
    """Only the file of a program that is to be started, and the right to do so."""
    from core.security.operator_folders import _protected_locations
    source = os.path.realpath(program)
    if not os.path.isfile(source) or not os.access(source, os.X_OK):
        return program
    for place in _protected_locations([str(home) for home in python_paths._home_roots()]):
        if Path(source).is_relative_to(os.path.realpath(place)):
            raise SandboxSetupError(
                "a program cannot be started from a place that holds credentials "
                "or RAPTOR's own data; move it into a folder of its own")
    if not _HAVE_O_PATH:
        return program  # Seatbelt limits what a program reads, not which one starts.
    try:
        return ExecutableFile.capture(program, source)
    except OSError as error:
        raise SandboxSetupError(
            f"the selected program cannot be opened ({error.strerror})") from error


def program_folder(program: str | os.PathLike[str]) -> str | PythonRuntimeAlias:
    """The folder of a program that is to be started, as it is spelled.

    In a shared folder it is only the program's file, which may be executed.
    """
    path = os.path.abspath(program)
    folder = os.path.dirname(path)
    return _program_file(path) if is_shared_folder(folder) else folder


def own_folder(program: str | os.PathLike[str]) -> str | PythonRuntimeAlias:
    """The folder of *program* after links, or only its file in a shared folder."""
    return program_folder(os.path.realpath(program))


def file_folder(file: str | os.PathLike[str]) -> str:
    """The folder of an input file, or only the file in a shared folder.

    Files beside an input (debug files, libraries) stay readable with it. The
    path is kept as it is spelled; a caller that follows links resolves it.
    """
    folder = os.path.dirname(os.path.abspath(file))
    return os.path.abspath(file) if is_shared_folder(folder) else folder


def input_grant(file: str | os.PathLike[str], also: Iterable[str | os.PathLike[str]] | None = None,
                *, started: bool = False) -> dict[str, Any]:
    """Sandbox arguments that make *file* readable, and *also* as well.

    *started* tells that the file is the program that the launch starts.

    ``target`` must be a folder, so a file in a shared folder is given in
    ``readable_paths`` instead. The sandbox still needs a target for a private
    view of the file system; it gets a folder that every launch can read.
    """
    place = program_folder(file) if started else file_folder(file)
    readable = list(also or [])
    if place != os.path.dirname(os.path.abspath(file)):
        return {"target": _VISIBLE_ANYWAY, "readable_paths": [place, *readable]}
    return {"target": place, "readable_paths": readable or None}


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

    Of a Python environment they are its own parts; its folder may also hold
    the work of its user.
    """
    if program.parent.name != "bin":
        return []
    prefix = program.parent.parent
    if (prefix / "pyvenv.cfg").is_file() and not is_shared_folder(prefix):
        return [item for name in _ENVIRONMENT_PARTS
                if (item := prefix / name).exists() and not is_shared_folder(item)]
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
    started = tool_command(program)
    program = shutil.which(program) or program
    if not os.path.isabs(program):
        return []
    # What it needs depends on the path it is started by: without its link, the
    # link's folder counts only if the first line names a Python there.
    started = started if os.path.isabs(started) else program
    found: list[str | PythonRuntimeAlias] = [
        path for path in python_paths.python_tool_paths(started) if not is_shared_folder(path)]
    resolved = Path(os.path.realpath(program))
    extra: list[str | os.PathLike[str]] = [own_folder(program), *_support_folders(resolved)]
    if os.path.islink(started):
        extra.append(program_folder(started))
    extra += _user_packages(resolved)
    for path in extra:
        if (os.path.exists(path) and not is_shared_folder(path)
                and (isinstance(path, ExecutableFile) or not _under_system_prefix(str(path)))):
            entry = path if isinstance(path, ExecutableFile) else str(path)
            if entry not in found:
                found.append(entry)
    return found
