"""Folders that a tool may read in the sandbox: its own, never a shared one.

Tools are installed in many ways: a link in ``~/.local/bin`` to an unpacked
distribution, pipx, ``pip --user``, opam, a Python environment in the home
folder. A folder next to a tool is part of its installation only if nothing
else lives there. The home folder, ``~/.local`` and the like never qualify.
"""

from __future__ import annotations

import logging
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

__all__ = ["file_folder", "holds_other_files", "input_grant", "is_protected",
           "is_shared_folder", "own_folder", "program_folder", "protected_place",
           "refuse_protected", "say_left_out", "tool_command", "tool_folders",
           "with_user_packages"]

# Folders in the home that hold the files of many programs, but no login data.
_COMMON_IN_HOME = ("lib", "share", ".local/lib")
# Folders where people drop single programs beside everything else.
_DROP_PLACES = ("/tmp", "/var/tmp", "/opt", "/mnt", "/media", "/srv")
_DROP_IN_HOME = ("Downloads", "Desktop", "Documents")
# Support folders whose name differs from the program's.
_SUPPORT_NAMES = {"spatch": ("coccinelle",)}
_ENVIRONMENT_PARTS = ("bin", "lib", "lib64", "share", "pyvenv.cfg")
_VISIBLE_ANYWAY = "/usr/share"
# On a Mac, pipx and older versions of uv install below this protected place.
_MAC_SUPPORT = "Library/Application Support"
_MAC_INSTALLATIONS = ("uv/tools", "uv/python", "pipx/venvs")
_wrappers_named: set[str] = set()
_left_out_named: set[tuple[str, str]] = set()
logger = logging.getLogger(__name__)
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


def _in_a_mac_installation(real: Path, support: Path) -> bool:
    """Whether *real* is or lies in the folder of one tool or one Python that
    pipx or uv installed below *support*."""
    for kind in _MAC_INSTALLATIONS:
        if real.is_relative_to(support / kind):
            inside = real.relative_to(support / kind).parts
            return bool(inside) and (support / kind / inside[0]).is_dir()
    return False


def protected_place(path: str | os.PathLike[str]) -> str | None:
    """The place with credentials or RAPTOR's own data that *path* is, or after
    links lies in."""
    from core.security.operator_folders import _protected_locations
    real = Path(os.path.realpath(path))
    homes = [str(home) for home in python_paths._home_roots()]
    support = {os.path.realpath(os.path.join(home, _MAC_SUPPORT)) for home in homes}
    for place in _protected_locations(homes):
        folder = os.path.realpath(place)
        if real.is_relative_to(folder) and not (
                folder in support and _in_a_mac_installation(real, Path(folder))):
            return place
    return None


def is_protected(path: str | os.PathLike[str]) -> bool:
    """Whether *path* is or lies in such a place."""
    return protected_place(path) is not None


def refuse_protected(program: str | os.PathLike[str],
                     needed: str | os.PathLike[str] | None = None) -> None:
    """Raise if *program*, or the Python *needed* to run it, lies in such a place."""
    # A Python may be a link in such a place to one outside it.
    place = (protected_place(needed) or protected_place(os.path.dirname(needed))
             if needed else protected_place(program))
    if place is None:
        return
    from core.security.log_sanitisation import escape_nonprintable
    what = f"its Python, {os.fspath(needed)}," if needed else "it"
    raise SandboxSetupError(escape_nonprintable(
        f"{program} cannot be started: {what} lies in {place}, which holds "
        "credentials or RAPTOR's own data. Install it in another place"))


def say_left_out(name: str, folder: str | os.PathLike[str]) -> None:
    """Warn once that a build cannot read the toolchain that *name* names."""
    place = protected_place(folder)
    key = (name, os.path.realpath(folder))
    if place is None or key in _left_out_named:
        return
    _left_out_named.add(key)
    from core.security.log_sanitisation import escape_nonprintable
    logger.warning("%s", escape_nonprintable(
        f"{name} is not used: {folder} lies in {place}, which holds credentials "
        "or RAPTOR's own data. Install the toolchain in another place"))


def holds_other_files(folder: str | os.PathLike[str], *, disks: bool = True) -> bool:
    """Whether a program directly in *folder* says nothing about the rest of it.

    So it is in the shared folders, in places like ``/opt`` and ``~/Downloads``
    and, unless *disks* is false, at the top of a disk.
    """
    real = os.path.realpath(folder)
    if is_shared_folder(real) or is_protected(real):
        return True
    if _under_system_prefix(real):
        return False
    places = [*_DROP_PLACES, *(str(home / name) for home in python_paths._home_roots()
                               for name in _DROP_IN_HOME)]
    return (any(real == os.path.realpath(place) for place in places)
            or disks and os.path.ismount(real))


def _may_be_shown(path: str | os.PathLike[str]) -> bool:
    return not is_shared_folder(path) and not is_protected(path)


def _program_file(program: str) -> str | PythonRuntimeAlias:
    """Only the file of a program that is to be started, and the right to do so."""
    source = os.path.realpath(program)
    refuse_protected(program)
    if not os.path.isfile(source) or not os.access(source, os.X_OK):
        return program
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
    return folder if _may_be_shown(folder) else _program_file(path)


def tool_folder(program: str | os.PathLike[str]) -> str | PythonRuntimeAlias:
    """The same for an installed tool, whose folder must also be its own."""
    path = os.path.abspath(program)
    folder = os.path.dirname(path)
    return _program_file(path) if holds_other_files(folder) else folder


def own_folder(program: str | os.PathLike[str]) -> str | PythonRuntimeAlias:
    """The folder of a tool after links, or only its file beside other files."""
    return tool_folder(os.path.realpath(program))


def file_folder(file: str | os.PathLike[str]) -> str:
    """The folder of an input file, or only the file in a shared folder.

    Files beside an input (debug files, libraries) stay readable with it. The
    path is kept as it is spelled; a caller that follows links resolves it.
    """
    folder = os.path.dirname(os.path.abspath(file))
    return folder if _may_be_shown(folder) else os.path.abspath(file)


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
                if (item := prefix / name).exists() and _may_be_shown(item)]
    names = (program.name, *_SUPPORT_NAMES.get(program.name, ()))
    found = []
    for kind in ("lib", "share"):
        folder = prefix / kind
        # A prefix that is shared holds the support folders of every tool.
        wanted = ([folder / name for name in names] if is_shared_folder(prefix)
                  else [folder])
        found += [item for item in wanted if item.is_dir() and _may_be_shown(item)]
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
            if item.is_dir() and _may_be_shown(item)]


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


def _warn_about_a_wrapper(program: Path) -> None:
    """Say so if *program* only starts another one that will not be visible.

    A pyenv shim and a Homebrew wrapper are short shell scripts of this kind.
    """
    from core.security.log_sanitisation import escape_nonprintable
    from core.source.contained import open_regular
    stream = open_regular(program, "rb")
    if stream is None:
        return
    with stream:
        text = stream.read(4096)
    if not text.startswith(b"#!"):
        return
    other = ""
    for line in text.splitlines()[1:]:
        words = [word.strip(b"\"'") for word in line.split()]
        if not line.lstrip().startswith(b"#") and b"exec" in words[:-1]:
            started = words[words.index(b"exec") + 1]
            if started.startswith(b"/") and b"$" not in started:
                other = os.path.realpath(os.fsdecode(started))
    if other and not _under_system_prefix(other) and not Path(other).is_relative_to(
            program.parent) and str(program) not in _wrappers_named:
        _wrappers_named.add(str(program))
        logger.warning(
            "%s only starts %s, which the sandbox does not show. Put the program "
            "itself first on PATH, or name its folder with --sandbox-tool-path.",
            escape_nonprintable(str(program)), escape_nonprintable(other))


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
        path for path in python_paths.python_tool_paths(started) if _may_be_shown(path)]
    resolved = Path(os.path.realpath(program))
    _warn_about_a_wrapper(resolved)
    # The tool's own folder counts even if it is missing: the launch then says so.
    own = own_folder(program)
    extra: list[str | os.PathLike[str]] = [own, *_support_folders(resolved)]
    if os.path.islink(started):
        extra.append(tool_folder(started))
    extra += _user_packages(resolved)
    for path in extra:
        if ((path is own or os.path.exists(path)) and _may_be_shown(path)
                and (isinstance(path, ExecutableFile) or not _under_system_prefix(str(path)))):
            entry = path if isinstance(path, ExecutableFile) else str(path)
            if entry not in found:
                found.append(entry)
    return found
