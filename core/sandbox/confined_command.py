"""Read limits shared by raptor-run-sandboxed and raptor-sandbox-observe.

Both commands run a program they know nothing about. The program may read the
system folders and what is collected here, and nothing else. The caller has
already opened and checked its own folders (core.security.operator_folders);
this module adds what the operator permitted for the session, the program's
own folder, and tools that an administrator installed.

Nothing is derived from the program's arguments. They may come from an
untrusted report, and a path in one must not become a permission.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import sys
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

from core.sandbox.errors import SandboxSetupError
from core.sandbox._pathpin import _HAVE_O_PATH, ExecutableFile, PythonRuntimeAlias
from core.security.operator_folders import (
    FolderRefused,
    Opened,
    authorize,
    how_to_continue,
    operator_path,
    permitted_folders,
    program_path,
)

__all__ = ["AskedProgram", "OnlyByPath", "ReadLimits"]

#: Readable in every sandbox view.
_SYSTEM_FOLDERS = ("/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc")

#: Trace library and converter, built here as the crash analysis skill says.
_OWN_TOOLS = (Path(__file__).resolve().parents[2]
              / ".claude" / "skills" / "crash-analysis")


def _within(path: str, folder: str) -> bool:
    return path == folder or path.startswith(folder.rstrip("/") + "/")


def _administrator_only(folder: str) -> bool:
    """Whether only an administrator can change what *folder* holds."""
    try:
        for part in (folder, *map(str, Path(folder).parents)):
            info = os.stat(part)
            if info.st_uid != 0 or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                return False
    except OSError:
        return False
    return True


def _below_home(folder: str) -> bool:
    """Whether the sandbox leaves *folder* off the program's PATH, if undeclared."""
    return _within(folder, "/home") or _within(folder, os.path.expanduser("~"))


class OnlyByPath(ValueError):
    """The program works, but without read limits not under its bare name."""


@dataclass(frozen=True)
class AskedProgram:
    """The program that the user asked for, found on the user's own PATH.

    The folders of the scanned project are not on this process's PATH, so that
    RAPTOR does not take its own tools from there. The user may still run a
    program from there in the sandbox: it is started by its full path, and its
    folder alone is on its PATH again.
    """

    #: The command, with the full path of a program that was found there.
    command: list[str]
    #: Where the program was found; as it was named if it was not.
    selected: str
    by_path: bool
    #: PATH for the program, or None if this process's own will do.
    path: str | None

    @classmethod
    def find(cls, command: Sequence[str]) -> AskedProgram:
        name = command[0]
        by_path = os.sep in name
        own, asked = ([entry.rstrip(os.sep) or os.sep for entry in path.split(os.pathsep) if entry]
                      for path in (os.environ.get("PATH", ""), program_path()))
        selected = (None if by_path else shutil.which(name, path=os.pathsep.join(asked))
                    ) or shutil.which(name) or name
        folder = os.path.dirname(selected)
        if not os.path.isabs(selected) or folder in own or folder not in asked:
            return cls(list(command), selected, by_path, None)
        path = os.pathsep.join(entry for entry in asked if entry in own or entry == folder)
        return cls([selected, *command[1:]], selected, by_path, path)

    def without_limits(self) -> AskedProgram:
        """The same for a run without read limits, which declares no tools.

        There the sandbox does not look below the home folder for a name, so it
        would start another program, or none.
        """
        if self.by_path or self.path is None or not _below_home(os.path.dirname(self.selected)):
            return self
        name = os.path.basename(self.selected)
        other = shutil.which(name)
        if other and os.path.realpath(other) == os.path.realpath(self.selected):
            # The very same file, as python3 of an environment is the system's.
            return AskedProgram([name, *self.command[1:]], other, False, None)
        raise OnlyByPath(
            f"{name!r} is {self.selected!r}, a tool of the scanned project. Without a models "
            "config the sandbox does not look for a name below the home folder. "
            f"Name it by its path: {self.selected}")

    def call_options(self) -> dict:
        """Options for the launch itself."""
        return {} if self.path is None else {"child_path": self.path}


def _installed_tools(found: str) -> Iterator[str]:
    """Installations outside the system folders, such as /opt/llvm.

    A build finds its compiler through PATH, so each installation on PATH
    counts, not only the program's. Only an administrator's installation is
    taken whole: PATH may name any folder. *found* is the program, or empty if
    it was named by path: that adds nothing, because the path may be anyone's.
    """
    folders = [os.path.dirname(os.path.realpath(found))] if found else []
    folders += [os.path.realpath(entry) for entry in
                os.environ.get("PATH", "").split(os.pathsep) if os.path.isabs(entry)]
    for folder in dict.fromkeys(folders):
        prefix = os.path.dirname(folder)
        if (os.path.basename(folder) in ("bin", "sbin")
                and prefix.count("/") >= 2 and _administrator_only(prefix)):
            yield prefix


def _name(path: str | os.PathLike[str]) -> str:
    """The name the program will use, which may be a link."""
    return path.alias if isinstance(path, PythonRuntimeAlias) else os.fspath(path)


def _require_within(path: str | os.PathLike[str], real: str,
                    roots: Sequence[str]) -> None:
    if not any(_within(real, root) for root in roots):
        raise FolderRefused(
            f"{_name(path)!r} of a Python environment leads to {real!r}, which is "
            "neither in it nor in the Python installation it is based on")


def _environment(program: str) -> str:
    """The Python environment that holds *program*, or an empty string."""
    for path in (program, os.path.realpath(program)):
        folder = os.path.realpath(os.path.dirname(path))
        prefix = os.path.dirname(folder)
        if (os.path.basename(folder) == "bin"
                and os.path.isfile(os.path.join(prefix, "pyvenv.cfg"))):
            return prefix
    return ""


def _base_installation(environment: str) -> str:
    """The installation the environment's interpreter belongs to, or nothing."""
    python = os.path.realpath(os.path.join(environment, "bin", "python3"))
    prefix = os.path.dirname(os.path.dirname(python))
    version = re.fullmatch(r"python(\d+\.\d+)\w*", os.path.basename(python))
    if (not version or not os.path.isfile(python)
            or os.path.basename(os.path.dirname(python)) != "bin"
            or os.path.lexists(os.path.join(prefix, "pyvenv.cfg"))
            or not os.path.isfile(os.path.join(
                prefix, "lib", f"python{version[1]}", "os.py"))):
        return ""
    return prefix


def _on_operator_path(program: str) -> bool:
    """Whether the operator's own PATH leads to this program."""
    found = shutil.which(os.path.basename(program), path=operator_path() or os.devnull)
    return found is not None and os.path.realpath(
        os.path.dirname(found)) == os.path.realpath(os.path.dirname(program))


class ReadLimits:
    """What one program may read. Close it when the program has ended.

    ``asked`` tells that the operator was asked about this very command, so
    the program's folder needs no permission of its own. Folders that are
    never available stay refused.
    """

    def __init__(self, command: Sequence[str], folders: Sequence[Opened],
                 inputs: Sequence[Opened] = (), *, asked: bool = False) -> None:
        self._program = AskedProgram.find(command)
        self.command = self._program.command
        self._own = list(folders)
        self._inputs = list(inputs)
        self._added: list[Opened] = []
        self._readable = [item.path for item in (*folders, *inputs)]
        self._tools: list[str | os.PathLike[str]] = []
        self._narrow_tool = ""
        try:
            # First: what these folders show needs no grant of its own.
            for permitted in permitted_folders():
                self._add(permitted)
            for folder in _installed_tools("" if self._program.by_path else self._program.selected):
                self._add_if_available(folder)
            self._add_program(asked)
            if _OWN_TOOLS.is_dir() and _OWN_TOOLS == _OWN_TOOLS.resolve():
                self._add_if_available(str(_OWN_TOOLS))
        except BaseException:
            self.close()
            raise

    def _covered(self, path: str) -> bool:
        return any(_within(path, root) for root in (
            *_SYSTEM_FOLDERS, *self._readable,
            *(os.fspath(tool) for tool in self._tools)))

    def _add(self, folder: Opened) -> None:
        if self._covered(folder.path):
            folder.close()
            return
        self._added.append(folder)
        self._readable.append(folder.path)

    def _add_if_available(self, path: str) -> None:
        if self._covered(path):
            return
        try:
            opened = authorize(path, "tool folder")
        except FolderRefused:
            return  # It holds something protected; the program may not need it.
        self._added.append(opened)
        self._tools.append(opened.path)

    def _add_program(self, asked: bool) -> None:
        """The selected program's own folder, when it is not visible yet.

        A bare name that the operator's PATH leads to also earns its
        installation. A program named by path earns only the folder that
        holds it. Python environments have rules of their own.
        """
        from core.sandbox.python_paths import python_tool_paths
        selected, by_path = self._program.selected, self._program.by_path
        if not os.path.isabs(selected):
            return
        environment = _environment(selected)
        if environment:
            self._add_environment(selected, environment)
            return
        try:
            wanted = dict.fromkeys(
                [os.path.dirname(selected), os.path.dirname(os.path.realpath(selected))]
                if by_path else python_tool_paths(selected, path=self._program.path))
        except SandboxSetupError as error:
            raise FolderRefused(f"{selected!r}: {error}") from error
        for folder in wanted:
            spelled = os.path.realpath(folder)
            if isinstance(folder, ExecutableFile):
                raise FolderRefused(
                    f"{spelled!r} lies directly in the home folder or in one that "
                    "many programs share. Move it into a folder of its own.")
            if self._covered(spelled if by_path else _name(folder)):
                if not by_path and spelled == os.path.dirname(selected):
                    # Readable already, but a tool folder also stays on PATH.
                    self._add_tool(folder)
                continue
            if by_path:
                opened = authorize(spelled, "program folder", asked=asked)
                self._added.append(opened)
                self._tools.append(opened.path)
                continue
            if not asked and not _on_operator_path(selected):
                # Only this command's PATH leads here, so ask the same as by path.
                authorize(os.path.dirname(selected), "program folder").close()
            self._add_tool(folder)
            if os.path.isdir(spelled):
                self._narrow_tool = selected

    def _add_tool(self, path: str | os.PathLike[str],
                  within: Sequence[str] = ("/",)) -> None:
        """Grant the very object that is checked here, never only its name.

        ``options`` hands its identity to the sandbox, which refuses if
        something else is there when the program starts.
        """
        spelled = os.path.realpath(path)
        opened = authorize(spelled, "tool folder" if os.path.isdir(spelled)
                           else "tool file")
        self._added.append(opened)
        _require_within(path, opened.path, within)
        if _name(path) != opened.path and _HAVE_O_PATH:
            # The program also uses the link's name. The sandbox binds it to
            # this object, wherever the link leads by then.
            alias = path if isinstance(path, PythonRuntimeAlias) else (
                PythonRuntimeAlias.capture(path, opened.path))
            if (alias.device, alias.inode) != opened.identity:
                raise FolderRefused(f"{opened.path!r} was replaced while it was checked")
            self._tools.append(alias)
        self._tools.append(opened.path)

    def _add_environment(self, selected: str, environment: str) -> None:
        """A Python environment and the installation it is based on.

        Its files may have been written by an agent. So a link in it leads only
        to that installation, and the installation is no other environment.
        """
        from core.sandbox.python_paths import python_tool_paths
        if not self._covered(environment) and not _on_operator_path(selected):
            try:
                authorize(environment, "working folder").close()
            except FolderRefused as error:
                raise FolderRefused(
                    f"{selected!r} belongs to a Python environment that this "
                    "session may not use beside a models config. The operator can "
                    "activate it and start RAPTOR again, or start bin/raptor in "
                    "the project folder that holds it.") from error
        base = _base_installation(environment)
        within = [environment, *([base] if base else []), *_SYSTEM_FOLDERS]
        own = os.path.realpath(os.path.dirname(selected))
        for path in dict.fromkeys(python_tool_paths(selected, path=self._program.path)):
            # Readable already, but the program's folder also stays on PATH.
            if self._covered(_name(path)) and os.path.realpath(path) != own:
                _require_within(path, os.path.realpath(path), within)
            else:
                self._add_tool(path, within)

    def options(self) -> dict:
        """Options for ``sandbox()``.

        The sandbox opens folders by name in its own view, so it is given the
        identity checked here and refuses a folder that no longer has it.
        """
        from core.sandbox.work_dir import adopt_subdir_identity
        for item in (*self._own, *self._inputs, *self._added):
            adopt_subdir_identity({
                "path": item.path, "walk_path": item.path,
                "st_dev": item.identity[0], "st_ino": item.identity[1]})
        return {"restrict_reads": True, "readable_paths": list(self._readable),
                "tool_paths": list(self._tools)}

    def call_options(self) -> dict:
        """Options for the launch itself.

        Without Landlock only the mount view limits reads, so the sandbox
        must refuse a program that view cannot run instead of running it
        without the view.
        """
        from core.sandbox.landlock import check_landlock_available
        options = self._program.call_options()
        if sys.platform == "linux" and not check_landlock_available():
            options["require_mount_view"] = True
        return options

    def advice(self) -> list[str]:
        """Why the program may have failed, and how to continue."""
        lines = []
        hidden: list[str] = []
        tools: list[str] = []
        for word in self.command[1:]:
            # Also the value in CC=clang, --with-x=/path, -I/path and -L/path.
            value = re.sub(r"^(?:[\w-]+=|-[IL](?=/))", "", word).split(" ")[0]
            found = value if os.path.isabs(value) else (
                shutil.which(value) if value and os.sep not in value else None)
            if (found and not self._covered(os.path.normpath(found))
                    and not _within(found, "/dev") and not _within(found, "/proc")):
                (hidden if found == value else tools).append(found)
        if hidden:
            first = hidden[0]
            folder = first if os.path.isdir(first) else os.path.dirname(first)
            shown = ", ".join(map(repr, hidden[:3]))
            more = f" and {len(hidden) - 3} more" if len(hidden) > 3 else ""
            lines.append(
                f"the program was given a path that it cannot read here: {shown}"
                f"{more}. {self._how_to_reach(folder)}")
        if tools:
            lines.append(
                f"{tools[0]!r} is installed outside the system folders, so the "
                "program cannot start it. Use a copy installed for the whole "
                "system.")
        interpreter = self._hidden_interpreter()
        if interpreter:
            lines.append(
                f"{self.command[0]!r} is a script for {interpreter!r}, which "
                "cannot be read here. Run it with a system interpreter instead: "
                "name that interpreter first and the script as its argument.")
        if self._narrow_tool:
            lines.append(
                f"{self._narrow_tool!r} is installed outside the system folders, "
                "and only its own folder is readable. If it needs more of its "
                "installation, use a copy installed for the whole system.")
        return lines

    @staticmethod
    def _how_to_reach(folder: str) -> str:
        """How a hidden folder can be used, or why it never can be."""
        try:
            authorize(folder, "working folder", asked=True).close()
        except FolderRefused as error:
            return str(error)
        return how_to_continue(folder)

    def _hidden_interpreter(self) -> str:
        """The interpreter a script names, when the script cannot start it."""
        from core.source.contained import open_regular
        stream = open_regular(Path(shutil.which(self.command[0])
                                   or self.command[0]).resolve(), "rb")
        if stream is None:
            return ""
        with stream:
            first = stream.readline(4096)
        words = first[2:].split() if first.startswith(b"#!") else []
        name = os.fsdecode(words[0]) if words else ""
        return name if os.path.isabs(name) and not (
            self._covered(name) and self._covered(os.path.realpath(name))) else ""

    def close(self) -> None:
        """Release the folders added here; the caller's stay open."""
        for item in self._added:
            item.close()
        self._added.clear()
