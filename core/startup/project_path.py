"""Keep the scanned project from supplying RAPTOR's tools.

A developer often has the project's own tool folder on PATH, such as
``node_modules/.bin`` or a virtual environment. RAPTOR starts some tools
outside the sandbox, for example git, or a scanner to ask for its version. A
program found in the project that is scanned is input and never a tool.

``at_program_start`` applies this to what the command line names, before the
program does anything else. ``start_run`` and ``resolve_default_target`` apply
it to a target that is only known later. The shell launchers do the same before
they start ``python3`` (``core/security/_dangerous_env_strip.sh``); the names in
``core/security/project_path.txt`` hold for both.
"""
from __future__ import annotations

import json
import os
import shlex
import stat
import sys
from pathlib import Path



def _read_names() -> dict[str, tuple[str, ...]]:
    names: dict[str, tuple[str, ...]] = {}
    with open(Path(__file__).resolve().parents[1] / "security/project_path.txt", encoding="utf-8") as text:
        for line in text:
            if line.strip() and not line.startswith("#"):
                kind, name = line.split()
                names[kind] = (*names.get(kind, ()), name)
    return names


_NAMES = _read_names()
_MARKERS = _NAMES["marker"]
_ENVIRONMENTS = _NAMES["environment"]
_SYSTEM_FOLDERS = frozenset(map(Path, _NAMES["system"]))
_SHARED_FOLDERS = frozenset(map(Path, _NAMES["shared"]))
_NOT_A_TARGET = frozenset(_NAMES["results"])
_WORD_OPTIONS = frozenset(_NAMES["word"])
_SCANNED = frozenset(_NAMES["scanned"])
_SCANS_FIRST = frozenset(_NAMES["scans"])
_RUNS_A_COMMAND = frozenset(_NAMES["runs"])
_FLAGS = frozenset(_NAMES["flag"])
# PATH before and after something was left out of it.
_changed_path: tuple[str, str] | None = None
# Variables that name a program, or a folder that programs are started from.
_TOOL_VARIABLES = (
    "CODEQL_CLI", "CODEQL_HOME", "JAVA_HOME", "GHIDRA_INSTALL_DIR", "AFL_PATH", "CC", "CXX", "CPP", "LD", "AR",
    "GOROOT", "CARGO_HOME", "RUSTUP_HOME", "RUSTC", "RUSTC_WRAPPER", "DOTNET_ROOT", "DOTNET_HOST_PATH",
    "M2_HOME", "MAVEN_HOME", "MAVEN_USER_HOME", "GRADLE_HOME", "GRADLE_USER_HOME", "ANT_HOME", "GEM_HOME",
    "COMPOSER_HOME", "POETRY_HOME", "CMAKE_PROGRAM_PATH", "COMPILER_PATH", "PYTHONUSERBASE", "VIRTUAL_ENV",
    "PLAYWRIGHT_NODEJS_PATH", "PLAYWRIGHT_BROWSERS_PATH", "RAPTOR_WEB_BROWSER_EXECUTABLE",
    "RAPTOR_EF_CONFIG", "RAPTOR_EF_CHECKSEC_PATH", "RAPTOR_EF_ROPGADGET_PATH", "RAPTOR_EF_ONE_GADGET_PATH",
    "SHELL", "EDITOR", "VISUAL", "PAGER", "GIT_EDITOR", "GIT_PAGER", "GIT_SSH", "GIT_SSH_COMMAND",
    "GIT_ASKPASS", "SSH_ASKPASS", "GIT_EXEC_PATH", "OPENANT_CORE",
)


def _spellings(path: str | Path) -> set[Path]:
    return {Path(os.path.abspath(path)), Path(os.path.realpath(path))}


def _identity(path: Path) -> tuple[int, int] | None:
    try:
        info = path.stat()
    except (OSError, ValueError):
        return None
    return info.st_dev, info.st_ino


def _inside(path: str | Path, folders: set[Path]) -> bool:
    """By name, and by identity for bind mounts and folders that ignore case."""
    known = {_identity(folder) for folder in folders} - {None}
    return any(
        folder in folders or _identity(folder) in known
        for place in _spellings(path) for folder in (place, *place.parents))


def _home() -> Path | None:
    """The account's home. HOME can point into the project."""
    try:
        import pwd
        return Path(pwd.getpwuid(os.getuid()).pw_dir)
    except (ImportError, KeyError):
        home = os.environ.get("HOME")
        return Path(home) if home else None


def _is_system(folder: str | Path) -> bool:
    return Path(os.path.realpath(folder)) in _SYSTEM_FOLDERS


def _holds_home(folder: Path, home: Path | None) -> bool:
    return folder == folder.parent or (home is not None and _inside(home, {folder}))


def _is_everybodys(folder: Path) -> bool:
    """A folder like /tmp. Anyone can leave a ``.git`` or ``node_modules`` there."""
    both = stat.S_ISVTX | stat.S_IWOTH
    try:
        return folder.stat().st_mode & both == both
    except OSError:
        return False


def _holds_shared_tools(folder: Path, home: Path | None) -> bool:
    """A system folder, or one like ``~/.local/bin``, ``~/bin``, ``~/go/bin``."""
    if _is_system(folder):
        return True
    if home is None or folder.name not in {"bin", "shims"}:
        return False
    return any(
        folder.is_relative_to(base) and (
            len(below := folder.relative_to(base).parts) == 1
            or below[0].startswith(".") or below == ("go", "bin"))
        for base in _spellings(home))


def _main_checkout(folder: Path) -> Path | None:
    """The main checkout, if *folder* is a git worktree of it."""
    try:
        with open(folder / ".git", encoding="utf-8") as link:
            text = link.read(4096)
    except (OSError, ValueError):
        return None
    if not text.startswith("gitdir:"):
        return None
    store = Path(os.path.realpath(folder / text[len("gitdir:"):].strip()))
    if store.parent.name != "worktrees":
        return None  # A submodule: the repository around it is found anyway.
    common = store.parent.parent
    if not (common / "HEAD").is_file():
        return None  # The file is the project's own word; it has to name a repository.
    return common.parent if common.name == ".git" else common


def _raptor_folders() -> set[Path]:
    own = Path(__file__).resolve().parents[2]
    return {own, _main_checkout(own) or own}


def _has_marker(folder: Path) -> bool:
    return any(os.path.lexists(folder / marker) for marker in _MARKERS)


def _is_beside_raptor(folder: Path) -> bool:
    """A folder like ``~/work`` that holds RAPTOR's checkout beside the projects.

    An environment there can be the one made for RAPTOR. With a project marker
    the folder is a project all the same.
    """
    own = _raptor_folders()
    return folder not in own and any(_inside(place, {folder}) for place in own) and not _has_marker(folder)


def _project_folders(target: str | Path, *, scanned: bool = True) -> set[Path]:
    """The scanned folder, and the projects it belongs to.

    A folder that holds the user's home counts only when it is scanned itself:
    a repository of dotfiles does not make the user's tools a project's.
    """
    home = _home()
    folders: set[Path] = set()
    if not os.path.exists(target):
        return folders  # An address, a process, or nothing yet.

    for start in _spellings(target):
        if os.path.isdir(start):
            if scanned or not (_holds_home(start, home) or start in _SHARED_FOLDERS):
                folders.add(start)
            above = (start, *start.parents)
        else:
            if not (_holds_home(start.parent, home) or start.parent in _SHARED_FOLDERS
                    or _holds_shared_tools(start.parent, home)):
                folders.add(start.parent)
            above = tuple(start.parents)
        for folder in above:
            if _holds_home(folder, home):
                break
            if folder not in _SHARED_FOLDERS and _has_marker(folder) and not _is_everybodys(folder):
                folders.add(folder)
            main = _main_checkout(folder)
            if main is not None and not _holds_home(main, home):
                folders.add(main)
    return folders


def _environment_projects(path: str | Path, targets: set[Path]) -> set[Path]:
    """The folders around the tool environment *path* lies in, if they hold a target.

    A virtual environment or ``node_modules`` belongs to the project beside it.
    That needs no marker: a scan of ``x/src`` does not use ``x/.venv/bin``.
    """
    home = _home()
    found: set[Path] = set()
    for place in _spellings(path):
        for folder in (place, *place.parents):
            if folder.name != "node_modules" and not any(os.path.lexists(folder / name) for name in _ENVIRONMENTS):
                continue
            # Several environments can lie in a hidden folder, such as .tox.
            holders = [folder.parent]
            while holders[-1].name.startswith("."):
                holders.append(holders[-1].parent)
            found.update(
                holder for holder in holders
                if not (_holds_home(holder, home) or holder in _SHARED_FOLDERS or _is_everybodys(holder)
                        or _is_beside_raptor(holder))
                and any(_inside(target, {holder}) for target in targets))
    return found


def from_project(path: str | Path, target: str | Path | None, *, scanned: bool = True) -> bool:
    """True when *path* lies in the project of *target*.

    RAPTOR's own checkout runs here already and is not such a project, only a
    target below it: targets often lie in its ``out`` folder.
    """
    return _from(path, *_gather([(target, scanned)]))


def _gather(targets: list[tuple[str | Path | None, bool]]) -> tuple[set[Path], set[Path]]:
    """The project folders of all targets, and the targets that exist."""
    folders: set[Path] = set()
    known: set[Path] = set()
    for target, scanned in targets:
        if target and os.path.exists(target):
            folders |= _project_folders(target, scanned=scanned)
            known |= _spellings(target)
    return folders, known


def _from(path: str | Path, folders: set[Path], targets: set[Path]) -> bool:
    if not targets or _is_system(path) or _is_system(Path(os.path.realpath(path)).parent):
        return False
    folders = folders | _environment_projects(path, targets)
    if not _inside(path, folders):
        return False
    raptor = _raptor_folders()
    if not _inside(path, raptor):
        return True
    return _inside(path, {folder for folder in folders if _inside(folder, raptor)
                          and not any(_inside(own, {folder}) for own in raptor)})


def _names_project_program(value: str, folders: set[Path], targets: set[Path]) -> bool:
    """*value* can be a path, a list of folders, or a command with arguments."""
    try:
        command = shlex.split(value)
    except ValueError:
        command = []
    program = command[0] if command else value
    if os.sep in program and not os.path.isabs(program):
        return True  # Relative to whatever folder it is used in.
    return any(os.path.isabs(path) and _from(path, folders, targets)
               for path in (value, *command, *value.split(os.pathsep)))


def path_before() -> str:
    """PATH as it was before the project's folders were left out of it.

    Only for a program that the user names in a command of their own.
    RAPTOR's own tools are never looked up here.
    """
    current = os.environ.get("PATH", "")
    return _changed_path[0] if _changed_path and _changed_path[1] == current else current


def leave_out_project_tools(target: str | Path | None, *, scanned: bool = True) -> list[str]:
    """Take folders of the scanned project, and relative ones, off PATH.

    Variables that name a program there are removed too. Applies to the rest of
    this process and what it starts. Returns what was left out, and says so.
    ``scanned=False``: *target* is only the folder the user works in.
    """
    return _leave_out([(target, scanned)])


def _leave_out(named: list[tuple[str | Path | None, bool]]) -> list[str]:
    global _changed_path
    folders, targets = _gather(named)
    kept, dropped = [], []
    current = os.environ.get("PATH")
    for entry in current.split(os.pathsep) if current is not None else ():
        if os.path.isabs(entry) and not _from(entry, folders, targets):
            kept.append(entry)
        else:
            dropped.append(entry or ".")
    if dropped:
        before = path_before()
        os.environ["PATH"] = os.pathsep.join(kept) or os.defpath
        _changed_path = before, os.environ["PATH"]
    for name in _TOOL_VARIABLES:
        value = os.environ.get(name)
        if value and _names_project_program(value, folders, targets):
            del os.environ[name]
            dropped.append(name)
    if dropped:
        from core.security.log_sanitisation import escape_nonprintable
        own = str(Path(sys.executable).parent)
        left = escape_nonprintable(", ".join(dropped))
        os.environ["_RAPTOR_LEFT_OUT"] = left  # For the message about missing dependencies.
        print("raptor: not using programs from the scanned project; left out: " + left
              + (" (RAPTOR's own Python is there; its other programs are not used)" if own in dropped else ""),
              file=sys.stderr)
    return dropped


def _recorded_target(path: str, *, scanned: bool) -> str | None:
    """The target of the run that *path* is or lies in, for a resume or a fix.

    A run file in what is *scanned* is the project's own text. A record never
    takes the user's tools away as a scan of the home folder does.
    """
    place = Path(os.path.abspath(path))
    folder_scanned = place if os.path.isdir(place) else place.parent
    run = next((folder for folder in (place, *place.parents) if os.path.isfile(folder / ".raptor-run.json")
                and not (scanned and (folder == folder_scanned or _has_marker(folder)))), None)
    if run is None:
        return None
    from core.run.metadata import load_run_metadata
    metadata = load_run_metadata(run)
    target = metadata.get("target_path") if isinstance(metadata, dict) else None
    if not isinstance(target, str) or any(_holds_home(place, _home()) for place in _spellings(target)):
        return None
    return target


def _named_project(name: str | None) -> str | None:
    """The target of a RAPTOR project; without a name, of the active one."""
    from core.project import registry_home
    try:
        if name is None:
            name = Path(os.readlink(registry_home.active_link())).name.removesuffix(".json")
        if not name or name.startswith((".", "-")) or os.sep in name:
            return None
        record = json.loads((registry_home.projects_dir() / f"{name}.json").read_bytes())
    except (OSError, RuntimeError, ValueError):
        return None
    target = record.get("target") if isinstance(record, dict) else None
    return target if isinstance(target, str) and os.path.isabs(target) else None


def _current_folder() -> str | None:
    try:
        return os.getcwd()
    except OSError:
        return None


def at_program_start(arguments: list[str]) -> None:
    """Apply the rule to every existing path on the command line.

    The active project, the folder the user works in, and the target the session
    was started with count too: a session's own programs name no path. A command
    that the user wants to run is not scanned, nor is anything it names.
    """
    named: list[tuple[str | Path | None, bool]] = [
        (_current_folder(), False), (os.environ.get("RAPTOR_CALLER_DIR"), False),
        (os.environ.get("RAPTOR_SESSION_TARGET"), False), (_named_project(None), True)]
    caller = os.environ.get("RAPTOR_CALLER_DIR", "")
    option = ""
    scans = Path(sys.argv[0]).name in _SCANS_FIRST
    runs = Path(sys.argv[0]).name in _RUNS_A_COMMAND
    for argument in arguments:
        if runs and (argument == "--" or not (option or argument.startswith("-"))):
            break
        value = argument
        if argument.startswith("-"):
            option, _, value = argument.partition("=")
            if not value:
                option = "" if runs and option in _FLAGS else option
                continue
        if option in {"-p", "--project"}:
            named.append((_named_project(value), True))
        is_word = option in _WORD_OPTIONS and os.sep not in value and not value.startswith((".", "~"))
        scanned = option in _SCANNED or (scans and option not in _NOT_A_TARGET)
        value = value.removeprefix("file://")
        for part in () if is_word else {value, *value.split(",")}:
            for path in {os.path.expanduser(part), os.path.join(caller, part)}:
                if part and os.path.exists(path):
                    named.append((_recorded_target(path, scanned=scanned), True))
                    if option not in _NOT_A_TARGET:
                        named.append((path, True))
        if argument in _SCANNED or not option:
            scans = argument in _SCANNED
        option = ""
    _leave_out(named)
