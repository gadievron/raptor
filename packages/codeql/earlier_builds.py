"""Which files a traced build did not compile, because their output was there.

CodeQL sees what a build compiles. If finished output of an earlier build is
still there, a build compiles only what is out of date, and the database lacks
the rest. An object file that was there before the build and was not written
again shows that, unless every source it can come from has been read. The list
of files of the last complete build shows it where object files do not.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
import zipfile
from collections.abc import Iterable, Iterator
from pathlib import Path

from core.json import load_json, save_json
from core.logging import get_logger
from core.zip import bomb_shaped_reason, peek_eocd

logger = get_logger()

FOLDER = "builds"
_MAX_ENTRIES = 500_000
_OBJECTS = (".o", ".obj", ".lo", ".os")
#: Files that a build compiles one by one. A header that is not used is not missing.
_SOURCES = {
    "cpp": (".c", ".cc", ".cpp", ".cxx", ".c++", ".C"), "csharp": (".cs",), "go": (".go",),
    "java": (".java", ".kt"), "kotlin": (".java", ".kt"), "swift": (".swift",),
}
#: Sources that also give object files, but that CodeQL does not read.
_OTHER_SOURCES = (".S", ".s", ".sx", ".asm", ".m", ".mm", ".cu", ".f", ".for", ".f90", ".f95", ".F", ".F90")
_MAX_RECORD_BYTES = 200 * 1024 * 1024


class BuildFiles(dict[str, tuple[int, ...]]):
    """The source and object files of a project with their size, inode and times.

    *outside* names the links to folders outside the project, which are not
    followed.
    """

    def __init__(self) -> None:
        super().__init__()
        self.outside: list[str] = []


def _leads_outside(link: str, root: str) -> bool:
    """Whether *link* is one to a folder outside *root*, or to one that may not be entered."""
    try:
        if not stat.S_ISDIR(os.stat(link).st_mode):
            return False
    except PermissionError:
        pass
    except OSError:
        return False  # leads nowhere or to itself
    return os.path.commonpath((root, os.path.realpath(link))) != root


def build_files(project: Path) -> BuildFiles | None:
    """List them without reading any content; ``None`` if a folder cannot be read."""
    root = os.path.realpath(project)
    wanted = (*_SOURCES["cpp"], *_OTHER_SOURCES, *_OBJECTS)
    files = BuildFiles()
    folders = [""]
    try:
        while folders:
            folder = folders.pop()
            with os.scandir(os.path.join(root, folder)) as entries:
                for entry in entries:
                    name = os.path.join(folder, entry.name)
                    if entry.is_dir(follow_symlinks=False):
                        if entry.name != ".git":
                            folders.append(name)
                    elif entry.is_symlink() and _leads_outside(entry.path, root):
                        files.outside.append(name)
                    elif name.endswith(wanted):
                        try:
                            info = entry.stat(follow_symlinks=False)
                        except FileNotFoundError:
                            continue  # removed meanwhile, for example by another build
                        files[name] = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    except OSError as exc:
        logger.debug("files of the build not listed: %s", exc)
        return None
    files.outside.sort()
    return files


def _files_of_project(database: Path, project: Path) -> set[str] | None:
    """The project's files in *database*, relative; ``None`` if they cannot be read."""
    archive = Path(database) / "src.zip"
    root = os.path.realpath(project).strip("/") + "/"
    try:
        summary = peek_eocd(archive)
        if summary is None or bomb_shaped_reason(summary, max_entries=_MAX_ENTRIES):
            return None
        with zipfile.ZipFile(archive) as content:
            return {name[len(root):] for name in content.namelist()
                    if name.startswith(root) and not name.endswith("/")}
    except (OSError, ValueError, zipfile.BadZipFile):
        return None


def _plain(name: str) -> str:
    return re.sub(r"[/-]", "_", name)


def _endings_of(name: str) -> Iterator[str]:
    """*name* and what follows each ``_`` in it."""
    yield name
    for place in re.finditer("_", name):
        if name[place.end():]:
            yield name[place.end():]


class _Sources:
    """Which sources an object file can come from.

    Build tools name them in different ways: main.o, main.c.o, obj/src/main.o,
    prog-main.o (Automake) or app.p/src_main.c.o (Meson).
    """

    def __init__(self, files: Iterable[str]) -> None:
        self._names = {name for name in files if name.endswith((*_SOURCES["cpp"], *_OTHER_SOURCES))}
        self._by_name: dict[str, set[str]] = {}
        self._by_path: dict[str, set[str]] = {}
        for name in self._names:
            self._by_path.setdefault(os.path.splitext(name)[0], set()).add(name)
            base = _plain(os.path.basename(name))
            for form in (base, base.rsplit(".", 1)[0]):
                self._by_name.setdefault(form, set()).add(name)

    def of(self, output: str) -> set[str]:
        base = output.rsplit(".", 1)[0]
        folder, cmake, inner = base.partition("CMakeFiles/")
        if cmake and ".dir/" in inner:
            # CMake: build/lib/CMakeFiles/x.dir/a.c.o belongs to lib/a.c.
            name, parts = inner.split(".dir/", 1)[1], folder.split("/")
            for start in range(len(parts)):
                if (path := "/".join([*filter(None, parts[start:]), name])) in self._names:
                    return {path}
        if base in self._names:
            return {base}
        if beside := self._by_path.get(base):
            return beside
        return {name for ending in _endings_of(_plain(os.path.basename(base)))
                for name in self._by_name.get(ending, ())}


def _is_old(output: str, before: BuildFiles | None, after: BuildFiles) -> bool:
    """Whether the build left this file as it was."""
    return output in after and (before is None or before.get(output) == after[output])


def _passed_over(made: dict[str, set[str]], present: set[str], before: BuildFiles | None,
                 after: BuildFiles) -> set[str]:
    """The C and C++ sources of the object files in *made* that were not read."""
    missing: set[str] = set()
    for output, possible in made.items():
        unread = {name for name in possible - present if name.endswith(_SOURCES["cpp"])}
        # If all are unread, another build made a new object file meanwhile, or
        # a compiler cache did.
        if unread and (unread == possible or _is_old(output, before, after)):
            missing.add(min(unread))
    return missing


def missing_files(db_root: Path, project: Path, language: str, command: str, database: Path,
                  before: BuildFiles | None, after: BuildFiles | None, *,
                  new_list: bool = False) -> list[str] | None:
    """The source files that a build passed over; without any, remember what it compiled.

    *before* and *after* are the files of the project around the build. A file
    of the remembered list that still exists counts too. If object files were
    noted for it and none of them is an old one now, the project was cleaned
    and the file is no longer built. With *new_list* the list is not compared
    but replaced. ``None`` if this could not be checked: the files in the database
    or, for C and C++, those of the project could not be read.
    """
    endings = _SOURCES.get(language)
    if endings is None or not os.path.lexists(Path(database) / "src.zip"):
        return []
    present = _files_of_project(database, project)
    if present is None:
        return None
    present = {name for name in present if name.endswith(endings)}
    missing: set[str] = set()
    made: dict[str, set[str]] = {}
    unchecked = language == "cpp" and after is None
    if language == "cpp" and after is not None:
        sources = _Sources(after)
        made = {output: possible for output in sorted(after) if output.endswith(_OBJECTS)
                if (possible := sources.of(output))}
        missing = _passed_over(made, present, before, after)

    def still_missing(name: str, outputs: object) -> bool:
        return (name not in present and name.endswith(endings)
                and os.path.isfile(os.path.join(project, name))
                and (after is None or not isinstance(outputs, list) or not outputs
                     or any(_is_old(str(output), before, after) for output in outputs)))
    key = "\0".join((os.path.realpath(project), language, command))
    record = Path(db_root) / FOLDER / f"{hashlib.sha256(os.fsencode(key)).hexdigest()[:32]}.json"
    try:
        saved = None if new_list else load_json(record, max_bytes=_MAX_RECORD_BYTES)
        if isinstance(saved, dict) and isinstance(saved.get("files"), dict):
            missing.update(name for name, outputs in saved["files"].items() if still_missing(name, outputs))
        if not missing and present and not unchecked:
            outputs_of: dict[str, list[str]] = {name: [] for name in sorted(present)}
            for output, possible in made.items():
                for name in present & possible:
                    outputs_of[name].append(output)
            record.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            save_json(record, {"project": os.path.realpath(project), "language": language, "files": outputs_of})
    except (OSError, ValueError) as exc:
        logger.debug("list of built files not used: %s", exc)
    return None if unchecked and not missing else sorted(missing)


def remove_old(db_root: Path) -> None:
    """Remove the lists of projects that are gone."""
    try:
        for record in (Path(db_root) / FOLDER).glob("*.json"):
            saved = load_json(record, max_bytes=_MAX_RECORD_BYTES)
            if not isinstance(saved, dict) or not os.path.isdir(str(saved.get("project"))):
                record.unlink(missing_ok=True)
    except (OSError, ValueError) as exc:
        logger.debug("old lists of built files not removed: %s", exc)
