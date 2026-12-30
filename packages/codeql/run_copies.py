"""The copy of a saved CodeQL database that one run analyses.

CodeQL writes into a database while it analyses it. A saved database is
therefore never analysed: each run works on its own copy, so scans of one
project may overlap and the saved one stays as it was built.

A copy lies in a folder of its own in the cache, ``runs/<random name>/``, with a
record of the process it belongs to. That is the RAPTOR command the user
started, because later steps of the same command read the database too. The
command removes its copies when it ends. What a killed one leaves behind is
removed later, but never while its process still runs.
"""

from __future__ import annotations

import atexit
import os
import re
import secrets
import shutil
import stat
import time
from pathlib import Path
from typing import Any

from core.atomic_fs import rmtree_hardened
from core.json import load_json, save_json
from core.logging import get_logger
from core.run.parent_liveness import WATCHDOG_ENV

logger = get_logger()

RUNS = "runs"
_OWNER = "owner.json"
_FOLDER_NAME = re.compile(r"[0-9a-f]{32}")
#: Space that stays free after a copy.
_RESERVE = 512 * 1024 * 1024
#: How long a folder without a readable record stays. A scan that starts now
#: makes the folder first and writes the record next.
NO_RECORD_SECONDS = 24 * 3600
#: The same if the owner cannot be checked, because it ran in another container
#: or on another computer with the same cache.
_UNKNOWN_OWNER_SECONDS = 7 * 24 * 3600


def _parent_command() -> int | None:
    """The RAPTOR process that started this one as a step of its own run."""
    value = os.environ.get(WATCHDOG_ENV, "")
    # The variable may have been passed on by a process that has ended since.
    return int(value) if value.isdecimal() and int(value) == os.getppid() else None


def _identity(pid: int) -> dict[str, Any]:
    from core.project.sessions import boot_id, machine_id, pidns_id, proc_starttime
    return {"pid": pid, "start": proc_starttime(pid), "machine": machine_id(),
            "boot": boot_id(), "pid_namespace": pidns_id()}


def owner_record() -> dict[str, Any]:
    """The process that new copies belong to."""
    return _identity(_parent_command() or os.getpid())


def owner_is_alive(record: Any, age: float) -> bool:
    """Whether the process in *record* still runs. *age* decides if that is unknown."""
    from core.project.sessions import boot_id, machine_id, pidns_id
    from core.run.metadata import _tool_pid_alive
    if not isinstance(record, dict) or not {"pid", "machine", "boot"} <= record.keys():
        return age < NO_RECORD_SECONDS
    if record.get("machine") != machine_id():
        return age < _UNKNOWN_OWNER_SECONDS
    if record.get("boot") != boot_id():
        # Without a machine id this may be another computer, not an earlier start.
        return machine_id() is None and age < _UNKNOWN_OWNER_SECONDS
    if record.get("pid_namespace") != pidns_id():
        return age < _UNKNOWN_OWNER_SECONDS
    return _tool_pid_alive(record.get("pid"), record.get("start"))


def _is_own_folder(path: Path) -> bool:
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()


def new_folder(db_root: Path, saved: Path) -> Path:
    """An empty private folder for the copy of *saved*."""
    runs = Path(db_root) / RUNS
    runs.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not _is_own_folder(runs):
        raise OSError(f"{runs} is not a folder of this user")
    folder = runs / secrets.token_hex(16)
    os.mkdir(folder, 0o700)
    remove_leftovers(db_root)
    owner = owner_record()
    save_json(folder / _OWNER, {**owner, "saved": str(saved)})
    if owner["pid"] == os.getpid():
        remove_at_exit(db_root)
    return folder


def is_run_copy(database: Path) -> bool:
    """Whether the path is one of a run's copy, also after the copy was removed."""
    folder = Path(database).parent
    return folder.parent.name == RUNS and bool(_FOLDER_NAME.fullmatch(folder.name))


def record_of(database: Path) -> dict[str, Any] | None:
    """The record beside a run's copy; ``None`` for any other database."""
    if not is_run_copy(database):
        return None
    record = load_json(Path(database).parent / _OWNER, max_bytes=64 * 1024)
    return record if isinstance(record, dict) else {}


def _same_process(record: Any, pid: int) -> bool:
    return isinstance(record, dict) and all(
        record.get(key) == value for key, value in _identity(pid).items())


def belongs_to_this_run(record: dict[str, Any]) -> bool:
    """Whether this process or the RAPTOR command that started it owns the copy."""
    return any(_same_process(record, pid) for pid in (os.getpid(), os.getppid()))


def is_saved_state(name: str) -> bool:
    """Whether an entry of a database folder belongs to the database as built.

    Everything else was left by an analysis, for example results, logs and
    compiled queries, and is never used again.
    """
    return name.startswith("db-") or name in (
        "codeql-database.yml", "src.zip", "baseline-info.json")


def _not_copied(root: Path):
    def ignore(folder: str, names: list[str]) -> list[str]:
        if Path(folder) == root:
            return [name for name in names if not is_saved_state(name)]
        return [name for name in names if name == "cache"]
    return ignore


def _size(database: Path) -> int:
    total = 0
    ignore = _not_copied(database)
    for folder, folders, files in os.walk(database, followlinks=False):
        left_out = set(ignore(folder, [*folders, *files]))
        folders[:] = [name for name in folders if name not in left_out]
        total += sum(os.lstat(os.path.join(folder, name)).st_size
                     for name in files if name not in left_out)
    return total


def copy(saved: Path, target: Path) -> bool:
    """Copy *saved* without the output of analyses. Nothing is left if it fails.

    ``False`` if there is not enough space. Links are copied as links; the
    check of the content refuses them later.
    """
    if shutil.disk_usage(target.parent).free < _size(saved) + _RESERVE:
        return False
    try:
        shutil.copytree(saved, target, symlinks=True, ignore=_not_copied(saved))
    except BaseException:
        rmtree_hardened(target)
        raise
    return True


def _folders(db_root: Path) -> list[tuple[Path, Any, float]]:
    """Every run folder with its record and age in seconds."""
    runs = Path(db_root) / RUNS
    if not _is_own_folder(runs):
        return []
    found = []
    for folder in runs.iterdir():
        try:
            if _FOLDER_NAME.fullmatch(folder.name) and _is_own_folder(folder):
                found.append((folder, load_json(folder / _OWNER, max_bytes=64 * 1024),
                              time.time() - os.lstat(folder).st_mtime))
        except OSError:
            continue
    return found


def space_of_others(db_root: Path) -> str:
    """One sentence on the space that copies of other runs hold, or nothing."""
    try:
        size = sum(_size(database) for folder, record, _age in _folders(db_root)
                   if not (isinstance(record, dict) and belongs_to_this_run(record))
                   for database in folder.iterdir() if database.is_dir())
    except OSError:
        return ""
    if size < 1024 * 1024:
        return ""
    return (f". Copies of other runs hold {size // (1024 * 1024)} MB in {Path(db_root) / RUNS}; "
            "a folder there can be deleted if no scan uses it, also not in another container")


def remove_own(db_root: Path) -> None:
    """Remove the copies that belong to this process."""
    try:
        for folder, record, _age in _folders(db_root):
            if _same_process(record, os.getpid()):
                rmtree_hardened(folder)
    except OSError as exc:
        logger.debug("database copies not removed: %s", exc)


_REGISTERED: set[tuple[int, str]] = set()


def remove_at_exit(db_root: Path | None = None) -> None:
    """Remove the copies of this command when it ends, also after an error."""
    if db_root is None:
        from core.config import RaptorConfig
        db_root = RaptorConfig.get_codeql_db_dir()
    key = (os.getpid(), str(db_root))
    if key not in _REGISTERED:
        _REGISTERED.add(key)
        atexit.register(_remove_in_process, *key)


def _remove_in_process(pid: int, db_root: str) -> None:
    if pid == os.getpid():  # not in a forked child
        remove_own(Path(db_root))


def remove_leftovers(db_root: Path, *, dry_run: bool = False) -> list[str]:
    """Remove the copies of commands that ended without doing it themselves."""
    removed = []
    try:
        for folder, record, age in _folders(db_root):
            if not owner_is_alive(record, age):
                if dry_run or rmtree_hardened(folder):
                    removed.append(str(folder))
    except OSError as exc:
        logger.debug("old database copies not listed: %s", exc)
    return removed
