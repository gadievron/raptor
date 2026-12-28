"""One private copy of the crash inputs, used by everything after a campaign.

A fuzzed target can write into its campaign folder, and later runs of it may
too. So no step after the campaign opens an input by its campaign name: each
one is copied once, through a descriptor that is a regular file and not a link,
into a folder that no target run is allowed to write.
"""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import stat
import tempfile

from core.atomic_fs import open_exclusive_artifact
from core.logging import get_logger
from core.security.log_sanitisation import sanitise_for_terminal
from core.source.beneath import open_dir_beneath
from core.source.streams import read_bounded_bytes

logger = get_logger()

FOLDER = "crash_inputs"
# Same names as CrashCollector (AFL++) and the libFuzzer-style engines.
PREFIXES = ("id:", "crash-", "timeout-", "oom-")
# Far above every fuzzer's default input size. They bound the disk space that
# a target can make RAPTOR use; what is left out is named in a warning.
MAX_INPUT_BYTES = 64 * 1024 * 1024
MAX_TOTAL_BYTES = 1024 * 1024 * 1024


def _open_folder(crashes_dir: Path, run_dir: Path) -> int:
    """Pin the crash folder. Below the run folder no link is followed at any level."""
    place = crashes_dir.absolute()
    for root in (run_dir.absolute(), run_dir.resolve()):
        if place.is_relative_to(root):
            return open_dir_beneath(root.resolve(), place.relative_to(root))
    return open_dir_beneath(place, Path())


def _read(name: str, folder: int, limit: int) -> tuple[bytes, os.stat_result] | None:
    """The content of one plain file with a single name, or None."""
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=folder)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit:
            return None
        data = read_bounded_bytes(source, limit + 1)
    return (data, info) if len(data) <= limit else None


def private_crash_inputs(
        crashes_dir: Path, run_dir: Path, left_out: list[str] | None = None) -> Path:
    """Copy the crash inputs in *crashes_dir* into *run_dir* and return the folder.

    The folder is replaced if it exists, so nothing from an earlier run stays.
    Names and times are kept. Links, other non-regular files and inputs over the
    limits are left out; *left_out* receives their names, safe to print, for the
    report. Called with the folder itself, it returns it unchanged.
    """
    crashes_dir, folder = Path(crashes_dir), Path(run_dir).resolve() / FOLDER
    if crashes_dir.absolute() == folder and not folder.is_symlink():
        return folder
    staging = Path(tempfile.mkdtemp(prefix=f".{FOLDER}-", dir=folder.parent))
    try:
        skipped = _copy_all(crashes_dir, Path(run_dir), staging)
        if folder.is_symlink() or folder.is_file():
            folder.unlink()
        elif folder.exists():
            shutil.rmtree(folder)
        staging.rename(folder)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    if skipped:
        logger.warning(
            "%d crash input(s) left out: not a regular file, unreadable, or over the size "
            "limit. First: %s", len(skipped), skipped[0])
    if left_out is not None:
        left_out.extend(skipped)
    return folder


def _copy_all(crashes_dir: Path, run_dir: Path, staging: Path) -> list[str]:
    try:
        source = _open_folder(crashes_dir, run_dir)
    except OSError:
        return [sanitise_for_terminal(f"{crashes_dir} (the whole folder)")]
    skipped, total = [], 0
    try:
        for name in sorted(name for name in os.listdir(source) if name.startswith(PREFIXES)):
            try:
                got = _read(name, source, min(MAX_INPUT_BYTES, MAX_TOTAL_BYTES - total))
            except OSError:
                got = None
            if got is None:
                skipped.append(sanitise_for_terminal(name))
                continue
            data, info = got
            with os.fdopen(open_exclusive_artifact(staging / name, mode=0o600), "wb") as copy:
                copy.write(data)
                copy.flush()
                os.utime(copy.fileno(), ns=(info.st_atime_ns, info.st_mtime_ns))
            total += len(data)
    finally:
        os.close(source)
    return skipped
