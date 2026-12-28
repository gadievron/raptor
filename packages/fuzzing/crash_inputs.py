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
import tempfile

from core.atomic_fs import open_exclusive_artifact
from core.logging import get_logger
from core.security.log_sanitisation import sanitise_for_terminal
from core.source.contained import read_bytes_capped

logger = get_logger()

FOLDER = "crash_inputs"
# Same names as CrashCollector (AFL++) and the libFuzzer-style engines.
PREFIXES = ("id:", "crash-", "timeout-", "oom-")
# Far above every fuzzer's default input size. They bound the disk space that
# a target can make RAPTOR use; what is left out is named in a warning.
MAX_INPUT_BYTES = 64 * 1024 * 1024
MAX_TOTAL_BYTES = 1024 * 1024 * 1024


def private_crash_inputs(crashes_dir: Path, run_dir: Path) -> Path:
    """Copy the crash inputs in *crashes_dir* into *run_dir* and return the folder.

    The folder is replaced if it exists, so nothing from an earlier run stays.
    Names and times are kept. Links, other non-regular files and inputs over the
    limits are left out. Called with the folder itself, it returns it unchanged.
    """
    crashes_dir, folder = Path(crashes_dir), Path(run_dir).resolve() / FOLDER
    if crashes_dir.absolute() == folder and not folder.is_symlink():
        return folder
    staging = Path(tempfile.mkdtemp(prefix=f".{FOLDER}-", dir=folder.parent))
    left_out, total = [], 0
    names = [] if crashes_dir.is_symlink() else sorted(
        name for name in os.listdir(crashes_dir) if name.startswith(PREFIXES))
    for name in names:
        source = crashes_dir / name
        try:
            info = source.lstat()
            got = read_bytes_capped(source, min(MAX_INPUT_BYTES, MAX_TOTAL_BYTES - total))
        except OSError:
            got = None
        if got is None or got[1]:
            left_out.append(name)
            continue
        with os.fdopen(open_exclusive_artifact(staging / name, mode=0o600), "wb") as copy:
            copy.write(got[0])
            copy.flush()
            os.utime(copy.fileno(), ns=(info.st_atime_ns, info.st_mtime_ns))
        total += len(got[0])
    if folder.is_symlink() or folder.is_file():
        folder.unlink()
    elif folder.exists():
        shutil.rmtree(folder)
    staging.rename(folder)
    if left_out:
        logger.warning(
            "%d crash input(s) left out: not a regular file, unreadable, or over the size "
            "limit. First: %s", len(left_out), sanitise_for_terminal(left_out[0]))
    return folder
