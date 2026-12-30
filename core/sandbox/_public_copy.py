"""Copy the public files of /etc into a view beside a credential.

A container runtime mounts files into /etc, and in a container it is rarely
provable where else a protected file is visible. A copy does not need that
proof. A protected file is admitted only while it is private, and the copy
takes only regular files that every user may read, from folders that every
user may enter. Each object is judged and read through one descriptor.

A folder that is a mount of its own is left out. It could be a
layer of an overlay, which may keep an older, public version of a file that is
private today. Container runtimes mount single files.

The copy runs in the sandbox child after the fork: descriptors and plain calls
only. The caller tells the user what it leaves out before that, so that no line
of RAPTOR's gets into the program's own error output.
"""
import errno
import logging
import os
import stat
import time

from ._carried_mounts import _identity_of, _mount_id, _mount_table
from ._fd_sweep import require_local_data_filesystem

logger = logging.getLogger(__name__)
_told: set = set()  # Mounts that this process has named already.

# Too much for a limit means a refusal, never a copy with unnamed gaps.
_MAX_ENTRIES = 8192
_MAX_BYTES = 64 * 1024 * 1024
_MAX_SECONDS = 60.0  # Usually below one; a busy machine must not cause a refusal.
_MAX_DEPTH = 64
# Names of what require_local_data_filesystem admits: known before opening, so
# that a dead network mount or an automounter is never touched.
_LOCAL_FILESYSTEMS = frozenset({
    b"ext2", b"ext3", b"ext4", b"xfs", b"btrfs", b"overlay", b"tmpfs", b"f2fs",
    b"erofs", b"squashfs", b"zfs"})
# Templates for new home folders; build machines keep whole toolchains there.
_SKIPPED = frozenset({"skel"})


class _Copy:
    def __init__(self, name, key_exclusions):
        self.name = name
        self.exclusions = key_exclusions
        self.deadline = time.monotonic() + _MAX_SECONDS
        self.entries = self.bytes = 0
        self.left_out = []
        self.mounts = {}  # Mount point below the folder: filesystem types there.
        self.mount = None

    def refuse(self, reason, path):
        raise OSError(errno.EACCES, "key protection refuses to copy this folder: "
                      + reason, path)

    def within_limits(self, path):
        if (self.entries > _MAX_ENTRIES or self.bytes > _MAX_BYTES
                or time.monotonic() > self.deadline):
            self.refuse(f"it exceeds {_MAX_ENTRIES} entries, {_MAX_BYTES >> 20} MB "
                        f"or {_MAX_SECONDS:g} seconds", path)

    def start(self, source, inside):
        table = _mount_table()
        self.mount = _mount_id(source)
        if self.mount not in table or table[self.mount].kind not in _LOCAL_FILESYSTEMS:
            self.refuse("it is not on a local data filesystem", self.name)
        prefix = os.fsencode(self.name) + b"/"
        for mount in table.values():
            if mount.point.startswith(prefix):
                self.mounts.setdefault(os.fsdecode(mount.point), set()).add(mount.kind)
        info = os.fstat(source)
        if not self.is_public(info) or not stat.S_ISDIR(info.st_mode):
            self.refuse("it is private or holds a protected file", self.name)
        require_local_data_filesystem(source)
        self.folder(source, self.name, inside, 0)

    def is_public(self, info):
        needed = stat.S_IROTH | (stat.S_IXOTH if stat.S_ISDIR(info.st_mode) else 0)
        return info.st_mode & needed == needed and _identity_of(info) not in self.exclusions

    def folder(self, source, path, target, depth):
        if depth > _MAX_DEPTH:
            self.refuse("its folders are nested too deeply", path)
        listing = os.open(f"/proc/self/fd/{source}",
                          os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            names = os.listdir(listing)
        finally:
            os.close(listing)
        for name in sorted(names):
            if depth == 0 and name in _SKIPPED:
                continue
            self.entries += 1
            place = f"{path}/{name}"
            self.within_limits(place)
            kinds = self.mounts.get(place)
            if kinds is not None and not kinds <= _LOCAL_FILESYSTEMS:
                self.left_out.append(place)
                continue
            try:
                entry = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=source)
            except FileNotFoundError:
                continue  # Removed since it was listed.
            try:
                copied = self.entry(entry, place, f"{target}/{name}", kinds is not None, depth)
            finally:
                os.close(entry)
            if not copied and kinds is not None:
                self.left_out.append(place)

    def entry(self, source, path, target, mounted, depth):
        if (_mount_id(source) != self.mount) != mounted:
            self.refuse("its mounts changed meanwhile", path)
        require_local_data_filesystem(source)
        info = os.fstat(source)
        if stat.S_ISLNK(info.st_mode):
            os.symlink(os.readlink("", dir_fd=source), target)
            return True
        if not self.is_public(info):
            return False
        if stat.S_ISDIR(info.st_mode):
            if mounted:
                return False
            os.mkdir(target)
            os.chmod(target, 0o755)
            self.folder(source, path, target, depth + 1)
            return True
        # A file without a name may be an older version of a protected one.
        if not stat.S_ISREG(info.st_mode) or info.st_nlink == 0:
            return False
        return self.file(source, info, path, target)

    def file(self, source, info, path, target):
        if info.st_size > _MAX_BYTES - self.bytes:
            self.bytes += info.st_size
            self.within_limits(path)
        reading = os.open(f"/proc/self/fd/{source}", os.O_RDONLY | os.O_CLOEXEC)
        try:
            with open(target, "xb") as copy:
                while chunk := os.read(reading, 65536):
                    self.bytes += len(chunk)
                    self.within_limits(path)
                    copy.write(chunk)
        finally:
            os.close(reading)
        # It may have been made private meanwhile, for the content just read.
        if not self.is_public(os.fstat(source)):
            os.unlink(target)
            return False
        os.chmod(target, 0o755 if info.st_mode & 0o111 else 0o644)
        return True


def copy_public_files(source: int, name: str, inside: str, key_exclusions) -> list[str]:
    """Copy the folder *source*, called *name*, to *inside*; name omitted mounts.

    Raises OSError if the copy would be incomplete in any other way than by
    files that are private, special or below ``_SKIPPED``.
    """
    copy = _Copy(name, key_exclusions)
    copy.start(source, inside)
    return copy.left_out


def _left_out(name: str, key_exclusions) -> list[str]:
    """The mounts below the folder *name* that a copy of it will not hold.

    A mount that shows the folder's own content again, such as the seals of a
    protected session, is not one the user has added or could remove.
    """
    prefix = os.fsencode(name.rstrip("/")) + b"/"
    # The kernel lists a mount after the one it covers, so the visible one stays.
    visible = {mount.point: mount for mount in _mount_table().values()}
    around = max((mount for mount in visible.values() if prefix.startswith(
        mount.point.rstrip(b"/") + b"/")), key=lambda mount: len(mount.point), default=None)
    found: list[str] = []
    for mount in sorted(visible.values(), key=lambda mount: mount.point):
        place = os.fsdecode(mount.point)
        if (not mount.point.startswith(prefix)
                or any(place == other or place.startswith(other + "/") for other in found)):
            continue
        if around is not None and mount.device == around.device and mount.origin == os.path.join(
                around.origin, os.path.relpath(mount.point, around.point)):
            continue
        # The kind first: a dead network mount must not be touched.
        if mount.kind in _LOCAL_FILESYSTEMS:
            try:
                info = os.lstat(place)
            except OSError:
                continue
            if (stat.S_ISREG(info.st_mode) and info.st_mode & stat.S_IROTH and info.st_nlink
                    and _identity_of(info) not in key_exclusions):
                continue
        found.append(place)
    return found


def tell_what_is_left_out(key_exclusions, name: str = "/etc") -> None:
    """Name each such mount to the user before a launch beside a key, once per process."""
    try:
        new = [place for place in _left_out(name, key_exclusions) if place not in _told]
    except OSError as error:
        logger.debug("the mounts in %s could not be listed: %s", name, error)
        return
    if new:
        _told.update(new)
        logger.warning(
            "Programs in the sandbox do not see %s: while a models config or a signing "
            "key is protected, a folder or a private file mounted into %s is left out.",
            ", ".join(ascii(place) for place in new), name)
