"""Carry nested mounts into a child's view while a credential is protected.

The kernel refuses a plain bind of a folder that holds locked mounts, for
example inside a protected installation. A recursive bind is allowed, but it
shows the child every mount below as well. This module makes that bind and
proves, for each of those mounts, that it is read-only, receives no mounts
from elsewhere, and cannot show a protected file. What it cannot prove, it
refuses.

It runs in the forked child, in its own mount namespace, after propagation was
made private and before the target can run, so the set of mounts is fixed.
Folders can still be renamed by other processes. Therefore no decision rests
on comparing path names: mounts are told apart by mount id, files by identity
on an open descriptor, and paths only serve to open something that is then
checked.

*key_exclusions* are the protected files and every folder above them, as the
parent pinned them. A mount shows a protected file only if its root is one of
the folders above that file on the same filesystem. So it is enough to compare
mount roots with them, provided that the set is complete:

* a bind mount on the way to the file hides the folders above its source;
  ``_require_complete`` accepts only bind mounts that sit in their own place;
* overlay, FUSE, network and image-backed filesystems store their files as
  other files, which may lie anywhere; ``_require_direct_storage`` accepts
  only filesystems that do not.

Changing the folders above a protected file while this runs takes write access
to one of them, which no sandboxed program is given.
"""
import ctypes
import errno
import os
import platform
import re
import stat
from typing import NamedTuple, NoReturn

_MAX_MOUNTINFO = 4 * 1024 * 1024
# Files are stored in the filesystem's own blocks or memory, and st_dev names
# the filesystem. The first is not true of overlayfs, FUSE, eCryptfs or network
# filesystems, the second not of Btrfs.
_DIRECT_FILESYSTEMS = frozenset({b"ext2", b"ext3", b"ext4", b"xfs", b"f2fs", b"tmpfs"})

_OPEN_TREE, _MOVE_MOUNT, _MOUNT_SETATTR = 428, 429, 442  # asm-generic and x86-64
_AT_EMPTY_PATH, _AT_RECURSIVE, _OPEN_TREE_CLONE = 0x1000, 0x8000, 1
_FROM_AND_TO_DESCRIPTORS = 0x04 | 0x40  # MOVE_MOUNT_F_EMPTY_PATH, _T_EMPTY_PATH
_RDONLY, _PRIVATE = 1, 1 << 18  # MOUNT_ATTR_RDONLY, MS_PRIVATE

# What WSL mounts below /usr by itself: Windows' graphics drivers and its own
# kernel modules, on 9p and overlayfs. No sandboxed program needs either.
# /lib is usually another name for /usr/lib, and the view shows both.
_NOT_NEEDED = ("/usr/lib/wsl", "/usr/lib/modules", "/lib/wsl", "/lib/modules")

_SYSFS = "/sys"
_libc = ctypes.CDLL(None, use_errno=True)


class _Mount(NamedTuple):
    number: int
    parent: int
    device: str
    origin: bytes  # Location of the mount's root inside its filesystem.
    point: bytes
    options: frozenset
    propagation: tuple
    kind: bytes
    detail: bytes = b""  # The filesystem's own options, still escaped.


_hidden_any = False
_COVERED = ("another mount lies on top of it, so it cannot be examined; "
            "unmount one of the two")


def _refuse(reason: str, name: str | None = None) -> NoReturn:
    raise OSError(errno.EACCES, "key protection refuses a nested mount: " + reason, name)


def _system_call(name: str, number: int, *arguments) -> int:
    result = _libc.syscall(ctypes.c_long(number), *arguments)
    if result < 0:
        error = ctypes.get_errno()
        raise OSError(error, f"key protection could not carry nested mounts read-only: "
                             f"{name}: {os.strerror(error)} (Linux 5.12 or newer is needed)")
    return result


def _mount_table() -> dict[int, _Mount]:
    with open("/proc/self/mountinfo", "rb") as stream:
        text = stream.read(_MAX_MOUNTINFO + 1)
    if len(text) > _MAX_MOUNTINFO:
        _refuse("the mount table is too large to verify")

    def decode(value):
        return re.sub(rb"\\([0-7]{3})", lambda match: bytes([int(match[1], 8)]), value)

    table = {}
    try:
        for line in text.split(b"\n")[:-1]:
            fields = line.split(b" ")
            end = fields.index(b"-", 6)
            mount = _Mount(int(fields[0]), int(fields[1]), fields[2].decode("ascii"),
                           decode(fields[3]), decode(fields[4]),
                           frozenset(fields[5].split(b",")), tuple(fields[6:end]),
                           fields[end + 1], fields[end + 3])
            if mount.number in table:
                raise ValueError("repeated mount id")
            table[mount.number] = mount
    except (ValueError, IndexError):
        _refuse("the mount table could not be read")
    return table


def _mount_id(descriptor: int) -> int:
    with open(f"/proc/self/fdinfo/{descriptor}", encoding="ascii") as stream:
        for line in stream:
            if line.startswith("mnt_id:"):
                return int(line.split()[1])
    _refuse("the kernel does not report mount ids")


def _identity_of(info: os.stat_result) -> tuple[int, int, int]:
    return info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode)


def _open_to_verify(path: bytes, flags: int, name: str) -> int:
    try:
        return os.open(path, flags | os.O_CLOEXEC)
    except OSError as error:
        _refuse(f"a mount point could not be examined: {error.strerror}", name)


def _uncovered_root_info(mount: _Mount, name: str) -> os.stat_result | None:
    """Metadata of exactly this mount's root, or None if another mount covers it."""
    descriptor = _open_to_verify(mount.point, os.O_PATH | os.O_NOFOLLOW, name)
    try:
        return os.fstat(descriptor) if _mount_id(descriptor) == mount.number else None
    finally:
        os.close(descriptor)


def _root_info(mount: _Mount, name: str) -> os.stat_result:
    info = _uncovered_root_info(mount, name)
    if info is None:
        _refuse(_COVERED, name)
    return info


def mounts_were_hidden() -> bool:
    """Whether this process, or the one it was forked from, hid a mount of the view.

    The program must then not get CAP_SYS_ADMIN: it could take the cover away.
    """
    return _hidden_any


def _at_or_below(path: str, folders) -> bool:
    return any(path == folder or path.startswith(folder + "/") for folder in folders)


def _hide_unneeded(tree: int, name: str, hide) -> dict[str, int]:
    """Cover the mounts of ``_NOT_NEEDED`` that cannot be judged with an empty folder.

    *hide* mounts that folder on an open descriptor. The result holds the
    number of each cover by its mount point; ``_require_verified`` checks them.
    """
    global _hidden_any
    top = _mount_id(tree)
    table = _mount_table()
    covers: dict[str, int] = {}
    for mount in sorted((mount for mount in table.values() if _is_below(table, mount, top)),
                        key=lambda mount: mount.point):
        point = os.fsdecode(mount.point)
        shown = name + point[len(os.fsdecode(table[top].point)):]
        if (mount.number == top or mount.kind in _DIRECT_FILESYSTEMS
                or not _at_or_below(shown, _NOT_NEEDED) or _at_or_below(point, covers)):
            continue
        descriptor = _open_to_verify(mount.point, os.O_PATH | os.O_NOFOLLOW | os.O_DIRECTORY, shown)
        try:
            if _mount_id(descriptor) != mount.number:
                _refuse(_COVERED, shown)
            _hidden_any = True
            hide(descriptor)
        finally:
            os.close(descriptor)
        descriptor = _open_to_verify(mount.point, os.O_PATH | os.O_NOFOLLOW, shown)
        try:
            covers[point] = _mount_id(descriptor)
        finally:
            os.close(descriptor)
        if covers[point] in table:
            _refuse("it could not be hidden", shown)
    return covers


def _require_empty(table, mount: _Mount, shown: str) -> None:
    """Refuse unless *mount* is an empty read-only cover with nothing on top or inside."""
    descriptor = _open_to_verify(mount.point, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY, shown)
    try:
        if (_mount_id(descriptor) != mount.number or mount.kind != b"tmpfs"
                or mount.origin != b"/" or b"ro" not in mount.options or mount.propagation
                or os.listdir(descriptor)
                or any(other.parent == mount.number for other in table.values())):
            _refuse("it could not be hidden", shown)
    finally:
        os.close(descriptor)


def _is_below(table, mount: _Mount, ancestor: int) -> bool:
    for _ in range(len(table)):
        if mount.number == ancestor:
            return True
        if mount.parent not in table:
            return False
        mount = table[mount.parent]
    _refuse("the mount table is inconsistent")


def _require_direct_storage(device: str) -> None:
    """Refuse a filesystem kept in an ordinary file, such as a loop image."""
    if device.startswith("0:"):
        return  # tmpfs: the only admitted filesystem without a block device.
    devices = os.path.realpath(_SYSFS) + "/devices/"
    pending = [f"{_SYSFS}/dev/block/{device}"]
    for _ in range(64):
        if not pending:
            return
        node = os.path.realpath(pending.pop())
        if os.path.exists(node + "/partition"):
            node = os.path.dirname(node)
        if not node.startswith(devices) or not os.path.isdir(node):
            break
        if not node.startswith(devices + "virtual/"):
            continue  # Hardware, or what a virtual machine presents as such.
        # LVM, dm-crypt and RAID name the devices beneath them, a multipath
        # NVMe drive its controllers. A loop or network device names nothing.
        folder, parts = os.path.dirname(node), []
        if os.path.isdir(node + "/slaves"):
            parts = [f"{node}/slaves/{name}" for name in os.listdir(node + "/slaves")]
        if not parts and os.path.basename(folder).startswith("nvme-subsys"):
            parts = [f"{folder}/{name}" for name in os.listdir(folder)
                     if re.fullmatch(r"nvme[0-9]+", name)]
        if not parts:
            break
        pending.extend(parts)
    _refuse("a protected file is on storage that may itself be kept in a file")


def _sits_in_place(mount: _Mount, identity, identities, shown: str) -> bool:
    """Is the folder holding the mount point also the real parent of its root?

    A directory listing reports the inode that a mount point covers. A folder
    has one parent, and a protected file one link, so a match settles it.
    """
    folder, name = os.path.split(mount.point)
    descriptor = _open_to_verify(folder, os.O_RDONLY | os.O_DIRECTORY, shown)
    try:
        parent = _identity_of(os.fstat(descriptor))
        if parent not in identities or parent[0] != identity[0]:
            return False
        with os.scandir(descriptor) as entries:
            return any(os.fsencode(entry.name) == name and entry.inode() == identity[1]
                       for entry in entries)
    finally:
        os.close(descriptor)


def _same_root(one: _Mount, other: _Mount) -> bool:
    # The names of deleted folders are not unique.
    return (one.device, one.origin) == (other.device, other.origin) and not (
        one.origin.endswith(b"//deleted"))


def _require_complete(existing, identities) -> dict[int, int]:
    """Refuse unless *identities* holds every real folder above a protected file.

    *existing* are the mounts from before this view was built. This also makes
    the parent's check of plain binds against *identities* complete.

    A protected session mounts the home and other folders once more over
    themselves. That covers each mount that was already inside with a copy of
    itself. No path leads through a covered mount, so the way to a protected
    file does not cross it. In case a folder was renamed after the table was
    read, it is still accepted only if the mount now seen at the same place
    shows the same root and was examined here. The result names these pairs, so
    that the caller can compare them once more at the end.
    """
    kinds = {mount.device: mount.kind for mount in existing}
    devices = set()
    for number in {identity[0] for identity in identities}:
        device = f"{os.major(number)}:{os.minor(number)}"
        if kinds.get(device) not in _DIRECT_FILESYSTEMS:
            _refuse("a protected file, or a folder above it, is on a filesystem whose "
                    "files may also be visible elsewhere; use ext4, XFS, F2FS or tmpfs")
        _require_direct_storage(device)
        devices.add(device)
    crossed: dict[tuple, str] = {}
    in_place = set()
    covered, seen = [], {}
    for mount in existing:
        if mount.device not in devices or mount.origin == b"/":
            continue  # Nothing lies above the root of a whole filesystem.
        shown = os.fsdecode(mount.point)
        info = _uncovered_root_info(mount, shown)
        if info is None:
            covered.append(mount)
            continue
        seen[mount.point] = mount
        identity = _identity_of(info)
        if identity in identities:
            crossed.setdefault(identity, shown)
            if _sits_in_place(mount, identity, identities, shown):
                in_place.add(identity)
    for identity, shown in crossed.items():
        if identity not in in_place:
            _refuse("the path of a protected file crosses a bind mount from another place; "
                    "unmount it, or keep the models config and signing keys elsewhere", shown)
    copies = {}
    for mount in covered:
        copy = seen.get(mount.point)
        if copy is None or not _same_root(mount, copy):
            _refuse(_COVERED, os.fsdecode(mount.point))
        copies[mount.number] = copy.number
    return copies


def _require_verified(tree: int, root: str, name: str, identities, covers) -> None:
    descriptor = os.open(root, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        view = _mount_id(descriptor)
    finally:
        os.close(descriptor)
    top = _mount_id(tree)
    table = _mount_table()
    if top == view or top not in table or not _is_below(table, table[top], view):
        _refuse("it is not inside the program's view")
    carried = [mount for mount in table.values() if _is_below(table, mount, top)]
    for point, number in covers.items():
        if number not in table or os.fsdecode(table[number].point) != point:
            _refuse("it could not be hidden", name + point[len(os.fsdecode(table[top].point)):])
    for mount in carried:
        shown = name + os.fsdecode(mount.point[len(table[top].point):])
        if _at_or_below(os.fsdecode(mount.point), covers):
            # Every path to it ends at the cover, which is the one to check.
            if mount.number == covers.get(os.fsdecode(mount.point)):
                _require_empty(table, mount, shown)
            continue
        if b"ro" not in mount.options:
            _refuse("it is writable", shown)
        if mount.propagation:
            _refuse("it still receives mounts from elsewhere", shown)
        if mount.kind not in _DIRECT_FILESYSTEMS:
            _refuse("only mounts on ext4, XFS, F2FS or tmpfs can be shown beside a "
                    "models config or signing key; remove the mount", shown)
        info = _root_info(mount, shown)
        if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
            _refuse("it is neither a folder nor a regular file; remove the mount", shown)
        if info.st_nlink == 0:
            _refuse("its file was deleted or replaced and may be an older version of "
                    "a protected one; remove the mount", shown)
        if _identity_of(info) in identities:
            _refuse("it would show the sandboxed program the models config, a signing "
                    "key or a folder above them; remove the mount", shown)
        if stat.S_ISREG(info.st_mode) and not info.st_mode & stat.S_IROTH:
            _refuse("it is a private file and may be an older version of a protected "
                    "one; remove the mount", shown)
    copies = _require_complete(
        [mount for mount in table.values() if not _is_below(table, mount, view)], identities)

    def state(mounts):  # Locations are left out: a rename elsewhere may change them.
        return {(mount.number, mount.parent, mount.device, mount.options, mount.propagation)
                for mount in mounts.values()}
    after = _mount_table()
    if state(after) != state(table) or not all(
            _same_root(after[number], after[copy]) for number, copy in copies.items()):
        _refuse("the mount table changed while it was being verified")


def carry_sealed_tree(source: int, inside: str, root: str, name: str, key_exclusions,
                      hide=None) -> None:
    """Show *source* and all mounts below it at *inside*, or raise OSError.

    *source* is an open descriptor, *root* the root of the view being built
    and *name* what to call the folder in a refusal. The copy is sealed before
    it is attached and never looked up by path again. After an error the
    view must be abandoned.

    With *hide*, the mounts of ``_NOT_NEEDED`` are covered instead of refused.
    """
    if not key_exclusions:
        _refuse("no protected identities to compare with")
    if platform.machine() not in {"x86_64", "aarch64", "riscv64"} or ctypes.sizeof(ctypes.c_long) != 8:
        raise OSError(errno.ENOSYS, "key protection cannot carry nested mounts on this architecture")
    place = os.open(inside, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        tree = _system_call("open_tree", _OPEN_TREE, source, b"", ctypes.c_uint(
            _OPEN_TREE_CLONE | _AT_EMPTY_PATH | _AT_RECURSIVE | os.O_CLOEXEC))
        try:
            attributes = (ctypes.c_uint64 * 4)(_RDONLY, 0, _PRIVATE, 0)
            _system_call("mount_setattr", _MOUNT_SETATTR, tree, b"",
                         ctypes.c_uint(_AT_EMPTY_PATH | _AT_RECURSIVE),
                         ctypes.byref(attributes), ctypes.c_size_t(ctypes.sizeof(attributes)))
            _system_call("move_mount", _MOVE_MOUNT, tree, b"", place, b"",
                         ctypes.c_uint(_FROM_AND_TO_DESCRIPTORS))
            covers = _hide_unneeded(tree, name, hide) if hide else {}
            _require_verified(tree, root, name, key_exclusions, covers)
        finally:
            os.close(tree)
    finally:
        os.close(place)
