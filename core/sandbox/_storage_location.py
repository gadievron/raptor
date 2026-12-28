"""Compare protected files with granted folders by location in the storage.

One folder can be mounted in several places. A path, and the folders above it,
describe only one of them. What identifies a place is the filesystem and the
path inside it, which the mount table gives for every open object. A grant
shows a protected file if it is that place or a folder above it.

An overlay stores its files in folders of other filesystems. Those are
compared too, as far as the mount table names them by a path that can be
opened here. A container's own overlay names folders of the host, which are
unknown inside: there this comparison proves nothing about the layers, and
launches go on. docs/sandbox.md lists what stays unproven.
"""
import errno
import os
import re
import stat

from ._carried_mounts import _identity_of, _mount_id, _mount_table

_MAX_LAYERS = 512


def _under(path: bytes, folder: bytes) -> bool:
    return path == folder or path.startswith(folder.rstrip(b"/") + b"/")


def _joined(folder: bytes, rest: bytes) -> bytes:
    return folder.rstrip(b"/") + rest.rstrip(b"/") or b"/"


def _layers(options: bytes) -> list[bytes]:
    """The folders that an overlay's options name with an absolute path."""
    found = []
    for option in options.split(b","):
        name, _, value = option.partition(b"=")
        value = re.sub(rb"\\([0-7]{3})", lambda match: bytes([int(match[1], 8)]), value)
        if name == b"upperdir":  # The kernel removes its backslashes, as in lowerdir.
            found.append(re.sub(rb"\\(.)", rb"\1", value))
        elif name in (b"lowerdir+", b"datadir+"):
            found.append(value)
        elif name == b"lowerdir":
            found += [re.sub(rb"\\(.)", rb"\1", part)
                      for part in re.split(rb"(?<!\\):", value)]
    return [layer for layer in found if layer.startswith(b"/")]


class StorageView:
    """The mount table at one moment, and the places of objects in it.

    A place is ``(device, path inside that filesystem)``. OSError means that
    the place of an object is not certain.
    """

    def __init__(self):
        self._table, self._used = _mount_table(), set()
        self._overlays = {mount.device: mount.detail for mount in self._table.values()
                          if mount.kind == b"overlay"}

    def _place(self, descriptor: int) -> tuple[str, bytes]:
        number = _mount_id(descriptor)
        mount = self._table.get(number)
        path = os.readlink(b"/proc/self/fd/%d" % descriptor)
        if mount is None or not _under(path, mount.point):
            raise OSError(errno.EACCES, "its place in the mount table is not certain",
                          os.fsdecode(path))
        self._used.add(number)
        device = mount.device
        if mount.kind in (b"nfs", b"nfs4"):
            # The table shows "/" as the root of every NFS mount, and mounts of
            # one server share a device: compare inside a single mount only.
            device += f" in mount {number}"
        return device, _joined(mount.origin, path[len(mount.point.rstrip(b"/")):])

    def places(self, descriptor: int, missing: bytes = b"") -> set[tuple[str, bytes]]:
        """Where an object is stored; *missing* names what may appear below it."""
        device, path = self._place(descriptor)
        pending, found = [(device, _joined(path, missing))], set()
        while pending:
            place = pending.pop()
            if place in found:
                continue
            found.add(place)
            if len(found) > _MAX_LAYERS:
                raise OSError(errno.ELOOP, "its overlay has too many layers")
            for layer in _layers(self._overlays.get(place[0], b"")):
                try:
                    opened = os.open(layer, os.O_PATH | os.O_CLOEXEC)
                except OSError:
                    continue  # Unknown here; see the module's documentation.
                try:
                    below, folder = self._place(opened)
                finally:
                    os.close(opened)
                pending.append((below, _joined(folder, place[1])))
        return found

    def places_of_path(self, path: str) -> set[tuple[str, bytes]]:
        """The same for a resolved path; its last names need not exist yet.

        If it ends in a link, this is where the link itself is stored.
        """
        existing, missing = os.fsencode(path), b""
        while True:
            try:
                descriptor = os.open(existing, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
                break
            except (FileNotFoundError, NotADirectoryError):
                existing, name = os.path.split(existing)
                missing = b"/" + name + missing
        try:
            return self.places(descriptor, missing)
        finally:
            os.close(descriptor)

    def places_mounted_below(self, path: str) -> set[tuple[str, bytes]]:
        """What the mounts below a folder show there now."""
        folder, found = os.fsencode(path), set()
        for mount in self._table.values():
            if mount.point != folder and _under(mount.point, folder):
                try:
                    found |= self.places_of_path(os.fsdecode(mount.point))
                except OSError:
                    continue  # Covered by another mount, or not certain.
        return found

    def names(self, places: set[tuple[str, bytes]]) -> list[str]:
        """Every path at which a mount shows one of *places* now."""
        found = set()
        for mount in self._table.values():
            for device, path in places:
                if device != mount.device or not _under(path, mount.origin):
                    continue
                name = _joined(mount.point, path[len(mount.origin.rstrip(b"/")):])
                try:  # Another mount may lie on top.
                    if self.places_of_path(os.fsdecode(name)) & places and os.path.lexists(name):
                        found.add(os.fsdecode(name))
                except OSError:
                    continue
        return sorted(found)

    def require_unchanged(self) -> None:
        """The mounts that decided a place are still where they were."""
        now = _mount_table()
        if any(now.get(number) != self._table[number] for number in self._used):
            raise OSError(errno.EAGAIN, "mounts changed during the comparison")


def shows(granted: set, protected: set) -> bool:
    """Is one of the *granted* places a *protected* one or a folder above it?"""
    return any(device == other and _under(path, folder)
               for device, path in protected for other, folder in granted)


def held_files(view: StorageView, identities) -> dict[str, set[tuple[str, bytes]]]:
    """Name and places of every protected file among *identities*.

    Key custody keeps each protected file open for the whole launch. Finding
    them by identity needs no access to its state, and a gap is an error.
    Other threads open and close files meanwhile, so a descriptor counts only
    if it still is the same file after its place was read.
    """
    missing = {identity for identity in identities if stat.S_ISREG(identity[2])}
    wanted = frozenset(missing)
    found: dict = {}
    for entry in os.listdir("/proc/self/fd"):
        descriptor = int(entry)
        try:
            identity = _identity_of(os.fstat(descriptor))
            if identity not in wanted:
                continue
            name, places = name_of(descriptor), view.places(descriptor)
            if _identity_of(os.fstat(descriptor)) != identity:
                continue
        except OSError:
            continue  # Closed meanwhile; without another one it stays missing.
        found.setdefault(name, set()).update(places)
        missing.discard(identity)
    if missing:
        raise OSError(errno.EACCES, "the place of a protected file is not certain")
    return found


def name_of(descriptor: int) -> str:
    return os.readlink(f"/proc/self/fd/{descriptor}")
