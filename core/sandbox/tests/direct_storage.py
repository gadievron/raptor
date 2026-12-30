"""Run a command where a folder is on tmpfs, for tests that make mounts.

In a container everything is usually on overlayfs. An overlay cannot use such
a folder as its upper layer, and key protection refuses nested mounts while the
models config, or any folder above it up to "/", is on one. A command wrapped
by ``on_direct_storage`` then runs below a private tmpfs root, where its folder
and all folders above it have their usual paths and everything else is bound in.
What it leaves in its folder is copied back, so the caller can check the result
as usual. On a direct filesystem such as ext4 nothing is wrapped.
"""

import json
import os
import shutil
import stat
import subprocess
import sys
import sysconfig
from pathlib import Path

_PROGRAMS = ("bin/cat", "bin/chmod", "bin/cp", "bin/dash", "bin/ls", "bin/mount",
             "bin/newgidmap", "bin/newuidmap", "bin/sh", "bin/true", "bin/umount", "bin/unshare",
             "sbin/ldconfig", "sbin/ldconfig.real")


def is_direct(path):
    from core.sandbox import _carried_mounts as carried
    descriptor = os.open(path, os.O_PATH)
    try:
        mount = carried._mount_table()[carried._mount_id(descriptor)]
    finally:
        os.close(descriptor)
    return mount.kind in carried._DIRECT_FILESYSTEMS


def on_direct_storage(folder, command, system=()):
    """*command*, wrapped if a direct filesystem is missing.

    The *system* folders (/etc, /usr) are then copied to the tmpfs as well.
    """
    if all(is_direct(path) for path in ("/", folder, *system)):
        return command
    return [sys.executable, "-m", __name__, str(folder), json.dumps(system), *command]


def _copy(source, target, descriptor):
    subprocess.run(["cp", "-a", f"{source}/.", str(target)], check=True, pass_fds=[descriptor])


def _copy_system(source, target):
    if source != "/usr":
        # Files that only root may read cannot be copied and are left out.
        subprocess.run(["cp", "-a", f"{source}/.", target], stderr=subprocess.DEVNULL)
        return
    # All of /usr is too large: the shell, a few programs, Python and the libraries.
    wanted = [Path("/usr", name) for name in _PROGRAMS]
    wanted += Path("/usr/lib", sysconfig.get_config_var("MULTIARCH") or "").glob("*.so*")
    wanted += Path("/usr/lib64").glob("ld-*")
    wanted += [*Path("/usr/bin").glob("python3*"), Path(os.__file__).resolve().parent]
    # The launch probe uses /usr/bin/python3. The matrix runs pytest with
    # a different Python under /opt, whose library cannot serve that probe.
    system_python = Path("/usr/bin/python3").resolve()
    system_library = Path("/usr/lib") / system_python.name
    if system_library.is_dir() and system_library not in wanted:
        wanted.append(system_library)
    for path in Path(source).iterdir():
        if path.is_dir():
            Path(target, path.name).mkdir(exist_ok=True)
    for path in wanted:
        if not path.is_relative_to(source) or not path.exists():
            continue
        place = target / path.relative_to(source)
        place.parent.mkdir(parents=True, exist_ok=True)
        if path.is_dir():
            shutil.copytree(path, place, symlinks=True)
        else:
            shutil.copy2(path, place, follow_symlinks=False)
            if path.is_symlink() and path.resolve().is_relative_to(source):
                real = target / path.resolve().relative_to(source)
                real.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(path.resolve(), real)


def _bind_in(source, place, bind):
    """Show *source* of the present root at *place* below the new one."""
    try:
        if source.is_symlink():
            place.symlink_to(os.readlink(source))
            return
        place.mkdir() if source.is_dir() else place.touch()
        bind(str(source), str(place))
    except FileNotFoundError:
        pass  # Another process removed it meanwhile.


def _build_root(root, folder, system, bind):
    above = [*reversed(folder.parents)]
    for parent, child in zip(above, [*above[1:], folder]):
        inside = root / parent.relative_to("/")
        if not any(part.startswith("pytest-of-") for part in parent.parts):
            for entry in parent.iterdir():  # Folders of other tests are left out.
                if entry != child and str(entry) not in system:
                    _bind_in(entry, inside / entry.name, bind)
        place = root / child.relative_to("/")
        place.mkdir()
        place.chmod(stat.S_IMODE(child.stat().st_mode))
    for name in system:
        place = root / name.lstrip("/")
        place.mkdir(mode=0o755)
        _copy_system(name, str(place))


def _main(folder, system, *command):
    from core.sandbox import mount_ns as m
    from core.startup._install_namespace import _user_namespace

    _user_namespace(os.geteuid(), os.getegid(), mount_namespace=True)
    m._mount(None, "/", None, m.MS_REC | m.MS_PRIVATE)
    original, cwd = os.open(folder, os.O_PATH), os.getcwd()
    below = f"/proc/self/fd/{original}"
    root = Path(folder, ".root")
    root.mkdir()
    m._mount("tmpfs", str(root), "tmpfs", 0, "mode=755")
    _build_root(root, Path(folder), json.loads(system), lambda source, place: m._mount(
        source, place, None, m.MS_BIND | m.MS_REC))
    (root / ".old").mkdir()
    m._pivot_root(str(root), str(root / ".old"))
    os.chdir(cwd)
    m._umount("/.old", m.MNT_DETACH)
    os.rmdir("/.old")
    os.rmdir(below + "/.root")
    _copy(below, folder, original)
    code = subprocess.run(command, stdin=subprocess.DEVNULL).returncode
    for name in os.listdir(below):
        path = Path(below, name)
        if path.is_dir() and not path.is_symlink():
            shutil.rmtree(path)
        else:
            path.unlink()
    for path, names, _files in os.walk(folder):
        for name in names:  # Overlayfs leaves a folder that cannot be opened.
            place = os.path.join(path, name)
            if not os.path.islink(place) and not stat.S_IMODE(os.stat(place).st_mode):
                os.chmod(place, 0o700)
    _copy(folder, below, original)
    return code


if __name__ == "__main__":
    sys.exit(_main(*sys.argv[1:]))
