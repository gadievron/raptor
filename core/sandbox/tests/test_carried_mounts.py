"""Mounts carried into a child's view beside a credential are all verified."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from core.sandbox.tests.direct_storage import on_direct_storage

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux mount namespaces")

_ROOT = Path(__file__).resolve().parents[3]
_CONFIG_KEY = "planted-config-key-5e0d"

# Runs one case on a private tmpfs in its own mount namespace.
_CARRY_WORKER = r'''
import json, os, signal, stat, sys, time
from core.sandbox import _carried_mounts as carried, mount_ns as m
from core.startup._install_namespace import _user_namespace
base, case = sys.argv[1:]
_user_namespace(0, 0, mount_namespace=True)
m._mount(None, "/", None, m.MS_REC | m.MS_PRIVATE)
m._mount("tmpfs", base, "tmpfs")
os.chdir(base)
INNER = "source/in ner\\\n#x"  # Every character that mountinfo escapes.
for name in (INNER, "source/other", "elsewhere/keys/deep", "conf/keys", "spare", "view"):
    os.makedirs(name)
for name in ("source/file", "elsewhere/keys/key", "conf/keys/key"):
    open(name, "w").close()
def at(name):
    return f"{base}/{name}"
def bind(source, place, flags=0):
    m._mount(at(source), at(place), None, m.MS_BIND | flags)
def identities(path):
    found, path = set(), at(path)
    while True:
        info = os.stat(path)
        found.add((info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode)))
        if path == base:  # Stands for "/": the storage below it is not under test.
            return frozenset(found)
        path = os.path.dirname(path)
protected = "conf/keys/key"
bind(INNER, INNER)
if case == "protected-folder":
    bind("conf/keys", "source/other")
if case == "protected-file":
    bind("conf/keys/key", "source/file")
if case == "in-place":
    bind("conf", "conf")
    bind("conf/keys", "conf/keys")
if case in ("from-elsewhere", "renamed-elsewhere"):
    bind("elsewhere", "source/other")
    bind("elsewhere/keys", "conf/keys")
if case == "in-place-elsewhere":
    bind("elsewhere/keys", "conf/keys")
    bind("elsewhere/keys", "elsewhere/keys")
if case == "overlay":
    for name in ("source/other/upper", "source/other/work"):
        os.makedirs(name)
    bind("source/other", "source/other")
    m._mount("overlay", at("conf"), "overlay", 0,
             f"lowerdir={at('elsewhere')},upperdir={at('source/other/upper')},"
             f"workdir={at('source/other/work')},userxattr")
if case == "nested-overlay":
    m._mount("overlay", at("source/other"), "overlay", 0,
             f"lowerdir={at('conf')}:{at('elsewhere')},userxattr")
if case.startswith("hidden") and case != "hidden-config":
    shown = "source/a/other" if case == "hidden-elsewhere" else "source/other"
    os.makedirs(shown, exist_ok=True)
    os.makedirs("elsewhere/inner")
    m._mount("overlay", at(shown), "overlay", 0,
             f"lowerdir={at('spare')}:{at('elsewhere')},userxattr")
    bind("spare", shown + "/inner")
if case == "hidden-config":  # Its filesystem can be judged.
    bind("conf/keys", "source/other")
if case == "procfs":
    m._mount("/proc/sys/kernel", at("source/other"), None, m.MS_BIND)
if case == "special-file":
    os.mkfifo("spare/fifo")
    bind("spare/fifo", "source/file")
if case == "replaced-file":
    bind("conf/keys/key", "source/file")
    open("conf/keys/new", "w").close()
    os.rename("conf/keys/new", "conf/keys/key")
if case == "renamed-file":
    os.chmod("conf/keys/key", 0o600)
    bind("conf/keys/key", "source/file")
    os.rename("conf/keys/key", "conf/keys/key~")
    open("conf/keys/key", "w").close()
if case == "covered-and-gone":
    os.makedirs("source/other/deep")
    m._mount("tmpfs", at("source/other/deep"), "tmpfs")
    bind("elsewhere", "source/other")
if case == "covered":
    bind("spare", "source/other")
    m._mount("tmpfs", at("source/other"), "tmpfs")
    bind("elsewhere", "source/other")
# As a protected session does: folders are mounted once more over themselves.
if case in ("repeated", "repeated-and-renamed"):
    bind("spare", "elsewhere/keys")
    bind("elsewhere", "elsewhere", m.MS_REC)
if case == "repeated-in-place":
    bind("conf/keys", "conf/keys")
    bind("conf", "conf", m.MS_REC)
if case == "repeated-from-elsewhere":
    bind("elsewhere/keys", "conf/keys")
    bind("conf", "conf", m.MS_REC)
if case in ("covered-without-a-copy", "covered-with-its-root-elsewhere"):
    bind("spare", "elsewhere/keys")
    bind("source/other", "elsewhere/keys")
if case == "covered-with-its-root-elsewhere":
    os.mkdir("aside")
    bind("spare", "aside")
if case == "covered-and-deleted":
    os.mkdir("spare/gone")
    bind("spare/gone", "elsewhere/keys")
    os.rmdir("spare/gone")
    bind("elsewhere", "elsewhere", m.MS_REC)
if case in ("shared", "shared-unsealed"):
    m._mount(None, at(INNER), None, 1 << 20)
known = identities(protected)
if case == "no-identities":
    known = frozenset()
m._mount("tmpfs", at("view"), "tmpfs")
for name in ("view/tree", "view/tree2", "outside"):
    os.makedirs(name)
if case in ("unsealed", "shared-unsealed"):
    original = carried._system_call
    def without_seal(name, *arguments):
        return 0 if name == "mount_setattr" else original(name, *arguments)
    carried._system_call = without_seal
    if case == "shared-unsealed":
        for name in ("source", INNER):
            if name == "source":
                bind(name, name, m.MS_REC)
            m._mount(None, at(name), None, m._ro_remount_flags(at(name)))
            m._mount(None, at(name), None, 1 << 20)
if case == "file-storage":  # As if the private tmpfs were a loop image.
    original_storage = carried._require_direct_storage
    carried._require_direct_storage = lambda device: original_storage("7:0")
if case == "no-syscall":
    carried._OPEN_TREE = 100000
if case == "changed":
    table, calls = carried._mount_table, []
    def changing():
        calls.append(1)
        if len(calls) == 2:
            m._mount("tmpfs", at("spare"), "tmpfs")
        return table()
    carried._mount_table = changing
if case == "repeated-and-renamed":  # One of the two was another folder of that name.
    read, tables = carried._mount_table, []
    def renamed():
        tables.append(read())
        if len(tables) == 2:
            number = min(n for n, mount in tables[1].items()
                         if mount.point.endswith(b"/elsewhere/keys"))
            tables[1][number] = tables[1][number]._replace(origin=b"/other")
        return tables[-1]
    carried._mount_table = renamed
hide = None
if case.startswith("hidden"):  # As for the mounts that WSL makes below /usr.
    carried._NOT_NEEDED = ("/name/other",)
    def hide(folder):
        if case == "hidden-in-vain":
            return
        place = os.readlink(f"/proc/self/fd/{folder}")
        if case == "hidden-with-a-mount-inside":
            m._mount("tmpfs", place, "tmpfs")
            os.mkdir(place + "/deep")
            m._mount("tmpfs", place + "/deep", "tmpfs")
            m._mount(None, place, None, m._ro_remount_flags(place))
        else:
            m._hide_mount(folder)
        if case == "hidden-under-something":
            m._mount(at("elsewhere"), place, None, m.MS_BIND)
def carry(place, source="source"):
    descriptor = os.open(at(source), os.O_PATH)
    try:
        carried.carry_sealed_tree(descriptor, at(place), at("view"), "/name", known, hide)
        return "carried"
    except OSError as error:
        assert error.filename is None or error.filename.startswith(("/name", base))
        assert "another mount lies on top" not in error.strerror or error.filename
        return error.strerror
    finally:
        os.close(descriptor)
def refuses_writes(place):
    for name in ("", "/other", INNER.removeprefix("source")):
        try:
            open(at(place) + name + "/new", "w")
            return False
        except OSError as error:
            if error.errno != 30:
                raise
    return True
if case == "renamed-elsewhere":
    child = os.fork()
    if child == 0:
        while True:
            os.rename(at("elsewhere/keys"), at("spare/keys"))
            os.rename(at("spare/keys"), at("elsewhere/keys"))
    try:
        verdict = sorted({carry("view/tree") for _ in range(60)})
    finally:
        os.kill(child, signal.SIGKILL)
        os.waitpid(child, 0)
elif case == "hidden":
    verdict = [carry("view/tree"), refuses_writes("view/tree"), carried.mounts_were_hidden(),
               os.listdir(at("view/tree/other"))]
elif case == "outside":
    verdict = carry("outside")
elif case == "again":
    # A folder inside one that was carried already, with its own mounts.
    bind("source/other", "source/other")
    os.makedirs("source/other/deep")
    bind("spare", "source/other/deep")
    verdict = [carry("view/tree"), carry("view/tree/other", "source/other"),
               refuses_writes("view/tree")]
elif case == "later":
    verdict = [carry("view/tree"), refuses_writes("view/tree")]
    m._mount("tmpfs", at("source/other"), "tmpfs")
    open("source/other/late", "w").close()
    verdict.append(os.listdir("view/tree/other"))
elif case in ("sealed", "in-place", "shared", "repeated", "repeated-in-place"):
    verdict = [carry("view/tree"), refuses_writes("view/tree")]
else:
    verdict = carry("view/tree")
print(json.dumps(verdict))
'''

_REFUSAL = "key protection refuses a nested mount: "
_CROSSED = ("the path of a protected file crosses a bind mount from another place; "
            "unmount it, or keep the models config and signing keys elsewhere")
_COVERED = ("another mount lies on top of it, so it cannot be examined; "
            "unmount one of the two")


def _run(worker, *arguments, env=None):
    command = [sys.executable, "-c", worker, *map(str, arguments)]
    if worker is _LAUNCH_WORKER:
        command = on_direct_storage(arguments[0], command, system=["/usr"])
    done = subprocess.run(
        command, cwd=_ROOT,
        env={**os.environ, "PYTHONPATH": str(_ROOT), **(env or {})},
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr[-4000:]
    return json.loads(done.stdout.splitlines()[-1])


@pytest.fixture(autouse=True)
def _namespaces():
    from core.sandbox import check_landlock_available, check_mount_available
    if not (check_mount_available() and check_landlock_available()):
        pytest.skip("requires mount namespaces and Landlock")


@pytest.mark.parametrize("case, expected", [
    ("sealed", ["carried", True]),
    ("shared", ["carried", True]),
    ("in-place", ["carried", True]),
    ("repeated", ["carried", True]),
    ("repeated-in-place", ["carried", True]),
    ("again", ["carried", "carried", True]),
    ("later", ["carried", True, []]),
    ("hidden", ["carried", True, True, []]),
])
def test_verified_mounts_are_carried_read_only(tmp_path, case, expected):
    assert _run(_CARRY_WORKER, tmp_path, case) == expected


@pytest.mark.parametrize("case, reason", [
    ("unsealed", "it is writable"),
    ("shared-unsealed", "it still receives mounts from elsewhere"),
    ("protected-folder", "it would show the sandboxed program the models config, a signing "
     "key or a folder above them; remove the mount"),
    ("protected-file", "it would show the sandboxed program the models config, a signing "
     "key or a folder above them; remove the mount"),
    ("from-elsewhere", _CROSSED),
    ("in-place-elsewhere",
     _CROSSED),
    ("overlay", "a protected file, or a folder above it, is on a filesystem whose "
                "files may also be visible elsewhere; use ext4, XFS, F2FS or tmpfs"),
    ("file-storage", "a protected file is on storage that may itself be kept in a file"),
    ("nested-overlay", "only mounts on ext4, XFS, F2FS or tmpfs can be shown beside a "
     "models config or signing key; remove the mount"),
    ("special-file", "it is neither a folder nor a regular file; remove the mount"),
    ("replaced-file", "its file was deleted or replaced and may be an older version of a "
     "protected one; remove the mount"),
    ("renamed-file", "it is a private file and may be an older version of a protected "
     "one; remove the mount"),
    ("covered", _COVERED),
    ("repeated-from-elsewhere", _CROSSED),
    ("covered-without-a-copy", _COVERED),
    ("covered-with-its-root-elsewhere", _COVERED),
    ("covered-and-deleted", _COVERED),
    ("repeated-and-renamed", "the mount table changed while it was being verified"),
    ("covered-and-gone", "a mount point could not be examined: No such file or directory"),
    ("procfs", "only mounts on ext4, XFS, F2FS or tmpfs can be shown beside a "
     "models config or signing key; remove the mount"),
    ("hidden-in-vain", "it could not be hidden"),
    ("hidden-under-something", "it could not be hidden"),
    ("hidden-with-a-mount-inside", "it could not be hidden"),
    ("hidden-elsewhere", "only mounts on ext4, XFS, F2FS or tmpfs can be shown beside a "
     "models config or signing key; remove the mount"),
    ("hidden-config", "it would show the sandboxed program the models config, a signing "
     "key or a folder above them; remove the mount"),
    ("outside", "it is not inside the program's view"),
    ("changed", "the mount table changed while it was being verified"),
    ("no-identities", "no protected identities to compare with"),
])
def test_anything_unproven_is_refused(tmp_path, case, reason):
    assert _run(_CARRY_WORKER, tmp_path, case) == _REFUSAL + reason


def test_renames_during_the_check_never_lead_to_acceptance(tmp_path):
    verdicts = _run(_CARRY_WORKER, tmp_path, "renamed-elsewhere")
    assert verdicts and "carried" not in verdicts


def test_kernel_without_the_calls_is_refused(tmp_path):
    verdict = _run(_CARRY_WORKER, tmp_path, "no-syscall")
    assert verdict.startswith("key protection could not carry nested mounts read-only: open_tree")
    assert "Linux 5.12" in verdict


_DISK = "pci0000:00/nvme/nvme0"


# Each entry: the device's own folder, then (folder holding links, link target).
@pytest.mark.parametrize("node, links, accepted", [
    (f"{_DISK}/nvme0n1", [], True),
    (f"{_DISK}/nvme0n1/nvme0n1p2", [], True),
    ("virtual/block/dm-0", [("virtual/block/dm-0/slaves", _DISK + "/nvme0n1")], True),
    ("virtual/block/md0/md0p1", [("virtual/block/md0/slaves", _DISK + "/nvme0n1")], True),
    ("virtual/nvme-subsystem/nvme-subsys0/nvme0n1",
     [("virtual/nvme-subsystem/nvme-subsys0", _DISK)], True),
    ("virtual/nvme-subsystem/nvme-subsys0/nvme0n1",
     [("virtual/nvme-subsystem/nvme-subsys0", "virtual/nvme-fabrics/ctl/nvme0")], False),
    ("virtual/block/loop0", [], False),
    ("virtual/block/loop0/loop0p1", [], False),
    ("virtual/block/nbd0", [], False),
    ("virtual/block/dm-0", [("virtual/block/dm-0/slaves", _DISK + "/nvme0n1"),
                            ("virtual/block/dm-0/slaves", "virtual/block/loop0")], False),
    (None, [], False),  # A device that sysfs does not know.
])
def test_only_storage_that_is_no_file_is_accepted(tmp_path, monkeypatch, node, links, accepted):
    from core.sandbox import _carried_mounts
    devices = tmp_path / "devices"
    (tmp_path / "dev/block").mkdir(parents=True)
    for name in (node, *(target for _, target in links)):
        if name is not None:
            (devices / name).mkdir(parents=True, exist_ok=True)
            if Path(name).name.endswith(("p1", "p2")):
                (devices / name / "partition").touch()
            else:
                (devices / name / "slaves").mkdir(exist_ok=True)  # Empty on most disks.
    for folder, target in links:
        (devices / folder).mkdir(parents=True, exist_ok=True)
        (devices / folder / Path(target).name).symlink_to(devices / target)
    if node is not None:
        (tmp_path / "dev/block/8:1").symlink_to(devices / node)
    monkeypatch.setattr(_carried_mounts, "_SYSFS", str(tmp_path))
    if accepted:
        _carried_mounts._require_direct_storage("8:1")
    else:
        with pytest.raises(OSError, match="storage that may itself be kept in a file"):
            _carried_mounts._require_direct_storage("8:1")


# One launch where /usr and *root*/tool hold locked mounts of their own, as in
# a protected installation. *extra* mounts one more folder first.
_LAUNCH_WORKER = r'''
import json, os, sys
from core.sandbox import mount_ns as m
from core.startup import _install_namespace as namespace
root, extra, command = sys.argv[1], json.loads(sys.argv[2]), sys.argv[3]
stdlib = os.path.realpath(os.path.dirname(os.__file__))
namespace._user_namespace(os.geteuid(), os.getegid(), mount_namespace=True)
m._mount(None, "/", None, m.MS_REC | m.MS_PRIVATE)
for source, place in (("/usr/bin", "/usr/bin"), (stdlib, stdlib),
                      (f"{root}/tool", f"{root}/tool"),
                      (f"{root}/tool/inner", f"{root}/tool/inner"),
                      (f"{root}/tool/inner/venv", f"{root}/tool/inner/venv"), *extra):
    m._mount(source, place, None, m.MS_BIND)
# A second user namespace locks them; without capabilities nothing undoes it.
namespace._user_namespace(os.geteuid(), os.getegid(), mount_namespace=True)
namespace._drop_capabilities()
from core.sandbox import SandboxSetupError, run
if sys.argv[4:]:  # As if WSL mounted its own folder there.
    from core.sandbox import _carried_mounts
    _carried_mounts._NOT_NEEDED = (sys.argv[4],)
work = root + "/work"
readable = [root + "/tool", root + "/tool/inner"]
try:
    done = run(["/bin/sh", "-c", command], target=work, output=work, restrict_reads=True,
               readable_paths=readable, block_network=True, capture_output=True, text=True,
               stdin=-3, timeout=60)
    print(json.dumps([done.returncode, done.stdout, done.stderr]))
except SandboxSetupError as error:
    print(json.dumps(["refused", "", str(error)]))
'''


@pytest.fixture
def layout(tmp_path):
    for name in ("work", "tool/inner/venv", "tool/inner/extra", "conf"):
        (tmp_path / name).mkdir(parents=True, mode=0o700)
    (tmp_path / "tool/inner/venv/code").write_text("tool code")
    config = tmp_path / "conf/models.json"
    config.write_text(json.dumps({"models": [{"api_key": _CONFIG_KEY}]}))
    config.chmod(0o600)
    return tmp_path, {"RAPTOR_CONFIG": str(config)}


def test_launch_shows_locked_mounts_read_only_and_hides_the_config(layout):
    root, env = layout
    inner = root / "tool/inner"
    code, out, err = _run(
        _LAUNCH_WORKER, root, "[]",
        f"cat {inner}/venv/code;"
        f" echo x > {inner}/venv/new || echo ' sealed'; echo x > {inner}/new || echo sealed;"
        f" chmod 777 {inner}/venv || echo unchanged;"
        f" cat {root}/conf/models.json || echo hidden", env=env)
    assert (code, out) == (0, "tool code sealed\nsealed\nunchanged\nhidden\n"), err
    assert _CONFIG_KEY not in out + err
    assert sorted(path.name for path in inner.rglob("*")) == ["code", "extra", "venv"]
    assert (inner / "venv").stat().st_mode & 0o777 == 0o700


# Each production caller on its own: a system folder and a readable path.
@pytest.mark.parametrize("place", ["/usr/share", "{root}/tool/inner/extra"])
def test_launch_is_refused_for_a_nested_mount_that_fails_a_check(layout, place):
    root, env = layout
    extra = json.dumps([["/proc/sys/kernel", place.format(root=root)]])
    code, out, err = _run(_LAUNCH_WORKER, root, extra, "echo ran", env=env)
    assert code != 0 and "ran" not in out
    assert "only mounts on ext4, XFS, F2FS or tmpfs can be shown" in err
    assert place.format(root=root) in err


def test_launch_hides_what_wsl_mounts_below_usr_for_good(layout):
    root, env = layout
    code, out, err = _run(
        _LAUNCH_WORKER, root, json.dumps([["/proc/sys/kernel", "/usr/share"]]),
        "ls -A /usr/share; umount /usr/share; umount -l /usr/share;"
        " unshare -r --mount umount /usr/share;"
        " ls -A /usr/share; /usr/bin/python3 -I -c 'import ctypes;"
        " print(ctypes.CDLL(None).prctl(23, 21))'",  # Could it ever get CAP_SYS_ADMIN?
        "/usr/share", env=env)
    assert (code, out) == (0, "0\n"), err


@pytest.mark.parametrize("place, reason", [
    ("/usr/share", "it would show the sandboxed program the models config, a signing "
     "key or a folder above them; remove the mount"),
    # Found already while /usr is carried, before this folder's turn.
    ("{root}/tool/inner/extra",
     _CROSSED),
])
def test_launch_is_refused_when_a_nested_mount_would_show_the_config(layout, place, reason):
    root, env = layout
    extra = json.dumps([[f"{root}/conf", place.format(root=root)]])
    code, out, err = _run(_LAUNCH_WORKER, root, extra, "echo ran", env=env)
    assert code != 0 and "ran" not in out
    assert "key protection refuses a nested mount: " + reason in err
