"""A launch beside a models config where /etc carries mounts, as in a container.

Container runtimes mount resolv.conf, hostname and hosts into /etc. Those
mounts are locked for the sandbox child, so the kernel refuses a plain bind of
/etc. A user of the devcontainer or of ``docker run`` with a models config then
had every sandboxed command refused.

The shape is made without a container: one user namespace mounts the files,
and a second one below it finds them locked.
"""

import errno
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from core.sandbox import _carried_mounts
from core.sandbox import _public_copy as _public_copy_module
from core.sandbox.tests.capability import requires_landlock, requires_mount
from core.sandbox.tests.direct_storage import on_direct_storage
from core.testing.module_bindings import patch_module_attribute
from core.testing.standalone_cli import standalone_cli_env

_REPO = Path(__file__).resolve().parents[3]
_PLANTED = "planted-config-text-41c7"

_OUTER = r'''
import json, os, subprocess, sys
mounts, worker, *arguments = sys.argv[1:]
for mount in json.loads(mounts):
    subprocess.run(["mount", *mount], check=True)
os.execvp("unshare", ["unshare", "--user", "--map-user=1000", "--map-group=1000",
                      "--mount", sys.executable, "-c", worker, *arguments])
'''

_WORKER = r'''
import json, sys
from core.sandbox import run
from core.sandbox.errors import SandboxSetupError
from core.security import mac_key
target, output, script = sys.argv[1:]
try:
    done = run(["/bin/sh", "-c", script], target=target, output=output,
               block_network=True, restrict_reads=True, capture_output=True,
               text=True, timeout=60)
    result = {"rc": done.returncode, "out": done.stdout, "err": done.stderr}
except SandboxSetupError as error:
    result = {"refused": str(error)}
print(json.dumps({**result, "live": bool(mac_key._NORMAL_DENIAL_RECORDS)}))
'''


@pytest.fixture
def layout(tmp_path):
    for name in ("target", "output", "private"):
        (tmp_path / name).mkdir(mode=0o700)
    config = tmp_path / "private" / "models.json"
    config.write_text(json.dumps({"models": [], "note": _PLANTED}))
    config.chmod(0o600)
    (tmp_path / "carried").write_text("from-the-runtime\n")
    (tmp_path / "carried").chmod(0o644)
    yield tmp_path
    for folder in (tmp_path / "work").glob("*"):
        folder.chmod(0o700)  # Overlayfs leaves a folder that cannot be removed.


def _launch(layout, mounts, script, config=None):
    if shutil.which("unshare") is None:
        pytest.skip("util-linux unshare not installed")
    with standalone_cli_env() as env:
        env.update(RAPTOR_CONFIG=str(config or layout / "private" / "models.json"),
                   PYTHONPATH=str(_REPO))
        done = subprocess.run(
            on_direct_storage(layout, [
                "unshare", "--user", "--map-root-user", "--mount",
                sys.executable, "-c", _OUTER, json.dumps(mounts), _WORKER,
                str(layout / "target"), str(layout / "output"), script]),
            cwd=_REPO, env=env, stdin=subprocess.DEVNULL, capture_output=True,
            text=True, timeout=120)
    assert done.returncode == 0, done.stderr
    report = json.loads(done.stdout.splitlines()[-1])
    report["told"] = done.stderr
    assert report["live"], "the config was never protected; the case proves nothing"
    return report


@requires_mount
@requires_landlock
def test_launch_works_and_the_runtime_mount_is_read_only(layout):
    config = layout / "private" / "models.json"
    report = _launch(
        layout, [["--bind", str(layout / "carried"), "/etc/passwd"]],
        f"cat /etc/passwd; echo x 2>/dev/null >/etc/passwd || echo sealed; "
        f"chmod 600 /etc/passwd 2>/dev/null || echo mode-kept; "
        f"cat {config} 2>/dev/null || echo hidden")
    assert report.get("rc") == 0, report
    assert report["out"].split() == ["from-the-runtime", "sealed", "mode-kept", "hidden"]
    assert (layout / "carried").read_text() == "from-the-runtime\n"


def _bind(source, point):
    return ["--bind", source, point]


def _overlay(options, point):
    return ["-t", "overlay", "overlay", "-o", options + ",userxattr", point]


_ON_OVERLAY = _overlay("lowerdir={0}/lower,upperdir={0}/upper,workdir={0}/work", "{0}/seen")


# Each case mounts something into /etc from which the config could be reached.
@requires_mount
@requires_landlock
@pytest.mark.parametrize("config, mounts", [
    pytest.param("private", [_bind("{0}/private/models.json", "/etc/passwd")], id="itself"),
    pytest.param("private", [_bind("{0}/private", "/etc/ssl")], id="its-folder"),
    pytest.param("private", [_bind("{0}", "/etc/ssl")], id="a-folder-above-it"),
    pytest.param("private", [_overlay("lowerdir={0}/private:{0}/lower", "/etc/ssl")],
                 id="an-overlay-of-its-folder"),
    pytest.param("seen/inner", [_ON_OVERLAY, _bind("{0}/upper", "/etc/ssl")], id="upper-layer"),
    pytest.param("seen/public", [_ON_OVERLAY, _bind("{0}/lower", "/etc/ssl")], id="lower-layer"),
    pytest.param("seen", [_bind("{0}/upper/inner", "{0}/seen"), _bind("{0}/upper", "/etc/ssl")],
                 id="source-of-its-folder"),
    pytest.param("empty", [_bind("{0}/private/models.json", "{0}/empty/models.json"),
                           _bind("{0}/private", "/etc/ssl")], id="source-of-its-file"),
    pytest.param("private", [_bind("/proc/version", "/etc/passwd")], id="host-proc"),
    pytest.param("private", [_bind("/dev/zero", "/etc/passwd")], id="device"),
])
def test_config_never_reaches_the_program_through_etc(layout, config, mounts):
    point = mounts[-1][-1]
    if not os.path.exists(point):
        pytest.skip(f"no {point} on this host")
    for name in ("lower", "lower/public", "upper", "upper/inner", "work", "seen", "empty"):
        (layout / name).mkdir(mode=0o700)
    (layout / "empty/models.json").touch(0o600)
    for name in ("upper/inner", "lower/public"):
        shutil.copy2(layout / "private/models.json", layout / name)
    for name in ("", "lower", "upper"):
        (layout / name).chmod(0o755)  # Private are only the config and its own folder.
    if config == "seen/public":  # Became private only in the upper layer.
        (layout / "lower/public").chmod(0o755)
        (layout / "lower/public/models.json").chmod(0o644)
        (layout / "upper/public").mkdir(mode=0o700)
        shutil.copy2(layout / "private/models.json", layout / "upper/public")
    report = _launch(
        layout, [[part.format(layout) for part in mount] for mount in mounts],
        "grep -rs -e planted -e 'Linux version [0-9]' /etc; test -c /etc/passwd && echo device;"
        " test -s /etc/group && echo group", config=layout / config / "models.json")
    assert (report.get("rc"), report["out"]) == (0, "group\n"), report
    assert f"Programs in the sandbox do not see '{point}'" in report["told"]
    assert point not in report["err"] and "sandbox:" not in report["err"]


@requires_mount
@requires_landlock
def test_a_mount_of_the_folders_own_content_is_not_reported(layout):
    report = _launch(layout, [_bind("/etc/ssl", "/etc/ssl")], "echo ran")
    assert (report.get("rc"), report["out"], report["err"]) == (0, "ran\n", ""), report
    assert "do not see" not in report["told"]


@pytest.mark.linux_native
@pytest.mark.parametrize("on_top, named", [("/other", True), ("/etc/ssl", False)])
def test_only_the_visible_one_of_stacked_mounts_counts(monkeypatch, on_top, named):
    below = "/etc/ssl" if named else "/other"
    rows = [(1, "/hidden", "/etc"), (2, "/", "/"), (3, "/etc", "/etc"),
            (4, below, "/etc/ssl"), (5, on_top, "/etc/ssl")]
    monkeypatch.setattr(_public_copy_module, "_mount_table", lambda: {
        number: _carried_mounts._Mount(number, 0, "8:1", origin.encode(), point.encode(),
                                       frozenset(), (), b"nfs")
        for number, origin, point in rows})
    assert _public_copy_module._left_out("/etc", frozenset()) == (["/etc/ssl"] if named else [])


@requires_mount
@requires_landlock
def test_launch_works_where_the_visible_sysfs_is_read_only(layout):
    report = _launch(
        layout, [["-o", "remount,bind,ro,nosuid,nodev,noexec", "/sys"]],
        "/usr/bin/python3 -c 'import os; print(os.statvfs(\"/sys\").f_flag & os.ST_RDONLY)'")
    assert (report.get("rc"), report["out"]) == (0, "1\n"), report


def _public_copy(source, keys=frozenset()):
    target = source.parent / "copy"
    target.mkdir()
    descriptor = os.open(source, os.O_PATH)
    try:
        return target, _public_copy_module.copy_public_files(
            descriptor, str(source), str(target), keys)
    finally:
        os.close(descriptor)


def _identity(path):
    return _carried_mounts._identity_of(path.stat())


@pytest.fixture
def source(tmp_path):
    folder = tmp_path / "source"
    folder.mkdir()
    folder.chmod(0o755)
    return folder


def _write(path, mode, text=None):
    path.write_text(path.name if text is None else text)
    path.chmod(mode)
    return path


@pytest.mark.linux_native
def test_copy_holds_public_files_and_nothing_else(source, monkeypatch):
    for name, mode in (("open", 0o755), ("open/deeper", 0o755), ("listed-only", 0o744),
                       ("entered-only", 0o711), ("group", 0o750), ("known", 0o755),
                       ("skel", 0o755)):
        (source / name).mkdir()
        _write(source / name / "file", 0o644, name)
        (source / name).chmod(mode)
    (source / "open").chmod(0o777)
    for name, mode in (("public", 0o666), ("script", 0o4775), ("private", 0o600),
                       ("group-only", 0o640), ("known-file", 0o644)):
        _write(source / name, mode)
    os.mkfifo(source / "fifo", 0o644)
    (source / "to-private").symlink_to("private")
    os.link(source / "public", source / "linked")
    real, opened = os.open, []
    patch_module_attribute(monkeypatch, _public_copy_module, "os", "open", lambda *a, **k: (
        opened.append((a[0], a[1] & os.O_PATH)), real(*a, **k))[1])
    copy, left_out = _public_copy(
        source, frozenset({_identity(source / "known"), _identity(source / "known-file")}))
    assert left_out == []
    found = {str(path.relative_to(copy)): path.lstat() for path in copy.rglob("*")}
    assert {name: oct(info.st_mode & 0o7777) for name, info in found.items()} == {
        "linked": "0o644", "open": "0o755", "open/deeper": "0o755", "open/deeper/file": "0o644",
        "open/file": "0o644", "public": "0o644", "script": "0o755", "to-private": "0o777"}
    assert found["public"].st_nlink == 1
    assert os.readlink(copy / "to-private") == "private"
    assert (copy / "open/file").read_text() == "open"
    # An object is opened by name only to look at it, and read by descriptor.
    assert all(only_path or name.startswith("/proc/self/fd/") for name, only_path in opened)


@pytest.mark.linux_native
@pytest.mark.parametrize("change", ["private", "public"])
def test_file_whose_mode_changes_while_it_is_copied_is_dropped(source, monkeypatch, change):
    file = _write(source / "file", 0o600 if change == "public" else 0o644)
    read = os.read

    def reading(descriptor, size):
        file.chmod(0o600 if change == "private" else 0o644)
        return read(descriptor, size)

    patch_module_attribute(monkeypatch, _public_copy_module, "os", "read", reading)
    copy, _ = _public_copy(source)
    assert list(copy.iterdir()) == []


@pytest.mark.linux_native
@pytest.mark.parametrize("call, result", [
    ("open", []),  # It has no name any more, so it may be an older version.
    ("fstat", ["first"]),  # What was judged is what is read.
])
def test_object_replaced_during_the_copy_is_not_read(source, monkeypatch, call, result):
    file = _write(source / "file", 0o644, "first")
    first, real = file.stat().st_ino, getattr(os, call)

    def replacing(*args, **kwargs):
        value = real(*args, **kwargs)
        if (args[0] == "file" or getattr(value, "st_ino", None) == first) and not replaced:
            replaced.append(True)
            _write(source / "new", 0o600, "second")
            os.rename(source / "new", file)
        return value

    replaced = []
    patch_module_attribute(monkeypatch, _public_copy_module, "os", call, replacing)
    copy, _ = _public_copy(source)
    assert replaced and [path.read_text() for path in copy.iterdir()] == result


@pytest.mark.linux_native
@pytest.mark.parametrize("limit, value", [
    ("_MAX_ENTRIES", 2), ("_MAX_BYTES", 10), ("_MAX_SECONDS", -1.0), ("_MAX_DEPTH", 0)])
def test_copy_beyond_a_limit_is_refused(source, monkeypatch, limit, value):
    (source / "folder").mkdir(mode=0o755)
    for name in ("a", "b"):
        _write(source / name, 0o644, "x" * 9)
    monkeypatch.setattr(_public_copy_module, limit, value)
    with pytest.raises(OSError, match="refuses to copy this folder: it"):
        _public_copy(source)


@pytest.mark.linux_native
def test_file_that_grows_beyond_the_limit_is_refused(source, monkeypatch):
    file = _write(source / "file", 0o644, "x")
    limit = 200_000
    monkeypatch.setattr(_public_copy_module, "_MAX_BYTES", limit)
    read = os.read

    def reading(descriptor, size):
        # The file must not outgrow the disk if the limit is ever broken.
        if file.stat().st_size > 4 * limit:
            pytest.fail("the copy went on far beyond its size limit")
        with file.open("a") as stream:
            stream.write("x" * min(size, limit))
        return read(descriptor, size)

    patch_module_attribute(monkeypatch, _public_copy_module, "os", "read", reading)
    with pytest.raises(OSError, match="it exceeds"):
        _public_copy(source)


@pytest.mark.linux_native
@pytest.mark.parametrize("state", ["private", "known"])
def test_no_copy_is_made_of_a_folder_that_must_not_be_shown(source, state):
    if state == "private":
        source.chmod(0o700)
    known = frozenset({_identity(source)} if state == "known" else ())
    with pytest.raises(OSError, match="it is private or holds a protected file"):
        _public_copy(source, known)


@pytest.mark.linux_native
def test_unexpected_open_error_is_not_skipped(source, monkeypatch):
    _write(source / "file", 0o644)
    real = os.open

    def failing(path, flags, *args, **kwargs):
        if path == "file":
            raise OSError(errno.ESTALE, "stale")
        return real(path, flags, *args, **kwargs)

    patch_module_attribute(monkeypatch, _public_copy_module, "os", "open", failing)
    with pytest.raises(OSError, match="stale"):
        _public_copy(source)


@pytest.mark.linux_native
@pytest.mark.parametrize("mounts, left_out", [
    ([("file", b"nfs4")], ["file"]),  # Never opened: it could hang.
    ([("folder", b"autofs"), ("folder", b"ext4")], ["folder"]),
])
def test_mount_on_another_filesystem_is_reported_unopened(source, monkeypatch, mounts, left_out):
    _write(source / "file", 0o644)
    (source / "folder").mkdir()
    (source / "folder").chmod(0o755)
    table = _carried_mounts._mount_table()
    for number, (name, kind) in enumerate(mounts, max(table) + 1):
        table[number] = _carried_mounts._Mount(
            number, 1, "0:1", b"/", os.fsencode(source / name), frozenset(), (), kind)
    monkeypatch.setattr(_public_copy_module, "_mount_table", lambda: table)
    real, opened = os.open, []
    patch_module_attribute(monkeypatch, _public_copy_module, "os", "open", lambda *a, **k: (
        opened.append(a[0]), real(*a, **k))[1])
    copy, names = _public_copy(source)
    assert names == [str(source / name) for name in left_out]
    assert not set(left_out) & {*opened, *(path.name for path in copy.iterdir())}


@pytest.mark.linux_native
def test_mounts_that_change_meanwhile_are_refused(source, monkeypatch):
    _write(source / "file", 0o644)
    table = _carried_mounts._mount_table()
    table[max(table) + 1] = _carried_mounts._Mount(
        0, 1, "0:1", b"/", os.fsencode(source / "file"), frozenset(), (), b"ext4")
    monkeypatch.setattr(_public_copy_module, "_mount_table", lambda: table)
    with pytest.raises(OSError, match="its mounts changed meanwhile"):
        _public_copy(source)


@pytest.mark.linux_native
def test_filesystem_of_every_opened_object_is_checked(source, monkeypatch):
    """The mount table alone does not decide what may be copied."""
    refused = _write(source / "file", 0o644).stat().st_ino

    def check(descriptor):
        if os.fstat(descriptor).st_ino == refused:
            raise OSError(errno.EACCES, "not admitted")

    monkeypatch.setattr(_public_copy_module, "require_local_data_filesystem", check)
    with pytest.raises(OSError, match="not admitted"):
        _public_copy(source)


def test_mount_points_are_read_unescaped():
    import io

    from core.testing.module_views import module_function_view

    lines = (b"1 0 8:1 / /r/etc ro - ext4 d ro\n"
             b"2 1 8:1 /x\\134y /r/etc/a\\040b\\011c\\012d ro shared:4 - ext4 d ro\n")
    view = module_function_view(
        _carried_mounts, bindings={"open": lambda *a, **k: io.BytesIO(lines)})
    table = view._mount_table()
    assert table[2].point == b"/r/etc/a b\tc\nd"
    assert table[2].origin == b"/x\\y"
    assert (table[2].parent, table[2].propagation) == (1, (b"shared:4",))
