"""Protected files are compared with every grant by location in the storage.

A folder can have several names: a bind mount shows it in a second place, and
an overlay shows files that are stored elsewhere. Each case makes its mounts in
a user namespace of its own and launches from a second one below it.
"""

import errno
import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux mounts")

if sys.platform == "linux":
    from core.sandbox import _carried_mounts, _storage_location
    from core.sandbox._storage_location import StorageView, held_files, shows
from core.sandbox.tests.capability import requires_landlock, requires_mount
from core.sandbox.tests.direct_storage import on_direct_storage
from core.testing.standalone_cli import standalone_cli_env

_REPO = Path(__file__).resolve().parents[3]
_PLANTED = "planted-config-text-90ad"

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
options, script, key, lane = json.loads(sys.argv[1])
if key:
    from packages.codeql import cache_integrity
    assert cache_integrity.key_usable()
if lane == "landlock":
    from core.sandbox import _spawn, context
    context.check_mount_available = lambda *a, **k: False
try:
    done = run(["/bin/sh", "-c", script], **{
        "block_network": True, "restrict_reads": True, "capture_output": True,
        "text": True, "timeout": 60, **options})
    result = {"rc": done.returncode, "out": done.stdout, "err": done.stderr}
except SandboxSetupError as error:
    result = {"refused": str(error)}
print(json.dumps({**result, "live": bool(mac_key._NORMAL_DENIAL_RECORDS)}))
'''


@pytest.fixture
def layout(tmp_path):
    """store/config is the stored folder; seen/config is where RAPTOR finds it."""
    for name in ("target", "output", "store", "store/config", "store/other", "seen",
                 "seen/config", "keys", "keys/raptor", "data", "upper", "upper/config",
                 "lower", "work", "single"):
        (tmp_path / name).mkdir(mode=0o700)
    for name in ("store", "upper"):
        (tmp_path / name / "public").write_text("public\n")
    for name in ("store/config", "upper/config"):
        config = tmp_path / name / "models.json"
        config.write_text(json.dumps({"models": [], "note": _PLANTED}))
        config.chmod(0o600)
    (tmp_path / "single/models.json").touch(0o600)
    yield tmp_path
    for folder in (tmp_path / "work").glob("*"):
        folder.chmod(0o700)  # Overlayfs leaves a folder that cannot be removed.


def _launch(layout, mounts, script, *, config="seen/config/models.json", key=False,
            lane="", home=None, **options):
    if shutil.which("unshare") is None:
        pytest.skip("util-linux unshare not installed")
    options = {"target": "{0}/target", "output": "{0}/output", **options}
    request = json.dumps([options, script, key, lane]).replace("{0}", str(layout))
    mounts = json.dumps(mounts).replace("{0}", str(layout))
    with standalone_cli_env() as env:
        env.update(RAPTOR_CONFIG=str(layout / config), PYTHONPATH=str(_REPO),
                   XDG_DATA_HOME=str(layout / "data"))
        if home:
            env["HOME"] = str(layout / home)
        done = subprocess.run(
            on_direct_storage(layout, [
                "unshare", "--user", "--map-root-user", "--mount",
                sys.executable, "-c", _OUTER, mounts, _WORKER, request],
                system=["/etc"] if ":/etc," in mounts else []),
            cwd=_REPO, env=env, stdin=subprocess.DEVNULL, capture_output=True,
            text=True, timeout=120)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout.splitlines()[-1])


_BIND = [["--bind", "{0}/store/config", "{0}/seen/config"]]
_OVERLAY = [["-t", "overlay", "overlay", "-o", "lowerdir={0}/lower,upperdir={0}/upper,"
             "workdir={0}/work,userxattr", "{0}/seen"]]
_FIND = "grep -rs " + _PLANTED + " {0}/store {0}/lower {0}/upper {0}/seen /etc; true"


@requires_mount
@requires_landlock
@pytest.mark.parametrize("mounts, options, granted", [
    pytest.param(_BIND, {"target": "{0}/store"}, "store", id="target"),
    pytest.param(_BIND, {"readable_paths": ["{0}/store"]}, "store", id="readable"),
    pytest.param(_BIND, {"tool_paths": ["{0}/store"]}, "store", id="tool"),
    pytest.param(_BIND, {"readable_paths": ["{0}/store"], "audit": True,
                         "audit_run_dir": "{0}/output"}, "store", id="audit"),
    pytest.param(_BIND, {"readable_paths": ["{0}/store"], "block_network": False,
                         "use_egress_proxy": True, "proxy_hosts": ["localhost"],
                         "caller_label": "test"}, "store", id="proxy"),
    pytest.param([["--bind", "{0}/store/config/models.json", "{0}/single/models.json"]],
                 {"config": "single/models.json", "readable_paths": ["{0}/store"]},
                 "store", id="single-file"),
    pytest.param([["--bind", "{0}/store/other", "{0}/seen/config"], *_BIND],
                 {"readable_paths": ["{0}/store"]}, "store", id="stacked"),
    pytest.param([["--bind", "{0}/store", "{0}/lower"], *_BIND],
                 {"readable_paths": ["{0}/lower"]}, "lower", id="both-bound"),
    pytest.param(_OVERLAY, {"readable_paths": ["{0}/upper"]}, "upper", id="overlay-layer"),
    pytest.param([*_OVERLAY, ["-t", "overlay", "overlay", "-o",
                              "lowerdir={0}/seen:{0}/lower,userxattr", "{0}/single"]],
                 {"config": "single/config/models.json", "readable_paths": ["{0}/upper"]},
                 "upper", id="overlay-on-overlay"),
    pytest.param([["-t", "overlay", "overlay", "-o",
                   "lowerdir={0}/store/config:/etc,userxattr", "/etc"]],
                 {"config": "store/config/models.json"}, "/etc", id="system-folder"),
    pytest.param([["-t", "overlay", "overlay", "-o",
                   "lowerdir={0}/store/config:/etc,userxattr", "/etc"]],
                 {"config": "store/config/models.json", "omit_etc_reads": True},
                 "/etc", id="system-folder-not-granted"),
])
def test_grant_that_shows_the_config_under_another_name_is_refused(
        layout, mounts, options, granted):
    report = _launch(layout, mounts, _FIND, **options)
    assert "refused" in report, report
    assert "would be able to read " in report["refused"]
    assert f"through {layout / granted}: both lead to the same storage" in report["refused"]
    assert "models.json" in report["refused"] and _PLANTED not in report["refused"]


@requires_mount
@requires_landlock
def test_grant_that_shows_a_signing_key_under_another_name_is_refused(layout):
    report = _launch(
        layout, [["--bind", "{0}/keys/raptor", "{0}/data"]], "true", key=True,
        config="absent/models.json", readable_paths=["{0}/keys"])
    assert ".key through " + str(layout / "keys") in report.get("refused", ""), report


@requires_mount
@requires_landlock
@pytest.mark.parametrize("present", [True, False])
@pytest.mark.parametrize("lane", ["", "landlock"])
@pytest.mark.parametrize("options", [
    {"output": "{0}/store"}, {"writable_paths": ["{0}/store"]}])
def test_writable_grant_that_leads_to_the_config_is_refused(layout, present, lane, options):
    stored = layout / "store/config/models.json"
    if not present:
        stored.unlink()
    report = _launch(layout, _BIND, "echo x > {0}/store/config/models.json; true",
                     lane=lane, **options)
    assert "refused" in report, report
    if not (present and lane):  # Beside a config that lane is refused earlier.
        assert "would be able to write to " in report["refused"]
        assert "another name for the same storage" in report["refused"]
    assert stored.exists() == present
    assert not present or _PLANTED in stored.read_text()


@requires_mount
@requires_landlock
@pytest.mark.parametrize("mounts, options, place", [
    pytest.param([], {"config": "store/config/models.json"}, "output", id="no-mounts"),
    pytest.param(_BIND, {"readable_paths": ["{0}/store/other"]}, "store/other", id="beside-it"),
    pytest.param(_OVERLAY, {"readable_paths": ["{0}/lower"], "output": "{0}/seen/result"},
                 "seen/result", id="config-and-output-on-one-overlay"),
    pytest.param(_BIND, {"readable_paths": ["{0}/store"], "config": "absent/models.json"},
                 "store", id="no-config"),
])
def test_other_launches_beside_the_same_mounts_still_work(layout, mounts, options, place):
    (layout / "upper/result").mkdir()
    if mounts is _OVERLAY:  # The layer itself holds the config, its neighbour does not.
        options = {**options, "readable_paths": ["{0}/store/other"]}
    report = _launch(layout, mounts, "ls -d {0}/" + place, **options)
    assert (report.get("rc"), report.get("out")) == (0, f"{layout / place}\n"), report


@requires_mount
@requires_landlock
def test_config_reached_through_a_link_is_compared_where_it_is_stored(layout):
    (layout / "link").symlink_to(layout / "seen")
    report = _launch(layout, _BIND, _FIND, config="link/config/models.json",
                     readable_paths=["{0}/store"])
    assert "both lead to the same storage" in report.get("refused", ""), report


@requires_mount
@requires_landlock
def test_place_of_a_missing_config_is_protected_beside_a_key(layout):
    """The config may appear while the program is running."""
    report = _launch(layout, _BIND, "true", key=True, config="seen/config/later.json",
                     readable_paths=["{0}/store"])
    assert f"later.json through {layout / 'store'}" in report.get("refused", ""), report


_OLD = "old-litellm-text-71bc"
_OLD_BIND = [["--bind", "{0}/store/old", "{0}/home/.config/litellm"]]


@pytest.fixture
def old(layout):
    """An old LiteLLM config whose folder is stored in store/old."""
    (layout / "home/.config/litellm").mkdir(parents=True)
    (layout / "store/old").mkdir()
    file = layout / "store/old/config.yaml"
    file.write_text(_OLD)
    file.chmod(0o644)
    return file


@requires_mount
@requires_landlock
@pytest.mark.parametrize("config", ["absent/models.json", "single/models.json"])
@pytest.mark.parametrize("mounts, options", [
    pytest.param([], {"target": "{0}/store"}, id="target"),
    pytest.param([], {"output": "{0}/store"}, id="output"),
    pytest.param([], {"readable_paths": ["{0}/store"]}, id="readable"),
    pytest.param([["--bind", "{0}/store/old", "/etc/ssl"]], {}, id="folder-in-etc"),
    pytest.param([["--bind", "{0}/store/old/config.yaml", "/etc/hostname"]], {},
                 id="file-in-etc"),
    pytest.param([["--bind", "{0}/store/old", "{0}/target/nested"]], {}, id="below-target"),
    pytest.param([["--bind", "{0}/store/old", "{0}/lower/nested"]],
                 {"readable_paths": ["{0}/lower"]}, id="carried-below-readable"),
])
def test_old_litellm_config_is_hidden_by_every_name_and_refuses_nothing(
        layout, old, config, mounts, options):
    if not config.startswith("absent"):
        (layout / config).write_text('{"models": []}')
        (layout / config).chmod(0o600)
        if mounts and "/target/" in mounts[0][2]:
            pytest.skip("such a target is refused beside a models config, with or without it")
    (layout / "target/nested").mkdir()
    (layout / "lower/nested").mkdir()
    # CI images keep whole toolchains in /etc/skel; reading them took 40 seconds.
    report = _launch(
        layout, [*_OLD_BIND, *mounts],
        f"echo ran; echo x > {old}; grep -rs --exclude-dir=skel {_OLD} {{0}}/store {{0}}/target {{0}}/lower {{0}}/home /etc; true",
        config=config, home="home", **options)
    assert report.get("out") == "ran\n", report
    assert old.read_text() == _OLD


@requires_mount
def test_old_litellm_config_is_hidden_by_every_name_without_a_private_root(layout, old):
    report = _launch(layout, _OLD_BIND, f"echo ran; cat {old} {{0}}/home/.config/litellm/*; true",
                     config="absent/models.json", home="home", target=None, output=None,
                     restrict_reads=False, block_network=True, profile="network-only")
    assert report.get("out") == "ran\n", report


@requires_mount
@requires_landlock
def test_copy_of_etc_leaves_out_the_old_litellm_config_under_a_hard_link(layout, old):
    (layout / "store/etc").mkdir(mode=0o755)
    (layout / "store/etc/hostname").write_text("copied\n")
    shutil.copy("/etc/ld.so.cache", layout / "store/etc")
    (layout / "store/etc/again").hardlink_to(old)
    (layout / "single/models.json").write_text('{"models": []}')
    report = _launch(layout, [*_OLD_BIND, ["--bind", "{0}/store/etc", "/etc"],
                              ["--bind", "{0}/store/public", "/etc/hostname"]],
                     "cat /etc/hostname; ls /etc/again /etc/ld.so.cache", config="single/models.json", home="home")
    assert report.get("out") == "public\n/etc/ld.so.cache\n", report


def test_open_folder_above_another_name_of_the_old_config_is_known(tmp_path, monkeypatch):
    from core.sandbox._protected_paths import legacy_config_to_hide
    file = tmp_path / "home/.config/litellm/config.yaml"
    file.parent.mkdir(parents=True)
    file.write_text(_OLD)
    (tmp_path / "other/litellm").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    above = (tmp_path / "other").stat()
    assert (above.st_dev, above.st_ino) not in legacy_config_to_hide().identities
    monkeypatch.setattr(StorageView, "names", lambda view, places: [
        str(tmp_path / "other/litellm" / os.path.basename(os.fsdecode(path)).replace("litellm", ""))
        .rstrip("/") for _device, path in places])
    hidden = legacy_config_to_hide()
    assert hidden.other_names == (str(tmp_path / "other/litellm"),)
    assert (above.st_dev, above.st_ino) in hidden.identities

    def unavailable(view):
        raise OSError(errno.EACCES, "no mount table")

    monkeypatch.setattr(StorageView, "__init__", unavailable)
    assert legacy_config_to_hide().other_names == ()  # Never a refusal.


def _open(path):
    return os.open(path, os.O_PATH)


@pytest.mark.parametrize("step", ["places", "require_unchanged"])
def test_uncertain_comparison_stops_a_launch_beside_a_protected_file(tmp_path, monkeypatch, step):
    from core.sandbox._protected_paths import require_other_storage
    from core.sandbox.errors import SandboxSetupError
    (tmp_path / "file").touch()
    (tmp_path / "granted").mkdir()
    held, granted = _open(tmp_path / "file"), _open(tmp_path / "granted")
    monkeypatch.setenv("RAPTOR_CONFIG", str(tmp_path / "file"))
    identities = {_carried_mounts._identity_of(os.fstat(held))}
    original = getattr(StorageView, step)

    def uncertain(view, *arguments):
        if arguments[:1] in ((), (granted,)):
            raise OSError(errno.EACCES, "uncertain here")
        return original(view, *arguments)

    try:
        require_other_storage([granted], (), identities)
        monkeypatch.setattr(StorageView, step, uncertain)
        with pytest.raises(SandboxSetupError, match="could not be compared.*uncertain here"):
            require_other_storage([granted], (), identities)
    finally:
        os.close(held)
        os.close(granted)


def _table(*mounts):
    """Mounts as (number, device, origin, point, kind, detail)."""
    return {number: _carried_mounts._Mount(
        number, 0, device, origin, point, frozenset(), (), kind, detail)
        for number, device, origin, point, kind, detail in mounts}


@pytest.fixture
def places(tmp_path, monkeypatch):
    """The places of *path* if only the given mounts existed, itself in mount 7."""
    base = os.fsencode(tmp_path)

    def look(name, *mounts, missing=b""):
        monkeypatch.setattr(_storage_location, "_mount_table", lambda: _table(*mounts))
        monkeypatch.setattr(_storage_location, "_mount_id", lambda descriptor: 7)
        descriptor = _open(tmp_path / name)
        try:
            return StorageView().places(descriptor, missing)
        finally:
            os.close(descriptor)
    return base, look


def test_place_is_the_path_inside_the_filesystem(places, tmp_path):
    base, look = places
    (tmp_path / "a/b").mkdir(parents=True)
    assert look("a/b", (7, "8:1", b"/", b"/", b"ext4", b"")) == {("8:1", base + b"/a/b")}
    assert look("a/b", (7, "8:1", b"/@home", base, b"btrfs", b"")) == {("8:1", b"/@home/a/b")}
    assert look("a", (7, "8:1", b"/x/y", base + b"/a", b"ext4", b"")) == {("8:1", b"/x/y")}
    assert look("a", (7, "8:1", b"/", base + b"/a", b"ext4", b"")) == {("8:1", b"/")}
    assert look("a", (7, "8:1", b"/", base + b"/a", b"ext4", b""), missing=b"/new/file") == {
        ("8:1", b"/new/file")}


def test_nfs_mounts_are_not_taken_for_one_another(places, tmp_path):
    """Two exports of one server have the same device and the root "/"."""
    base, look = places
    (tmp_path / "home/conf").mkdir(parents=True)
    (tmp_path / "work").mkdir()
    home = look("home/conf", (7, "0:50", b"/", base + b"/home", b"nfs4", b""))
    grant = look("home", (7, "0:50", b"/", base + b"/home", b"nfs4", b""))
    other = {(device.replace("7", "8"), path) for device, path in look(
        "work", (7, "0:50", b"/", base + b"/work", b"nfs4", b""))}
    assert shows(grant, home) and not shows(other, home)


@pytest.mark.parametrize("mount", [
    (8, "8:1", b"/", b"/", b"ext4", b""),  # Not the mount of the object.
    (7, "8:1", b"/", b"/elsewhere", b"ext4", b""),
])
def test_place_that_does_not_fit_the_mount_table_is_an_error(places, tmp_path, mount):
    (tmp_path / "a").mkdir()
    with pytest.raises(OSError, match="not certain"):
        places[1]("a", mount)


@pytest.mark.parametrize("options, expected", [
    (b"rw,lowerdir=/a:/b\\134:c::/d,upperdir=/u\\040p,workdir=/w", [b"/a", b"/b:c", b"/d", b"/u p"]),
    (b"ro,lowerdir+=/a,lowerdir+=/b:c,datadir+=/d", [b"/a", b"/b:c", b"/d"]),
    (b"rw,lowerdir=l/AB:l/CD,upperdir=diff", []),  # Relative to an unknown folder.
    (b"rw,lowerdir=/a,upperdir=/u\\134\\054p", [b"/a", b"/u,p"]),
    (b"rw,lowerdir=/a,upperdir=/u\\134\\134p", [b"/a", b"/u\\p"]),
    (b"rw", []),
])
def test_layers_are_read_from_the_options_of_an_overlay(options, expected):
    assert _storage_location._layers(options) == expected


def test_comparison_covers_the_file_and_the_folders_above_it_only():
    protected = {("8:1", b"/a/b/file")}
    for path, expected in ((b"/a/b/file", True), (b"/a/b", True), (b"/a", True), (b"/", True),
                           (b"/a/b/fil", False), (b"/a/b/file/x", False), (b"/a/c", False)):
        assert shows({("8:1", path)}, protected) is expected
        assert not shows({("8:2", path)}, protected)


def test_every_protected_file_must_be_held_open(tmp_path, monkeypatch):
    (tmp_path / "key").touch()
    info = (tmp_path / "key").stat()
    folder = tmp_path.stat()
    wanted = {(info.st_dev, info.st_ino, stat.S_IFREG),
              (folder.st_dev, folder.st_ino, stat.S_IFDIR)}
    view = StorageView()
    with pytest.raises(OSError, match="not certain"):
        held_files(view, wanted)
    descriptor = _open(tmp_path / "key")
    other = _open(tmp_path)
    try:
        assert held_files(view, wanted) == {
            str(tmp_path / "key"): view.places(descriptor)}

        def replaced(_view, number, _missing=b""):
            os.dup2(other, number)  # As if another thread had reused the number.
            return {("8:1", b"/somewhere/else")}

        monkeypatch.setattr(StorageView, "places", replaced)
        with pytest.raises(OSError, match="not certain"):
            held_files(view, wanted)
    finally:
        os.close(descriptor)
        os.close(other)


@requires_mount
@requires_landlock
def test_writable_grant_that_holds_a_link_to_the_config_is_refused(layout):
    """Whoever can replace the link decides what the config is."""
    (layout / "store/config/link.json").symlink_to(layout / "single/models.json")
    report = _launch(layout, _BIND, "rm {0}/store/config/link.json; true",
                     config="seen/config/link.json", output="{0}/store")
    assert "another name for the same storage" in report.get("refused", ""), report
    assert (layout / "store/config/link.json").is_symlink()


def test_mounts_that_change_during_the_comparison_are_an_error(tmp_path, monkeypatch):
    view = StorageView()
    descriptor = _open(tmp_path)
    try:
        view.places(descriptor)
        number = _carried_mounts._mount_id(descriptor)
    finally:
        os.close(descriptor)
    view.require_unchanged()
    table = _carried_mounts._mount_table()
    del table[number]
    monkeypatch.setattr(_storage_location, "_mount_table", lambda: table)
    with pytest.raises(OSError) as refused:
        view.require_unchanged()
    assert refused.value.errno == errno.EAGAIN


@requires_mount
@requires_landlock
@pytest.mark.parametrize("lane", ["", "landlock"])
def test_config_folder_mounted_below_an_output_is_refused_without_a_config(layout, lane):
    stored = layout / "store/config/models.json"
    stored.unlink()
    (layout / "output/nested").mkdir()
    report = _launch(
        layout, [["--bind", "{0}/store/config", "{0}/output/nested"]],
        "echo x > {0}/output/nested/models.json; true",
        config="store/config/models.json", lane=lane)
    assert not stored.exists()
    assert "another name for the same storage" in report.get("refused", ""), report
