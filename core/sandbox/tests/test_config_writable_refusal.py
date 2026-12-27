"""No child may write where the models config is, or would be, looked up."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux tiers")

_ROOT = Path(__file__).resolve().parents[3]

# A fresh process: it holds no config unless the case makes one, and the lanes
# are chosen by reporting namespaces as unavailable, as on a host without them.
_WORKER = r'''
import json, os, sys
from pathlib import Path
from core.sandbox import context, run
from core.sandbox.errors import SandboxSetupError
case = json.loads(sys.argv[1])
if case["key"]:
    from core.security import mac_key
    mac_key.load_or_create_key(Path(case["key"]), key_len=32, warn=lambda *a: None)
if case["lane"] != "mount":
    context.check_mount_available = lambda *a, **k: False
if case["lane"] == "landlock":
    context.check_net_available = lambda *a, **k: False
if case["swap"]:
    from core.sandbox import _spawn
    original = _spawn._pin_bind_sources
    def pin(target, output, *args, **kwargs):
        os.rename(output, output + "-old")
        os.rename(case["swap"], output)
        os.makedirs(output + "/.config")
        os.environ["HOME"] = output
        return original(target, output, *args, **kwargs)
    _spawn._pin_bind_sources = pin
try:
    done = run(["/bin/sh", "-c", 'echo ran; echo x > "$1/probe"', "sh", case["output"]],
               target=case["target"], output=case["output"],
               writable_paths=case["writable"], restrict_reads=case["restrict"],
               exclude_tmp_baseline=not case["shared"],
               block_network=True, capture_output=True, text=True, stdin=-3, timeout=60)
    print(json.dumps(done.stdout.split()))
except SandboxSetupError as error:
    print(json.dumps("REFUSED " + str(error)))
'''


@pytest.fixture
def launch(tmp_path):
    from core.sandbox import check_landlock_available, check_mount_available
    if not (check_mount_available() and check_landlock_available()):
        pytest.skip("requires mount namespaces and Landlock")
    for name in ("home/raptor/out/run", "temp", "target", "keys"):
        (tmp_path / name).mkdir(parents=True)
    (tmp_path / "keys").chmod(0o700)

    def go(output, *, lane="mount", restrict=True, writable=(), config=None, key=False,
           home=None, temp=None, swap=None):
        case = {"output": str(output), "lane": lane, "restrict": restrict,
                "writable": [str(item) for item in writable], "swap": swap and str(swap),
                "target": str(tmp_path / "target"),
                # The host's /tmp may hold this test's own home. Only the test
                # of that grant asks for it.
                "shared": temp is not None,
                "key": str(tmp_path / "keys/audit.key") if key else None}
        environment = {**os.environ, "HOME": str(home or tmp_path / "home"),
                       "PYTHONPATH": str(_ROOT), "TMPDIR": str(temp or tmp_path / "temp")}
        environment.pop("RAPTOR_CONFIG", None)
        if config:
            environment["RAPTOR_CONFIG"] = str(config)
        done = subprocess.run(
            [sys.executable, "-c", _WORKER, json.dumps(case)], cwd=_ROOT, env=environment,
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=110, check=False)
        assert done.returncode == 0, done.stderr[-3000:]
        return json.loads(done.stdout.splitlines()[-1])
    return go


def _refused(result, path):
    assert result.startswith("REFUSED"), result
    assert str(path) in result and "subfolder of your home directory" in result


_LANES = pytest.mark.parametrize("lane", ["mount", "mountless", "landlock"])
_READS = pytest.mark.parametrize("restrict", [False, True], ids=["open", "restricted"])


@_LANES
@_READS
def test_output_above_the_config_is_refused(launch, tmp_path, lane, restrict):
    home = tmp_path / "home"
    _refused(launch(home, lane=lane, restrict=restrict), home)
    assert not (home / "probe").exists()


@_LANES
@pytest.mark.parametrize("folder", [".config", ".config/raptor"])
def test_existing_config_folders_are_refused(launch, tmp_path, lane, folder):
    path = tmp_path / "home" / folder
    path.mkdir(parents=True)
    _refused(launch(path, lane=lane), path)
    _refused(launch(tmp_path / "home/raptor/out/run", lane=lane, writable=[path]), path)


@_LANES
@_READS
@pytest.mark.parametrize("config", [None, "models.json"])
def test_folders_below_home_are_accepted(launch, tmp_path, lane, restrict, config):
    """Also when the config lies directly in the home folder."""
    home = tmp_path / "home"
    output = home / "raptor/out/run"
    assert launch(output, lane=lane, restrict=restrict,
                  config=config and home / config) == ["ran"]
    assert (output / "probe").is_file()


@_LANES
@pytest.mark.parametrize("exists", [False, True])
def test_default_folder_is_refused_while_another_config_is_in_use(
        launch, tmp_path, lane, exists):
    """A file planted there is read by the next run without the variable."""
    folder = tmp_path / "home/.config/raptor"
    if exists:
        folder.mkdir(parents=True)
    elsewhere = tmp_path / "conf/models.json"
    for path in (folder, folder.parent) if exists else (tmp_path / "home",):
        _refused(launch(path, lane=lane, config=elsewhere), path)
    assert launch(tmp_path / "home/raptor/out/run", lane=lane, config=elsewhere) == ["ran"]


def test_alias_of_the_config_folder_is_refused(launch, tmp_path):
    (tmp_path / "home/.config").mkdir()
    (tmp_path / "alias").symlink_to(tmp_path / "home/.config")
    _refused(launch(tmp_path / "alias"), tmp_path / "alias")


def test_a_live_key_gets_the_same_message(launch, tmp_path):
    config = tmp_path / "conf/models.json"
    config.parent.mkdir(mode=0o700)
    config.touch(mode=0o600)
    _refused(launch(config.parent, config=config, key=True), config.parent)


def test_output_swapped_for_the_config_folder_is_refused(launch, tmp_path):
    (tmp_path / "other").mkdir()
    result = launch(tmp_path / "home/raptor/out/run", swap=tmp_path / "other")
    assert result.startswith("REFUSED"), result
    assert "changed during setup" in result


def test_uncertain_location_is_refused(launch, tmp_path, monkeypatch):
    (tmp_path / "home/.config").symlink_to(tmp_path / "home/.config")
    assert launch(tmp_path / "home/raptor/out/run").startswith("REFUSED")
    # Launch protection refuses first there; the check itself does too.
    from core.sandbox._protected_paths import require_config_outside_writable
    from core.sandbox.errors import SandboxSetupError
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.delenv("RAPTOR_CONFIG", raising=False)
    with pytest.raises(SandboxSetupError, match="HOME and RAPTOR_CONFIG"):
        require_config_outside_writable([tmp_path / "home/raptor/out/run"])


@pytest.mark.parametrize("shared", ["/tmp", "/dev/shm"])
def test_only_a_private_shared_folder_is_exempt(launch, shared):
    """The mount tier has its own; elsewhere the child gets the host's."""
    home = Path(tempfile.mkdtemp(prefix="raptor-config-home-", dir=shared))
    try:
        (home / "out").mkdir()
        assert launch(home / "out", home=home, temp="/tmp", restrict=False) == ["ran"]
        assert (home / "out/probe").is_file()
        for lane in ("mountless", "landlock"):
            _refused(launch(home / "out", home=home, temp="/tmp", restrict=False,
                            lane=lane), shared)
    finally:
        shutil.rmtree(home)
