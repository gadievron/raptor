"""A missing models config is admitted only when verified, and stays covered."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux key metadata")

_ROOT = Path(__file__).resolve().parents[3]
_SECRET = "planted-late-config-5d1e"

# Load a key, then launch. A fresh process: refusals and seals are sticky.
_WORKER = r'''
import json, os, sys, threading, time
from pathlib import Path
from core.sandbox import run
from core.sandbox.errors import SandboxSetupError
from core.security import mac_key
case = json.loads(sys.argv[1])
report = {}
mac_key.load_or_create_key(Path(case["key"]), key_len=32, warn=lambda *a: None)
work = case["work"]
config = os.environ.get("RAPTOR_CONFIG") or os.path.expanduser("~/.config/raptor/models.json")
def create():
    deadline = time.monotonic() + 30
    while not os.path.exists(work + "/started") and time.monotonic() < deadline:
        time.sleep(0.02)
    os.makedirs(os.path.dirname(config), mode=0o700, exist_ok=True)
    with open(config, "w", opener=lambda p, f: os.open(p, f, 0o600)) as stream:
        stream.write(case["secret"])
    open(work + "/created", "w").close()
script = ('touch "$1/started"; i=0; while [ ! -e "$1/created" ] && [ $i -lt 300 ]; do '
          'sleep 0.05; i=$((i+1)); done; [ -e "$1/created" ] && echo WAITED; cat "$2"; '
          'grep -rs "$3" "$1" "$4"')
def appear(when):
    """Create the config's missing parent at a fixed point of launch setup."""
    if when == "before-pins":
        from core.sandbox import _spawn
        original = _spawn._pin_bind_sources
        def pin(*args, **kwargs):
            os.mkdir(os.path.dirname(config), 0o700)
            return original(*args, **kwargs)
        _spawn._pin_bind_sources = pin
    if when == "parent-replaced":
        from core.sandbox import _spawn
        original = _spawn._pin_bind_sources
        def pin(*args, **kwargs):
            parent = os.path.dirname(config)
            os.rename(parent, parent + "-old")
            os.mkdir(parent, 0o700)
            return original(*args, **kwargs)
        _spawn._pin_bind_sources = pin
    if when == "link-swapped":
        from core.llm import detection
        original = detection._models_config_path
        def resolve():
            path = original()
            link = os.path.dirname(config)
            if os.path.islink(link):
                os.unlink(link)
                os.mkdir(link, 0o700)
            return path
        detection._models_config_path = resolve
    if when == "worker-thread":
        report["healthy"] = launch(["/bin/echo", "ran"])
        thread = threading.Thread(target=lambda: report.update(
            thread=launch(["/bin/echo", "ran"])))
        thread.start()
        thread.join()
    if when == "epoch-fault":
        def fail(*args):
            raise OSError("injected epoch fault")
        report["before"] = descriptors()
        epoch, mac_key._NormalKeyLaunchEpoch = mac_key._NormalKeyLaunchEpoch, fail
        report["fault"] = launch(["/bin/echo", "ran"])
        mac_key._NormalKeyLaunchEpoch = epoch
        report["after"] = descriptors()
def descriptors():
    return len(os.listdir("/proc/self/fd"))
def launch(argv, **extra):
    try:
        done = run(argv, target=case["target"], output=work, block_network=True,
                   restrict_reads=True, capture_output=True, text=True,
                   stdin=-3, timeout=60, **extra)
        return done.stdout.split()
    except SandboxSetupError as error:
        chain, texts = error, []
        while chain is not None:
            texts.append(str(chain)); chain = chain.__cause__
        return "REFUSED " + " / ".join(texts)
if case["appear"]:
    appear(case["appear"])
if case["late"]:
    thread = threading.Thread(target=create)
    thread.start()
report["first"] = launch(["/bin/sh", "-c", script if case["late"] else "echo ran", "sh",
                          work, config, "planted-late", case["target"]],
                         readable_paths=case["readable"])
if case["late"]:
    if not os.path.exists(work + "/started"):
        open(work + "/started", "w").close()
    thread.join()
    report["config_exists"] = os.path.exists(config)
report["second"] = launch(["/bin/echo", "ran"])
if case["count"]:
    before = descriptors()
    report["more"] = [launch(["/bin/echo", "ran"]) for _ in range(3)]
    report["leaked"] = descriptors() - before
report["remedy"] = mac_key.launch_refusal_remedy()
print(json.dumps(report))
'''


@pytest.fixture
def launch(tmp_path):
    from core.sandbox import check_landlock_available, check_mount_available
    if not (check_mount_available() and check_landlock_available()):
        pytest.skip("requires mount namespaces and Landlock")
    for name in ("keys", "home", "work", "target"):
        (tmp_path / name).mkdir(mode=0o700)

    def go(config, *, late=False, target=None, readable=(), appear=None, count=False,
           env=None):
        case = {"key": str(tmp_path / "keys/audit.key"), "work": str(tmp_path / "work"),
                "target": str(target or tmp_path / "target"), "late": late,
                "appear": appear, "count": count,
                "readable": [str(item) for item in readable], "secret": _SECRET}
        done = subprocess.run(
            [sys.executable, "-c", _WORKER, json.dumps(case)], cwd=_ROOT, text=True,
            env={**os.environ, "RAPTOR_CONFIG": str(config), "PYTHONPATH": str(_ROOT),
                 **(env or {})},
            stdin=subprocess.DEVNULL, capture_output=True, timeout=110, check=False)
        assert done.returncode == 0, done.stderr[-3000:]
        assert _SECRET not in done.stderr
        return json.loads(done.stdout.splitlines()[-1])
    return go


@pytest.mark.parametrize("missing", ["models.json", "not/yet/models.json"])
def test_verified_absence_admits_launches(launch, tmp_path, missing):
    report = launch(tmp_path / "home" / missing)
    assert report["first"] == report["second"] == ["ran"]


@pytest.mark.parametrize("missing", ["models.json", "not/yet/models.json"])
def test_config_created_during_a_child_stays_hidden_and_is_refused_next(
        launch, tmp_path, missing):
    report = launch(tmp_path / "home" / missing, late=True)
    assert report["config_exists"] is True
    assert report["first"] == ["WAITED"]  # It outlived the creation, and saw nothing.
    # The new file must be protected before another launch. This process has
    # had a child, so it cannot be enrolled here: refuse, and say why.
    assert report["second"].startswith("REFUSED")
    assert "Start RAPTOR again" in report["remedy"]


@pytest.mark.parametrize("grant", ["target", "readable"])
@pytest.mark.parametrize("missing", ["models.json", "not/yet/models.json"])
def test_grant_covering_the_missing_config_is_refused(launch, tmp_path, grant, missing):
    home = tmp_path / "home"
    report = launch(home / missing, **(
        {"target": home} if grant == "target" else {"readable": [home]}))
    assert report["first"].startswith("REFUSED"), report


def test_uncertain_absence_is_refused(launch, tmp_path):
    home = tmp_path / "home"
    (home / "dangling.json").symlink_to(home / "nowhere.json")
    (home / "gone").symlink_to(home / "nowhere")
    (home / "file").write_text("")
    (home / "closed").mkdir(mode=0o000)
    try:
        for config in ("dangling.json", "gone/models.json", "file/models.json",
                       "closed/models.json"):
            report = launch(home / config)
            assert report["first"].startswith("REFUSED"), (config, report)
            assert report["second"].startswith("REFUSED"), (config, report)
    finally:
        (home / "closed").chmod(0o700)


@pytest.mark.parametrize("grant", ["target", "readable"])
def test_config_directory_appearing_during_setup_is_refused(launch, tmp_path, grant):
    """Its inode was not there to exclude when absence was checked."""
    missing = tmp_path / "home" / "not"
    report = launch(missing / "models.json", appear="before-pins", **(
        {"target": missing} if grant == "target" else {"readable": [missing]}))
    assert missing.is_dir()
    assert report["first"].startswith("REFUSED"), report


@pytest.mark.parametrize("spelling", ["config", "home"])
def test_indirect_spelling_is_refused(launch, tmp_path, spelling):
    """A link followed by ``..`` names one place as text and another on disk."""
    target = tmp_path / "target"
    (target / "sub").mkdir()
    (tmp_path / "home/link").symlink_to(target / "sub")
    if spelling == "home":
        report = launch("", env={"HOME": str(tmp_path / "home/link/..")})
    else:
        (tmp_path / "work/a").mkdir()
        (tmp_path / "work/link").symlink_to(tmp_path / "work/a")
        report = launch(f"{tmp_path}/work/link/../../home/models.json")
    assert report["first"].startswith("REFUSED"), report
    assert "real path" in report["remedy"]


def test_default_location_and_repeated_launches(launch, tmp_path):
    report = launch("", env={"HOME": str(tmp_path / "home")}, count=True)
    assert [report["first"], report["second"], *report["more"]] == [["ran"]] * 5
    assert report["leaked"] == 0


def test_only_a_grant_above_the_missing_config_is_refused(launch, tmp_path):
    """The key lives elsewhere, so only the config's own ancestors can refuse."""
    outer = tmp_path / "home" / "outer"
    (outer / "inner").mkdir(parents=True, mode=0o700)
    outer.chmod(0o700)
    assert launch(outer / "inner/models.json", target=outer)["first"].startswith("REFUSED")


def test_parent_replaced_during_setup_is_refused(launch, tmp_path):
    """The held directory still lacks the file, but is no longer the location."""
    parent = tmp_path / "home" / "conf"
    parent.mkdir(mode=0o700)
    report = launch(parent / "models.json", appear="parent-replaced", readable=[parent])
    assert (tmp_path / "home/conf-old").is_dir()
    assert report["first"].startswith("REFUSED live key custody changed"), report


def test_link_swapped_after_resolution_is_refused(launch, tmp_path):
    work = tmp_path / "work"
    (work / "link").symlink_to(tmp_path / "home")
    report = launch(work / "link/models.json", appear="link-swapped")
    assert (work / "link").is_dir() and not (work / "link").is_symlink()
    assert report["first"].startswith("REFUSED"), report


def test_fault_after_pinning_releases_descriptors_and_sticks(launch, tmp_path):
    report = launch(tmp_path / "home/models.json", appear="epoch-fault")
    assert report["fault"].startswith("REFUSED")
    assert report["after"] == report["before"]
    assert report["first"].startswith("REFUSED")


def test_launch_from_a_worker_thread_is_not_blamed_on_the_config(launch, tmp_path):
    config = tmp_path / "home/models.json"
    config.touch(mode=0o600)
    report = launch(config, appear="worker-thread")
    assert report["healthy"] == ["ran"]
    if report["thread"] != ["ran"]:  # Refused for its own reason, not the file's.
        assert report["thread"].startswith("REFUSED")
    assert "created or replaced" not in report["remedy"] + str(report["thread"])
