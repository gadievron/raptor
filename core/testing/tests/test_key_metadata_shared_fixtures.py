"""Keys minted by shared fixtures stay in session scratch and get retired."""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux original process metadata")


@pytest.fixture(scope="module")
def shared_key():
    from core.security import mac_key

    path = Path(os.environ["XDG_DATA_HOME"]) / "raptor" / "owned-shared.key"
    assert mac_key.load_or_create_key(path, key_len=32, warn=lambda *args: None)
    return path


def test_shared_fixture_key_is_never_in_the_operators_data_home(shared_key):
    assert shared_key.is_relative_to(tempfile.gettempdir())
    assert Path(os.environ["XDG_DATA_HOME"]) not in shared_key.parents


def test_shared_fixture_leaves_no_record_but_its_key_still_works(shared_key):
    from core.security import mac_key

    assert not mac_key._NORMAL_DENIAL_RECORDS and mac_key._NORMAL_METADATA_SCOPE is None
    original = shared_key.read_bytes()
    assert mac_key.load_or_create_key(
        shared_key, key_len=32, warn=lambda *args: None) == original
    assert len(mac_key._NORMAL_DENIAL_RECORDS) == 1



def _probe(*options, config=None, handoff=None, plugins=None):
    """Outcome counts of the probe in a session of its own, started like CI's."""
    environment = {name: value for name, value in os.environ.items()
                   if not name.startswith(("PYTEST_", "RAPTOR_PYTEST_")) and name != "RAPTOR_CONFIG"}
    if config is not None:
        environment["RAPTOR_CONFIG"] = str(config)
    if handoff is not None:
        environment["RAPTOR_PYTEST_DEFAULT_MODELS"] = handoff
    if plugins is not None:
        environment["PYTHONPATH"] = str(plugins)
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", *options,
         str(Path(__file__).with_name("models_config_retirement_probe.py"))],
        cwd=Path(__file__).resolve().parents[3], env=environment, stdin=subprocess.DEVNULL,
        capture_output=True, text=True, timeout=240, check=False)
    counts = {kind: int(number) for number, kind in
              re.findall(r"(\d+) (passed|failed|error)", result.stdout.splitlines()[-1])}
    return counts, result.stdout + result.stderr


@pytest.mark.slow
@pytest.mark.parametrize("workers", ["0", "1", "2"])
def test_sessions_own_models_config_never_blocks_retirement(workers):
    """One leftover record would stop all later retirement on the worker."""
    counts, output = _probe("-n", workers)
    assert counts == {"passed": 21}, output


@pytest.mark.slow
@pytest.mark.parametrize("workers", ["0", "1"])
def test_a_file_in_a_process_of_its_own_retires_the_config_too(tmp_path, workers):
    """Its process inherits the config of the one that started it."""
    (tmp_path / "owned_marks.py").write_text(
        "import pytest\n"
        "def pytest_collection_modifyitems(items):\n"
        "    for item in items:\n"
        "        item.add_marker(pytest.mark.fresh_process(whole_file=True))\n")
    counts, output = _probe("-n", workers, "--dist", "loadfile", "-p", "owned_marks", plugins=tmp_path)
    assert counts == {"passed": 21}, output


@pytest.mark.slow
@pytest.mark.parametrize("workers", ["0", "1"])
def test_config_chosen_outside_the_session_is_left_alone(tmp_path, workers):
    config = tmp_path / "chosen" / "models.json"
    config.parent.mkdir(mode=0o700)
    config.write_text('{"models": []}\n')
    config.chmod(0o600)
    # A forged or stale handoff does not make the choice the session's own.
    for handoff in (None, f"{os.getpid()}:{config}"):
        counts, output = _probe("-n", workers, config=config, handoff=handoff)
        assert counts.get("failed"), output
        assert "config record left behind: " + str(config) in output, output


@pytest.mark.parametrize("child", ["PYTEST_XDIST_WORKER", "RAPTOR_PYTEST_FRESH_REPORTS", None])
@pytest.mark.parametrize("published, kept", [("other", True), ("chosen", False)])
def test_child_gives_up_only_the_exact_config_its_parent_published(tmp_path, published, kept, child):
    """The parent's pid alone does not make an operator's config the session's."""
    chosen = tmp_path / "chosen.json"
    chosen.write_text('{"models": []}\n')
    chosen.chmod(0o600)
    parent = (
        "import os, subprocess, sys\n"
        "os.environ['RAPTOR_PYTEST_DEFAULT_MODELS'] = f'{os.getpid()}:{sys.argv[1]}'\n"
        "sys.exit(subprocess.run([sys.executable, '-c', "
        "'import os, conftest; print(os.environ[\"RAPTOR_CONFIG\"])'], check=False).returncode)\n")
    environment = {name: value for name, value in os.environ.items()
                   if name not in ("PYTEST_XDIST_WORKER", "RAPTOR_PYTEST_FRESH_REPORTS")}
    environment["RAPTOR_CONFIG"] = str(chosen)
    if child is not None:
        environment[child] = "gw0"
    result = subprocess.run(
        [sys.executable, "-c", parent, str(tmp_path / f"{published}.json")],
        cwd=Path(__file__).resolve().parents[3], env=environment, stdin=subprocess.DEVNULL,
        capture_output=True, text=True, timeout=120, check=False)
    assert result.returncode == 0, result.stderr
    # Any other process, such as a command under test, keeps what it was given.
    assert (result.stdout.splitlines()[-1] == str(chosen)) is (kept or child is None)
