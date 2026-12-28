"""/fuzz gives its witness signing key the first use before any launch.

The real command runs, in a process of its own, up to the step that starts the
first child. That step is replaced by a note of the key's state.
"""

import os
from pathlib import Path
import subprocess
import sys

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux launch protection")

REPO = Path(__file__).resolve().parents[3]

_CASE = """
import os, pwd, runpy, sys
entry = list(pwd.getpwuid(os.getuid()))
entry[5] = os.environ["HOME"]
pwd.getpwuid = lambda uid: pwd.struct_passwd(entry)
import packages.fuzzing
from core.coverage import journal_mac
from core.security import mac_key
from core.witness import provenance

def registered(path):
    return path.exists() and (
        mac_key._retained_fd_identity(path.stat()) in mac_key._NORMAL_DENIAL_RECORDS)

def first_launch():
    print("STATE", registered(provenance._key_path()), registered(journal_mac._key_path()),
          mac_key._NORMAL_DENIAL_SEALED)
    raise SystemExit(7)

packages.fuzzing.probe_capabilities = first_launch
script = sys.argv[1]
sys.argv = sys.argv[1:]
runpy.run_path(script, run_name="__main__")
"""


@pytest.fixture
def fuzz(tmp_path):
    for name in ("home", "data", "data/raptor", "config", "tmp", "bin"):
        (tmp_path / name).mkdir(mode=0o700)
    binary = tmp_path / "bin" / "t"
    binary.write_bytes(Path("/bin/true").read_bytes())
    binary.chmod(0o755)
    models = tmp_path / "config" / "models.json"
    models.write_text('{"models": []}')
    models.chmod(0o600)

    def run(*options, config=True):
        env = {"PATH": os.environ["PATH"], "HOME": str(tmp_path / "home"),
               "TMPDIR": str(tmp_path / "tmp"), "XDG_DATA_HOME": str(tmp_path / "data"),
               "RAPTOR_CONFIG": str(models if config else tmp_path / "none.json"),
               "RAPTOR_DIR": str(REPO), "PYTHONPATH": str(REPO), "PYTHONDONTWRITEBYTECODE": "1",
               "OLLAMA_HOST": "http://127.0.0.1:9", "SAGE_OLLAMA_URL": "http://127.0.0.1:9"}
        return subprocess.run(
            [sys.executable, "-c", _CASE, str(REPO / "raptor_fuzzing.py"), "--binary", str(binary),
             "--out", str(tmp_path / "out"), "--project", "-", *options],
            cwd=tmp_path, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True,
            timeout=300, check=False)
    run.key = tmp_path / "data" / "raptor" / "witness-mac.key"
    return run


@pytest.mark.parametrize("config", [True, False])
@pytest.mark.parametrize("existing", [True, False])
def test_only_this_key_is_registered_before_the_first_launch(fuzz, existing, config):
    if existing:
        fuzz.key.write_bytes(b"K" * 32)
        fuzz.key.chmod(0o600)
    done = fuzz(config=config)
    assert (done.returncode, "STATE True False False" in done.stdout) == (7, True), done.stderr[-3000:]


@pytest.mark.parametrize("option", ["--no-record-witnesses", "--plan-only"])
def test_a_run_without_witnesses_leaves_the_key_alone(fuzz, option):
    done = fuzz(option)
    assert (done.returncode, "STATE False False False" in done.stdout) == (7, True), done.stderr[-3000:]
    assert not fuzz.key.exists()


@pytest.mark.parametrize("fault", ["key-mode", "folder-mode", "open-folder", "second-name"])
def test_an_unusable_key_stops_the_run_before_the_campaign(fuzz, fault):
    fuzz.key.write_bytes(b"K" * 32)
    fuzz.key.chmod(0o644 if fault == "key-mode" else 0o600)
    fuzz.key.parent.chmod({"folder-mode": 0o777, "open-folder": 0o755}.get(fault, 0o700))
    if fault == "second-name":
        os.link(fuzz.key, fuzz.key.parent.parent / "second")
    done = fuzz()
    assert done.returncode == 1 and "STATE" not in done.stdout, done.stderr[-3000:]
    assert "error: fuzzing not started: " in done.stderr
    assert "--no-record-witnesses" in done.stderr
    assert fuzz.key.read_bytes() == b"K" * 32
    assert "STATE False False False" in fuzz("--no-record-witnesses").stdout
