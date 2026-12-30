"""No command can need more keys than one process may hold.

The launch guard pins at most a fixed number of files per process, and refuses
every later launch once a further one is asked for. A new kind of signing key
has to fail here first, not in the longest audit of a user.
"""

import json
import os
from pathlib import Path
import re
import subprocess
import sys

import pytest

from core.security import mac_key

REPO = Path(__file__).resolve().parents[3]

# Not registered with the guard: core/sandbox/telemetry_mac.py has its own reader.
UNGUARDED = {"telemetry-mac.key"}
# The only user of the first is the helper of /validate, which runs no audit;
# the second is used by audits alone.
NEVER_TOGETHER = {"validation-consent-mac.key", "sweep-checkpoint-mac.key"}


def _purposes():
    found = set()
    for top in ("core", "packages"):
        for path in (REPO / top).rglob("*.py"):
            if "tests" not in path.parts:
                found.update(re.findall(r'"raptor" / "([\w-]+\.key)"', path.read_text(encoding="utf-8")))
    return found - UNGUARDED


def _users(module):
    word = re.compile(rf"\b{module}\b")
    places = [*(REPO / "core").rglob("*.py"), *(REPO / "packages").rglob("*.py"),
              *REPO.glob("raptor*.py"), *(path for path in (REPO / "libexec").iterdir() if path.is_file())]
    return {path.relative_to(REPO).as_posix() for path in places
            if "tests" not in path.parts and word.search(path.read_text(encoding="utf-8", errors="replace"))}


def test_every_process_has_room_for_its_keys_and_the_models_config():
    purposes = _purposes()
    assert len(purposes) >= 16 and NEVER_TOGETHER <= purposes, purposes
    # One of the two below is always absent; the models config takes its place.
    assert len(purposes) <= mac_key._NORMAL_DENIAL_CAP, sorted(purposes)


def test_two_of_the_keys_are_never_used_by_the_same_process():
    consent = _users("trust_consent") - {"packages/exploitability_validation/trust_consent.py"}
    sweeps = _users("sweep_checkpoint") - {"core/audit/sweep_checkpoint.py"}
    assert consent == {"libexec/raptor-validation-helper"}, consent
    assert sweeps == {"core/audit/orchestrator.py", "core/audit/run_keys.py"}, sweeps
    helper = (REPO / "libexec" / "raptor-validation-helper").read_text(encoding="utf-8")
    assert not re.search(r"core\.audit(\.| import .*)(orchestrator|run_keys|pipeline)\b", helper)


_CASE = """
import json, os, sys, tempfile
from pathlib import Path
import core.sandbox
from core.security import mac_key as mac

root, count = Path(os.environ["CASE_ROOT"]), int(sys.argv[1])
loaded = [bool(mac.load_or_create_key(root / "keys" / f"{n}.key", key_len=32, warn=print))
          for n in range(count)]
folder = tempfile.mkdtemp(dir=root)
try:
    outcome = core.sandbox.run(["/bin/true"], target=folder, output=folder, block_network=True,
                               restrict_reads=True, capture_output=True).returncode
except BaseException as error:
    outcome = f"{type(error).__name__}: {error}"
print(json.dumps([all(loaded), outcome]))
"""


@pytest.mark.skipif(sys.platform != "linux", reason="Linux launch protection")
def test_one_key_too_many_is_refused_with_the_limit_and_the_remedy(tmp_path):
    def run(name, count):
        root = tmp_path / name
        root.mkdir(mode=0o700)
        done = subprocess.run(
            [sys.executable, "-c", _CASE, str(count)],
            env={**os.environ, "PYTHONPATH": str(REPO), "PYTHONDONTWRITEBYTECODE": "1",
                 "RAPTOR_CONFIG": str(root / "none.json"), "XDG_DATA_HOME": str(root),
                 "CASE_ROOT": str(root)},
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=300, check=False)
        assert done.returncode == 0, done.stderr[-3000:]
        return json.loads(done.stdout.splitlines()[-1])

    assert run("full", 16) == [True, 0]
    loaded, outcome = run("over", 17)
    assert loaded and str(outcome).startswith("SandboxSetupError: "), outcome
    assert "at most 16 key and config files" in outcome and "16.key" in outcome, outcome
    assert "Start RAPTOR again" in outcome, outcome


_CHANGE = """
import json, os, sys
from pathlib import Path
import core.sandbox
from core.security import mac_key as mac

root, which, change = Path(os.environ["CASE_ROOT"]).resolve(), sys.argv[1], sys.argv[2]
key, config = root / "keys" / "audit.key", Path(os.environ["RAPTOR_CONFIG"]).resolve()
assert root in config.parents and root in key.resolve().parents
work = root / "work"
work.mkdir(mode=0o700)
assert mac.load_or_create_key(key, key_len=32, warn=print)
mac._normal_register_models_configuration()
path = {"key": key, "config": config}[which]
data = path.read_bytes()
if change == "saved in place":
    path.write_bytes(data)
elif change == "removed":
    path.unlink()
else:
    new = path.with_suffix(".new")
    with open(new, "xb", opener=lambda name, flags: os.open(name, flags, 0o600)) as stream:
        stream.write(data)
    os.replace(new, path)
outcomes = []
for _ in range(2):
    try:
        outcomes.append(core.sandbox.run(
            ["/bin/true"], target=str(work), output=str(work), block_network=True,
            restrict_reads=True, capture_output=True).returncode)
    except BaseException as error:
        outcomes.append(f"{type(error).__name__}: {error}")
print(json.dumps([str(path), outcomes]))
"""


@pytest.mark.skipif(sys.platform != "linux", reason="Linux launch protection")
@pytest.mark.parametrize("which", ["config", "key"])
@pytest.mark.parametrize("change", ["replaced", "removed", "saved in place"])
def test_file_changed_before_the_first_launch_is_named(tmp_path, which, change):
    config = tmp_path / "config" / "models.json"
    config.parent.mkdir(mode=0o700)
    config.touch(mode=0o600)
    config.write_text("{}")
    done = subprocess.run(
        [sys.executable, "-c", _CHANGE, which, change],
        env={**os.environ, "PYTHONPATH": str(REPO), "PYTHONDONTWRITEBYTECODE": "1",
             "RAPTOR_CONFIG": str(config), "XDG_DATA_HOME": str(tmp_path),
             "CASE_ROOT": str(tmp_path)},
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=300, check=False)
    assert done.returncode == 0, done.stderr[-3000:]
    path, outcomes = json.loads(done.stdout.splitlines()[-1])
    if change == "saved in place":
        assert outcomes == [0, 0]
        return
    for outcome in outcomes:
        assert str(outcome).startswith("SandboxSetupError: "), outcomes
        assert f"{path} was replaced or removed" in outcome, outcomes
        assert "Start RAPTOR again" in outcome, outcomes
