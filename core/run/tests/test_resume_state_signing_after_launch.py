"""The resume-state key, once registered, still signs after a child was launched."""

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux launch protection")

REPO = Path(__file__).resolve().parents[3]

CASE = '''
import json, sys, threading, time
from pathlib import Path
import core.sandbox
from core.run import resume, resume_state_provenance as provenance
from core.security import mac_key

out, state = Path(sys.argv[1]), sys.argv[2]
if state == "prepared":
    resume.persist_spend_floor(out, 0.0)
if state == "existing":  # Present on disk, but not used by this process yet.
    provenance._key_path().write_bytes(b"K" * 32)
    provenance._key_path().chmod(0o600)
def launch(seconds="0"):
    ran.append(core.sandbox.run(
        ["/bin/sh", "-c", "echo ran; sleep " + seconds],
        target=str(out), output=str(out), block_network=True, restrict_reads=True,
        capture_output=True, text=True).stdout.strip())
ran = []
child = threading.Thread(target=launch, args=("3" if state == "live" else "0",))
child.start()
if state == "live":
    while mac_key._NORMAL_DENIAL_ACTIVE is None:
        time.sleep(0.01)
else:
    child.join(60)
try:
    resume.persist_spend_floor(out, 0.75)
    error = None
except Exception as refused:
    error = type(refused).__name__
child.join(60)
launch()  # A refusal must not stop later tools.
opened = []
provenance._read_existing_key = lambda path: opened.append(1) or b"K" * 32
try:
    provenance._load_or_create_key()
    replaced = "used"
except mac_key.ExistingKeyRefused:
    replaced = "refused"
print(json.dumps([ran, error, resume.spend_floor_usd(out), replaced, opened]))
'''


def _run(tmp_path, state):
    out, data = tmp_path / "out", tmp_path / "data"
    for folder in (out, data, data / "raptor"):
        folder.mkdir(mode=0o700)
    models = tmp_path / "models.json"
    models.write_text('{"models": []}')
    models.chmod(0o600)
    done = subprocess.run(
        [sys.executable, "-c", CASE, str(out), state], cwd=REPO, stdin=subprocess.DEVNULL,
        env={**os.environ, "PYTHONPATH": str(REPO), "XDG_DATA_HOME": str(data),
             "RAPTOR_CONFIG": str(models), "PYTHONDONTWRITEBYTECODE": "1"},
        capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr[-3000:]
    return json.loads(done.stdout.splitlines()[-1])


def test_a_registered_key_signs_later_spend_and_a_replaced_reader_is_refused(tmp_path):
    assert _run(tmp_path, "prepared") == [["ran"] * 2, None, 0.75, "refused", []]


@pytest.mark.parametrize("state", ["new", "existing", "live"])
def test_a_key_not_registered_before_the_launch_is_still_refused(tmp_path, state):
    ran, error, spend, _replaced, opened = _run(tmp_path, state)
    assert ran == ["ran"] * 2 and error and spend == 0.0 and opened == []
