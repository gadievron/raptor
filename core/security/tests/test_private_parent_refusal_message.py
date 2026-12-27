"""An exposed config directory still refuses, and the error says how to fix it.

Registration faults are sticky for the process, so each case runs in its own
fresh process and nothing here resets that state.
"""

import json
import os
from pathlib import Path
import shlex
import subprocess
import sys

import pytest

from core.testing.standalone_cli import standalone_cli_env

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux key metadata")

_REPO = Path(__file__).resolve().parents[3]
_WORKER = r'''
import json, sys
from core.sandbox import run
from core.sandbox.errors import SandboxSetupError
messages = []
for _attempt in range(2):
    try:
        done = run(["/bin/true"], target=sys.argv[1], output=sys.argv[1],
                   restrict_reads=True, block_network=True, capture_output=True)
        messages.append(done.returncode)
    except SandboxSetupError as error:
        messages.append(str(error))
print(json.dumps(messages))
'''


def _launch_twice(tmp_path, mode):
    directory = tmp_path / "raptor config"
    directory.mkdir()
    config = directory / "models.json"
    config.write_text('{"models": []}')
    config.chmod(0o600)
    directory.chmod(mode)
    work = tmp_path / "work"
    work.mkdir()
    with standalone_cli_env() as env:
        env.update(RAPTOR_CONFIG=str(config), PYTHONPATH=str(_REPO))
        done = subprocess.run(
            [sys.executable, "-c", _WORKER, str(work)], cwd=_REPO, env=env,
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr
    return directory, json.loads(done.stdout.splitlines()[-1])


@pytest.mark.parametrize("mode", [0o755, 0o710, 0o701])
def test_every_refusal_names_the_directory_and_the_fix(tmp_path, mode):
    directory, messages = _launch_twice(tmp_path, mode)
    assert len(messages) == 2
    for message in messages:
        assert isinstance(message, str), "an exposed directory must still refuse"
        assert f"mode {mode:04o}" in message
        assert f"chmod 700 {shlex.quote(str(directory))}" in message
    assert os.stat(directory).st_mode & 0o777 == mode, "RAPTOR must not change it"


def test_private_directory_launches(tmp_path):
    from core.sandbox import check_landlock_available, check_mount_available
    if not (check_mount_available() and check_landlock_available()):
        pytest.skip("requires mount namespaces and Landlock")
    _, messages = _launch_twice(tmp_path, 0o700)
    assert messages == [0, 0]
