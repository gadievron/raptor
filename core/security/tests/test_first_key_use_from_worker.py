"""A worker thread may be the first to use another kind of key.

Key metadata used to belong to the thread that first used any key. A worker
that then loaded a different key was refused inside a broad catch, and the
process afterwards refused every audit row and every sandboxed launch.
"""

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux launch protection")
REPO = Path(__file__).resolve().parents[3]

_RUN = '''
import json, os, tempfile, threading
from core.coverage import journal_mac
from core.llm import cache_integrity
from core.security import mac_key
import core.sandbox

out = os.environ["CASE_ROOT"]
binding = journal_mac.audit_log_run_binding(out)
row = {"action": "record", "key": "a.c:f:1"}

def in_worker(work):
    box = []
    thread = threading.Thread(target=lambda: box.append(work()))
    thread.start()
    thread.join()
    return box[0]

def launch():
    folder = tempfile.mkdtemp(dir=out)
    return core.sandbox.run(["/bin/true"], target=folder, output=folder,
                            block_network=True, restrict_reads=True).returncode

facts = {"main row": bool(journal_mac.mint_audit_log_row(row, binding))}
entry = in_worker(lambda: cache_integrity.stamp("name", {"content": "x"}))
facts["worker entry"] = bool(cache_integrity.extract_token(entry))
facts["still certain"] = not mac_key._NORMAL_DENIAL_FAILURE
token = journal_mac.mint_audit_log_row(row, binding)
facts["later row"] = journal_mac.verify_audit_log_row(row, token, binding)
facts["worker row"] = in_worker(lambda: journal_mac.verify_audit_log_row(row, token, binding))
if os.path.exists(os.environ["RAPTOR_CONFIG"]):
    facts["launch"] = launch() == 0
    facts["worker launch"] = in_worker(launch) == 0
print(json.dumps(facts))
'''


@pytest.mark.parametrize("with_config", [True, False])
def test_worker_uses_a_new_kind_of_key_first(tmp_path, with_config):
    for name in ("home", "data", "case", "config"):
        (tmp_path / name).mkdir(mode=0o700)
    config = tmp_path / "config" / "models.json"
    if with_config:
        config.write_text('{"models": []}')
        config.chmod(0o600)
    env = {**os.environ, "PYTHONPATH": str(REPO), "PYTHONDONTWRITEBYTECODE": "1",
           "HOME": str(tmp_path / "home"), "XDG_DATA_HOME": str(tmp_path / "data"),
           "RAPTOR_CONFIG": str(config), "CASE_ROOT": str(tmp_path / "case")}
    done = subprocess.run([sys.executable, "-c", _RUN], env=env, stdin=subprocess.DEVNULL,
                          capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode == 0, done.stderr[-3000:]
    facts = json.loads(done.stdout.splitlines()[-1])
    assert all(facts.values()), facts
