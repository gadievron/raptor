"""The first checkpointed sweep of an audit comes after other tool launches.

It loads the checkpoint key, and a refusal there used to stop every later
tool, launch and audit row of the process.
"""

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux launch protection")

REPO = Path(__file__).resolve().parents[3]

CASE = '''
import json, os, tempfile, types
from pathlib import Path
import core.sandbox
from core.audit import orchestrator, sweep_checkpoint
from core.coverage import journal_mac

root = Path(os.environ["CASE_ROOT"])

def tool():
    folder = tempfile.mkdtemp(dir=root)
    return core.sandbox.run(["/bin/echo", "result"], target=folder, output=folder,
                            block_network=True, restrict_reads=True,
                            capture_output=True, text=True).stdout

out = root / "out"
out.mkdir()
config = types.SimpleNamespace(out_dir=out, sweep_memo=orchestrator.SweepMemo())
sweep = lambda rule: orchestrator._memoized_sweep_step(
    config, "coccinelle", {"rule": rule, "file": "a.c"}, tool)
rows = [bool(journal_mac.mint_row({"row": 1}))]
results = [tool(), sweep("one"), sweep("two"), tool()]
rows.append(bool(journal_mac.mint_row({"row": 2})))
checkpoint = sweep_checkpoint.checkpoint_for_run(out)
print(json.dumps([results, rows, checkpoint is not None and not checkpoint._disabled]))
'''


@pytest.mark.parametrize("key", [None, b"K" * 32], ids=["new-key", "existing-key"])
def test_sweeps_launches_and_rows_continue(tmp_path, key):
    root, data = tmp_path / "case", tmp_path / "data"
    for folder in (root, data, data / "raptor"):
        folder.mkdir(mode=0o700)
    models = tmp_path / "models.json"
    models.write_text('{"models": []}')
    models.chmod(0o600)
    env = {**os.environ, "PYTHONPATH": str(REPO), "RAPTOR_DIR": str(REPO),
           "PYTHONDONTWRITEBYTECODE": "1", "RAPTOR_CONFIG": str(models),
           "XDG_DATA_HOME": str(data), "CASE_ROOT": str(root)}
    if key is not None:
        name = subprocess.run(
            [sys.executable, "-c", "from core.audit import sweep_checkpoint as s;"
             "print(s._mac_key_path())"], env=env, capture_output=True, text=True, check=True)
        path = Path(name.stdout.splitlines()[-1])
        path.write_bytes(key)
        path.chmod(0o600)
    done = subprocess.run([sys.executable, "-c", CASE], env=env, stdin=subprocess.DEVNULL,
                          capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode == 0, done.stderr[-3000:]
    assert json.loads(done.stdout.splitlines()[-1]) == [["result\n"] * 4, [True, True], True]
