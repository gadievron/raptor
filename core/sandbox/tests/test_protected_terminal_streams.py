"""An operator's terminal beside a live config: never shared, not fatal."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux sandbox lane")

_ROOT = Path(__file__).resolve().parents[3]
_WORKER = r'''
import json, os, sys
from core.sandbox import run
from core.sandbox.errors import SandboxSetupError
work = sys.argv[1]
shape = dict(target=work, output=work, block_network=True, restrict_reads=True, timeout=30)
script = "cat; [ -t 0 ] && echo TERMINAL; readlink /proc/self/fd/0; echo end"
report = {"terminal": os.isatty(0) and os.isatty(1)}
report["inherited"] = run(["/bin/sh", "-c", script], capture_output=True, text=True,
                          require_fresh_procfs=True, **shape).stdout.split()
for name, streams in (("explicit_stdin", {"stdin": 0, "capture_output": True}),
                      ("inherited_output", {})):
    try:
        run(["/bin/true"], **streams, **shape)
        report[name] = "admitted"
    except SandboxSetupError as error:
        report[name] = str(error)
with open(sys.argv[2], "w") as stream:
    json.dump(report, stream)
'''


def test_inherited_terminal_input_is_replaced_not_shared(tmp_path):
    from core.sandbox import check_mount_available
    if not check_mount_available():
        pytest.skip("needs the mount-namespace sandbox")
    private, work, result = tmp_path / "private", tmp_path / "work", tmp_path / "result"
    private.mkdir(mode=0o700)
    work.mkdir()
    config = private / "models.json"
    config.write_text('{"models": []}')
    config.chmod(0o600)
    controller, terminal = os.openpty()
    try:
        # A fresh process: guarded launches seal process-wide key state.
        done = subprocess.run(
            [sys.executable, "-c", _WORKER, str(work), str(result)],
            stdin=terminal, stdout=terminal, stderr=subprocess.PIPE, cwd=_ROOT,
            env={**os.environ, "RAPTOR_CONFIG": str(config), "PYTHONPATH": str(_ROOT)},
            text=True, timeout=90, check=False)
    finally:
        os.close(terminal)
        os.close(controller)
    assert done.returncode == 0, done.stderr[-2000:]
    report = json.loads(result.read_text())
    assert report["terminal"] is True
    assert report["inherited"] == ["/dev/null", "end"]
    refusal = "child descriptor capability is not admitted under key protection"
    assert report["explicit_stdin"].startswith(refusal)
    assert "The input (stdin) is a terminal" in report["explicit_stdin"]
    assert report["inherited_output"].startswith(refusal)
    assert "The output (stdout) is a terminal" in report["inherited_output"]
