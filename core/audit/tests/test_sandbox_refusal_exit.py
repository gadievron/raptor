"""A run whose isolation cannot engage ends with a message and exit code 3."""

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

REPO = Path(__file__).resolve().parents[3]

CASE = '''
import importlib.machinery, importlib.util, sys
repo, refuse, *arguments = sys.argv[1:]
loader = importlib.machinery.SourceFileLoader("raptor_audit", repo + "/libexec/raptor-audit")
script = importlib.util.module_from_spec(importlib.util.spec_from_loader("raptor_audit", loader))
loader.exec_module(script)
from core.audit import codeql_provision, pipeline
from core.sandbox.errors import SandboxSetupError
codeql_provision.provision_codeql_dbs = lambda *a, **k: codeql_provision.CodeqlProvision()
def refuse_a_new_key():
    import subprocess, tempfile
    import core.sandbox
    from core.run import verdict_mac
    from core.sandbox import _spawn
    folder = tempfile.mkdtemp()
    def fail(*_):  # The end of the timed-out command is then not proven.
        raise OSError("no")
    _spawn._cleanup_stub = fail
    try:
        core.sandbox.run(["/bin/sleep", "60"], timeout=1, target=folder, output=folder,
                         block_network=True, restrict_reads=True, capture_output=True)
    except subprocess.TimeoutExpired:
        try:
            verdict_mac.key_usable()
        except Exception as error:
            print("refused:", error, file=sys.stderr)
def stop(opts):
    if refuse.startswith("unsigned "):
        refuse_a_new_key()
    raise (SandboxSetupError("no namespaces here", "enable them")
           if refuse.endswith("sandbox") else ValueError("ordinary failure"))
pipeline.run_audit_pipeline = stop
sys.argv = ["raptor-audit", *arguments]
sys.exit(script.main())
'''


# Every case starts several real programs in a row.
pytestmark = [pytest.mark.wall_budget(30),
              pytest.mark.skipif(sys.platform != "linux", reason="Linux launch protection")]


def _audit(tmp_path):
    target, out = tmp_path / "target", tmp_path / "out"
    target.mkdir()
    (target / "a.c").write_text("int read_value(int *p) {\n    return *p;\n}\n")
    models = tmp_path / "models.json"
    models.write_text('{"models": []}')
    models.chmod(0o600)
    data = tmp_path / "data"
    data.mkdir(mode=0o700)
    env = {**os.environ, "PYTHONPATH": str(REPO), "RAPTOR_DIR": str(REPO),
           "RAPTOR_CONFIG": str(models), "XDG_DATA_HOME": str(data)}

    def command(refuse, *arguments):
        return subprocess.run([sys.executable, "-c", CASE, str(REPO), refuse, *arguments],
                              env=env, stdin=subprocess.DEVNULL, capture_output=True,
                              text=True, timeout=300)

    return command, ("run", str(target), "--out", str(out), "--max-cost", "1"), out


def test_refusal_is_reported_and_fails_the_run(tmp_path):
    command, run, out = _audit(tmp_path)
    for arguments in (run, ("resume", str(out))):
        refused = command("sandbox", *arguments)
        assert refused.returncode == 3, refused.stderr[-2000:]
        assert "sandbox isolation could not engage: no namespaces here" in refused.stderr
        assert "Traceback" not in refused.stderr
        assert json.loads((out / ".raptor-run.json").read_text())["status"] == "failed"
    assert command("other", "resume", str(out)).returncode == 1


@pytest.mark.parametrize("kind, code", [("sandbox", 3), ("other", 1)])
def test_an_audit_that_can_sign_nothing_more_is_interrupted(tmp_path, kind, code):
    command, run, out = _audit(tmp_path)
    for arguments in (run, ("resume", str(out))):
        ended = command("unsigned " + kind, *arguments)
        text = " ".join(ended.stderr.split())
        assert ended.returncode == code and "refused: new key identity" in text, ended.stderr[-2000:]
        assert "Interrupted: this process can sign no further records" in text
        assert f"Resume with: libexec/raptor-audit resume {out}" in text
        assert json.loads((out / ".raptor-run.json").read_text())["status"] == "interrupted"
