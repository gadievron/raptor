"""``raptor_codeql.py`` with analysis signs its model results after the scan.

Databases for several languages are built side by side, in threads. After such
builds a key not used before is refused, and the refusal ends every later
sandboxed command. The analysis of the findings comes after the builds, so the
keys that it needs are loaded before them. The real command runs here, from
argument parsing to its summary, against a stand-in model. Only the scan is
replaced: by overlapping sandboxed children and one finding.
"""

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from core.sandbox.tests.capability import requires_mount
from core.testing.stand_in_model import StandInModel

pytestmark = [pytest.mark.skipif(sys.platform != "linux", reason="Linux launch protection"),
              requires_mount, pytest.mark.wall_budget(300)]

REPO = Path(__file__).resolve().parents[3]

CASE = '''
import json, os, sys, tempfile, threading
from pathlib import Path
import raptor_codeql
import core.sandbox
from core.llm import config
from core.security import mac_key
from packages.codeql.agent import CodeQLAgent, CodeQLWorkflowResult

facts = {}
config.raptor_dir = lambda: Path(os.environ["CASE_ROOT"])  # Keeps cached answers out of the checkout.

def launch(*command):
    folder = tempfile.mkdtemp(dir=os.environ["CASE_ROOT"])
    return core.sandbox.run(list(command), target=folder, output=folder, block_network=True,
                            restrict_reads=True, capture_output=True, text=True).returncode

def scan(self, **_options):
    facts["loaded"] = sorted(p.name for p in (Path(os.environ["XDG_DATA_HOME"]) / "raptor").glob("*.key"))
    gate = threading.Barrier(2)
    def build():
        gate.wait(30)
        assert launch("/bin/sleep", "1") == 0
    threads = [threading.Thread(target=build) for _ in range(2)]
    for thread in threads: thread.start()
    for thread in threads: thread.join(120)
    sarif = self.out_dir / "codeql_c.sarif"
    sarif.write_text(json.dumps({"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "CodeQL", "rules": [{"id": "cpp/null"}]}},
        "results": [{"ruleId": "cpp/null", "level": "error", "message": {"text": "null"},
                     "locations": [{"physicalLocation": {
                         "artifactLocation": {"uri": "a.c"}, "region": {"startLine": 4}}}]}]}]}))
    return CodeQLWorkflowResult(
        success=True, repo_path=str(self.repo_path), timestamp="", duration_seconds=1.0,
        languages_detected={}, databases_created={}, analyses_completed={}, total_findings=1,
        sarif_files=[str(sarif)], errors=[])

CodeQLAgent.run_autonomous_analysis = scan
sys.argv = ["raptor_codeql.py", *sys.argv[1:]]
try:
    raptor_codeql.main()
    facts["code"] = 0
except SystemExit as ended:
    facts["code"] = ended.code
except BaseException as error:
    facts["code"] = f"{type(error).__name__}: {error}"
facts["failed"] = mac_key._NORMAL_DENIAL_FAILURE
try:
    facts["later"] = launch("/bin/true")
except BaseException as error:
    facts["later"] = f"{type(error).__name__}: {error}"
print("FACTS " + json.dumps(facts))
'''


def _run(root, model, *options, keys=None):
    for name in ("home", "data", "config", "case"):
        (root / name).mkdir(mode=0o700, exist_ok=True)
    (root / "target").mkdir(exist_ok=True)
    (root / "target" / "a.c").write_text(
        "#include <stddef.h>\nint read_value(int *p) {\n    if (p == NULL)\n        return *p;\n"
        "    return 0;\n}\n")
    config = root / "config" / "models.json"
    config.write_text(json.dumps({"models": [] if model is None else [{
        "provider": "openai", "model": "gpt-5.4", "api_key": "dummy", "api_base": model.url}]}))
    config.chmod(0o600)
    done = subprocess.run(
        [sys.executable, "-c", CASE, "--repo", str(root / "target"), "--out", str(root / "out"),
         "--codeql-cli", "/bin/true", *options],
        env={"PATH": "/usr/bin:/bin", "HOME": str(root / "home"), "XDG_DATA_HOME": str(root / "data"),
             "RAPTOR_DIR": str(REPO), "PYTHONPATH": str(REPO), "RAPTOR_CONFIG": str(config),
             "OLLAMA_HOST": "http://127.0.0.1:9", "LANG": "C.UTF-8", "CASE_ROOT": str(root / "case"),
             "RAPTOR_SCORECARD_PATH": str(root / "scorecard.json"),
             "PYTHONDONTWRITEBYTECODE": "1", "_RAPTOR_TRUSTED": "1"},
        cwd=os.fspath(REPO), stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=300,
        check=False)
    lines = [line for line in done.stdout.splitlines() if line.startswith("FACTS ")]
    assert lines, done.stderr[-3000:]
    return json.loads(lines[-1][6:]), done


KEYS = ["llm-cache-mac.key", "scorecard-mac.key"]


def test_the_analysis_after_overlapping_builds_signs_its_results(tmp_path):
    with StandInModel() as model:
        for _ in range(2):  # The second process checks what the first one signed.
            asked = model.requests
            facts, done = _run(tmp_path, model)
            assert model.requests > asked, done.stderr[-3000:]
            assert (facts["code"], facts["failed"], facts["later"]) == (0, False, 0), facts
            assert facts["loaded"] == KEYS
            assert "failed integrity verification" not in done.stdout + done.stderr
            summary = json.loads((tmp_path / "out" / "autonomous_summary.json").read_text())
            assert summary["analyzed"] == 1, summary
            answers = list((tmp_path / "case" / "out" / "llm_cache").glob("*.json"))
            assert answers
            for path in (tmp_path / "scorecard.json", *answers):
                assert json.loads(path.read_text())["integrity"]["token"], path


@pytest.mark.parametrize("options", [["--scan-only"], ["--max-findings", "0"], []],
                         ids=["scan-only", "no-findings-wanted", "no-model"])
def test_no_key_is_loaded_when_nothing_is_analysed(tmp_path, options):
    with StandInModel() as model:
        facts, _done = _run(tmp_path, model if options else None, *options)
        assert facts["loaded"] == [] and model.requests == 0, facts
