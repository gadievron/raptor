"""/codeql --analyze judges its findings also if one language ran out of time.

The real command runs with a stand-in for the CodeQL program, whose analysis of
Python never ends, and a local stand-in for the model. The keys for the model's
ratings and answers are used only after that.
"""

import json
import os
from pathlib import Path
import subprocess
import sys
import threading

import pytest

from core.audit.tests.test_interrupted_audit_continues import _Model

pytestmark = [
    pytest.mark.slow,
    pytest.mark.skipif(sys.platform != "linux", reason="Linux launch protection"),
]
REPO = Path(__file__).resolve().parents[3]

CODEQL = '''#!/usr/bin/python3 -I
import json, os, sys, time
args = sys.argv[1:]
option = lambda name: next(a.split("=", 1)[1] for a in args if a.startswith(name + "="))
if "version" in args[:1] or "--version" in args:
    print(json.dumps({"productName": "CodeQL", "version": "2.23.0"}) if "json" in " ".join(args)
          else "CodeQL command-line toolchain release 2.23.0.")
elif args[:2] == ["database", "create"]:
    folder, language = next(a for a in args[2:] if a.startswith("/")), option("--language")
    os.makedirs(folder + "/db-" + language, exist_ok=True)
    with open(folder + "/codeql-database.yml", "w") as out:
        out.write(f"primaryLanguage: {language}\\nfinalised: true\\nbaselineLinesOfCode: 5\\n")
elif args[:2] == ["database", "analyze"]:
    if "python" in args[2]:
        time.sleep(600)
    result = {"ruleId": "cpp/overflow", "level": "error", "message": {"text": "copy without a limit"},
              "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.c"}, "region": {"startLine": 4}}}]}
    with open(option("--output"), "w") as out:
        json.dump({"version": "2.1.0", "runs": [{"tool": {"driver": {
            "name": "CodeQL", "rules": [{"id": "cpp/overflow"}]}}, "results": [result]}]}, out)
elif args[:1] == ["resolve"]:
    print("[]" if args[1:2] == ["queries"] else "{}")
'''

# The command as it is; only its time limit for an analysis is short.
COMMAND = '''
import runpy, sys
from pathlib import Path
repo, root = sys.argv[1], Path(sys.argv[2])
sys.path.insert(0, repo)
from core.config import RaptorConfig
RaptorConfig.CODEQL_ANALYZE_TIMEOUT = 5
RaptorConfig.CODEQL_DB_DIR = root / "databases"
sys.argv = ["raptor_codeql.py", "--repo", str(root / "target"), "--out", str(root / "out"),
            "--languages", "cpp,python", "--codeql-cli", str(root / "bin" / "codeql"),
            "--max-findings", "1"]
runpy.run_path(repo + "/raptor_codeql.py", run_name="__main__")
'''


@pytest.fixture
def model():
    server = _Model()
    server.hold = False
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


@pytest.mark.wall_budget(120.0)
def test_a_finding_is_judged_and_rated_after_another_language_timed_out(tmp_path, model):
    tmp_path.chmod(0o755)
    for name in ("home", "data", "config", "tmp", "bin", "target"):
        (tmp_path / name).mkdir(mode=0o700)
    settings = tmp_path / "config" / "models.json"
    settings.write_text(json.dumps({"models": [{
        "provider": "openai", "model": "gpt-5.2", "api_key": "dummy",
        "api_base": f"http://127.0.0.1:{model.server_port}/v1"}]}))
    settings.chmod(0o600)
    (tmp_path / "bin" / "codeql").write_text(CODEQL)
    (tmp_path / "bin" / "codeql").chmod(0o700)
    (tmp_path / "target" / "a.c").write_text(
        "#include <string.h>\nint f(char *s) {\n  char b[8];\n  strcpy(b, s);\n  return b[0];\n}\n")
    (tmp_path / "target" / "b.py").write_text("def g(x):\n    return x\n")
    env = {
        "PATH": f"{Path(sys.executable).parent}:/usr/bin:/bin", "LANG": "C.UTF-8",
        "HOME": str(tmp_path / "home"), "XDG_DATA_HOME": str(tmp_path / "data"),
        "TMPDIR": str(tmp_path / "tmp"), "RAPTOR_DIR": str(REPO), "_RAPTOR_TRUSTED": "1",
        "RAPTOR_CONFIG": str(settings), "RAPTOR_CC_TRANSPORT_DISABLED": "1",
        "OLLAMA_HOST": "http://127.0.0.1:9", "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPATH": os.environ.get("PYTHONPATH", ""),
    }
    done = subprocess.run(
        [sys.executable, "-c", COMMAND, str(REPO), str(tmp_path)], cwd=REPO, env=env,
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=110)
    log = done.stdout + done.stderr
    assert "Analysis timed out after 5s" in log, log[-3000:]

    path = tmp_path / "out" / "autonomous_summary.json"
    assert path.is_file(), log[-3000:]
    summary = json.loads(path.read_text())
    assert (summary["analyzed"], summary["exploitable"]) == (1, 1), log[-3000:]
    keys = {path.name for path in (tmp_path / "data" / "raptor").glob("*.key")}
    assert {"scorecard-mac.key", "llm-cache-mac.key"} <= keys
    assert "refusing key" not in log and "sandboxed tool can start" not in log
