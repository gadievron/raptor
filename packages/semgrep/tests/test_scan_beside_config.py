"""Semgrep scans find the same issues with and without a models config."""

import shutil
import sys

import pytest

from core.testing.config_pair import reports_with_and_without_config

pytestmark = [
    pytest.mark.skipif(sys.platform != "linux", reason="Linux sandbox lane"),
    pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep not installed"),
]

_RULE = '''rules:
  - id: owned-strcpy
    languages: [c]
    severity: ERROR
    message: strcpy
    pattern: strcpy(...)
'''

_RUNNER = r'''
import json, sys
from pathlib import Path
from packages.semgrep.runner import run_rule
result = run_rule(Path(sys.argv[1]), sys.argv[2], timeout=90)
print(json.dumps([result.returncode, result.errors,
                  [finding.line for finding in result.findings]]))
'''

_SCANNER = r'''
import importlib.util, json, sys
from pathlib import Path
spec = importlib.util.spec_from_file_location("owned_scanner", "packages/static-analysis/scanner.py")
scanner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scanner)
out = Path(sys.argv[3]) / ("beside" if Path(__import__("os").environ["RAPTOR_CONFIG"]).exists() else "without")
out.mkdir()
sarif, ok = scanner.run_single_semgrep("owned", sys.argv[2], Path(sys.argv[1]), out, 90)
runs = json.loads(Path(sarif).read_text())["runs"]
print(json.dumps([ok, [r["locations"][0]["physicalLocation"]["region"]["startLine"]
                       for run in runs for r in run["results"]]]))
'''


@pytest.fixture
def scan(tmp_path):
    from core.sandbox import check_landlock_available, check_mount_available
    if not (check_mount_available() and check_landlock_available()):
        pytest.skip("requires mount namespaces and Landlock")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "vuln.c").write_text("void f(char *d, char *s) {\n  strcpy(d, s);\n}\n")
    rule = tmp_path / "rules" / "owned.yml"
    rule.parent.mkdir()
    rule.write_text(_RULE)
    return repo, rule


def test_rule_runner_beside_config(tmp_path, scan):
    repo, rule = scan
    beside, without = reports_with_and_without_config(
        _RUNNER, tmp_path, str(repo), str(rule), timeout=180)
    assert beside == without == [1, [], [2]]


@pytest.mark.parametrize("offline", ["", "1"])
def test_scanner_pack_beside_config(tmp_path, scan, offline):
    repo, rule = scan
    beside, without = reports_with_and_without_config(
        _SCANNER, tmp_path, str(repo), str(rule), str(tmp_path),
        env={"RAPTOR_SEMGREP_OFFLINE": offline}, timeout=180)
    assert beside == without == [True, [2]]
