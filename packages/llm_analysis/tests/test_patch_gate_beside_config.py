"""The patch gate reaches the same verdicts with and without a models config."""

import shutil
import sys

import pytest

from core.testing.config_pair import reports_with_and_without_config
from packages.llm_analysis.tests.test_patch_gate import (
    FIXED_C, STRCPY_RULE, VULN_C, _fenced_response, _make_diff,
)

_WORKER = r'''
import json, sys
from pathlib import Path
from packages.llm_analysis.patch_gate import run_patch_gate
repo, checkers, response = map(Path, sys.argv[1:])
result = run_patch_gate(
    response_text=response.read_text(), repo_path=repo, file_path="vuln.c",
    start_line=1, end_line=40, rule_id="owned-rule", checkers_dir=checkers)
print(json.dumps([result.gate, result.apply, result.detector, result.control,
                  result.compile, result.reliable]))
'''


_COCCI_RULE = """@r@
expression a, b;
position p;
@@
* strcpy@p(a, b)
"""


@pytest.mark.skipif(sys.platform != "linux", reason="Linux sandbox lane")
@pytest.mark.parametrize(("tool", "name", "rule"), [
    ("semgrep", "owned-rule.yml", STRCPY_RULE),
    ("spatch", "owned-rule.cocci", _COCCI_RULE),
])
def test_gate_verdict_beside_config(tmp_path, tool, name, rule):
    from core.sandbox import check_landlock_available, check_mount_available
    if not (check_mount_available() and check_landlock_available()):
        pytest.skip("requires mount namespaces and Landlock")
    if shutil.which(tool) is None:
        pytest.skip(f"{tool} not installed")
    repo, checkers = tmp_path / "repo", tmp_path / "checkers"
    repo.mkdir()
    checkers.mkdir()
    (repo / "vuln.c").write_text(VULN_C)
    (checkers / name).write_text(rule)
    response = tmp_path / "response.md"
    response.write_text(_fenced_response(_make_diff(VULN_C, FIXED_C)))
    beside, without = reports_with_and_without_config(
        _WORKER, tmp_path, str(repo), str(checkers), str(response), timeout=240)
    assert beside == without == ["ran", "ok", "silenced", "ok", "ok", True]
