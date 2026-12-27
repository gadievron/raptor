"""radare2 finds the same call edges with and without a models config."""

import shutil
import subprocess
import sys

import pytest

from core.testing.config_pair import reports_with_and_without_config

_WORKER = r'''
import json, sys
from pathlib import Path
from core.analysis.binary_oracle_edges import extract_direct_call_edges
index = extract_direct_call_edges(Path(sys.argv[1]), use_cache=False)
print(json.dumps(sorted([edge.caller, edge.callee] for edge in index.edges)))
'''


@pytest.mark.skipif(sys.platform != "linux", reason="Linux sandbox lane")
def test_edges_beside_config(tmp_path):
    from core.sandbox import check_landlock_available, check_mount_available
    if not (check_mount_available() and check_landlock_available()):
        pytest.skip("requires mount namespaces and Landlock")
    if shutil.which("r2") is None or shutil.which("gcc") is None:
        pytest.skip("requires radare2 and gcc")
    build = tmp_path / "build"
    build.mkdir()
    (build / "app.c").write_text(
        "__attribute__((noinline)) int owned_callee(int x) { return x + 1; }\n"
        "int main(int c, char **v) { return owned_callee(c); }\n")
    subprocess.run(["gcc", "-O0", "-o", "app", "app.c"], cwd=build, check=True)
    beside, without = reports_with_and_without_config(
        _WORKER, tmp_path, str(build / "app"), timeout=200)
    assert beside == without
    assert ["main", "owned_callee"] in beside
