"""Coverage collection sees the same lines with and without a models config."""

import shutil
import subprocess
import sys

import pytest

from core.testing.config_pair import reports_with_and_without_config

_WORKER = r'''
import json, sys
from pathlib import Path
from core.coverage.collect import collect_addr2line, collect_gcov
from packages.binary_analysis.blamed_lines import check_blamed_lines
from packages.fuzzing.coverage_bridge import _default_runner
build, address = Path(sys.argv[1]), int(sys.argv[2], 16)
as_lists = lambda found: {Path(k).name: sorted(v) for k, v in found.items()}
report = _default_runner(["gcov", "-f", "-t", str(build / "app.gcda")], cwd=build, timeout=60)
report = report.stdout.decode() if isinstance(report.stdout, bytes) else report.stdout
blamed = check_blamed_lines([("app.c", 5), ("app.c", 2)], build)
print(json.dumps([
    as_lists(collect_gcov(build)),
    as_lists(collect_addr2line(build / "app", [address])),
    report,
    [[item.line, item.status, item.reason] for item in blamed]]))
'''


@pytest.mark.skipif(sys.platform != "linux", reason="Linux sandbox lane")
def test_collectors_beside_config(tmp_path):
    from core.sandbox import check_landlock_available, check_mount_available
    if not (check_mount_available() and check_landlock_available()):
        pytest.skip("requires mount namespaces and Landlock")
    if any(shutil.which(tool) is None for tool in ("gcc", "g++", "gcov", "nm")):
        pytest.skip("requires gcc, gcov and binutils")
    build = tmp_path / "build"
    build.mkdir()
    (build / "app.c").write_text(
        "int never(int x) {\n  return x + 1;\n}\nint main(void) {\n  return 0;\n}\n")
    subprocess.run(["gcc", "-g", "-O0", "-no-pie", "--coverage", "-o", "app", "app.c"],
                   cwd=build, check=True)
    subprocess.run([str(build / "app")], cwd=build, check=True)
    subprocess.run(["gcov", "app.gcda"], cwd=build, check=True)
    symbols = subprocess.run(["nm", str(build / "app")], capture_output=True,
                             text=True, check=True).stdout
    address = next(line.split()[0] for line in symbols.splitlines()
                   if line.endswith(" T main"))
    beside, without = reports_with_and_without_config(
        _WORKER, tmp_path, str(build), address)
    assert beside == without
    gcov, resolved, report, blamed = beside
    assert gcov["app.c"] and 2 not in gcov["app.c"] and 5 in gcov["app.c"]
    assert resolved == {"app.c": [4]}
    assert "Function 'never'\nLines executed:0.00%" in report
    assert [row[:2] for row in blamed] == [[5, "executed"], [2, "not_executed"]], blamed
