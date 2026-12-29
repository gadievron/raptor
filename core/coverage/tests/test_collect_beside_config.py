"""Coverage collection sees the same lines with and without a models config."""

import shutil
import subprocess
import sys

import pytest

from core.testing.config_pair import reports_with_and_without_config

_WORKER = r'''
import json, sys
from pathlib import Path
build, address, collector = Path(sys.argv[1]), int(sys.argv[2], 16), sys.argv[3]
as_lists = lambda found: {Path(k).name: sorted(v) for k, v in found.items()}
if collector == "gcov":
    from core.coverage.collect import collect_gcov
    result = as_lists(collect_gcov(build))
elif collector == "addr2line":
    from core.coverage.collect import collect_addr2line
    result = as_lists(collect_addr2line(build / "app", [address]))
elif collector == "report":
    from packages.fuzzing.coverage_bridge import _default_runner
    report = _default_runner(["gcov", "-f", "-t", str(build / "app.gcda")], cwd=build, timeout=60)
    result = report.stdout.decode() if isinstance(report.stdout, bytes) else report.stdout
elif collector == "checker":
    # Built by the first process, which has the config, and kept for the second.
    from packages.binary_analysis.blamed_lines import _resolve_checker
    if not (build / "line-checker").exists():
        _resolve_checker(build, None, None)
    result = (build / "line-checker").is_file()
else:
    from packages.binary_analysis.blamed_lines import check_blamed_lines
    blamed = check_blamed_lines([("app.c", 5), ("app.c", 2)], build,
                                checker_path=build.parent / "checker" / "line-checker")
    result = [[item.line, item.status, item.reason] for item in blamed]
print(json.dumps(result))
'''


def _gcov(found):
    assert found["app.c"] and 2 not in found["app.c"] and 5 in found["app.c"]


def _addr2line(found):
    assert found == {"app.c": [4]}


def _report(text):
    assert "Function 'never'\nLines executed:0.00%" in text


def _blamed(rows):
    assert [row[:2] for row in rows] == [[5, "executed"], [2, "not_executed"]], rows


@pytest.fixture
def line_checker(tmp_path, collector):
    """Build the line checker of the blamed-lines check, which takes seconds."""
    from core.sandbox import check_landlock_available, check_mount_available
    if not (check_mount_available() and check_landlock_available()):
        pytest.skip("requires mount namespaces and Landlock")
    if any(shutil.which(tool) is None for tool in ("gcc", "g++", "gcov", "nm")):
        pytest.skip("requires gcc, gcov and binutils")
    if collector == "blamed":
        folder = tmp_path / "checker"
        folder.mkdir()
        (tmp_path / "checker-build").mkdir()
        assert reports_with_and_without_config(
            _WORKER, tmp_path / "checker-build", str(folder), "0", "checker") == (True, True)


@pytest.mark.wall_budget(60)  # A real build and two new processes with a sandbox each.
@pytest.mark.skipif(sys.platform != "linux", reason="Linux sandbox lane")
@pytest.mark.parametrize("collector,check", [
    ("gcov", _gcov), ("addr2line", _addr2line), ("report", _report), ("blamed", _blamed),
], ids=["gcov", "addr2line", "report", "blamed"])
def test_collectors_beside_config(tmp_path, line_checker, collector, check):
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
        _WORKER, tmp_path, str(build), address, collector)
    assert beside == without
    check(beside)
