"""Exercise the file scheduler with a real watchdog and tiny pytest files."""

from collections import Counter
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import xml.etree.ElementTree as ET

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / ".github/scripts"


def _script(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_matrix_covers_each_file_once_regardless_of_shuffle():
    scheduler = _script("nightly_slow_shards")
    job = yaml.safe_load((ROOT / ".github/workflows/nightly.yml").read_text())["jobs"]["slow-integration"]
    partitions = job["strategy"]["matrix"]["slow_partition"]
    assert partitions == [*scheduler.PARTITIONS, "sandboxed-programs", "caller-panel"]
    files = [*scheduler.SECONDS, *(f"test_new_{i}.py" for i in range(500))]
    plan = scheduler.schedule(files)
    assert plan == scheduler.schedule(reversed(files))
    assert Counter(path for name in partitions[:-2] for path in plan[name]) == Counter(files)
    for paths in plan.values():
        assert sum(scheduler.SECONDS.get(path, 3) + 5 for path in paths) < 35 * 60


def _invoke(root, body, seconds):
    (root / "pytest.ini").write_text("[pytest]\nmarkers =\n slow\n integration\n")
    for index in range(12):
        (root / f"test_{index:02}.py").write_text(
            "import pytest, os, time\nfrom pathlib import Path\n"
            "@pytest.mark.integration\n@pytest.mark.slow\ndef test_mixed(): assert False\n"
            "@pytest.mark.slow\ndef test_selected():\n"
            "    Path(__file__).with_suffix('.pid').write_text(str(os.getpid()))\n"
            + body
        )
    env = {"HOME": str(root), "PATH": os.defpath, "LANG": "C.UTF-8",
           "PYTHONPATH": os.pathsep.join(map(str, [ROOT, SCRIPTS])),
           "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1", "RUNNER_TEMP": str(root),
           "SLOW_PARTITION": "main", "GITHUB_STEP_SUMMARY": str(root / "summary")}
    return subprocess.run(
        [sys.executable, str(SCRIPTS / "pytest_session_watchdog.py"),
         "--budget-seconds", str(seconds), "--cleanup-seconds", "1",
         "--progress", str(root / "progress"), "--diagnostic-prefix", str(root / "diag"),
         "--", sys.executable, "-m", "pytest", "-p", "core.testing.pytest_progress",
         "-p", "nightly_slow_shards", "-m", "slow and not integration", ".",
         f"--junitxml={root / 'collection.xml'}"],
        cwd=root, env=env, text=True, capture_output=True, timeout=seconds + 6,
    )


@pytest.mark.skipif(os.name != "posix", reason="POSIX watchdog")
def test_separate_interpreters_preserve_failures_skips_and_summary(tmp_path):
    result = _invoke(tmp_path, "    if '00' in Path(__file__).name: pytest.fail('sample')\n"
                     "    pytest.skip('sample')\n", 8)
    assert result.returncode == 1, result
    assert len({path.read_text() for path in tmp_path.glob("*.pid")}) == 2, result
    assert "test_00.py" in (tmp_path / "summary").read_text()
    report = tmp_path / "slow.xml"
    assert len(ET.parse(report).findall(".//testcase")) == 2
    gate = _script("check_skip_budget")
    assert gate.count_skips(report) == 1
    with pytest.raises(ValueError, match="cannot read junit"):
        gate.count_skips(tmp_path / "missing.xml")


@pytest.mark.skipif(sys.platform != "linux", reason="Linux runner process state")
def test_watchdog_timeout_stops_both_files(tmp_path):
    result = _invoke(tmp_path, "    time.sleep(20)\n", 4)
    assert result.returncode == 124, result
    active = json.loads((tmp_path / "diag.json").read_text())["active_at_deadline"]
    assert {row["nodeid"] for row in active} == {"test_00.py", "test_06.py"}
    pids = [path.read_text() for path in tmp_path.glob("*.pid")]
    assert len(pids) == 2
    for pid in pids:
        status = Path("/proc") / pid / "stat"
        if status.exists():
            assert status.read_text().split()[2] == "Z"
    assert not (tmp_path / "slow.xml").exists()
