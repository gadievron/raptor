"""Exercise the file scheduler with a real watchdog and tiny pytest files."""

from collections import Counter
import importlib.util
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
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


@pytest.fixture
def scheduler():
    return _script("nightly_slow_shards")


def test_matrix_covers_each_file_once_regardless_of_shuffle(scheduler):
    job = yaml.safe_load((ROOT / ".github/workflows/nightly.yml").read_text())["jobs"]["slow-integration"]
    partitions = job["strategy"]["matrix"]["slow_partition"]
    assert partitions == [*scheduler.PARTITIONS, "sandboxed-programs", "caller-panel"]
    files = sorted(scheduler.SECONDS.keys() | scheduler.MEASURED.keys())
    plan = scheduler.schedule(files)
    assert plan == scheduler.schedule(reversed(files))
    assert Counter(path for name in partitions[:-2] for path in plan[name]) == Counter(files)
    estimates = scheduler.plan_details(plan)
    for name, paths in plan.items():
        workers = [0, 0]
        for path in paths:
            workers[workers.index(min(workers))] += scheduler.cost(path)
        assert estimates[name]["planned_seconds"] == max(workers) <= 2000
        stopped = estimates[name]["unknown_duration_lower_bounds"]
        if stopped:
            assert list(stopped) == paths[:1]
    fresh = [f"test_new_{i}.py" for i in range(500)]
    assert Counter(p for paths in scheduler.schedule(fresh).values() for p in paths) == Counter(fresh)


def test_isolated_selection_preserves_node_counts_in_any_order(scheduler):
    first = "test_sample.py::test_first"
    second = "test_sample.py::test_second"
    options = {"nightly_file_digest": scheduler._digest([first, first, second])}
    config = SimpleNamespace(getoption=options.__getitem__)

    def run(*nodes):
        items = [SimpleNamespace(nodeid=node) for node in nodes]
        return scheduler.pytest_runtestloop(SimpleNamespace(config=config, items=items))

    assert run(second, first, first) is None
    for changed in ((first, second), (first, first, first, second), (first, second, second)):
        with pytest.raises(pytest.UsageError, match="isolated nightly selection differs"):
            run(*changed)


def test_timing_sources_and_stopped_files(scheduler, monkeypatch):
    assert scheduler.SCALE == pytest.approx(0.4658174)
    assert len(scheduler.MEASURED) == 496
    rows = (SCRIPTS / "nightly_slow_times.tsv").read_text().splitlines()
    assert len(rows) == len(scheduler.MEASURED), "duplicate path in nightly timing data"
    assert scheduler.cost("core/audit/tests/test_callee_unreviewed_participants.py") == 125
    assert scheduler.cost("core/audit/tests/test_original_callee_source_parity.py") == 693
    assert scheduler.cost("test_new.py") > 8
    monkeypatch.setitem(scheduler.SECONDS, "huge.py", 2100)
    monkeypatch.setitem(scheduler.MEASURED, "huge.py", 5)
    plan = scheduler.schedule([*scheduler.MEASURED, "huge.py"])
    details = scheduler.plan_details(plan)
    assert plan["main"][0] == "huge.py"
    assert details["main"]["over_target"] == ["huge.py"]
    assert sum(len(row["unknown_duration_lower_bounds"]) for row in details.values()) == 7


def _invoke(root, body, seconds, file_count):
    (root / "pytest.ini").write_text("[pytest]\nmarkers =\n slow\n integration\n")
    for index in range(file_count):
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
                     "    pytest.skip('sample')\n", 8, 20)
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
def test_watchdog_timeout_stops_both_files(tmp_path, scheduler):
    result = _invoke(tmp_path, "    time.sleep(30)\n", 6, 30)
    assert result.returncode == 124, result
    active = json.loads((tmp_path / "diag.json").read_text())["active_at_deadline"]
    assert {row["nodeid"] for row in active} == {"test_00.py", "test_10.py"}
    summary = StringIO()
    scheduler.report_timeout(tmp_path, "main", summary)
    assert summary.getvalue().splitlines() == [
        "- Nightly file did not finish `test_00.py`",
        "- Nightly file did not finish `test_10.py`",
        "- Nightly file never started `test_20.py`",
    ]
    pids = [path.read_text() for path in tmp_path.glob("*.pid")]
    assert len(pids) == 2
    for pid in pids:
        status = Path("/proc") / pid / "stat"
        if status.exists():
            assert status.read_text().split()[2] == "Z"
    assert not (tmp_path / "slow.xml").exists()
