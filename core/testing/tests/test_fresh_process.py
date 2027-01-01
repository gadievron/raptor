"""The fresh_process marker isolates a test and never hides its outcome."""
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

from core.testing import fresh_process

ROOT = Path(__file__).resolve().parents[3]

CASES = '''
import os, sys
import pytest

STATE = []

@pytest.fixture(scope="module")
def wide():
    yield
    print("WIDE-TEARDOWN")

def test_before(wide):
    STATE.append(os.getpid())

@pytest.mark.fresh_process
def test_isolated(record_property):
    assert STATE == [] and os.getpid() != int(os.environ["OWNED_PARENT"])
    assert not [name for name in os.environ if name.startswith("RAPTOR_PYTEST_FRESH")]
    record_property("owned", "kept")

@pytest.mark.fresh_process
@pytest.mark.parametrize("value", ["a b", "x::y"])
def test_parametrized(value):
    assert STATE == []

@pytest.mark.fresh_process
def test_skips():
    pytest.skip("owned reason")

@pytest.mark.fresh_process
@pytest.mark.xfail(strict=True, reason="owned")
def test_expected():
    assert False

def test_after(wide):
    assert STATE in ([], [os.getpid()])  # Other worker, or test_before's.
'''


def _run(tmp_path, body, *args, workers=False, later=()):
    """Real root conftest and hooks, over generated cases outside the repo."""
    case = tmp_path / "test_owned_cases.py"
    case.write_text(body, encoding="utf-8")
    (tmp_path / "conftest.py").write_text(
        "import os\nos.environ.setdefault('OWNED_PARENT', str(os.getpid()))\n"
        "from core.testing import fresh_process\n"
        "def pytest_configure(config):\n"
        "    config.pluginmanager.register(fresh_process, 'owned-fresh')\n", encoding="utf-8")
    (tmp_path / "pytest.ini").write_text(
        "[pytest]\nmarkers =\n    fresh_process: owned\n", encoding="utf-8")
    environment = {name: value for name, value in os.environ.items()
                   if not name.startswith(("PYTEST_", "OWNED_"))}
    environment["PYTHONPATH"] = str(ROOT)
    return subprocess.run(
        [sys.executable, "-m", "pytest", "-p", "no:cacheprovider", "-v", "-rA",
         f"--basetemp={tmp_path / 'base'}",
         *(["-n", "2"] if workers else []), *args, str(case), *later],
        cwd=tmp_path, env=environment, text=True, capture_output=True, timeout=60)


@pytest.mark.parametrize("marks,seconds", [
    ([], 600), ([{}], 600), ([{"seconds": 60}], 600), ([{}, {"seconds": 1800}], 1800), ([{"seconds": 1e9}], 3600)])
def test_a_marker_can_ask_for_more_time_within_bounds(marks, seconds):
    marked = [pytest.Mark("fresh_process", (), values) for values in marks]
    item = SimpleNamespace(iter_markers=lambda name: [mark for mark in marked if mark.name == name])
    assert fresh_process._seconds([item]) == seconds


@pytest.mark.wall_budget(30.0)  # Starts one pytest per marked case.
@pytest.mark.parametrize("workers", [False, True])
def test_marked_cases_run_alone_and_keep_their_outcomes(tmp_path, workers):
    report = tmp_path / "report.xml"
    result = _run(tmp_path, CASES, f"--junitxml={report}", workers=workers)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "5 passed, 1 skipped, 1 xfailed" in result.stdout
    text = report.read_text(encoding="utf-8")
    assert text.count("<testcase ") == 7
    assert 'name="owned" value="kept"' in text and "owned reason" in text


@pytest.mark.wall_budget(30.0)
@pytest.mark.parametrize("body, evidence", [
    ("def test_x():\n    assert 1 == 2, 'owned assertion'\n", "owned assertion"),
    ("def test_x():\n    os._exit(0)\n", "fresh process ended early (status 0"),
    ("@pytest.fixture\ndef f():\n    yield\n    raise RuntimeError('owned teardown')\n\n"
     "@pytest.mark.fresh_process\ndef test_x(f):\n    pass\n", "owned teardown"),
    ("def test_x(request):\n"
     "    class Guard:\n"
     "        def pytest_sessionfinish(self, session):\n"
     "            session.exitstatus = 1\n"
     "    request.config.pluginmanager.register(Guard())\n",
     "fresh process exited with status 1"),
])
def test_child_faults_fail_the_marked_test(tmp_path, body, evidence):
    if "fresh_process" not in body:
        body = "@pytest.mark.fresh_process\n" + body
    result = _run(tmp_path, "import os\nimport pytest\n\n" + body)
    assert result.returncode == 1, result.stdout + result.stderr
    assert evidence in result.stdout


FILE_CASES = '''
import os
import pytest

pytestmark = pytest.mark.fresh_process(whole_file=True)
SEEN = []

def test_first():
    assert os.getpid() != int(os.environ["OWNED_PARENT"])
    SEEN.append(os.getpid())

@pytest.mark.parametrize("value", ["a b", "x::y"])
def test_shares_the_process(value):
    assert SEEN == [os.getpid()]

@pytest.mark.fresh_process
def test_own_process():
    assert SEEN == []

def test_skips():
    pytest.skip("owned reason")
'''


@pytest.mark.wall_budget(30.0)
def test_a_file_shares_one_child_and_every_case_keeps_its_outcome(tmp_path):
    report = tmp_path / "report.xml"
    result = _run(tmp_path, FILE_CASES, f"--junitxml={report}")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "4 passed, 1 skipped" in result.stdout
    assert report.read_text(encoding="utf-8").count("<testcase ") == 5
    assert len(list((tmp_path / "base").glob("fresh-*.jsonl"))) == 2


@pytest.mark.wall_budget(30.0)
def test_xdist_without_whole_files_gives_every_case_its_own_child(tmp_path):
    body = FILE_CASES.replace("assert SEEN == [os.getpid()]", "assert SEEN == []")
    result = _run(tmp_path, body, workers=True)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "4 passed, 1 skipped" in result.stdout


@pytest.mark.wall_budget(30.0)
@pytest.mark.parametrize("body, counts, evidence", [
    ("def test_a():\n    pass\n\ndef test_b():\n    os._exit(0)\n\ndef test_c():\n    pass\n",
     "2 failed, 1 passed", "fresh process ended early (status 0"),
    ("def test_a():\n    pass\n\ndef test_b():\n    assert 0, 'owned'\n\ndef test_c():\n    pass\n",
     "1 failed, 2 passed", "owned"),
], ids=["dies", "one-fails"])
def test_a_shared_child_hides_no_case(tmp_path, body, counts, evidence):
    result = _run(tmp_path, "import os\nimport pytest\n\n"
                  "pytestmark = pytest.mark.fresh_process(whole_file=True)\n\n" + body)
    assert result.returncode == 1, result.stdout + result.stderr
    assert counts in result.stdout and evidence in result.stdout


@pytest.mark.wall_budget(30.0)
def test_a_case_missing_from_the_child_fails(tmp_path):
    """The child collects one case fewer than its parent."""
    body = ("import os\nimport pytest\n\n"
            "pytestmark = pytest.mark.fresh_process(whole_file=True)\n\n"
            "def test_a():\n    pass\n\n"
            "if str(os.getpid()) == os.environ['OWNED_PARENT']:\n    def test_b():\n        pass\n")
    result = _run(tmp_path, body)
    assert result.returncode == 1, result.stdout + result.stderr
    assert "FAILED test_owned_cases.py::test_b" in result.stdout
    assert "fresh process ended early" in result.stdout


@pytest.mark.wall_budget(30.0)
@pytest.mark.parametrize("arguments", ["'file'", "whole_file=False", "scope='file'"])
def test_an_unknown_marker_argument_fails(tmp_path, arguments):
    result = _run(tmp_path, f"import pytest\n\n@pytest.mark.fresh_process({arguments})\n"
                  "def test_x():\n    pass\n")
    assert result.returncode == 1 and "takes no argument but whole_file=True and seconds=N" in result.stdout


@pytest.mark.wall_budget(30.0)
def test_wider_fixture_is_torn_down_before_the_next_module(tmp_path):
    (tmp_path / "test_owned_later.py").write_text("def test_later():\n    pass\n", encoding="utf-8")
    body = CASES.split("def test_after")[0]
    result = _run(tmp_path, body, "-s", later=[str(tmp_path / "test_owned_later.py")])
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.index("WIDE-TEARDOWN") < result.stdout.index("test_owned_later.py::test_later PASSED")


def test_a_later_failure_names_the_test_that_ended_key_use(tmp_path):
    result = _run(tmp_path, '''
from core.testing.fresh_process import note_key_state_ended

def test_earlier_failure():
    assert False, "before"

def test_ends_key_use(request):
    note_key_state_ended(request.node)

def test_also_ends_it(request):
    note_key_state_ended(request.node)

def test_passes():
    pass

def test_refused():
    assert False, "after"
''')
    assert "2 failed, 3 passed" in result.stdout, result.stdout + result.stderr
    assert result.stdout.count(" key protection ") == 1
    assert "test_owned_cases.py::test_ends_key_use ran earlier in this process" in result.stdout
