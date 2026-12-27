"""The credential_free_process marker: isolation, reviewed list and lint."""
import ast
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from core.testing import fresh_process

ROOT = Path(__file__).resolve().parents[3]
MARKER = fresh_process.FREE_MARKER

CASES = '''
import os
import pytest

CONFIG = os.environ["RAPTOR_CONFIG"]
RUNS = []

def test_caller_before():
    assert os.path.exists(CONFIG) and RUNS == []

@pytest.mark.credential_free_process
@pytest.mark.parametrize("value", ["a b", "x::y"])
def test_free(value):
    assert os.getpid() != int(os.environ["OWNED_PARENT"])
    assert os.environ["RAPTOR_CONFIG"].endswith("-absent-models.json")
    assert not os.path.lexists(os.environ["RAPTOR_CONFIG"])
    assert not [name for name in os.environ if name.startswith("RAPTOR_PYTEST_FRESH")]
    RUNS.append(value)
    print("BATCH", len(RUNS))
    assert EXPECTED is None or len(RUNS) == EXPECTED[value]

@pytest.mark.fresh_process
def test_plain_marker_keeps_the_config():
    assert os.path.exists(os.environ["RAPTOR_CONFIG"])

def test_caller_after():
    assert os.environ["RAPTOR_CONFIG"] == CONFIG and os.path.exists(CONFIG)
    assert RUNS == []
'''


def _run(tmp_path, body, reviewed, *args, lane=None):
    case = tmp_path / "test_owned_cases.py"
    case.write_text(body, encoding="utf-8")
    listing = tmp_path / "reviewed.json"
    listing.write_text(json.dumps(reviewed), encoding="utf-8")
    config = tmp_path / "models.json"
    config.write_text('{"models": []}\n', encoding="utf-8")
    config.chmod(0o600)
    (tmp_path / "conftest.py").write_text(
        "import os\nfrom pathlib import Path\n"
        "os.environ.setdefault('OWNED_PARENT', str(os.getpid()))\n"
        "from core.testing import fresh_process\n"
        f"fresh_process.REVIEWED = Path({str(listing)!r})\n"
        "def pytest_configure(config):\n"
        "    config.pluginmanager.register(fresh_process, 'owned-fresh')\n", encoding="utf-8")
    (tmp_path / "pytest.ini").write_text(
        "[pytest]\nmarkers =\n    fresh_process: owned\n    credential_free_process: owned\n",
        encoding="utf-8")
    environment = {name: value for name, value in os.environ.items()
                   if not name.startswith(("PYTEST_", "OWNED_")) and name != fresh_process.LANE_ENV}
    environment.update(PYTHONPATH=str(ROOT), RAPTOR_CONFIG=str(config))
    if lane is not None:
        environment[fresh_process.LANE_ENV] = lane
    return subprocess.run(
        [sys.executable, "-m", "pytest", "-p", "no:cacheprovider", "-v", "-rA",
         f"--basetemp={tmp_path / 'base'}", *args, str(case)],
        cwd=tmp_path, env=environment, text=True, capture_output=True, timeout=60)


@pytest.mark.wall_budget(30.0)  # Starts one pytest per marked batch.
@pytest.mark.parametrize("args, expected", [
    ((), {"a b": 1, "x::y": 2}),
    (("-n", "2", "--dist", "loadfile"), {"a b": 1, "x::y": 2}),
    (("-n", "2", "--dist", "load"), {"a b": 1, "x::y": 1}),
])
def test_child_has_no_config_and_the_caller_keeps_its_own(tmp_path, args, expected):
    body = CASES.replace("EXPECTED", repr(expected))
    result = _run(tmp_path, body, {"test_owned_cases.py::test_free": "owned"}, *args)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "5 passed" in result.stdout


@pytest.mark.wall_budget(30.0)
def test_unreviewed_test_fails_without_running(tmp_path):
    body = CASES.replace("EXPECTED", "None") + "\n    open('ran', 'w').close()\n"
    result = _run(tmp_path, body, {"test_owned_cases.py::test_fre": "owned"}, "-k", "test_free")
    assert result.returncode == 1
    assert "2 failed" in result.stdout and "is limited to the tests in" in result.stdout
    assert "BATCH" not in result.stdout


@pytest.mark.wall_budget(30.0)
def test_child_death_fails_every_test_it_did_not_finish(tmp_path):
    body = ("import os\nimport pytest\n\npytestmark = pytest.mark.credential_free_process\n\n"
            "def test_a():\n    pass\n\ndef test_b():\n    os._exit(0)\n\ndef test_c():\n    pass\n")
    result = _run(tmp_path, body, {"test_owned_cases.py": "owned"})
    assert result.returncode == 1
    assert "1 passed" in result.stdout and "2 failed" in result.stdout
    assert "fresh process ended early (status 0" in result.stdout


@pytest.mark.wall_budget(30.0)
def test_child_refuses_to_start_when_a_config_exists(tmp_path):
    body = CASES.replace("EXPECTED", "None")
    prefix = ("import core.testing.fresh_process as f\n"
              "original = f._environment\n"
              "def planted(reports, absent):\n"
              "    absent = absent and reports.with_name(absent.name)\n"
              "    absent and absent.write_text('{}')\n"
              "    return original(reports, absent)\n"
              "f._environment = planted\n")
    result = _run(tmp_path, prefix + body, {"test_owned_cases.py::test_free": "owned"},
                  "-k", "test_free")
    assert result.returncode == 1
    assert "2 failed" in result.stdout
    assert "must start without a models config" in result.stdout


# --- The reviewed list and the marks must agree -------------------------------

LANE_CASES = """
import os
import pytest
from core.sandbox import probes

probes.check_mount_available = lambda: MOUNTS

def test_listed():
    assert ("absent-models" in os.environ["RAPTOR_CONFIG"]) is FREE
    assert os.path.lexists(os.environ["RAPTOR_CONFIG"]) is not FREE

def test_unlisted_keeps_the_config():
    assert os.path.exists(os.environ["RAPTOR_CONFIG"])
"""


@pytest.mark.wall_budget(30.0)  # Starts a pytest, and one more for the lane entry.
@pytest.mark.parametrize("lane, mounts, free", [
    pytest.param("1", False, True, id="the-lane"),
    pytest.param("1", True, False, id="lane-with-mounts"),
    pytest.param(None, False, False, id="host-that-lost-its-mounts"),
    pytest.param("0", False, False, id="lane-switched-off"),
])
def test_lane_entry_applies_only_in_a_lane_without_mounts(tmp_path, lane, mounts, free):
    body = LANE_CASES.replace("MOUNTS", str(mounts)).replace("FREE", str(free))
    result = _run(tmp_path, body, {"test_owned_cases.py::test_listed": {
        fresh_process.LANE_KEY: "its launch needs a private view"}}, lane=lane)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "2 passed" in result.stdout


def test_lane_entry_does_not_admit_a_marked_test(tmp_path):
    body = "import pytest\n@pytest.mark.credential_free_process\ndef test_x():\n    pass\n"
    result = _run(tmp_path, body, {"test_owned_cases.py::test_x": {
        fresh_process.LANE_KEY: "its launch needs a private view"}})
    assert result.returncode == 1 and "is limited to the tests in" in result.stdout


def _is_mark(node):
    return (isinstance(node, ast.Attribute) and node.attr == MARKER
            and isinstance(node.value, ast.Attribute) and node.value.attr == "mark")


def _marked(tree, path):
    """Node ids carrying the mark, and any use of it that is not a plain one."""
    found, used = set(), set()

    def scan(body, prefix):
        for node in body:
            if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                name = f"{prefix}::{node.name}"
                for decorator in node.decorator_list:
                    if _is_mark(decorator):
                        found.add(name)
                        used.add(decorator)
                if isinstance(node, ast.ClassDef):
                    scan(node.body, name)
            elif (isinstance(node, ast.Assign) and prefix == path
                  and [getattr(t, "id", None) for t in node.targets] == ["pytestmark"]):
                values = node.value.elts if isinstance(node.value, ast.List) else [node.value]
                for value in values:
                    if _is_mark(value):
                        found.add(path)
                        used.add(value)

    scan(tree.body, path)
    stray = [node.lineno for node in ast.walk(tree) if _is_mark(node) and node not in used]
    return found, stray


def _names(tree, path):
    names = {path}

    def scan(body, prefix):
        for node in body:
            if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                names.add(f"{prefix}::{node.name}")
                if isinstance(node, ast.ClassDef):
                    scan(node.body, f"{prefix}::{node.name}")

    scan(tree.body, path)
    return names


def _disagreements(root, entries):
    reviewed = {name: reason for name, reason in entries.items() if not isinstance(reason, dict)}
    lane = {name: entry for name, entry in entries.items() if isinstance(entry, dict)}
    marked, problems, names = set(), [], set()
    for top in ("core", "packages", "engine", "test", ".github"):
        for file in sorted((root / top).rglob("test_*.py")):
            data = file.read_bytes()
            path = file.relative_to(root).as_posix()
            if f"mark.{MARKER}".encode() not in data or path == _SELF:
                continue
            tree = ast.parse(data)
            found, stray = _marked(tree, path)
            marked |= found
            names |= _names(tree, path)
            problems += [f"{path}:{line}: mark a test, a class or the module" for line in stray]
    problems += [f"marked but not reviewed: {name}" for name in sorted(marked - set(reviewed))]
    for name in sorted(set(reviewed) - marked):
        file = root / name.split("::")[0]
        exists = name in names or (
            file.is_file() and name in _names(
                ast.parse(file.read_text(encoding="utf-8")), name.split("::")[0]))
        problems.append(f"reviewed but {'not marked' if exists else 'does not exist'}: {name}")
    for name, entry in lane.items():
        file = root / name.split("::")[0]
        if "::test_" not in name:
            problems.append(f"lane entry must name one test: {name}")
        elif not file.is_file() or name not in _names(
                ast.parse(file.read_text(encoding="utf-8")), name.split("::")[0]):
            problems.append(f"reviewed but does not exist: {name}")
        if list(entry) != [fresh_process.LANE_KEY]:
            problems.append(f"unknown condition: {name}")
    problems += [f"needs a one-line reason: {name}" for name, reason in [
                     *reviewed.items(), *((name, next(iter(entry.values()), None)) for name, entry in lane.items())]
                 if not isinstance(reason, str) or len(reason.split()) < 4 or "\n" in reason]
    return problems


_SELF = Path(__file__).resolve().relative_to(ROOT).as_posix()


@pytest.mark.wall_budget(60.0)  # Reads every test file; slow only on a cold disk.
def test_marked_and_reviewed_tests_agree():
    text = fresh_process.REVIEWED.read_text(encoding="utf-8")
    pairs = json.loads(text, object_pairs_hook=list)
    assert [name for name, _ in pairs] == sorted({name for name, _ in pairs})
    assert _disagreements(ROOT, json.loads(text)) == []


def test_lint_reports_each_kind_of_disagreement(tmp_path):
    folder = tmp_path / "core"
    folder.mkdir()
    mark = f"@pytest.mark.{MARKER}\n"
    (folder / "test_x.py").write_text(
        f"import pytest\n{mark}def test_unlisted():\n    pass\n\n"
        f"def test_unmarked():\n    pass\n\n{mark}class TestGood:\n    def test_y(self):\n        pass\n\n"
        f"@pytest.mark.parametrize('v', [pytest.param(1, marks=pytest.mark.{MARKER})])\n"
        "def test_hidden(v):\n    pass\n", encoding="utf-8")
    reason = "its subject is the disabled lane"
    problems = _disagreements(tmp_path, {
        "core/test_x.py::TestGood": reason, "core/test_x.py::test_unmarked": reason,
        "core/test_x.py::test_gone": reason, "core/test_gone.py": "short",
        "core/test_x.py::TestGood::test_y": {fresh_process.LANE_KEY: reason},
        "core/test_x.py::TestGood::test_z": {fresh_process.LANE_KEY: reason},
        "core/test_x.py": {"always": reason}})
    assert problems == [
        "core/test_x.py:14: mark a test, a class or the module",
        "marked but not reviewed: core/test_x.py::test_unlisted",
        "reviewed but does not exist: core/test_gone.py",
        "reviewed but does not exist: core/test_x.py::test_gone",
        "reviewed but not marked: core/test_x.py::test_unmarked",
        "reviewed but does not exist: core/test_x.py::TestGood::test_z",
        "lane entry must name one test: core/test_x.py",
        "unknown condition: core/test_x.py",
        "needs a one-line reason: core/test_gone.py",
    ]
