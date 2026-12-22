"""Bounded failure metadata survives genuine serial and xdist reporting."""

import json
import os
from pathlib import Path
import subprocess
import sys

from _pytest._code.code import ExceptionChainRepr, ReprExceptionInfo, ReprFileLocation, ReprTraceback
from _pytest.reports import TestReport as Report
import pytest

from core.testing import pytest_progress as progress

ROOT = Path(__file__).resolve().parents[2]
assert Path(progress.__file__).resolve() == ROOT / "core/testing/pytest_progress.py"


def representation(message, path="core/tests/test_owned.py", line=73, *, chain=False):
    crash = ReprFileLocation(path, line, message)
    trace = ReprTraceback([], None, "short")
    return ExceptionChainRepr([(trace, crash, None)]) if chain else ReprExceptionInfo(trace, crash)


@pytest.mark.parametrize("message,kind", [
    ("assert private_value == 'canary'", "AssertionError"),
    ("AssertionError: private_value", "AssertionError"),
    ("Failed: private_value", "Failed"),
    ("ValueError: private_value", "ValueError"),
    ("RuntimeError: private_value", "RuntimeError"),
    ("UnknownSecretError: private_value", "UNKNOWN"),
])
@pytest.mark.parametrize("chain", [False, True])
def test_only_fixed_kind_and_source_location_are_retained(message, kind, chain):
    details = progress._failure_details(representation(message, chain=chain), Path("/owned"))
    assert details == {"failure_kind": kind, "failure_file": "core/tests/test_owned.py", "failure_line": 73}
    assert "private_value" not in json.dumps(details)


@pytest.mark.parametrize("path,line", [
    ("/other/private.py", 73), ("../private.py", 73), ("core/../private.py", 73),
    ("core/tests/bad\nname.py", 73), ("core/tests/" + "x" * 1024 + ".py", 73),
    ("core/tests/test_owned.py", True), ("core/tests/test_owned.py", 0),
    ("core/tests/test_owned.py", 10_000_001), ("private/config.json", 73),
])
def test_foreign_malformed_and_non_source_locations_are_not_emitted(path, line):
    assert progress._failure_details(representation("ValueError: canary", path, line), Path("/owned")) == {
        "failure_kind": "ValueError",
    }


def test_absolute_in_repo_location_is_made_relative():
    assert progress._failure_details(
        representation("ValueError: canary", "/owned/core/tests/test_owned.py"), Path("/owned"),
    )["failure_file"] == "core/tests/test_owned.py"


def test_missing_structured_crash_stays_unknown():
    value = representation("ValueError: canary")
    del value.reprcrash
    assert progress._failure_details(value, Path("/owned")) == {"failure_kind": "UNKNOWN"}


def test_unknown_or_hostile_representation_is_never_rendered_or_inspected():
    calls = []

    class Hostile:
        def __getattribute__(self, name):
            calls.append(name)
            raise KeyboardInterrupt

        def __str__(self):
            calls.append("str")
            raise SystemExit

        def __repr__(self):
            calls.append("repr")
            raise RuntimeError

    assert progress._failure_details(Hostile(), Path("/owned")) == {"failure_kind": "UNKNOWN"}
    assert calls == []


def test_string_subclasses_cannot_supply_rendering_callbacks():
    calls = []

    class HostileString(str):
        def __str__(self):
            calls.append("str")
            raise RuntimeError

        def partition(self, separator):
            calls.append("partition")
            raise RuntimeError

    value = representation("canary")
    value.reprcrash.message = HostileString("ValueError: canary")
    value.reprcrash.path = HostileString("core/tests/test_owned.py")
    assert progress._failure_details(value, Path("/owned")) == {"failure_kind": "UNKNOWN"}
    assert calls == []


def test_record_keeps_phase_outcome_duration_and_privacy(tmp_path, capsys):
    path = tmp_path / "progress.jsonl"
    path.write_text("")
    recorder = progress._Progress(path, object(), root=tmp_path)
    report = Report("core/tests/test_owned.py::test_owned", ("core/tests/test_owned.py", 0, "test_owned"),
                    {}, "failed", representation("AssertionError: CANARY_NOT_FOR_PROGRESS"), "call", duration=0.25)
    recorder.pytest_runtest_logreport(report)
    row, = [json.loads(line) for line in path.read_text().splitlines()]
    assert {k: row[k] for k in ("event", "when", "outcome", "duration")} == {
        "event": "report", "when": "call", "outcome": "failed", "duration": 0.25,
    }
    assert row["failure_kind"] == "AssertionError" and row["failure_line"] == 73
    assert "CANARY_NOT_FOR_PROGRESS" not in path.read_text() + capsys.readouterr().err


def test_existing_file_bound_truncates_without_replacing_outcomes(tmp_path, monkeypatch, capsys):
    path = tmp_path / "progress.jsonl"
    path.write_text("")
    recorder = progress._Progress(path, object())
    recorder.record("configure")
    prior = path.read_bytes()
    cap = len(prior)
    with monkeypatch.context() as patch:
        patch.setattr(progress, "_MAX_BYTES", cap)
        assert recorder.record("start", "core/tests/test_owned.py::test_owned") is None
        assert recorder.truncated is True
        assert recorder.dropped_events == 1

        def no_later_io(*args, **kwargs):
            raise AssertionError("truncated optional progress attempted further I/O")

        patch.setattr(progress.os, "open", no_later_io)
        patch.setattr(progress.os, "write", no_later_io)
        assert recorder.record("report", "core/tests/test_owned.py::test_owned", outcome="failed") is None
        assert recorder.record("sessionfinish", exitstatus=1) is None
        assert recorder.dropped_events == 3
    assert path.read_bytes() == prior
    assert path.stat().st_size == cap
    assert capsys.readouterr().err == (
        "[pytest-progress] diagnostics truncated; subsequent node attribution is incomplete\n"
    )


@pytest.mark.parametrize("workers", [0, 1], ids=["serial", "xdist-controller"])
def test_genuine_pytest_failures_keep_metadata_and_original_exit(tmp_path, workers):
    project = tmp_path / "project"
    tests = project / "core/tests"
    tests.mkdir(parents=True)
    (project / "pytest.ini").write_text("[pytest]\n")
    (tests / "test_owned.py").write_text('''import pytest
def test_assertion():
    assert 1 == 2, "CANARY_NOT_FOR_PROGRESS"
@pytest.fixture
def broken():
    raise ValueError("CANARY_NOT_FOR_PROGRESS")
def test_setup_error(broken):
    pass
def test_healthy():
    pass
''')
    path = tmp_path / "progress.jsonl"
    path.write_text("")
    command = [sys.executable, "-B", "-m", "pytest", "-p", "core.testing.pytest_progress",
               "-p", "no:cacheprovider", "--confcutdir=" + str(project),
               "--rootdir=" + str(project), "-c", str(project / "pytest.ini"), "-q"]
    if workers:
        command.extend(["-p", "xdist.plugin", "-n", str(workers), "--max-worker-restart=0"])
    env = dict(os.environ, PYTHONPATH=str(ROOT), PYTHONDONTWRITEBYTECODE="1",
               PYTEST_DISABLE_PLUGIN_AUTOLOAD="1", RAPTOR_PYTEST_PROGRESS=str(path))
    # This child project contains only the three self-authored inert cases
    # above. The outer qualification retains the repository's real guards.
    result = subprocess.run(command, cwd=project, env=env,
                            capture_output=True, text=True, timeout=7)
    assert result.returncode == 1, result.stdout + result.stderr
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    failures = [r for r in rows if r.get("outcome") == "failed"]
    assert len(failures) == 2
    assert {r["failure_kind"] for r in failures} == {"AssertionError", "ValueError"}
    assert {r["when"] for r in failures} == {"call", "setup"}
    assert all(r["failure_file"] == "core/tests/test_owned.py" and r["failure_line"] > 0 for r in failures)
    assert "CANARY_NOT_FOR_PROGRESS" not in path.read_text()
    assert all("failure_kind" not in r for r in rows if r.get("outcome") == "passed")
    assert sum(r["event"] == "configure" for r in rows) == 1
    assert next(r for r in rows if r["event"] == "sessionfinish")["exitstatus"] == 1
