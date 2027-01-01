"""Keep narrow selections cheap and broad selections bounded."""

import sys
import json
from pathlib import Path

import pytest

_original_sys_path = sys.path
try:
    sys.path = [str(Path(__file__).resolve().parents[1] / "scripts"), *_original_sys_path]
    import pytest_workers as workers

    _expected_tool = (Path(__file__).resolve().parents[1] / "scripts/pytest_workers.py").resolve()
    if workers.__file__ is None or Path(workers.__file__).resolve() != _expected_tool:
        raise ImportError("pytest_workers resolved outside the repository")
    if (workers.__spec__ is None or workers.__spec__.origin is None
            or Path(workers.__spec__.origin).resolve() != _expected_tool):
        raise ImportError("pytest_workers has a foreign import origin")
finally:
    sys.path = _original_sys_path



from _pytest._code.code import ExceptionChainRepr, ReprExceptionInfo, ReprFileLocation, ReprTraceback
from _pytest.reports import TestReport as Report
from core.testing import pytest_progress as progress

ROOT = Path(__file__).resolve().parents[2]
assert progress.__file__ is not None
assert Path(progress.__file__).resolve() == ROOT / "core/testing/pytest_progress.py"


def test_cases_from_one_file_stay_serial(tmp_path):
    source = tmp_path / "test_one.py"
    source.touch()
    assert workers.worker_count([f"{source}::test_a", f"{source}::test_b"]) == 0


def test_more_files_cannot_exceed_the_runner_limit(tmp_path):
    files = [tmp_path / f"test_{i}.py" for i in range(8)]
    for source in files:
        source.touch()
    assert workers.worker_count(list(map(str, files))) == 2
    assert workers.worker_count(list(map(str, files)), maximum=1) == 0


def test_directory_selections_allow_parallel_collection(tmp_path):
    assert workers.worker_count([str(tmp_path)]) == 2


def test_aliases_of_one_module_do_not_spawn_an_idle_worker(tmp_path, monkeypatch):
    source = tmp_path / "test_one.py"
    source.touch()
    monkeypatch.chdir(tmp_path)
    assert workers.worker_count([str(source), "./test_one.py"]) == 0


@pytest.mark.parametrize("targets,maximum", [([], 2), (["missing.py"], 2), (["."], 0)])
def test_invalid_plans_fail_instead_of_running_an_empty_selection(targets, maximum):
    with pytest.raises(ValueError):
        workers.worker_count(targets, maximum=maximum)


def _representation(message, path="core/tests/test_owned.py", line=73, *, chain=False):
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
    details = progress._failure_details(_representation(message, chain=chain), Path("/owned"))
    assert details == {"failure_kind": kind, "failure_file": "core/tests/test_owned.py", "failure_line": 73}
    assert "private_value" not in json.dumps(details)



@pytest.mark.parametrize("path,line", [
    ("/other/private.py", 73), ("../private.py", 73), ("core/../private.py", 73),
    ("core/tests/bad\nname.py", 73), ("core/tests/" + "x" * 1024 + ".py", 73),
    ("core/tests/test_owned.py", True), ("core/tests/test_owned.py", 0),
    ("core/tests/test_owned.py", 10_000_001), ("private/config.json", 73),
])
def test_foreign_malformed_and_non_source_locations_are_not_emitted(path, line):
    assert progress._failure_details(_representation("ValueError: canary", path, line), Path("/owned")) == {
        "failure_kind": "ValueError",
    }



def test_absolute_in_repo_location_is_made_relative():
    assert progress._failure_details(
        _representation("ValueError: canary", "/owned/core/tests/test_owned.py"), Path("/owned"),
    )["failure_file"] == "core/tests/test_owned.py"



def test_missing_structured_crash_stays_unknown():
    value = _representation("ValueError: canary")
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

    value = _representation("canary")
    value.reprcrash.message = HostileString("ValueError: canary")
    value.reprcrash.path = HostileString("core/tests/test_owned.py")
    assert progress._failure_details(value, Path("/owned")) == {"failure_kind": "UNKNOWN"}
    assert calls == []



def test_record_keeps_phase_outcome_duration_and_privacy(tmp_path, capsys):
    path = tmp_path / "progress.jsonl"
    path.write_text("")
    recorder = progress._Progress(path, object(), root=tmp_path)
    report = Report("core/tests/test_owned.py::test_owned", ("core/tests/test_owned.py", 0, "test_owned"),
                    {}, "failed", _representation("AssertionError: CANARY_NOT_FOR_PROGRESS"), "call", duration=0.25)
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

