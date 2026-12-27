"""Exercise the timing fetch/placement policy without contacting GitHub."""

from collections import Counter
import json
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch

import pytest

with patch.object(sys, "path", [str(Path(__file__).resolve().parents[1] / "scripts"), *sys.path]):
    import ci_test_timings as timings

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
for _module in ("ci_test_timings", "junit_durations", "test_scope"):
    assert Path(sys.modules[_module].__file__).resolve() == SCRIPTS / f"{_module}.py"


@pytest.fixture
def selected(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    directory = tmp_path / "core/tests"
    directory.mkdir(parents=True)
    files = [Path("core/tests/test_one.py"), Path("core/tests/test_two.py")]
    for path in files:
        path.write_text("")
    return files


def report(directory, module="core.tests.test_one", *, malformed=False):
    (directory / "results.xml").write_text(
        "not XML" if malformed else
        f'<testsuite><testcase classname="{module}" name="test_owned" time="2.5" /></testsuite>'
    )


@pytest.mark.parametrize("main_result", ["valid", "missing", "malformed", "unrelated"])
def test_prefers_current_main_and_falls_back_to_nightly(tmp_path, monkeypatch, selected, main_result):
    calls = []

    def gh(*args, **kwargs):
        calls.append(args)
        if args[0] == "api":
            endpoint = args[-1]
            assert "branch=main&status=success" in endpoint
            if "tests.yml/" in endpoint:
                assert "event=push" in endpoint
                return json.dumps({"workflow_runs": [{"id": 123}]})
            return json.dumps({"workflow_runs": [{"id": 100}]})
        run = args[2]
        directory = Path(args[args.index("--dir") + 1])
        if run == "123" and main_result == "missing":
            raise subprocess.CalledProcessError(1, args)
        if run == "123" and main_result == "unrelated":
            Path("core/tests/test_other.py").write_text("")
            report(directory, "core.tests.test_other")
        else:
            report(directory, malformed=run == "123" and main_result == "malformed")
        return ""

    monkeypatch.setattr(timings, "_gh", gh)
    assert timings.download_timings("owned/repo", tmp_path / "reports", selected) == {
        "core/tests/test_one.py": 2.5,
    }
    assert len(calls) == (2 if main_result == "valid" else 4)
    assert "pytest-fast-*" in calls[1]
    if main_result != "valid":
        assert "nightly-shuffled-fast-iter-*" in calls[-1]


def test_older_main_run_can_supply_missing_current_artifacts(tmp_path, monkeypatch, selected):
    downloads = []

    def gh(*args, **kwargs):
        if args[0] == "api":
            assert "tests.yml/" in args[-1]
            return json.dumps({"workflow_runs": [{"id": 123}, {"id": 122}]})
        downloads.append(args[2])
        if args[2] == "123":
            raise subprocess.TimeoutExpired(args, 45)
        report(Path(args[args.index("--dir") + 1]))
        return ""

    monkeypatch.setattr(timings, "_gh", gh)
    assert timings.download_timings("owned/repo", tmp_path / "reports", selected)
    assert downloads == ["123", "122"]


@pytest.mark.parametrize("payload", [[], None, {"workflow_runs": {}},
    {"workflow_runs": [{"id": True}, {"id": -1}, {"id": "123"}]}])
def test_bad_run_metadata_never_becomes_a_download(tmp_path, monkeypatch, selected, payload):
    def gh(*args, **kwargs):
        assert args[0] == "api"
        return json.dumps(payload)

    monkeypatch.setattr(timings, "_gh", gh)
    assert timings.download_timings("owned/repo", tmp_path / "reports", selected) == {}


@pytest.mark.parametrize("error", [KeyboardInterrupt, SystemExit])
def test_protected_stops_are_not_optional_timing_failures(tmp_path, monkeypatch, selected, error):
    def gh(*args, **kwargs):
        raise error

    monkeypatch.setattr(timings, "_gh", gh)
    with pytest.raises(error):
        timings.download_timings("owned/repo", tmp_path / "reports", selected)


def configure(tmp_path, monkeypatch, selected):
    matrix = tmp_path / "selected.json"
    matrix.write_text(json.dumps([{"batch": n, "files": str(p)} for n, p in enumerate(selected, 1)]))
    output = tmp_path / "outputs"
    for name, value in {"SELECTED_MATRIX_FILE": matrix, "RUNNER_TEMP": tmp_path,
                        "GITHUB_OUTPUT": output, "REPO": "owned/repo"}.items():
        monkeypatch.setenv(name, str(value))
    return matrix, output


def test_main_keeps_exact_selection_and_input_matrix(tmp_path, monkeypatch, selected):
    matrix, output = configure(tmp_path, monkeypatch, selected)
    before = matrix.read_bytes()
    monkeypatch.setattr(timings, "download_timings", lambda *args: {str(selected[0]): 2.5})
    assert timings.main() == 0
    placed = json.loads(output.read_text().removeprefix("python_matrix="))
    assert Counter(p for row in placed for p in row["files"].split()) == Counter(map(str, selected))
    assert matrix.read_bytes() == before


def test_no_timings_leaves_scope_output_unmodified(tmp_path, monkeypatch, selected):
    matrix, output = configure(tmp_path, monkeypatch, selected)
    before = matrix.read_bytes()
    monkeypatch.setattr(timings, "download_timings", lambda *args: {})
    assert timings.main() == 0
    assert not output.exists()
    assert matrix.read_bytes() == before


def test_inventory_mismatch_cannot_publish_a_narrowed_matrix(tmp_path, monkeypatch, selected):
    _, output = configure(tmp_path, monkeypatch, selected)
    monkeypatch.setattr(timings, "download_timings", lambda *args: {str(selected[0]): 2.5})
    monkeypatch.setattr(timings, "batch_matrix", lambda files, *, durations: [{"batch": 1, "files": str(files[0])}])
    with pytest.raises(ValueError, match="selected test-file inventory"):
        timings.main()
    assert not output.exists()


@pytest.mark.parametrize("files", ["", None, 12])
def test_invalid_matrix_files_do_not_trigger_network(tmp_path, monkeypatch, files):
    matrix = tmp_path / "selected.json"
    matrix.write_text(json.dumps([{"files": files}, {"files": "core/tests/test_other.py"}]))
    monkeypatch.setenv("SELECTED_MATRIX_FILE", str(matrix))
    monkeypatch.setattr(timings, "download_timings", lambda *args: pytest.fail("unexpected download"))
    assert timings.main() == 0


@pytest.mark.parametrize("previous", [None, "owned borrowed timing input"])
@pytest.mark.parametrize("failure_kind", ["none", "ordinary", "protected"])
def test_placement_preserves_callers_duration_setting(tmp_path, monkeypatch, selected, previous, failure_kind):
    import os

    configure(tmp_path, monkeypatch, selected)
    hints = {str(selected[0]): 2.5}
    monkeypatch.setattr(timings, "download_timings", lambda *args: hints)
    # Record the prior key even when absent, so a failed legacy call is rescued.
    monkeypatch.setenv("RAPTOR_TEST_DURATIONS", "owned setup marker")
    if previous is None:
        monkeypatch.delenv("RAPTOR_TEST_DURATIONS")
    else:
        monkeypatch.setenv("RAPTOR_TEST_DURATIONS", previous)
    original_batch = timings.batch_matrix
    failure = (RuntimeError("owned placement refusal") if failure_kind == "ordinary"
               else KeyboardInterrupt("owned placement stop") if failure_kind == "protected" else None)

    def place(files, **kwargs):
        if failure is not None:
            raise failure
        return original_batch(files, **kwargs)

    monkeypatch.setattr(timings, "batch_matrix", place)
    if failure is None:
        assert timings.main() == 0
    else:
        with pytest.raises(type(failure)) as caught:
            timings.main()
        assert caught.value is failure
    assert os.environ.get("RAPTOR_TEST_DURATIONS") == previous
    assert hints == {str(selected[0]): 2.5}


def test_placement_passes_existing_map_without_reloading_environment_file(tmp_path, monkeypatch, selected):
    configure(tmp_path, monkeypatch, selected)
    monkeypatch.setattr(timings, "download_timings", lambda *args: {str(selected[0]): 2.5})
    monkeypatch.setattr(sys.modules["test_scope"], "_load_duration_map",
                        lambda: pytest.fail("downloaded timing map reloaded through environment"))
    assert timings.main() == 0
