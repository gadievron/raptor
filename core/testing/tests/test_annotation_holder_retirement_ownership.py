"""Check worker and file descriptor cleanup when holder operations fail."""

import json
from pathlib import Path
import subprocess
import sys

import pytest

from core.testing.processes import run_in_process_group
from core.testing.standalone_cli import standalone_cli_env


def _read_holder_report(
    tmp_path: Path, script_name: str, arguments: tuple[str] | tuple[str, str],
) -> dict[str, object]:
    root = Path(__file__).resolve().parents[3]
    helper = Path(__file__).with_name(script_name)
    result_path = tmp_path / "result.json"
    output, errors = tmp_path / "stdout.bin", tmp_path / "stderr.bin"
    with output.open("xb") as stdout, errors.open("xb") as stderr:
        with standalone_cli_env(
            env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "TZ": "UTC", "PYTHONFAULTHANDLER": "1"}
        ) as env:
            runtime = tmp_path / "runtime"
            runtime.mkdir(mode=0o700)
            env["XDG_RUNTIME_DIR"] = str(runtime)
            result = run_in_process_group(
                [sys.executable, "-I", "-B", str(helper), str(root), *arguments, str(result_path)],
                timeout=20, env=env, cwd=root, stdin=subprocess.DEVNULL,
                stdout=stdout, stderr=stderr,
            )

    def bounded(path: Path) -> str:
        with path.open("rb") as stream:
            value = stream.read(65537)
        assert len(value) <= 65536
        return value.decode("utf-8")

    message, error = bounded(output), bounded(errors)
    assert result.returncode == 0, error
    assert message == error == ""
    report: dict[str, object] = json.loads(bounded(result_path))
    return report


@pytest.mark.slow
@pytest.mark.parametrize("mode", ["error", "interrupt"])
def test_holder_close_error_still_joins_worker(tmp_path, mode):
    annotation_report = _read_holder_report(
        tmp_path, "_annotation_holder_retirement.py", (mode,),
    )
    assert annotation_report["mode"] == mode
    assert annotation_report["close_secondary_identity"] and annotation_report["start_primary_context_identity"]
    assert annotation_report["actual_close_calls"] == annotation_report["caller_join_calls"] == 1
    assert annotation_report["worker_alive_before_rescue"] is False
    assert annotation_report["fd_closed_before_rescue"] is True
    assert annotation_report["independent_worker_rescue_complete"] is True
    assert annotation_report["forbidden_attempts"] == []


@pytest.mark.slow
@pytest.mark.parametrize("case", ["store", "journal"])
@pytest.mark.parametrize("mode", ["error", "interrupt"])
def test_coverage_holder_close_error_still_joins_worker(tmp_path, case, mode):
    coverage_report = _read_holder_report(
        tmp_path, "_coverage_holder_retirement.py", (case, mode),
    )
    assert coverage_report["mode"] == mode
    assert coverage_report["close_secondary_identity"] and coverage_report["start_primary_context_identity"]
    assert coverage_report["case"] == case
    assert coverage_report["holder_close_calls"] == coverage_report["caller_join_calls"] == 1
    assert coverage_report["worker_alive_before_rescue"] is False
    assert coverage_report["holder_fd_closed_before_rescue"] is True
    assert coverage_report["initial_file_context_closes"] == int(case == "journal")
    assert coverage_report["actual_entry_calls"] == coverage_report["declared_append_calls"] == (2 if case == "journal" else 0)
    assert coverage_report["independent_worker_rescue_complete"] is True
    assert coverage_report["owned_data_module_restored"] is True
    assert coverage_report["forbidden_attempts"] == []


@pytest.mark.slow
@pytest.mark.parametrize("mode", ["error", "interrupt"])
def test_metadata_holder_close_error_still_joins_worker(tmp_path, mode):
    metadata_report = _read_holder_report(
        tmp_path, "_metadata_holder_retirement.py", (mode,),
    )
    assert metadata_report["mode"] == mode
    assert metadata_report["close_secondary_identity"] and metadata_report["start_primary_context_identity"]
    assert metadata_report["actual_close_calls"] == metadata_report["caller_join_calls"] == 1
    assert metadata_report["worker_alive_before_rescue"] is False
    assert metadata_report["fd_closed_before_rescue"] is True
    assert metadata_report["independent_worker_rescue_complete"] is True
    assert metadata_report["forbidden_attempts"] == []


@pytest.mark.slow
@pytest.mark.parametrize("mode", ["holder_error", "healthy_close"])
def test_fifo_fixture_closes_victim_after_holder_close_error(tmp_path, mode):
    payload = _read_holder_report(tmp_path, "_atomic_fifo_finalizer_ownership.py", (mode,))
    assert payload["mode"] == mode and payload["expected_error_identity"]
    assert payload["setup_primary_context_identity"] == (mode == "holder_error")
    assert payload["both_fds_closed_before_rescue"]
    assert payload["caller_holder_close_calls"] == payload["caller_victim_close_calls"] == 1
    assert payload["independent_verified_rescue_complete"]
    assert payload["forbidden_attempts"] == []


@pytest.mark.slow
@pytest.mark.parametrize("mode", ["second_open", "event_checkpoint"])
def test_fifo_fixture_owns_first_descriptor_during_setup(tmp_path, mode):
    payload = _read_holder_report(tmp_path, "_atomic_fifo_second_open_ownership.py", (mode,))
    assert payload["mode"] == mode and payload["primary_identity"]
    assert payload["all_owned_fds_closed_before_rescue"]
    assert payload["actual_open_count"] == payload["caller_close_calls"] == (1 if mode == "second_open" else 2)
    assert payload["independent_verified_rescue_complete"]
    assert payload["forbidden_attempts"] == []
