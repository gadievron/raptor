"""Check temporary directory, descriptor and stream ownership during setup."""
import json
from pathlib import Path
import subprocess
import sys

import pytest

from core.testing.processes import run_in_process_group
from core.testing.standalone_cli import standalone_cli_env


def _read_setup_report(
    tmp_path: Path, script_name: str, arguments: tuple[str] | tuple[str, str],
) -> dict[str, object]:
    root = Path(__file__).resolve().parents[3]
    child_path = Path(__file__).with_name(script_name)
    result_path = tmp_path / "result.json"
    output, errors = tmp_path / "stdout.bin", tmp_path / "stderr.bin"
    with output.open("xb") as stdout, errors.open("xb") as stderr:
        with standalone_cli_env(env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "TZ": "UTC", "PYTHONFAULTHANDLER": "1"}) as env:
            runtime = tmp_path / "runtime"
            runtime.mkdir(mode=0o700)
            env["XDG_RUNTIME_DIR"] = str(runtime)
            result = run_in_process_group(
                [sys.executable, "-I", str(child_path), str(root),
                 *arguments, str(result_path)],
                timeout=20, env=env, cwd=root, stdin=subprocess.DEVNULL,
                stdout=stdout, stderr=stderr,
            )

    def bounded(path):
        with path.open("rb") as stream:
            value = stream.read(65537)
        assert len(value) <= 65536
        return value.decode("utf-8")

    message, error = bounded(output), bounded(errors)
    assert result.returncode == 0, error
    assert message == error == ""
    report = json.loads(bounded(result_path))
    return report


@pytest.mark.slow
@pytest.mark.parametrize("site", ["demotion", "landlock"])
@pytest.mark.parametrize("scenario", ["second-error", "second-interrupt", "healthy"])
def test_paired_directory_setup_owns_first_allocation(tmp_path, site, scenario):
    payload = _read_setup_report(
        tmp_path, "_paired_directory_setup_ownership.py", (site, scenario),
    )
    assert payload["site"] == site
    assert payload["scenario"] == scenario
    assert payload["primary_identity"] is (None if scenario == "healthy" else True)
    assert payload["remaining_before_rescue"] == (
        [False, False] if scenario == "healthy" else [False]
    )
    assert payload["scope"] == "selected allocation suffix only"
    assert payload["forbidden_attempts"] == []


@pytest.mark.slow
@pytest.mark.parametrize("mode", ["error", "healthy"])
def test_setup_error_retires_project_directory(tmp_path, mode):
    payload = _read_setup_report(
        tmp_path, "_project_case_setup_ownership.py", (mode,),
    )
    assert payload["mode"] == mode
    failed = mode == "error"
    assert payload["primary_identity"] is (True if failed else None)
    assert payload["directory_present_before_rescue"] is False
    assert payload["unittest_errors"] == int(failed)
    assert payload["body_calls"] == payload["teardown_calls"] == int(not failed)
    assert payload["path_effect_calls"] == 1
    assert payload["forbidden_attempts"] == []


def _read_file_setup_report(tmp_path: Path, mode: str, script_name: str) -> dict[str, object]:
    root = Path(__file__).resolve().parents[3]
    helper = Path(__file__).with_name(script_name)
    output, errors = tmp_path / "stdout.bin", tmp_path / "stderr.bin"
    result_path = tmp_path / "result.json"
    with output.open("xb") as stdout, errors.open("xb") as stderr:
        with standalone_cli_env(env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "TZ": "UTC"}) as env:
            result = run_in_process_group(
                [sys.executable, "-I", "-B", str(helper), str(root), mode, str(result_path)],
                timeout=20, env=env, cwd=root, stdin=subprocess.DEVNULL,
                stdout=stdout, stderr=stderr,
            )
    def bounded(path):
        with path.open("rb") as stream:
            value = stream.read(65537)
        assert len(value) <= 65536
        return value
    assert result.returncode == 0, bounded(errors).decode()
    assert bounded(output) == bounded(errors) == b""
    report = json.loads(bounded(result_path))
    assert report["mode"] == mode
    return report


def _check_path_error(report: dict[str, object], mode: str) -> None:
    assert report["outward_assertion"] is (mode == "path_error")
    assert report["path_error_context_identity"] is (True if mode == "path_error" else None)


@pytest.mark.slow
@pytest.mark.parametrize("mode", ["path_error", "healthy"])
def test_tempfile_view_path_setup_retires_allocation(tmp_path, mode):
    payload = _read_file_setup_report(tmp_path, mode, "_tempfile_view_path_ownership.py")
    _check_path_error(payload, mode)
    assert payload["owned_fd_closed_before_rescue"] and payload["owned_path_absent_before_rescue"]
    assert payload["source_close_calls"] == payload["source_unlink_calls"] == 1
    assert payload["source_body_unchanged_except_cleanup_registration"]
    assert payload["forbidden_attempts"] == [] and payload["independent_verified_rescue_complete"]


@pytest.mark.slow
@pytest.mark.parametrize("mode", ["path_error", "healthy"])
def test_tempfile_directory_path_setup_retires_allocation(tmp_path, mode):
    payload = _read_file_setup_report(tmp_path, mode, "_tempfile_directory_path_ownership.py")
    _check_path_error(payload, mode)
    assert payload["owned_directory_absent_before_rescue"]
    assert payload["source_removal_calls"] == 1
    assert payload["source_body_unchanged_except_cleanup_registration"]
    assert payload["forbidden_attempts"] == [] and payload["independent_verified_rescue_complete"]


def _run_path_setup(tmp_path: Path, scenario: str, script_name: str) -> dict[str, object]:
    candidate_report = _read_setup_report(tmp_path, script_name, (scenario, "candidate"))
    assert candidate_report["scenario"] == scenario
    assert candidate_report["expect"] == "candidate"
    return candidate_report


@pytest.mark.slow
@pytest.mark.parametrize("scenario", ["error", "interrupt", "success"])
def test_compile_grant_fixture_owns_work_directory(tmp_path, scenario):
    payload = _run_path_setup(tmp_path, scenario, "_compile_grant_fixture_ownership.py")
    assert payload["primary_identity"] is (None if scenario == "success" else True)
    assert payload["work_directory_remaining_before_rescue"] is False
    assert payload["cleanup_calls"] == 1
    assert payload["successful_yield_then_close"] is (scenario == "success")
    assert payload["forbidden_attempts"] == []


@pytest.mark.slow
@pytest.mark.parametrize("scenario", ["error", "interrupt", "after-close"])
def test_scan_result_path_is_owned_during_setup(tmp_path, scenario):
    payload = _run_path_setup(tmp_path, scenario, "_scan_result_setup_ownership.py")
    assert payload["primary_identity"] is True
    assert payload["owned_descriptor_closed"] is True
    assert payload["result_path_remaining_before_rescue"] is False
    assert payload["unlink_calls"] == 1
    assert payload["clock_hits"] == (["after-close"] if scenario == "after-close" else [])
    assert payload["forbidden_attempts"] == []


@pytest.mark.slow
@pytest.mark.parametrize("scenario", ["error", "interrupt", "success"])
def test_uds_directory_is_owned_during_setup(tmp_path, scenario):
    payload = _run_path_setup(tmp_path, scenario, "_uds_directory_setup_ownership.py")
    assert payload["primary_identity"] is (None if scenario == "success" else True)
    assert payload["selected_directory_remaining_before_rescue"] is False
    assert payload["allocation_count"] == 2
    assert payload["requested_directory_arguments"] == [None, "/tmp"]
    assert payload["first_long_directory_removed"] is True
    assert payload["cleanup_calls"] == 2
    assert payload["mode_effects"] == [0o700]
    assert payload["success_yield_then_close"] is (scenario == "success")
    assert payload["forbidden_attempts"] == []


@pytest.mark.slow
@pytest.mark.parametrize("site", ["debugger", "crash"])
def test_mode_interrupt_retires_unadopted_script(tmp_path, site):
    payload = _read_setup_report(
        tmp_path, "_debugger_mode_script_ownership.py", (site,),
    )
    assert payload["site"] == site
    assert payload["primary_identity"] is True
    assert payload["raw_descriptor_live_before_rescue"] is False
    assert payload["path_present_before_rescue"] is False
    assert payload["mode_effects"] == [0o600]
    assert payload["source_close_attempts"] == payload["source_unlink_attempts"] == 1
    assert payload["raw_descriptor_consumed_before_close"] is True
    assert payload["adoption_calls"] == 0
    assert payload["forbidden_attempts"] == []


@pytest.mark.slow
@pytest.mark.parametrize("stage", ["before", "after", "success"])
def test_setup_stream_is_closed_before_rescue(tmp_path, stage):
    payload = _read_setup_report(
        tmp_path, "_r2_session_fixture_ownership.py", (stage,),
    )
    assert payload["stage"] == stage
    assert payload["oracle_mode"] == "candidate-closed-before-rescue"
    assert payload["native_stream_open_before_rescue"] is False
    assert payload["primary_identity"] is (None if stage == "success" else True)
    assert payload["publication_names"] == {"before": [], "after": ["_spawn_r2"], "success": ["_spawn_r2", "scratch_dir"]}[stage]
    assert payload["consumer_body_attempts"] == []


@pytest.mark.slow
@pytest.mark.parametrize("mode", ["dup_error", "duplicate", "same"])
def test_reused_writer_callback_owns_duplication_setup(tmp_path, mode):
    payload = _read_file_setup_report(tmp_path, mode, "_reused_writer_dup2_ownership.py")
    assert payload["expected_exception"]
    assert payload["distinct_source_closed_before_rescue"] is (mode != "same")
    assert payload["source_close_calls"] == payload["duplicate_calls"] == int(mode != "same")
    assert payload["target_live_before_rescue"] is (mode != "dup_error")
    assert payload["borrowed_handoff_count"] == int(mode != "dup_error")
    assert payload["target_write_verified"] is (mode != "dup_error")
    assert payload["exact_callback_body"] and payload["pipe_process_body_excluded"]
    assert payload["forbidden_attempts"] == [] and payload["independent_verified_rescue_complete"]
