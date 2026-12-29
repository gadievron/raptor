"""Check isolated setup and cleanup of directories, file writers and lock holders."""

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
@pytest.mark.parametrize("mode", ["binding_error", "healthy"])
def test_compact_writer_fixture_owns_guard_before_setup(tmp_path, mode):
    payload = _read_holder_report(tmp_path, "_compact_writer_guard_setup_ownership.py", (mode,))
    assert payload["mode"] == mode and payload["expected_outcome_identity"]
    healthy = mode == "healthy"
    assert payload["yield_reached"] is payload["guard_live_at_yield"] is payload["dynamic_owned_then_retired"] is healthy
    assert payload["all_raw_descriptors_closed_before_rescue"] and payload["raw_guard_close_calls"] == 1
    assert payload["raw_dynamic_close_calls"] == int(healthy)
    assert payload["binding_calls"] == (["tempfile", "os"] if healthy else ["tempfile"])
    assert payload["private_bindings_restored"] and payload["generator_complete"]
    assert payload["guard_file_fixture_owned"] and payload["opaque_journal_prelude_excluded"]
    assert payload["close_order"] == (["dynamic", "guard"] if healthy else ["guard"])
    assert payload["independent_verified_rescue_complete"] and payload["forbidden_attempts"] == []


@pytest.mark.slow
@pytest.mark.parametrize("mode", ["wait_refusal", "healthy"])
def test_compaction_temp_callback_owns_descriptor_until_return(tmp_path, mode):
    payload = _read_holder_report(tmp_path, "_compaction_temp_handoff_ownership.py", (mode,))
    assert payload["mode"] == mode and payload["expected_outcome"]
    failed = mode == "wait_refusal"
    assert payload["actual_caller_assertion"] is failed
    assert payload["exact_tuple_live_handoff_before_caller_cleanup"] is (not failed)
    assert payload["descriptor_closed_before_rescue"] and payload["path_absent_before_rescue"]
    assert payload["fixture_close_calls"] == payload["fixture_unlink_calls"] == int(failed)
    assert payload["handoff_caller_retirement_calls"] == int(not failed)
    assert payload["signal_calls"] == payload["tracked_temp_paths"] == 1
    assert payload["wait_seconds_arguments"] == [5]
    assert payload["callback_order"] == (["close", "unlink"] if failed else [])
    assert payload["independent_verified_rescue_complete"]
    assert payload["forbidden_attempts"] == []


@pytest.mark.slow
@pytest.mark.parametrize("mode", ["error", "healthy"])
def test_telemetry_append_opener_owns_descriptor(tmp_path, mode):
    payload = _read_holder_report(tmp_path, "_telemetry_append_opener_ownership.py", (mode,))
    assert payload["mode"] == mode
    failed = mode == "error"
    assert payload["primary_identity"] is (True if failed else None)
    assert payload["allocation_calls"] == int(not failed)
    assert payload["stream_closed_before_rescue"] is (None if failed else True)
    assert payload["events"] == (["path_stream_open"] if failed else ["path_stream_open", "owned_hardened_path_open"])
    assert payload["forbidden_attempts"] == []
    assert payload["fixture_wrapper_closes"] == int(not failed)
    assert payload["constructor_seam_calls"] == 1
    assert payload["fixture_bindings_restored"] is True


@pytest.mark.slow
@pytest.mark.parametrize("mode", ["write_error", "healthy"])
def test_stale_audit_loop_owns_files_before_write(tmp_path, mode):
    payload = _read_holder_report(tmp_path, "_stale_audit_loop_ownership.py", (mode,))
    assert payload["mode"] == mode and payload["expected_outcome_identity"]
    count = 1 if mode == "write_error" else 3
    assert payload["allocations"] == payload["closed_incarnations"] == payload["write_attempts"] == count
    assert payload["all_descriptors_closed_before_rescue"] and payload["all_paths_absent_before_rescue"]
    assert payload["caller_unlink_attempts"] == count
    assert payload["caller_missing_unlinks"] == (0 if mode == "write_error" else 3)
    assert payload["written_bytes"] == ([] if mode == "write_error" else [2, 2, 2])
    assert payload["actual_sweep_calls"] == int(mode == "healthy")
    assert payload["actual_sweep_lstats"] == payload["actual_sweep_unlinks"] == (0 if mode == "write_error" else 3)
    assert payload["exact_import_bindings"] == 1
    assert payload["independent_verified_rescue_complete"]
    assert payload["forbidden_attempts"] == []


@pytest.mark.slow
@pytest.mark.parametrize("mode", ["path_error", "healthy"])
def test_observation_log_owns_allocation_before_path_conversion(tmp_path, mode):
    payload = _read_holder_report(tmp_path, "_frida_log_path_adoption_ownership.py", (mode,))
    assert payload["mode"] == mode and payload["expected_outcome_identity"]
    assert payload["fd_closed_before_rescue"] and payload["path_absent_before_rescue"]
    assert payload["caller_close_calls"] == payload["path_conversion_calls"] == 1
    assert payload["raw_unlink_calls"] == int(mode == "path_error")
    assert payload["success_transfer_then_caller_cleanup"] == int(mode == "healthy")
    assert payload["written_text"] == ("owned-call\nowned-return" if mode == "healthy" else None)
    assert payload["independent_verified_rescue_complete"]
    assert payload["forbidden_attempts"] == []


@pytest.mark.slow
@pytest.mark.parametrize("scenario", ["error", "interrupt", "success"])
def test_audit_fresh_file_is_owned_before_write(tmp_path, scenario):
    audit_report = _read_holder_report(
        tmp_path, "_audit_fresh_file_ownership.py", (scenario, "candidate"),
    )
    assert audit_report["scenario"] == scenario
    assert audit_report["expect"] == "candidate"
    assert audit_report["primary_identity"] is (None if scenario == "success" else True)
    assert audit_report["descriptor_close_calls"] == 1
    assert audit_report["written_bytes"] == [2]
    assert audit_report["path_remaining_before_rescue"] is False
    assert audit_report["descriptor_open_before_rescue"] is False
    assert audit_report["unlink_calls"] == 1
    assert len(audit_report["setup_observations"]) == (1 if scenario == "success" else 0)
    assert audit_report["forbidden_attempts"] == []


@pytest.mark.slow
@pytest.mark.parametrize("scenario", ["error", "interrupt", "success"])
def test_observation_log_is_owned_before_return(tmp_path, scenario):
    observation_report = _read_holder_report(
        tmp_path, "_observation_log_setup_ownership.py", (scenario, "candidate"),
    )
    assert observation_report["scenario"] == scenario
    assert observation_report["expect"] == "candidate"
    assert observation_report["primary_identity"] is (None if scenario == "success" else True)
    assert observation_report["descriptor_close_calls"] == 1
    assert observation_report["actual_written_text"] == ["owned-call\nowned-return"]
    assert observation_report["path_remaining_before_rescue"] is False
    assert observation_report["unlink_calls"] == 1
    assert observation_report["success_transfer_then_caller_cleanup"] is (scenario == "success")
    assert observation_report["forbidden_attempts"] == []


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


def _check_setup_projection(tmp_path: Path, mode: str, script_name: str) -> dict[str, object]:
    directory_report = _read_holder_report(tmp_path, script_name, (mode,))
    assert directory_report["mode"] == mode
    failed = mode == "error"
    assert directory_report["primary_identity"] is (True if failed else None)
    assert directory_report["directory_present_before_rescue"] is False
    assert directory_report["unittest_errors"] == int(failed)
    assert directory_report["body_calls"] == directory_report["teardown_calls"] == int(not failed)
    assert directory_report["path_effect_calls"] == 1
    assert directory_report["forbidden_attempts"] == []
    return directory_report


@pytest.mark.slow
@pytest.mark.parametrize("mode", ["error", "healthy"])
def test_setup_error_retires_gateway_directory(tmp_path, mode):
    gateway = _check_setup_projection(tmp_path, mode, "_gateway_setup_ownership.py")
    failed = mode == "error"
    assert gateway["config_instance_constructed"] is (not failed)
    assert gateway["owned_fixture_marker_created"] is (not failed)


@pytest.mark.slow
@pytest.mark.parametrize("mode", ["error", "healthy"])
def test_setup_error_retires_sage_bash_directory(tmp_path, mode):
    _check_setup_projection(tmp_path, mode, "_sage_bash_case_setup_ownership.py")


@pytest.mark.slow
@pytest.mark.parametrize("mode", ["error", "healthy"])
def test_setup_error_retires_sage_reviewer_directory(tmp_path, mode):
    _check_setup_projection(tmp_path, mode, "_sage_reviewer_case_setup_ownership.py")


@pytest.mark.slow
@pytest.mark.parametrize("mode", ["error", "healthy"])
def test_setup_error_retires_sca_wrapper_directory(tmp_path, mode):
    _check_setup_projection(tmp_path, mode, "_sca_wrapper_case_setup_ownership.py")


@pytest.mark.slow
@pytest.mark.parametrize("mode", ["error", "healthy"])
def test_setup_error_retires_resume_fingerprint_directory(tmp_path, mode):
    _check_setup_projection(tmp_path, mode, "_resume_fingerprint_setup_ownership.py")


@pytest.mark.slow
@pytest.mark.parametrize("mode", ["error", "healthy"])
def test_setup_error_retires_resume_seed_directory(tmp_path, mode):
    _check_setup_projection(tmp_path, mode, "_resume_seed_setup_ownership.py")
