"""Check how isolated tests restore borrowed logger, registry and environment state."""

import json
from pathlib import Path
import subprocess
import sys

import pytest

from core.testing.processes import run_in_process_group
from core.testing.standalone_cli import standalone_cli_env


def _read_guard_report(tmp_path: Path, mode: str, *, child: str) -> dict[str, object]:
    root = Path(__file__).resolve().parents[3]
    helper = Path(__file__).with_name(child)
    output, errors = tmp_path / "stdout.bin", tmp_path / "stderr.bin"
    result_path = tmp_path / "result.json"
    with output.open("xb") as stdout, errors.open("xb") as stderr:
        with standalone_cli_env(env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "TZ": "UTC"}) as env:
            result = run_in_process_group(
                [sys.executable, "-I", "-B", str(helper), str(root), mode, str(result_path)],
                timeout=20, env=env, cwd=root, stdin=subprocess.DEVNULL,
                stdout=stdout, stderr=stderr,
            )

    def bounded(path: Path) -> bytes:
        with path.open("rb") as stream:
            value = stream.read(65537)
        assert len(value) <= 65536
        return value

    assert result.returncode == 0, bounded(errors).decode()
    assert bounded(output) == bounded(errors) == b""
    report: dict[str, object] = json.loads(bounded(result_path))
    assert report["mode"] == mode
    return report


@pytest.mark.slow
@pytest.mark.parametrize("mode", ["present", "empty", "absent", "override", "error", "interrupt"])
def test_dispatcher_route_guard_outlives_body_undo(tmp_path, mode):
    payload = _read_guard_report(tmp_path, mode, child="_dispatcher_route_guard_owner.py")
    assert payload["selected_body_route_preserved"] and payload["expected_body_outcome_preserved"]
    assert payload["body_wrapper_drained_before_owner_exit"]
    assert payload["initial_presence_and_value_restored_before_rescue"]
    assert payload["late_body_undo_keeps_caller_environment"] and payload["native_fixture_strip_reached"]
    assert payload["provider_or_socket_never_used"]
    assert payload["forbidden_attempts"] == [] and payload["independent_environment_rescue_complete"]


@pytest.mark.slow
@pytest.mark.parametrize("mode", ["normal", "error", "interrupt", "override"])
def test_scorecard_guard_outlives_body_undo(tmp_path, mode):
    payload = _read_guard_report(tmp_path, mode, child="_scorecard_guard_owner.py")
    assert payload["guard_survives_body_undo"] and payload["expected_body_outcome_preserved"]
    assert payload["body_wrapper_drained_before_owner_exit"] and payload["late_body_undo_keeps_original"]
    assert payload["deliberate_body_override_supported"] and payload["guard_original_restored_before_rescue"]
    assert payload["borrowed_registry_identity_preserved"] and payload["actual_source_class_declaration"]
    assert payload["client_constructor_or_method_never_called"]
    assert payload["forbidden_attempts"] == [] and payload["independent_class_binding_rescue_complete"]


@pytest.mark.slow
@pytest.mark.parametrize("mode", ["root", "sdk", "named", "root_disabled"])
def test_logging_fixture_owns_manager_cache(tmp_path, mode):
    payload = _read_guard_report(tmp_path, mode, child="_logging_manager_cache_ownership.py")
    assert payload["borrowed_cache_preserved_before_rescue"] and payload["borrowed_cache_object_same"]
    assert payload["private_caches_invalidated"] and payload["disable_filtering_preserved"]
    assert payload["private_shapes_preserved"] and payload["owned_streams_closed_by_source"]
    assert payload["owned_helper_restored"]
    assert payload["forbidden_attempts"] == [] and payload["independent_identity_preserving_rescue_complete"]


@pytest.mark.slow
@pytest.mark.parametrize("mode", ["root", "named", "child", "root_disabled"])
def test_remaining_logging_fixture_owns_manager_cache(tmp_path, mode):
    payload = _read_guard_report(tmp_path, mode, child="_remaining_logger_manager_ownership.py")
    assert payload["borrowed_cache_preserved_before_rescue"] and payload["borrowed_cache_object_same"]
    assert payload["private_caches_invalidated"] and payload["disable_filtering_preserved"]
    assert payload["private_shapes_preserved"] and payload["owned_streams_closed_by_source"]
    assert payload["owned_helper_restored"]
    assert payload["forbidden_attempts"] == [] and payload["independent_identity_preserving_rescue_complete"]


@pytest.mark.slow
@pytest.mark.parametrize("mode", ["success", "error", "success_disabled", "error_disabled"])
def test_inline_health_callback_owns_manager_cache(tmp_path, mode):
    payload = _read_guard_report(tmp_path, mode, child="_inline_health_manager_ownership.py")
    assert payload["borrowed_cache_preserved_before_restoration"]
    assert payload["private_caches_invalidated"] and payload["disable_filtering_preserved"]
    assert payload["original_levels_and_shapes_restored"]
    assert payload["owned_stream_closed_by_source_helper"] and payload["original_source_cleanup_completed"]
    assert payload["forbidden_attempts"] == [] and payload["independent_identity_preserving_rescue_complete"]


@pytest.mark.slow
@pytest.mark.parametrize("mode", ["attach_error", "healthy", "body_error"])
def test_cli_handler_owns_attachment_boundary(tmp_path, mode):
    payload = _read_guard_report(tmp_path, mode, child="_cli_handler_attachment_ownership.py")
    assert payload["expected_exception_or_native_success"]
    assert payload["stream_fd_closed_before_rescue"] and payload["source_close_calls"] == 1
    assert payload["unattached_after_scope"] and payload["borrowed_root_list_restored"]
    assert payload["borrowed_handler_kept_open"] and payload["private_manager"]
    assert payload["full_selected_function"]
    assert payload["native_content_assertions_passed"] is (mode != "attach_error")
    assert payload["forbidden_attempts"] == [] and payload["independent_verified_rescue_complete"]


@pytest.mark.slow
@pytest.mark.parametrize("mode", ["setup_error", "healthy"])
def test_log_capture_owns_handler_before_setup(tmp_path, mode):
    payload = _read_guard_report(tmp_path, mode, child="_log_capture_setup_ownership.py")
    assert payload["primary_identity"] is (True if mode == "setup_error" else None)
    assert payload["owned_file_stream_closed_before_rescue"] and payload["source_close_calls"] == 1
    assert payload["stream_live_during_setup"] and payload["borrowed_closed_by_source_finally"]
    assert payload["private_publication_names"] == (["RaptorLogger"] if mode == "healthy" else [])
    assert payload["consumer_module_body_excluded"] and payload["opaque_receiver_not_inspected"]
    assert payload["forbidden_attempts"] == [] and payload["independent_verified_rescue_complete"]
