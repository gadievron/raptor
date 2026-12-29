"""Isolated unittest setup failures retire their temporary directories before rescue."""

import json
from pathlib import Path
import subprocess
import sys

import pytest

from core.testing.processes import run_in_process_group
from core.testing.standalone_cli import standalone_cli_env


def _check_setup_projection(tmp_path: Path, mode: str, script_name: str) -> dict[str, object]:
    root = Path(__file__).resolve().parents[3]
    helper = Path(__file__).with_name(script_name)
    result_path = tmp_path / "result.json"
    output, errors = tmp_path / "stdout.bin", tmp_path / "stderr.bin"
    with output.open("xb") as stdout, errors.open("xb") as stderr:
        with standalone_cli_env(env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "TZ": "UTC", "PYTHONFAULTHANDLER": "1"}) as env:
            runtime = tmp_path / "runtime"
            runtime.mkdir(mode=0o700)
            env["XDG_RUNTIME_DIR"] = str(runtime)
            result = run_in_process_group(
                [sys.executable, "-I", "-B", str(helper), str(root), mode, str(result_path)],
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
    payload = json.loads(bounded(result_path))
    assert payload["mode"] == mode
    failed = mode == "error"
    assert payload["primary_identity"] is (True if failed else None)
    assert payload["directory_present_before_rescue"] is False
    assert payload["unittest_errors"] == int(failed)
    assert payload["body_calls"] == payload["teardown_calls"] == int(not failed)
    assert payload["path_effect_calls"] == 1
    assert payload["forbidden_attempts"] == []
    return payload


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
