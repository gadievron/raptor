"""Check ownership of temporary audit files and observation logs during setup."""

import json
from pathlib import Path
import subprocess
import sys

import pytest

from core.testing.processes import run_in_process_group
from core.testing.standalone_cli import standalone_cli_env


def _read_setup_report(
    tmp_path: Path, script_name: str, scenario: str,
) -> dict[str, object]:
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
                [sys.executable, "-I", "-B", str(helper), str(root),
                 scenario, "candidate", str(result_path)],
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
    return payload


@pytest.mark.slow
@pytest.mark.parametrize("scenario", ["error", "interrupt", "success"])
def test_audit_fresh_file_is_owned_before_write(tmp_path, scenario):
    audit_report = _read_setup_report(
        tmp_path, "_audit_fresh_file_ownership.py", scenario,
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
    observation_report = _read_setup_report(
        tmp_path, "_observation_log_setup_ownership.py", scenario,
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
