"""Check FIFO descriptor ownership during both setup and finalization."""

import json
from pathlib import Path
import subprocess
import sys

import pytest

from core.testing.processes import run_in_process_group
from core.testing.standalone_cli import standalone_cli_env


def _run_fifo_case(tmp_path: Path, mode: str, *, child: str) -> dict[str, object]:
    root = Path(__file__).resolve().parents[3]
    helper = Path(__file__).with_name(child)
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
                [sys.executable, "-I", "-B", str(helper), str(root), mode, str(result_path)],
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
@pytest.mark.parametrize("mode", ["holder_error", "healthy_close"])
def test_fifo_fixture_closes_victim_after_holder_close_error(tmp_path, mode):
    payload = _run_fifo_case(tmp_path, mode, child="_atomic_fifo_finalizer_ownership.py")
    assert payload["mode"] == mode and payload["expected_error_identity"]
    assert payload["setup_primary_context_identity"] == (mode == "holder_error")
    assert payload["both_fds_closed_before_rescue"]
    assert payload["caller_holder_close_calls"] == payload["caller_victim_close_calls"] == 1
    assert payload["independent_verified_rescue_complete"]
    assert payload["forbidden_attempts"] == []


@pytest.mark.slow
@pytest.mark.parametrize("mode", ["second_open", "event_checkpoint"])
def test_fifo_fixture_owns_first_descriptor_during_setup(tmp_path, mode):
    payload = _run_fifo_case(tmp_path, mode, child="_atomic_fifo_second_open_ownership.py")
    assert payload["mode"] == mode and payload["primary_identity"]
    assert payload["all_owned_fds_closed_before_rescue"]
    assert payload["actual_open_count"] == payload["caller_close_calls"] == (1 if mode == "second_open" else 2)
    assert payload["independent_verified_rescue_complete"]
    assert payload["forbidden_attempts"] == []
