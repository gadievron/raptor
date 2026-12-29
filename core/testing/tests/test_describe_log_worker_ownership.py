"""Check that describe workers finish before their log handler retires."""

from pathlib import Path
import subprocess
import sys

import pytest

from core.testing.processes import run_in_process_group
from core.testing.standalone_cli import standalone_cli_env

pytestmark = pytest.mark.slow


def _run_describe_worker(
    tmp_path: Path, error: str, stage: str, after: bool,
    *, child: str, expected: str,
) -> None:
    root = Path(__file__).resolve().parents[3]
    script = Path(__file__).with_name(child)
    with standalone_cli_env() as env:
        result = run_in_process_group(
            [sys.executable, "-I", str(script), str(root), str(tmp_path), error, stage, str(after)],
            timeout=40, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == expected


@pytest.mark.parametrize('error', ['RuntimeError', 'KeyboardInterrupt'])
@pytest.mark.parametrize('stage', ['start', 'join'])
@pytest.mark.parametrize('after', [False, True])
def test_actual_worker_fault_stops_before_handler_retirement(error, stage, after, tmp_path):
    _run_describe_worker(
        tmp_path, error, stage, after,
        child="_describe_log_workers.py",
        expected="DESCRIBE_LOG_WORKER_OK",
    )


def test_original_log_record_survives_suppression_window(tmp_path):
    _run_describe_worker(
        tmp_path, 'none', 'normal', False,
        child="_describe_log_workers.py",
        expected="DESCRIBE_LOG_WORKER_OK",
    )


class TestProbeMessages:
    @pytest.mark.parametrize('error', ['RuntimeError', 'KeyboardInterrupt'])
    @pytest.mark.parametrize('stage', ['start', 'join'])
    @pytest.mark.parametrize('after', [False, True])
    def test_actual_worker_fault_stops_before_handler_retirement(self, error, stage, after, tmp_path):
        _run_describe_worker(
            tmp_path, error, stage, after,
            child="_describe_probe_workers.py",
            expected="DESCRIBE_PROBE_WORKER_OK",
        )

    def test_original_probe_lines_preserve_thread_scoped_filter(self, tmp_path):
        _run_describe_worker(
            tmp_path, 'none', 'normal', False,
            child="_describe_probe_workers.py",
            expected="DESCRIBE_PROBE_WORKER_OK",
        )
