"""Check worker cleanup during throttle acquisition, signaling and cooldown restoration."""

from pathlib import Path
import subprocess
import sys

import pytest

from core.testing.processes import run_in_process_group
from core.testing.standalone_cli import standalone_cli_env

pytestmark = pytest.mark.slow
METHODS = ['test_limits_concurrency', 'test_respects_throttle_down']


def _exercise(
    tmp_path: Path, error: str, position: int, after: bool, stage: str,
    *, child: str, expected: str, method: str | None = None,
) -> None:
    root = Path(__file__).resolve().parents[3]
    script = Path(__file__).with_name(child)
    # Only the acquisition worker selects a test method.
    method_args = () if method is None else (method,)
    with standalone_cli_env() as env:
        result = run_in_process_group(
            [sys.executable, '-I', str(script), str(root), str(tmp_path), error, *method_args, str(position), str(after), stage],
            timeout=40, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == expected


@pytest.mark.parametrize('error', ['RuntimeError', 'KeyboardInterrupt'])
@pytest.mark.parametrize('position', [0, 1])
@pytest.mark.parametrize('after', [False, True])
@pytest.mark.parametrize('stage', ['start', 'join'])
def test_actual_restore_worker_fault_releases_holder_and_waiter(error, position, after, stage, tmp_path):
    _exercise(
        tmp_path, error, position, after, stage,
        child="_throttle_restore_workers.py",
        expected="THROTTLE_RESTORE_WORKER_OK",
    )


def test_original_clock_restore_admits_waiter_before_slot_release(tmp_path):
    _exercise(
        tmp_path, 'none', 0, False, 'normal',
        child="_throttle_restore_workers.py",
        expected="THROTTLE_RESTORE_WORKER_OK",
    )


@pytest.mark.parametrize('error', ['RuntimeError', 'KeyboardInterrupt'])
@pytest.mark.parametrize('position', [0, 2, 3])
@pytest.mark.parametrize('after', [False, True])
@pytest.mark.parametrize('stage', ['start', 'join'])
def test_actual_signal_worker_fault_retires_started_threads(error, position, after, stage, tmp_path):
    _exercise(
        tmp_path, error, position, after, stage,
        child="_throttle_signal_workers.py",
        expected="THROTTLE_SIGNAL_WORKER_OK",
    )


def test_original_four_workers_preserve_all_two_hundred_signals(tmp_path):
    _exercise(
        tmp_path, 'none', 0, False, 'normal',
        child="_throttle_signal_workers.py",
        expected="THROTTLE_SIGNAL_WORKER_OK",
    )


@pytest.mark.parametrize('method', METHODS)
@pytest.mark.parametrize('error', ['RuntimeError', 'KeyboardInterrupt'])
@pytest.mark.parametrize('position', [0, 3, 5])
@pytest.mark.parametrize('after', [False, True])
@pytest.mark.parametrize('stage', ['start', 'join'])
def test_actual_acquire_worker_fault_retires_started_threads(method, error, position, after, stage, tmp_path):
    _exercise(
        tmp_path, error, position, after, stage,
        child="_throttle_acquire_workers.py",
        expected="THROTTLE_ACQUIRE_WORKER_OK",
        method=method,
    )


@pytest.mark.parametrize('method', METHODS)
def test_original_six_workers_preserve_concurrency_assertions(method, tmp_path):
    _exercise(
        tmp_path, 'none', 0, False, 'normal',
        child="_throttle_acquire_workers.py",
        expected="THROTTLE_ACQUIRE_WORKER_OK",
        method=method,
    )
