"""Check thread cleanup during store, summary and watchdog fixture failures."""

from pathlib import Path
import subprocess
import sys

import pytest

from core.testing.processes import run_in_process_group
from core.testing.standalone_cli import standalone_cli_env

pytestmark = pytest.mark.slow
METHODS = ['test_persist_waits_for_lock_then_merges', 'test_annotation_promotion_waits_for_lock']


def _exercise(
    tmp_path: Path, error: str, mode: str, stage: str, after: bool, *, child: str, expected: str,
) -> None:
    root = Path(__file__).resolve().parents[3]
    script = Path(__file__).with_name(child)
    with standalone_cli_env() as env:
        result = run_in_process_group(
            [sys.executable, "-I", str(script), str(root), str(tmp_path), error, mode, stage, str(after)],
            timeout=40, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == expected


@pytest.mark.parametrize('method', METHODS)
@pytest.mark.parametrize('error', ['RuntimeError', 'KeyboardInterrupt'])
@pytest.mark.parametrize('after', [False, True])
@pytest.mark.parametrize('stage', ['start', 'join'])
def test_worker_fault_retires_before_method_returns(method, error, after, stage, tmp_path):
    _exercise(
        tmp_path, error, method, stage, after,
        child="_iris_store_workers.py",
        expected="IRIS_WORKER_OK",
    )


@pytest.mark.parametrize('method', METHODS)
def test_original_real_store_lock_and_merge_assertions(method, tmp_path):
    _exercise(
        tmp_path, 'none', method, 'normal', False,
        child="_iris_store_workers.py",
        expected="IRIS_WORKER_OK",
    )


@pytest.mark.parametrize('mode', ['regression', 'normal', 'regular'] + [f'{stage}-{timing}-{error}' for stage in ('start', 'join') for timing in ('before', 'after') for error in ('RuntimeError', 'KeyboardInterrupt')])
def test_summary_fifo_reader_is_retired(tmp_path, mode):
    root = Path(__file__).resolve().parents[3]
    fifo_script = Path(__file__).with_name('_summary_fifo_workers.py')
    with standalone_cli_env() as env:
        result = run_in_process_group([sys.executable, '-I', '-B', str(fifo_script), str(root), str(tmp_path), mode], timeout=40, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == 'SUMMARY_FIFO_WORKER_OK'


@pytest.mark.parametrize('mode', ['state', 'denials'])
@pytest.mark.parametrize('error', ['RuntimeError', 'KeyboardInterrupt'])
@pytest.mark.parametrize('stage', ['start', 'join'])
@pytest.mark.parametrize('after', [False, True])
def test_summary_callers_retire_after_caller_fault(tmp_path, error, mode, stage, after):
    _exercise(
        tmp_path, error, mode, stage, after,
        child="_summary_thread_workers.py",
        expected="SUMMARY_THREAD_WORKER_OK",
    )


@pytest.mark.parametrize('mode', ['state', 'denials'])
def test_original_summary_concurrency_contract(tmp_path, mode):
    _exercise(
        tmp_path, 'none', mode, 'normal', False,
        child="_summary_thread_workers.py",
        expected="SUMMARY_THREAD_WORKER_OK",
    )


@pytest.mark.parametrize('mode', ['change', 'orphaned'])
@pytest.mark.parametrize('error', ['RuntimeError', 'KeyboardInterrupt'])
@pytest.mark.parametrize('stage', ['start', 'join'])
@pytest.mark.parametrize('after', [False, True])
def test_actual_watchdog_worker_fault_retires_before_bindings_restore(mode, error, stage, after, tmp_path):
    _exercise(
        tmp_path, error, mode, stage, after,
        child="_watchdog_trigger_workers.py",
        expected="WATCHDOG_TRIGGER_WORKER_OK",
    )


@pytest.mark.parametrize('mode', ['change', 'orphaned'])
def test_original_recorded_watchdog_trigger(mode, tmp_path):
    _exercise(
        tmp_path, 'none', mode, 'normal', False,
        child="_watchdog_trigger_workers.py",
        expected="WATCHDOG_TRIGGER_WORKER_OK",
    )


@pytest.mark.parametrize('control', ['premature-action', 'missing-action'])
def test_existing_assertion_failure_controls(control, tmp_path):
    _exercise(
        tmp_path, 'none', 'control', control, False,
        child="_watchdog_trigger_workers.py",
        expected="WATCHDOG_TRIGGER_WORKER_OK",
    )
