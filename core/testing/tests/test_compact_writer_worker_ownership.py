"""Check worker retirement for file, logging and borrowed thread fixtures."""

from pathlib import Path
import subprocess
import sys

import pytest

from core.testing.processes import run_in_process_group
from core.testing.standalone_cli import standalone_cli_env

pytestmark = pytest.mark.slow


def _run_cleanup_worker(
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
def test_actual_compact_writer_fault_retires_before_fixture_cleanup(error, stage, after, tmp_path):
    _run_cleanup_worker(
        tmp_path, error, stage, after,
        child="_compact_writer_workers.py",
        expected="COMPACT_WRITER_WORKER_OK",
    )


def test_original_active_staging_file_survives_cache_reap(tmp_path):
    _run_cleanup_worker(
        tmp_path, 'none', 'normal', False,
        child="_compact_writer_workers.py",
        expected="COMPACT_WRITER_WORKER_OK",
    )


@pytest.mark.parametrize('error', ['RuntimeError', 'KeyboardInterrupt'])
@pytest.mark.parametrize('stage', ['start', 'join'])
@pytest.mark.parametrize('after', [False, True])
def test_actual_sweep_worker_fault_closes_holder_and_retires_worker(error, stage, after, tmp_path):
    _run_cleanup_worker(
        tmp_path, error, stage, after,
        child="_journal_sweep_workers.py",
        expected="JOURNAL_SWEEP_WORKER_OK",
    )


def test_original_real_held_lock_refusal_and_index_assertions(tmp_path):
    _run_cleanup_worker(
        tmp_path, 'none', 'normal', False,
        child="_journal_sweep_workers.py",
        expected="JOURNAL_SWEEP_WORKER_OK",
    )


@pytest.mark.parametrize('error', ['RuntimeError', 'KeyboardInterrupt'])
@pytest.mark.parametrize('stage', ['start', 'join'])
@pytest.mark.parametrize('after', [False, True])
def test_actual_worker_fault_stops_before_handler_retirement(error, stage, after, tmp_path):
    _run_cleanup_worker(
        tmp_path, error, stage, after,
        child="_describe_log_workers.py",
        expected="DESCRIBE_LOG_WORKER_OK",
    )


def test_original_log_record_survives_suppression_window(tmp_path):
    _run_cleanup_worker(
        tmp_path, 'none', 'normal', False,
        child="_describe_log_workers.py",
        expected="DESCRIBE_LOG_WORKER_OK",
    )


class TestProbeMessages:
    @pytest.mark.parametrize('error', ['RuntimeError', 'KeyboardInterrupt'])
    @pytest.mark.parametrize('stage', ['start', 'join'])
    @pytest.mark.parametrize('after', [False, True])
    def test_actual_worker_fault_stops_before_handler_retirement(self, error, stage, after, tmp_path):
        _run_cleanup_worker(
            tmp_path, error, stage, after,
            child="_describe_probe_workers.py",
            expected="DESCRIBE_PROBE_WORKER_OK",
        )

    def test_original_probe_lines_preserve_thread_scoped_filter(self, tmp_path):
        _run_cleanup_worker(
            tmp_path, 'none', 'normal', False,
            child="_describe_probe_workers.py",
            expected="DESCRIBE_PROBE_WORKER_OK",
        )


@pytest.mark.parametrize('error', ['RuntimeError', 'KeyboardInterrupt'])
@pytest.mark.parametrize('stage', ['start', 'join'])
@pytest.mark.parametrize('after', [False, True])
def test_actual_borrowed_setup_worker_retires_on_lifecycle_fault(error, stage, after, tmp_path):
    _run_cleanup_worker(
        tmp_path, error, stage, after,
        child="_borrowed_worker_owner.py",
        expected="BORROWED_WORKER_OWNER_OK",
    )


@pytest.mark.parametrize('finish', ['normal', 'error', 'interrupt'])
@pytest.mark.parametrize('cleanup', ['none', 'release', 'join'])
@pytest.mark.parametrize('count', [1, 3])
def test_original_owned_and_borrowed_group_controls(finish, cleanup, count, tmp_path):
    _run_cleanup_worker(
        tmp_path, 'none', f'control-{finish}-{cleanup}-{count}', False,
        child="_borrowed_worker_owner.py",
        expected="BORROWED_WORKER_OWNER_OK",
    )
