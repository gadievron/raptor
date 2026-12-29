"""Check worker cleanup for checklist reads, tree copies, project markers and scratch removal."""

from pathlib import Path
import subprocess
import sys

import pytest

from core.testing.processes import run_in_process_group
from core.testing.standalone_cli import standalone_cli_env

pytestmark = pytest.mark.slow


def _exercise(
    tmp_path: Path, error: str, stage: str, after: bool, position: int | None = None,
    *, child: str, expected: str,
) -> None:
    root = Path(__file__).resolve().parents[3]
    script = Path(__file__).with_name(child)
    with standalone_cli_env() as env:
        args = [sys.executable, "-I", str(script), str(root), str(tmp_path), error, stage, str(after)]
        # Only the concurrent scratch cleanup worker selects a caller position.
        if position is not None:
            args.append(str(position))
        result = run_in_process_group(
            args, timeout=40, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == expected


@pytest.mark.parametrize('error', ['RuntimeError', 'KeyboardInterrupt'])
@pytest.mark.parametrize('stage', ['start', 'join'])
@pytest.mark.parametrize('after', [False, True])
def test_actual_fifo_worker_fault_retires_before_peer_closes(error, stage, after, tmp_path):
    _exercise(
        tmp_path, error, stage, after,
        child="_checklist_fifo_workers.py",
        expected="CHECKLIST_FIFO_WORKER_OK",
    )


def test_original_readerless_fifo_refusal(tmp_path):
    _exercise(
        tmp_path, 'none', 'normal', False,
        child="_checklist_fifo_workers.py",
        expected="CHECKLIST_FIFO_WORKER_OK",
    )


@pytest.mark.parametrize('error', ['RuntimeError', 'KeyboardInterrupt'])
@pytest.mark.parametrize('stage', ['start', 'join'])
@pytest.mark.parametrize('after', [False, True])
def test_checklist_reader_retires_after_caller_fault(tmp_path, error, stage, after):
    _exercise(
        tmp_path, error, stage, after,
        child="_checklist_reader_workers.py",
        expected="CHECKLIST_READER_WORKER_OK",
    )


def test_original_checklist_reader_contention_contract(tmp_path):
    _exercise(
        tmp_path, 'none', 'normal', False,
        child="_checklist_reader_workers.py",
        expected="CHECKLIST_READER_WORKER_OK",
    )


@pytest.mark.parametrize('error', ['RuntimeError', 'KeyboardInterrupt'])
@pytest.mark.parametrize('stage', ['start', 'join'])
@pytest.mark.parametrize('after', [False, True])
def test_copy_worker_retires_after_caller_fault(tmp_path, error, stage, after):
    _exercise(
        tmp_path, error, stage, after,
        child="_etc_copy_workers.py",
        expected="ETC_COPY_WORKER_OK",
    )


def test_original_fifo_copy_contract(tmp_path):
    _exercise(
        tmp_path, 'none', 'normal', False,
        child="_etc_copy_workers.py",
        expected="ETC_COPY_WORKER_OK",
    )


@pytest.mark.parametrize('stage', ['control-copy', 'control-link'])
def test_original_copy_permission_controls(tmp_path, stage):
    _exercise(
        tmp_path, 'none', stage, False,
        child="_etc_copy_workers.py",
        expected="ETC_COPY_WORKER_OK",
    )


@pytest.mark.parametrize('error', ['RuntimeError', 'KeyboardInterrupt'])
@pytest.mark.parametrize('stage', ['start', 'join'])
@pytest.mark.parametrize('after', [False, True])
def test_actual_project_pin_worker_fault_retires_before_fixture_cleanup(error, stage, after, tmp_path):
    _exercise(
        tmp_path, error, stage, after,
        child="_project_pin_workers.py",
        expected="PROJECT_PIN_WORKER_OK",
    )


def test_original_project_pin_marker_contention_and_rewrite(tmp_path):
    _exercise(
        tmp_path, 'none', 'normal', False,
        child="_project_pin_workers.py",
        expected="PROJECT_PIN_WORKER_OK",
    )


def test_existing_unlocked_rewrite_rejection_companion(tmp_path):
    _exercise(
        tmp_path, "none", "unlocked", False,
        child="_project_pin_workers.py",
        expected="PROJECT_PIN_WORKER_OK",
    )


@pytest.mark.parametrize('position', [0, 1])
@pytest.mark.parametrize('error', ['RuntimeError', 'KeyboardInterrupt'])
@pytest.mark.parametrize('stage', ['start', 'join'])
@pytest.mark.parametrize('after', [False, True])
def test_cleanup_callers_retire_after_caller_fault(tmp_path, error, stage, after, position):
    _exercise(
        tmp_path, error, stage, after, position,
        child="_scratch_cleanup_workers.py",
        expected="SCRATCH_CLEANUP_WORKER_OK",
    )


def test_original_concurrent_tree_cleanup_contract(tmp_path):
    _exercise(
        tmp_path, 'none', 'normal', False, 0,
        child="_scratch_cleanup_workers.py",
        expected="SCRATCH_CLEANUP_WORKER_OK",
    )
