"""Check checklist reader and FIFO peer ownership during worker faults."""


from pathlib import Path
import subprocess
import sys

import pytest

from core.testing.processes import run_in_process_group
from core.testing.standalone_cli import standalone_cli_env

pytestmark = pytest.mark.slow


def _exercise(
    tmp_path: Path, error: str, stage: str, after: bool, *, child: str, expected: str,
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
