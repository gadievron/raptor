"""Check reader cleanup when the manifest, macro configuration or generator output is a named pipe."""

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
            [sys.executable, '-I', str(script), str(root), str(tmp_path), error, stage, str(after)],
            timeout=40, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == expected


@pytest.mark.parametrize('error', ['RuntimeError', 'KeyboardInterrupt'])
@pytest.mark.parametrize('stage', ['start', 'join'])
@pytest.mark.parametrize('after', [False, True])
def test_actual_build_script_fifo_worker_fault_retires_before_peer_close(error, stage, after, tmp_path):
    _exercise(
        tmp_path, error, stage, after,
        child="_build_script_fifo_workers.py",
        expected="BUILD_SCRIPT_FIFO_WORKER_OK",
    )


def test_original_manifest_refusal_and_regular_build_script_control(tmp_path):
    _exercise(
        tmp_path, 'none', 'normal', False,
        child="_build_script_fifo_workers.py",
        expected="BUILD_SCRIPT_FIFO_WORKER_OK",
    )


@pytest.mark.parametrize('error', ['RuntimeError', 'KeyboardInterrupt'])
@pytest.mark.parametrize('stage', ['start', 'join'])
@pytest.mark.parametrize('after', [False, True])
def test_actual_macro_fifo_worker_fault_retires_before_peer_close(error, stage, after, tmp_path):
    _exercise(
        tmp_path, error, stage, after,
        child="_macro_fifo_workers.py",
        expected="MACRO_FIFO_WORKER_OK",
    )


def test_original_fifo_refusal_and_regular_file_control(tmp_path):
    _exercise(
        tmp_path, 'none', 'normal', False,
        child="_macro_fifo_workers.py",
        expected="MACRO_FIFO_WORKER_OK",
    )


@pytest.mark.parametrize('error', ['RuntimeError', 'KeyboardInterrupt'])
@pytest.mark.parametrize('stage', ['start', 'join'])
@pytest.mark.parametrize('after', [False, True])
def test_actual_perlasm_fifo_worker_fault_retires_before_peer_closes(error, stage, after, tmp_path):
    _exercise(
        tmp_path, error, stage, after,
        child="_perlasm_fifo_workers.py",
        expected="PERLASM_FIFO_WORKER_OK",
    )


def test_original_generator_fifo_refusal(tmp_path):
    _exercise(
        tmp_path, 'none', 'normal', False,
        child="_perlasm_fifo_workers.py",
        expected="PERLASM_FIFO_WORKER_OK",
    )
