"""Check worker cleanup around shared prompts, neutral directories and initial egress setup."""

from pathlib import Path
import subprocess
import sys

import pytest

from core.testing.processes import run_in_process_group
from core.testing.standalone_cli import standalone_cli_env

pytestmark = pytest.mark.slow


def _exercise(
    tmp_path: Path, error: str, stage: str, after: bool, last_arg: int | str | None = None,
    *, child: str, expected: str,
) -> None:
    root = Path(__file__).resolve().parents[3]
    script = Path(__file__).with_name(child)
    with standalone_cli_env() as env:
        args = [sys.executable, "-I", str(script), str(root), str(tmp_path), error, stage, str(after)]
        # Prompt workers take a position, egress workers an inherited state.
        if last_arg is not None:
            args.append(str(last_arg))
        result = run_in_process_group(
            args, timeout=40, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == expected


@pytest.mark.parametrize('position', [0, 7])
@pytest.mark.parametrize('error', ['RuntimeError', 'KeyboardInterrupt'])
@pytest.mark.parametrize('stage', ['start', 'join'])
@pytest.mark.parametrize('after', [False, True])
def test_prompt_file_users_retire_after_caller_fault(tmp_path, error, stage, after, position):
    _exercise(
        tmp_path, error, stage, after, position,
        child="_cc_prompt_file_workers.py",
        expected="CC_PROMPT_FILE_WORKER_OK",
    )


def test_original_shared_prompt_file_contract(tmp_path):
    _exercise(
        tmp_path, 'none', 'normal', False, 0,
        child="_cc_prompt_file_workers.py",
        expected="CC_PROMPT_FILE_WORKER_OK",
    )


@pytest.mark.parametrize('error', ['RuntimeError', 'KeyboardInterrupt'])
@pytest.mark.parametrize('stage', ['start', 'join'])
@pytest.mark.parametrize('after', [False, True])
def test_neutral_cwd_callers_retire_after_caller_fault(tmp_path, error, stage, after):
    _exercise(
        tmp_path, error, stage, after,
        child="_neutral_cwd_workers.py",
        expected="NEUTRAL_CWD_WORKER_OK",
    )


def test_neutral_cwd_first_call_race_preserves_one_private_directory(tmp_path):
    _exercise(
        tmp_path, 'none', 'normal', False,
        child="_neutral_cwd_workers.py",
        expected="NEUTRAL_CWD_WORKER_OK",
    )


def test_existing_private_directory_contract(tmp_path):
    _exercise(
        tmp_path, 'none', 'control', False,
        child="_neutral_cwd_workers.py",
        expected="NEUTRAL_CWD_WORKER_OK",
    )


@pytest.mark.parametrize('error', ['RuntimeError', 'KeyboardInterrupt'])
@pytest.mark.parametrize('stage', ['start', 'join'])
@pytest.mark.parametrize('after', [False, True])
def test_egress_callers_retire_after_caller_fault(tmp_path, error, stage, after):
    _exercise(
        tmp_path, error, stage, after, "borrowed",
        child="_egress_first_call_workers.py",
        expected="EGRESS_FIRST_CALL_WORKER_OK",
    )


@pytest.mark.parametrize('state', ['missing', 'empty', 'borrowed'])
def test_native_first_call_transition_restores_inherited_state(tmp_path, state):
    _exercise(
        tmp_path, 'none', 'normal', False, state,
        child="_egress_first_call_workers.py",
        expected="EGRESS_FIRST_CALL_WORKER_OK",
    )
