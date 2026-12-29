"""Run the pipe binding and outer tracker checks under isolated interpreters."""

from pathlib import Path
import subprocess
import sys

import pytest

from core.testing.processes import run_in_process_group
from core.testing.standalone_cli import standalone_cli_env


def _exercise(tmp_path: Path, consumer: str, outcome: str, *, child: str, expected: str) -> None:
    root = Path(__file__).resolve().parents[3]
    script = Path(__file__).with_name(child)
    with standalone_cli_env() as env:
        result = run_in_process_group(
            [sys.executable, "-I", str(script), str(root), str(tmp_path), consumer, outcome, "candidate"],
            timeout=40, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == expected


@pytest.mark.slow
@pytest.mark.parametrize('consumer,outcome', [(state + '-' + str(position) + '-' + phase, outcome) for state in ['ordinary', 'borrowed'] for position in [1, 2] for phase in ['before', 'after'] for outcome in ['error', 'interrupt']])
def test_unrelated_pipe_allocation_is_owned_before_metadata(tmp_path, consumer, outcome):
    _exercise(
        tmp_path, consumer, outcome,
        child="_pipe_binding_acquisition_setup.py",
        expected="PIPE_BINDING_ACQUISITION_OK",
    )


@pytest.mark.slow
@pytest.mark.parametrize("consumer", ['ordinary-normal', 'ordinary-error', 'ordinary-interrupt', 'borrowed-normal', 'borrowed-error', 'borrowed-interrupt'])
def test_original_selected_and_unrelated_pipe_binding_controls(tmp_path, consumer):
    test_unrelated_pipe_allocation_is_owned_before_metadata(tmp_path, consumer, 'control')


@pytest.mark.slow
@pytest.mark.parametrize('consumer,outcome', [(mode, outcome) for mode in ['1-before', '1-after', '2-before', '2-after'] for outcome in ['error', 'interrupt']])
def test_outer_tracker_owns_unpublished_pipe_pair(tmp_path, consumer, outcome):
    _exercise(
        tmp_path, consumer, outcome,
        child="_outer_pipe_tracker_setup.py",
        expected="OUTER_PIPE_TRACKER_OK",
    )


@pytest.mark.slow
@pytest.mark.parametrize("consumer", ["normal", "error", "interrupt"])
def test_original_nested_publication_and_write_fault_controls(tmp_path, consumer):
    test_outer_tracker_owns_unpublished_pipe_pair(tmp_path, consumer, 'control')
