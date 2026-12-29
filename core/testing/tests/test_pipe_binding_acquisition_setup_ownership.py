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


@pytest.mark.slow
@pytest.mark.parametrize('consumer,outcome', [(mode, outcome) for mode in ['1-before', '1-after', '2-before', '2-after'] for outcome in ['error', 'interrupt']])
def test_unpublished_pipe_pair_retired_after_observer_failure(tmp_path, consumer, outcome):
    _exercise(
        tmp_path, consumer, outcome,
        child="_pipe_unwind_observer_setup.py",
        expected="PIPE_UNWIND_OBSERVER_OK",
    )


@pytest.mark.slow
@pytest.mark.parametrize("consumer", ['native-body-0-OSError', 'native-body-0-KeyboardInterrupt', 'native-body-0-RuntimeError', 'native-body-1-OSError', 'native-body-1-KeyboardInterrupt', 'native-body-1-RuntimeError', 'native-body-2-OSError', 'native-body-2-KeyboardInterrupt', 'native-body-2-RuntimeError', 'native-body-3-OSError', 'native-body-3-KeyboardInterrupt', 'native-body-3-RuntimeError', 'native-allocation-0-OSError', 'native-allocation-0-KeyboardInterrupt', 'native-allocation-0-RuntimeError', 'native-allocation-1-OSError', 'native-allocation-1-KeyboardInterrupt', 'native-allocation-1-RuntimeError', 'native-allocation-2-OSError', 'native-allocation-2-KeyboardInterrupt', 'native-allocation-2-RuntimeError', 'native-allocation-3-OSError', 'native-allocation-3-KeyboardInterrupt', 'native-allocation-3-RuntimeError', 'native-fork-0-OSError', 'native-fork-0-KeyboardInterrupt', 'native-fork-0-RuntimeError', 'native-fork-1-OSError', 'native-fork-1-KeyboardInterrupt', 'native-fork-1-RuntimeError', 'native-fork-2-OSError', 'native-fork-2-KeyboardInterrupt', 'native-fork-2-RuntimeError', 'native-fork-3-OSError', 'native-fork-3-KeyboardInterrupt', 'native-fork-3-RuntimeError', 'transfer-normal', 'transfer-fork'])
def test_original_pipe_unwind_and_transfer_controls(tmp_path, consumer):
    test_unpublished_pipe_pair_retired_after_observer_failure(tmp_path, consumer, "control")


@pytest.mark.slow
@pytest.mark.parametrize('consumer,outcome', [(kind + '-' + str(position) + '-' + phase, outcome) for kind in ['argv', 'second-pipe', 'pool'] for position in [1, 2] for phase in ['before', 'after'] for outcome in ['error', 'interrupt']])
def test_outer_spawn_tracker_owns_unpublished_pipe_pair(tmp_path, consumer, outcome):
    _exercise(
        tmp_path, consumer, outcome,
        child="_spawn_outer_pipe_tracker.py",
        expected="SPAWN_OUTER_TRACKER_OK",
    )


@pytest.mark.slow
@pytest.mark.parametrize("consumer", ["argv", "second-pipe", "pool"])
def test_original_outer_tracker_refusal_controls(tmp_path, consumer):
    test_outer_spawn_tracker_owns_unpublished_pipe_pair(tmp_path, consumer, "control")
