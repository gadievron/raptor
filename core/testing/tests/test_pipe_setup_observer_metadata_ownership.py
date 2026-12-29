"""Check ownership of pipe ends during startup, tracing and allocation."""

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
@pytest.mark.parametrize('consumer,outcome', [(mode, outcome) for mode in ['1-before', '1-after', '2-before', '2-after'] for outcome in ['error', 'interrupt']])
def test_unpublished_startup_pipe_pair_retired_after_metadata_failure(tmp_path, consumer, outcome):
    _exercise(
        tmp_path, consumer, outcome,
        child="_pipe_setup_observer_metadata.py",
        expected="PIPE_SETUP_OBSERVER_OK",
    )


@pytest.mark.slow
@pytest.mark.parametrize("consumer", ['0:spawn:OSError', '0:spawn:KeyboardInterrupt', '1:spawn:OSError', '1:spawn:KeyboardInterrupt', '2:spawn:OSError', '2:spawn:KeyboardInterrupt', '3:spawn:OSError', '3:spawn:KeyboardInterrupt', '4:spawn:OSError', '4:spawn:KeyboardInterrupt', '5:spawn:OSError', '5:spawn:KeyboardInterrupt', '6:spawn:OSError', '6:spawn:KeyboardInterrupt', '7:spawn:OSError', '7:spawn:KeyboardInterrupt', '0:pipe-2:OSError', '0:pipe-2:KeyboardInterrupt', '7:pipe-2:OSError', '7:pipe-2:KeyboardInterrupt', '7:pipe-3:OSError', '7:pipe-3:KeyboardInterrupt'])
def test_original_drain_startup_fault_controls(tmp_path, consumer):
    test_unpublished_startup_pipe_pair_retired_after_metadata_failure(tmp_path, consumer, 'control')


@pytest.mark.slow
@pytest.mark.parametrize('consumer,outcome', [(mode, outcome) for mode in ['1-before', '1-after', '2-before', '2-after'] for outcome in ['error', 'interrupt']])
def test_unpublished_trace_pipe_pair_retired_after_observer_failure(tmp_path, consumer, outcome):
    _exercise(
        tmp_path, consumer, outcome,
        child="_trace_pipe_observer_setup.py",
        expected="TRACE_PIPE_OBSERVER_OK",
    )


@pytest.mark.slow
@pytest.mark.parametrize("consumer", ['fork-OSError', 'fork-KeyboardInterrupt', 'read-OSError', 'read-KeyboardInterrupt', 'none-None'])
def test_original_fake_trace_pipe_controls(tmp_path, consumer):
    test_unpublished_trace_pipe_pair_retired_after_observer_failure(tmp_path, consumer, 'control')


@pytest.mark.slow
@pytest.mark.parametrize('consumer,outcome', [('0:' + str(position) + ':' + phase, outcome) for position in [1, 2] for phase in ['before', 'after'] for outcome in ['error', 'interrupt']])
def test_bridge_allocator_owns_pair_before_observer_metadata(tmp_path, consumer, outcome):
    _exercise(
        tmp_path, consumer, outcome,
        child="_bridge_allocator_observer_setup.py",
        expected="BRIDGE_ALLOCATOR_OBSERVER_OK",
    )


@pytest.mark.slow
@pytest.mark.parametrize("consumer", ['0:constructor:RuntimeError', '0:constructor:KeyboardInterrupt', '0:constructor:SystemExit', '0:start:RuntimeError', '0:start:KeyboardInterrupt', '0:start:SystemExit', '1:constructor:RuntimeError', '1:constructor:KeyboardInterrupt', '1:constructor:SystemExit', '1:start:RuntimeError', '1:start:KeyboardInterrupt', '1:start:SystemExit', '2:constructor:RuntimeError', '2:constructor:KeyboardInterrupt', '2:constructor:SystemExit', '2:start:RuntimeError', '2:start:KeyboardInterrupt', '2:start:SystemExit', '3:constructor:RuntimeError', '3:constructor:KeyboardInterrupt', '3:constructor:SystemExit', '3:start:RuntimeError', '3:start:KeyboardInterrupt', '3:start:SystemExit', '4:constructor:RuntimeError', '4:constructor:KeyboardInterrupt', '4:constructor:SystemExit', '4:start:RuntimeError', '4:start:KeyboardInterrupt', '4:start:SystemExit', '5:constructor:RuntimeError', '5:constructor:KeyboardInterrupt', '5:constructor:SystemExit', '5:start:RuntimeError', '5:start:KeyboardInterrupt', '5:start:SystemExit', '6:constructor:RuntimeError', '6:constructor:KeyboardInterrupt', '6:constructor:SystemExit', '6:start:RuntimeError', '6:start:KeyboardInterrupt', '6:start:SystemExit'])
def test_original_local_worker_constructor_and_start_controls(tmp_path, consumer):
    test_bridge_allocator_owns_pair_before_observer_metadata(tmp_path, consumer, "control")


@pytest.mark.slow
@pytest.mark.parametrize('consumer,outcome', [(caller + ':' + str(position) + ':' + phase, outcome) for caller in ['duplicate', 'fixture-exit'] for position in [1, 2] for phase in ['before', 'after'] for outcome in ['error', 'interrupt']])
def test_capture_allocator_owns_pair_before_metadata(tmp_path, consumer, outcome):
    _exercise(
        tmp_path, consumer, outcome,
        child="_capture_allocator_observer_setup.py",
        expected="CAPTURE_ALLOCATOR_OBSERVER_OK",
    )


@pytest.mark.slow
@pytest.mark.parametrize("consumer", ['duplicate:allocate:0:RuntimeError', 'duplicate:allocate:0:KeyboardInterrupt', 'duplicate:allocate:0:SystemExit', 'duplicate:record:0:RuntimeError', 'duplicate:record:0:KeyboardInterrupt', 'duplicate:record:0:SystemExit', 'duplicate:record:1:RuntimeError', 'duplicate:record:1:KeyboardInterrupt', 'duplicate:record:1:SystemExit', 'fixture-exit:allocate:0:RuntimeError', 'fixture-exit:allocate:0:KeyboardInterrupt', 'fixture-exit:allocate:0:SystemExit', 'fixture-exit:record:0:RuntimeError', 'fixture-exit:record:0:KeyboardInterrupt', 'fixture-exit:record:0:SystemExit', 'fixture-exit:record:1:RuntimeError', 'fixture-exit:record:1:KeyboardInterrupt', 'fixture-exit:record:1:SystemExit', 'duplicate:none:0:None', 'fixture-exit:none:0:None'])
def test_original_capture_allocation_record_and_positive_controls(tmp_path, consumer):
    test_capture_allocator_owns_pair_before_metadata(tmp_path, consumer, "control")
