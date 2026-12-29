"""Check descriptor cleanup during FIFO operations and socket worker setup."""

from pathlib import Path
import subprocess
import sys

import pytest

from core.testing.processes import run_in_process_group
from core.testing.standalone_cli import standalone_cli_env


def _check_worker_descriptor(tmp_path: Path, consumer: str, outcome: str, *, child: str, expected: str) -> None:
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
@pytest.mark.parametrize('consumer,outcome', [(mode + ':' + phase, outcome) for mode in ['writer', 'reader-open', 'reader-eof'] for phase in ['before', 'after'] for outcome in ['error', 'interrupt']])
def test_fifo_operation_retires_fd_before_metadata_registration(tmp_path, consumer, outcome):
    _check_worker_descriptor(
        tmp_path, consumer, outcome,
        child="_fifo_operation_observer_setup.py",
        expected="FIFO_OPERATION_OBSERVER_OK",
    )


@pytest.mark.slow
@pytest.mark.parametrize("consumer", ['writer:none:0:None', 'reader-open:none:0:None', 'reader-eof:none:0:None', 'writer:start:0:OSError', 'writer:start:0:KeyboardInterrupt', 'writer:start:0:SystemExit', 'writer:start:1:OSError', 'writer:start:1:KeyboardInterrupt', 'writer:start:1:SystemExit', 'writer:wait:0:OSError', 'writer:wait:0:KeyboardInterrupt', 'writer:wait:0:SystemExit', 'writer:wait:1:OSError', 'writer:wait:1:KeyboardInterrupt', 'writer:wait:1:SystemExit', 'reader-open:start:0:OSError', 'reader-open:start:0:KeyboardInterrupt', 'reader-open:start:0:SystemExit', 'reader-open:start:1:OSError', 'reader-open:start:1:KeyboardInterrupt', 'reader-open:start:1:SystemExit', 'reader-open:wait:0:OSError', 'reader-open:wait:0:KeyboardInterrupt', 'reader-open:wait:0:SystemExit', 'reader-open:wait:1:OSError', 'reader-open:wait:1:KeyboardInterrupt', 'reader-open:wait:1:SystemExit', 'reader-eof:start:0:OSError', 'reader-eof:start:0:KeyboardInterrupt', 'reader-eof:start:0:SystemExit', 'reader-eof:start:1:OSError', 'reader-eof:start:1:KeyboardInterrupt', 'reader-eof:start:1:SystemExit', 'reader-eof:wait:0:OSError', 'reader-eof:wait:0:KeyboardInterrupt', 'reader-eof:wait:0:SystemExit', 'reader-eof:wait:1:OSError', 'reader-eof:wait:1:KeyboardInterrupt', 'reader-eof:wait:1:SystemExit', 'callee:none:0:OSError', 'callee:none:0:KeyboardInterrupt', 'callee:none:0:SystemExit'])
def test_original_fifo_watchdog_timeout_boundary_and_callee_controls(tmp_path, consumer):
    test_fifo_operation_retires_fd_before_metadata_registration(tmp_path, consumer, "control")


@pytest.mark.slow
@pytest.mark.parametrize('consumer,outcome', [(kind + '-' + phase, outcome) for kind in ['parser', 'usage', 'trickle'] for phase in ['before', 'after'] for outcome in ['error', 'interrupt']])
def test_unpublished_socket_duplicate_retired_after_observer_failure(tmp_path, consumer, outcome):
    _check_worker_descriptor(
        tmp_path, consumer, outcome,
        child="_socket_worker_observer_setup.py",
        expected="SOCKET_WORKER_OBSERVER_OK",
    )


@pytest.mark.slow
@pytest.mark.parametrize("consumer", ['parser-dup-OSError', 'parser-dup-KeyboardInterrupt', 'parser-socket-OSError', 'parser-socket-KeyboardInterrupt', 'parser-event-OSError', 'parser-event-KeyboardInterrupt', 'parser-construction-OSError', 'parser-construction-KeyboardInterrupt', 'parser-start-OSError', 'parser-start-KeyboardInterrupt', 'parser-after-start-OSError', 'parser-after-start-KeyboardInterrupt', 'usage-dup-OSError', 'usage-dup-KeyboardInterrupt', 'usage-socket-OSError', 'usage-socket-KeyboardInterrupt', 'usage-event-OSError', 'usage-event-KeyboardInterrupt', 'usage-construction-OSError', 'usage-construction-KeyboardInterrupt', 'usage-start-OSError', 'usage-start-KeyboardInterrupt', 'usage-after-start-OSError', 'usage-after-start-KeyboardInterrupt', 'trickle-dup-OSError', 'trickle-dup-KeyboardInterrupt', 'trickle-socket-OSError', 'trickle-socket-KeyboardInterrupt', 'trickle-event-OSError', 'trickle-event-KeyboardInterrupt', 'trickle-construction-OSError', 'trickle-construction-KeyboardInterrupt', 'trickle-start-OSError', 'trickle-start-KeyboardInterrupt', 'trickle-after-start-OSError', 'trickle-after-start-KeyboardInterrupt'])
def test_original_socket_worker_setup_fault_controls(tmp_path, consumer):
    test_unpublished_socket_duplicate_retired_after_observer_failure(tmp_path, consumer, "control")
