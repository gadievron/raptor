"""Check cleanup deadlines and error priority using simulated process waits."""

from contextlib import ExitStack
import os
import signal
import subprocess
import tempfile
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from core.testing import processes as module


def _process(wait):
    return SimpleNamespace(
        stdin=Mock(), stdout=Mock(), stderr=Mock(),
        returncode=None, pid=123456, poll=Mock(return_value=None),
        kill=Mock(), wait=Mock(side_effect=wait),
    )


@pytest.mark.parametrize("timeout,elapsed,remaining", [(5, 2, 3), (5, 8, 0), (None, 2, None)])
@pytest.mark.parametrize("drain", ["success", "timeout", "interrupt", "same_interrupt"])
def test_retry_keeps_deadline_and_original_interrupt(timeout, elapsed, remaining, drain, monkeypatch):
    interrupted = KeyboardInterrupt("first interrupt")
    secondary = (interrupted if drain == "same_interrupt" else
                 KeyboardInterrupt("second interrupt") if drain == "interrupt" else
                 subprocess.TimeoutExpired("owned", remaining))
    clock = iter([100, 100 + elapsed])
    monkeypatch.setattr(module, "time", SimpleNamespace(monotonic=lambda: next(clock)))
    calls = []

    def wait(**kwargs):
        calls.append(kwargs)
        if len(calls) == 1:
            raise interrupted
        if drain != "success":
            raise secondary
        process.returncode = -signal.SIGKILL

    process = _process(wait)
    with pytest.raises(KeyboardInterrupt) as caught:
        with module.reap_on_exit(process, wait_timeout=timeout):
            pass
    assert caught.value is interrupted
    assert calls == [{"timeout": timeout}, {"timeout": remaining}]
    assert caught.value.__cause__ is (secondary if drain in ("timeout", "interrupt") else None)
    assert caught.value.__cause__ is not caught.value
    for stream in (process.stdin, process.stdout, process.stderr):
        stream.close.assert_called_once_with()


@pytest.mark.parametrize("error", [OSError("wait failed"), subprocess.TimeoutExpired("owned", 5)])
def test_non_interrupt_wait_failure_is_not_retried(error):
    process = _process(lambda **kwargs: (_ for _ in ()).throw(error))
    with pytest.raises(type(error)) as caught:
        with module.reap_on_exit(process):
            pass
    assert caught.value is error
    process.wait.assert_called_once_with(timeout=5)


@pytest.mark.parametrize("drain_fails", [False, True])
def test_signal_error_remains_primary_after_wait_interrupt(drain_fails):
    primary = PermissionError("signal failed after effect")
    interrupted = KeyboardInterrupt("cleanup interrupted")
    secondary = subprocess.TimeoutExpired("owned", 5)
    calls = []

    def wait(**kwargs):
        calls.append(kwargs)
        if len(calls) == 1:
            raise interrupted
        if drain_fails:
            raise secondary
        process.returncode = -signal.SIGKILL

    process = _process(wait)
    process.kill.side_effect = primary
    with pytest.raises(PermissionError) as caught:
        with module.reap_on_exit(process):
            pass
    assert caught.value is primary
    assert primary.__cause__ is interrupted
    assert interrupted.__cause__ is (secondary if drain_fails else None)
    assert len(calls) == 2
    assert calls[0] == {"timeout": 5}
    assert 0 <= calls[1]["timeout"] <= 5


@pytest.mark.parametrize("group", [False, True])
def test_ready_startup_transfers_process_without_cleanup(group):
    with ExitStack() as independent:
        streams = [
            independent.enter_context(tempfile.TemporaryFile()) for _ in range(3)
        ]
        process = SimpleNamespace(
            stdin=streams[0],
            stdout=streams[1],
            stderr=streams[2],
            poll=Mock(),
            kill=Mock(),
            wait=Mock(),
        )
        with module.cleanup_on_startup_error(process, process_group=group):
            pass
        assert all(not stream.closed for stream in streams)
        process.poll.assert_not_called()
        process.kill.assert_not_called()
        process.wait.assert_not_called()


@pytest.mark.parametrize("group", [False, True])
@pytest.mark.parametrize("error", [PermissionError, OSError, KeyboardInterrupt])
def test_wait_failure_does_not_mask_signal_failure(group, error, monkeypatch):
    primary = error("owned signal failed")
    wait_failure = subprocess.TimeoutExpired("owned wait", 5)
    with ExitStack() as independent:
        streams = [
            independent.enter_context(tempfile.TemporaryFile()) for _ in range(3)
        ]
        process = SimpleNamespace(
            pid=123456,
            returncode=None,
            stdin=streams[0],
            stdout=streams[1],
            stderr=streams[2],
            poll=Mock(return_value=None),
            kill=Mock(side_effect=primary),
            wait=Mock(side_effect=wait_failure),
        )
        monkeypatch.setattr(
            module,
            "os",
            SimpleNamespace(**(vars(os) | {"killpg": Mock(side_effect=primary)})),
        )
        with pytest.raises(error) as caught:
            with module.reap_on_exit(process, process_group=group):
                pass
        process.wait.assert_called_once_with(timeout=5)
        assert caught.value is primary
        assert caught.value.__cause__ is wait_failure
        assert all(stream.closed for stream in streams)
