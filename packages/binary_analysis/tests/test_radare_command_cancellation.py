"""Pure interrupted-wait ownership; no thread, process or r2 command runs."""

import sys
import subprocess
import threading
from unittest.mock import Mock
from types import SimpleNamespace

import pytest

from core.llm.budget_errors import LLMBudgetExceededError

from packages.binary_analysis.radare2_understand import BinaryUnderstand, R2CommandTimeout


class OwnedStop(BaseException):
    """Unknown protected errors retain their identity."""


@pytest.mark.parametrize(
    ("primary_type", "kill_type", "wait_type", "join_type", "process_mode", "selected"),
    [(KeyboardInterrupt, None, None, None, "present", "primary"),
     (LLMBudgetExceededError, OSError, None, None, "present", "primary"),
     (OSError, KeyboardInterrupt, None, None, "present", "kill"),
     (OSError, None, LLMBudgetExceededError, None, "present", "wait"),
     (KeyboardInterrupt, SystemExit, MemoryError, LLMBudgetExceededError, "present", "primary"),
     (OSError, OSError, OSError, OSError, "present", "primary"),
     (OSError, None, None, KeyboardInterrupt, "present", "join"),
     (OwnedStop, None, None, None, "present", "primary"),
     (KeyboardInterrupt, None, None, None, "absent", "primary"),
     (OSError, None, None, None, "getter-failure", "getter")],
)
def test_cancelled_command_wait_attempts_child_and_worker_cleanup(
    monkeypatch, primary_type, kill_type, wait_type, join_type, process_mode, selected,
):
    primary = primary_type("owned join cancellation")
    kill_error = kill_type("owned kill refusal") if kill_type else None
    wait_error = wait_type("owned wait refusal") if wait_type else None
    join_error = join_type("owned worker join refusal") if join_type else None
    getter_error = SystemExit("owned process lookup refusal")
    process = Mock()
    process.kill.side_effect = kill_error
    process.wait.side_effect = wait_error
    command = Mock(side_effect=AssertionError("fake worker must not execute a command"))

    class ProcessRefusal:
        cmd = command

        @property
        def process(self):
            raise getter_error

    if process_mode == "getter-failure":
        r2 = ProcessRefusal()
    else:
        r2 = SimpleNamespace(cmd=command)
        if process_mode == "present":
            r2.process = process
    joins = []
    starts = []
    created = []
    original_start = threading.Thread.start
    previous_profile = sys.getprofile()
    safety_stop = AssertionError("no real worker may start")

    class Worker:
        def __init__(self, *, target, daemon):
            assert callable(target) and daemon is True
            created.append(self)

        def start(self):
            starts.append(self)

        def join(self, timeout):
            joins.append(timeout)
            if len(joins) == 1:
                raise primary
            if join_error is not None:
                raise join_error

        def is_alive(self):
            return True

    def forbid_real_worker(frame, event, value):
        if event == "call" and frame.f_code is original_start.__code__:
            raise safety_stop
        if previous_profile is not None:
            previous_profile(frame, event, value)

    monkeypatch.setattr(threading, "Thread", Worker)
    caught = None
    sys.setprofile(forbid_real_worker)
    try:
        try:
            BinaryUnderstand._cmd_t(r2, "owned-command", 0.25)
        except BaseException as error:
            if not any(error is known for known in (
                primary, kill_error, wait_error, join_error, getter_error, safety_stop,
            )):
                raise
            caught = error
    finally:
        sys.setprofile(previous_profile)
    expected = {"primary": primary, "kill": kill_error, "wait": wait_error,
                "join": join_error, "getter": getter_error}[selected]
    assert caught is expected
    assert starts == created and len(created) == 1
    if process_mode == "present":
        process.kill.assert_called_once_with()
        process.wait.assert_called_once_with(timeout=2)
    else:
        process.kill.assert_not_called()
        process.wait.assert_not_called()
    assert joins == [0.25, 2]
    command.assert_not_called()


@pytest.mark.parametrize(
    ("kill_type", "wait_type", "join_type", "process_mode", "selected"),
    [(OSError, None, None, "present", "timeout"),
     (None, subprocess.TimeoutExpired, None, "present", "timeout"),
     (KeyboardInterrupt, None, None, "present", "kill"),
     (None, LLMBudgetExceededError, None, "present", "wait"),
     (RuntimeError, None, None, "present", "kill"),
     (RuntimeError, KeyboardInterrupt, None, "present", "wait"),
     (None, None, RuntimeError, "present", "join"),
     (None, None, None, "absent", "timeout"),
     (None, None, None, "getter-failure", "getter")],
)
def test_timeout_cleanup_attempts_all_owned_steps(
    monkeypatch, kill_type, wait_type, join_type, process_mode, selected,
):
    kill_error = kill_type("owned kill refusal") if kill_type else None
    if wait_type is subprocess.TimeoutExpired:
        wait_error = subprocess.TimeoutExpired("owned-command", 2)
    else:
        wait_error = wait_type("owned wait refusal") if wait_type else None
    join_error = join_type("owned reader join refusal") if join_type else None
    getter_error = SystemExit("owned process lookup refusal")
    process = Mock()
    process.kill.side_effect = kill_error
    process.wait.side_effect = wait_error
    command = Mock(side_effect=AssertionError("fake reader must not execute a command"))

    class ProcessRefusal:
        cmd = command

        @property
        def process(self):
            raise getter_error

    if process_mode == "getter-failure":
        r2 = ProcessRefusal()
    else:
        r2 = SimpleNamespace(cmd=command)
        if process_mode == "present":
            r2.process = process
    joins = []
    starts = []
    created = []
    original_start = threading.Thread.start
    previous_profile = sys.getprofile()
    safety_stop = AssertionError("recorded timeout must not start a real worker")

    class Worker:
        def __init__(self, *, target, daemon):
            assert callable(target) and daemon is True
            created.append(self)

        def start(self):
            starts.append(self)

        def join(self, timeout):
            joins.append(timeout)
            if len(joins) == 2 and join_error is not None:
                raise join_error

        def is_alive(self):
            return True

    def forbid_real_worker(frame, event, value):
        if event == "call" and frame.f_code is original_start.__code__:
            raise safety_stop
        if previous_profile is not None:
            previous_profile(frame, event, value)

    monkeypatch.setattr(threading, "Thread", Worker)
    caught = None
    sys.setprofile(forbid_real_worker)
    try:
        try:
            BinaryUnderstand._cmd_t(r2, "owned-command", 0.25)
        except BaseException as error:
            if not isinstance(error, R2CommandTimeout) and not any(error is known for known in (
                kill_error, wait_error, join_error, getter_error, safety_stop,
            )):
                raise
            caught = error
    finally:
        sys.setprofile(previous_profile)
    if selected == "timeout":
        assert type(caught) is R2CommandTimeout
        assert "owned-command" in str(caught) and "0.25s" in str(caught)
        assert "bounded cleanup was attempted" in str(caught)
    else:
        expected = {"kill": kill_error, "wait": wait_error,
                    "join": join_error, "getter": getter_error}[selected]
        assert caught is expected
    assert starts == created and len(created) == 1
    if process_mode == "present":
        process.kill.assert_called_once_with()
        process.wait.assert_called_once_with(timeout=2)
    else:
        process.kill.assert_not_called()
        process.wait.assert_not_called()
    assert joins == [0.25, 2]
    command.assert_not_called()
