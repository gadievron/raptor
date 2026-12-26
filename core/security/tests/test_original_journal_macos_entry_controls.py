"""Mac entry negative ordering only; no Darwin feature/tool invocation.

The job-controller scope getter is an unconditional pre-native sentinel.
This does not qualify macOS execution or manufacture a budget/owner grant.
"""
from contextlib import nullcontext
import pytest


class _ReachedControllerInput(RuntimeError):
    pass


class _ControllerInput:
    def __init__(self):
        self.calls = 0

    @property
    def scope(self):
        self.calls += 1
        raise _ReachedControllerInput("controller input reached before denial")


@pytest.mark.parametrize("selection", ["none", "empty", "incomplete"])
def test_original_macos_entry_refuses_before_controller_input(selection):
    from core.startup._journal_initial_origin import (
        original_journal_invocation, _begin_original_selection,
        InitialJournalOriginRefused,
    )
    from core.sandbox import _macos_spawn
    probe = _ControllerInput()
    def invoke():
        _macos_spawn.run_sandboxed(
            ["never-launched"], target=None, output=None,
            block_network=True, nproc_limit=1, limits={},
            writable_paths=(), readable_paths=None, allowed_tcp_ports=None,
            seccomp_profile=None, seccomp_block_udp=True,
            env={}, cwd=None, timeout=1, job_controller=probe,
        )
    lifetime = nullcontext() if selection == "none" else original_journal_invocation()
    with lifetime:
        if selection == "incomplete":
            _begin_original_selection()
            with pytest.raises(InitialJournalOriginRefused):
                invoke()
            assert probe.calls == 0
        else:
            with pytest.raises(_ReachedControllerInput):
                invoke()
            assert probe.calls == 1
