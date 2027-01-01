"""Scratch teardown preserves active errors while keeping optional I/O failures."""

import io
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace

import pytest

from core.audit import subproc_json as consumer
from core.audit.tests.test_json_child_stream_ownership import child_io as child_io
from core.sandbox import SandboxSetupError


_REAL_DIRECTORY_FACTORY = tempfile.TemporaryDirectory


@pytest.fixture
def scratch_io(child_io, monkeypatch):
    """Use native resources and add a failure only after owned scratch cleanup."""
    state = child_io
    state["scratch"] = []
    state["scratch_cleanup_error"] = None
    assert consumer.tempfile.TemporaryDirectory is _REAL_DIRECTORY_FACTORY
    assert tempfile.TemporaryDirectory is _REAL_DIRECTORY_FACTORY

    class Scratch:
        def __init__(self, native, cleanup_error):
            self.native = native
            self.cleanup_error = cleanup_error
            self.exit_calls = 0
            self.real_cleanup_completed = False

        def __enter__(self):
            return self.native.__enter__()

        def __exit__(self, *exc):
            self.exit_calls += 1
            result = self.native.__exit__(*exc)
            self.real_cleanup_completed = True
            if self.cleanup_error is not None:
                raise self.cleanup_error
            return result

    def temporary_directory(*args, **kwargs):
        native = _REAL_DIRECTORY_FACTORY(*args, **kwargs)
        owned = Scratch(native, state["scratch_cleanup_error"])
        state["scratch"].append(owned)
        return owned

    # Keep the stdlib module untouched. The borrowed fixture already confines
    # its stream factory and inert execution seam to this consumer binding.
    monkeypatch.setattr(consumer, "tempfile", SimpleNamespace(
        **{**vars(consumer.tempfile), "TemporaryDirectory": temporary_directory}))
    try:
        yield state
    finally:
        for stream in state["streams"]:
            stream.native.close()
        for scratch in state["scratch"]:
            scratch.native.cleanup()


def _assert_owned_cleanup(state):
    assert state["calls"] == 1
    assert len(state["streams"]) == 2
    assert all(isinstance(stream.native, io.IOBase) for stream in state["streams"])
    assert all(stream.native.closed for stream in state["streams"])
    assert state["closes"] == [2, 1]
    assert len(state["scratch"]) == 1
    scratch = state["scratch"][0]
    assert type(scratch.native) is _REAL_DIRECTORY_FACTORY
    assert scratch.exit_calls == 1 and scratch.real_cleanup_completed
    assert not Path(scratch.native.name).exists()
    assert tempfile.TemporaryDirectory is _REAL_DIRECTORY_FACTORY


@pytest.mark.parametrize("primary_type", [KeyboardInterrupt, SystemExit, MemoryError, SandboxSetupError],
                         ids=["keyboard", "system-exit", "memory", "isolation-refusal"])
@pytest.mark.parametrize("cleanup_fails", [False, True], ids=["clean-scratch", "scratch-io-error"])
def test_primary_identity_survives_scratch_teardown(scratch_io, primary_type, cleanup_fails):
    primary = primary_type("owned original failure")
    scratch_io["primary"] = primary
    if cleanup_fails:
        scratch_io["scratch_cleanup_error"] = OSError("after real scratch cleanup")
    with pytest.raises(primary_type) as raised:
        consumer.run_json_child("core.audit.sweep:_run_smt_verb_inner_json", {}, env={}, timeout=1)
    assert raised.value is primary
    _assert_owned_cleanup(scratch_io)


def test_fresh_scratch_cleanup_io_failure_stays_optional(scratch_io):
    scratch_io["scratch_cleanup_error"] = OSError("after real scratch cleanup")
    assert consumer.run_json_child(
        "core.audit.sweep:_run_smt_verb_inner_json", {}, env={}, timeout=1) is None
    _assert_owned_cleanup(scratch_io)


def test_clean_success_closes_all_owned_resources(scratch_io):
    assert consumer.run_json_child(
        "core.audit.sweep:_run_smt_verb_inner_json", {}, env={}, timeout=1) == {"ok": True}
    _assert_owned_cleanup(scratch_io)


@pytest.mark.parametrize("kind", ["io", "timeout"])
def test_handled_runner_failure_stays_optional_with_scratch_cleanup_error(scratch_io, kind):
    scratch_io["primary"] = (OSError("owned runner I/O failure") if kind == "io" else
                             subprocess.TimeoutExpired(["not-executed"], 1))
    scratch_io["scratch_cleanup_error"] = OSError("after real scratch cleanup")
    assert consumer.run_json_child(
        "core.audit.sweep:_run_smt_verb_inner_json", {}, env={}, timeout=1) is None
    _assert_owned_cleanup(scratch_io)


def test_fresh_scratch_cleanup_cancellation_stays_visible(scratch_io):
    cleanup = KeyboardInterrupt("after real scratch cleanup")
    scratch_io["scratch_cleanup_error"] = cleanup
    with pytest.raises(KeyboardInterrupt) as raised:
        consumer.run_json_child("core.audit.sweep:_run_smt_verb_inner_json", {}, env={}, timeout=1)
    assert raised.value is cleanup
    _assert_owned_cleanup(scratch_io)
