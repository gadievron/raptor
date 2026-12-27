"""Copy-stage faults on owned files; no backend operation may begin."""

import os
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest

from core.llm.budget_errors import LLMBudgetExceededError
from packages.ghidra import binary_pipeline as pipeline


def _observe_copy_failure(tmp_path, monkeypatch, *, primary, cleanup, side, expected):
    binary = tmp_path / "owned-input.bin"
    binary.write_bytes(b"owned inert copy input\n")
    streams = []
    backend_calls = []
    safety_stop = AssertionError("copy fault must stop before any backend body")
    original_open = pipeline.open_regular
    original_fdopen = pipeline.os.fdopen

    class ObservedStream:
        def __init__(self, stream, role):
            self.stream = stream
            self.role = role
            self.exits = 0
            streams.append(self)

        def __enter__(self):
            self.stream.__enter__()
            return self

        def __exit__(self, kind, error, trace):
            self.exits += 1
            result = self.stream.__exit__(kind, error, trace)
            assert self.stream.closed
            if self.role == side:
                raise cleanup
            return result

        def fileno(self):
            return self.stream.fileno()

        def read(self, size):
            if primary is not None:
                raise primary
            return self.stream.read(size)

        def write(self, data):
            return self.stream.write(data)

    def observed_open(path, mode):
        assert Path(path) == binary and mode == "rb"
        stream = original_open(path, mode)
        assert stream is not None
        return ObservedStream(stream, "source")

    def observed_fdopen(fd, mode):
        assert mode == "wb"
        return ObservedStream(original_fdopen(fd, mode), "target")

    monkeypatch.setattr(pipeline, "open_regular", observed_open)
    monkeypatch.setattr(pipeline, "os", SimpleNamespace(**{**vars(os), "fdopen": observed_fdopen}))
    assert pipeline._definitions_current()
    blocked_codes = {pipeline._CREATE.__code__, pipeline._EXPORT.__code__, pipeline._BACKEND.__code__}
    previous_profile = sys.getprofile()

    def forbid_backend(frame, event, value):
        if event == "call" and frame.f_code in blocked_codes:
            backend_calls.append(frame.f_code.co_name)
            raise safety_stop
        if previous_profile is not None:
            previous_profile(frame, event, value)

    caught = None
    sys.setprofile(forbid_backend)
    try:
        try:
            # This real executable is observed only by path/stat/hash checks.
            # It is never invoked and supplies no Ghidra result or authority.
            with pipeline.original_raw_binary_cache(
                binary, tmp_path / "output", backend_path=sys.executable,
            ):
                pytest.fail("a copy-stage fault must not yield an export")
        except BaseException as error:
            # Catch only this control's known injected objects. Unexpected
            # protected stops and real resource refusals still propagate.
            if not any(error is known for known in (primary, cleanup, safety_stop)):
                raise
            caught = error
    finally:
        sys.setprofile(previous_profile)
    assert caught is not safety_stop
    assert caught is expected
    assert backend_calls == []
    assert len(streams) == 2
    assert {stream.role for stream in streams} == {"source", "target"}
    assert all(stream.exits == 1 and stream.stream.closed for stream in streams)
    assert binary.read_bytes() == b"owned inert copy input\n"


@pytest.mark.parametrize("side", ["source", "target"])
@pytest.mark.parametrize("primary_type", [KeyboardInterrupt, SystemExit, LLMBudgetExceededError])
def test_copy_cancellation_survives_ordinary_stream_cleanup(tmp_path, monkeypatch, side, primary_type):
    primary = primary_type("owned copy cancellation")
    _observe_copy_failure(
        tmp_path, monkeypatch, primary=primary, cleanup=OSError("owned close failure"),
        side=side, expected=primary,
    )


@pytest.mark.parametrize("side", ["source", "target"])
@pytest.mark.parametrize("cleanup_type", [KeyboardInterrupt, LLMBudgetExceededError])
def test_protected_cleanup_keeps_priority_over_ordinary_copy_error(tmp_path, monkeypatch, side, cleanup_type):
    cleanup = cleanup_type("owned close cancellation")
    _observe_copy_failure(
        tmp_path, monkeypatch, primary=ValueError("owned read failure"), cleanup=cleanup,
        side=side, expected=cleanup,
    )


@pytest.mark.parametrize("side", ["source", "target"])
def test_close_failure_without_copy_error_remains_visible(tmp_path, monkeypatch, side):
    cleanup = OSError("owned close failure")
    _observe_copy_failure(
        tmp_path, monkeypatch, primary=None, cleanup=cleanup, side=side, expected=cleanup,
    )


@pytest.mark.parametrize("side", ["source", "target"])
@pytest.mark.parametrize(
    ("primary_type", "cleanup_type"),
    [(ValueError, OSError), (KeyboardInterrupt, SystemExit),
     (LLMBudgetExceededError, KeyboardInterrupt)],
)
def test_body_error_keeps_priority_within_same_protection_class(
    tmp_path, monkeypatch, side, primary_type, cleanup_type,
):
    primary = primary_type("owned original read failure")
    _observe_copy_failure(
        tmp_path, monkeypatch, primary=primary, cleanup=cleanup_type("owned close failure"),
        side=side, expected=primary,
    )
