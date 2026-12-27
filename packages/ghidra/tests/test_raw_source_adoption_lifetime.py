"""Owned source-stream cleanup before copy; backend bodies are forbidden."""

from pathlib import Path
import sys

import pytest

from core.llm.budget_errors import LLMBudgetExceededError
from packages.ghidra import binary_pipeline as pipeline


@pytest.mark.parametrize("error_type", [MemoryError, OSError, LLMBudgetExceededError])
def test_source_stream_closes_when_digest_setup_refuses(tmp_path, monkeypatch, error_type):
    binary = tmp_path / "owned-input.bin"
    binary.write_bytes(b"owned inert copy input\n")
    original_open = pipeline.open_regular
    streams = []
    refusal = error_type("owned digest setup refusal")
    safety_stop = AssertionError("setup refusal must precede backend execution")
    backend_calls = []

    def observe_open(path, mode):
        assert Path(path) == binary and mode == "rb"
        stream = original_open(path, mode)
        assert stream is not None
        streams.append(stream)
        return stream

    def refuse_digest():
        raise refusal

    blocked = {pipeline._CREATE.__code__, pipeline._EXPORT.__code__, pipeline._BACKEND.__code__}
    previous_profile = sys.getprofile()

    def forbid_backend(frame, event, value):
        if event == "call" and frame.f_code in blocked:
            backend_calls.append(frame.f_code.co_name)
            raise safety_stop
        if previous_profile is not None:
            previous_profile(frame, event, value)

    monkeypatch.setattr(pipeline, "open_regular", observe_open)
    monkeypatch.setattr(pipeline, "sha256", refuse_digest)
    assert pipeline._definitions_current()
    caught = None
    try:
        sys.setprofile(forbid_backend)
        try:
            with pipeline.original_raw_binary_cache(
                binary, tmp_path / "output", backend_path=sys.executable,
            ):
                pytest.fail("setup refusal must not yield an export")
        except BaseException as error:
            if error is not refusal and error is not safety_stop:
                raise
            caught = error
        finally:
            sys.setprofile(previous_profile)
        assert caught is refusal
        assert backend_calls == []
        # A corrected implementation may set up the digest before acquiring
        # the source, or explicitly close a source it already acquired.
        assert all(stream.closed for stream in streams)
        assert binary.read_bytes() == b"owned inert copy input\n"
    finally:
        # The baseline intentionally retains references to expose missing
        # explicit cleanup. Retire only streams opened by this control.
        for stream in streams:
            stream.close()


@pytest.mark.parametrize(
    ("primary_type", "cleanup_type", "cleanup_wins"),
    [(ValueError, OSError, False), (ValueError, LLMBudgetExceededError, True),
     (KeyboardInterrupt, OSError, False), (LLMBudgetExceededError, KeyboardInterrupt, False)],
)
def test_source_entry_refusal_retires_stream_with_original_priority(
    tmp_path, monkeypatch, primary_type, cleanup_type, cleanup_wins,
):
    binary = tmp_path / "owned-input.bin"
    binary.write_bytes(b"owned inert entry input\n")
    original_open = pipeline.open_regular
    primary = primary_type("owned source entry refusal")
    cleanup = cleanup_type("owned source cleanup refusal")
    streams = []
    exits = []
    safety_stop = AssertionError("entry refusal must precede backend execution")
    blocked = {pipeline._CREATE.__code__, pipeline._EXPORT.__code__, pipeline._BACKEND.__code__}
    previous_profile = sys.getprofile()

    class EntryRefusal:
        def __init__(self, stream):
            self.stream = stream

        def __enter__(self):
            raise primary

        def __exit__(self, kind, error, trace):
            exits.append((kind, error))
            self.stream.close()
            raise cleanup

    def observe_open(path, mode):
        assert Path(path) == binary and mode == "rb"
        stream = original_open(path, mode)
        assert stream is not None
        streams.append(stream)
        return EntryRefusal(stream)

    def forbid_backend(frame, event, value):
        if event == "call" and frame.f_code in blocked:
            raise safety_stop
        if previous_profile is not None:
            previous_profile(frame, event, value)

    monkeypatch.setattr(pipeline, "open_regular", observe_open)
    assert pipeline._definitions_current()
    caught = None
    try:
        sys.setprofile(forbid_backend)
        try:
            with pipeline.original_raw_binary_cache(
                binary, tmp_path / "output", backend_path=sys.executable,
            ):
                pytest.fail("entry refusal must not yield an export")
        except BaseException as error:
            if not any(error is known for known in (primary, cleanup, safety_stop)):
                raise
            caught = error
        finally:
            sys.setprofile(previous_profile)
        assert caught is (cleanup if cleanup_wins else primary)
        assert exits == [(type(primary), primary)]
        assert len(streams) == 1 and streams[0].closed
        assert binary.read_bytes() == b"owned inert entry input\n"
    finally:
        for stream in streams:
            stream.close()


def test_source_unavailable_keeps_original_refusal(tmp_path, monkeypatch):
    binary = tmp_path / "owned-input.bin"
    binary.write_bytes(b"owned unavailable input\n")
    calls = []

    def unavailable(path, mode):
        assert Path(path) == binary and mode == "rb"
        calls.append((path, mode))
        return None

    blocked = {pipeline._CREATE.__code__, pipeline._EXPORT.__code__, pipeline._BACKEND.__code__}
    previous_profile = sys.getprofile()

    def forbid_backend(frame, event, value):
        if event == "call" and frame.f_code in blocked:
            raise AssertionError("unavailable source must precede backend execution")
        if previous_profile is not None:
            previous_profile(frame, event, value)

    monkeypatch.setattr(pipeline, "open_regular", unavailable)
    sys.setprofile(forbid_backend)
    try:
        with pytest.raises(ValueError, match="^binary module unavailable before copy$"):
            with pipeline.original_raw_binary_cache(
                binary, tmp_path / "output", backend_path=sys.executable,
            ):
                pytest.fail("unavailable source must not yield an export")
    finally:
        sys.setprofile(previous_profile)
    assert len(calls) == 1
