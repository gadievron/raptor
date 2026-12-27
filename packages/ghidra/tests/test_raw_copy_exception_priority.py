"""Copy-stage faults on owned files; no backend operation may begin."""

import errno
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
            self.descriptor = stream.fileno()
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

    def observed_fdopen(fd, mode, *args, **kwargs):
        assert mode == "wb"
        return ObservedStream(original_fdopen(fd, mode, *args, **kwargs), "target")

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
    for stream in streams:
        with pytest.raises(OSError) as closed:
            os.fstat(stream.descriptor)
        assert closed.value.errno == errno.EBADF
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


def _owned_descriptor_is_live(fd, identity):
    try:
        info = os.fstat(fd)
    except OSError as error:
        if error.errno != errno.EBADF:
            raise
        return False
    assert (info.st_dev, info.st_ino) == identity, "descriptor reused; cleanup refused"
    return True


@pytest.mark.parametrize("error_type", [OSError, LLMBudgetExceededError])
def test_target_factory_refusal_retires_unadopted_descriptor(tmp_path, error_type):
    binary = tmp_path / "owned-input.bin"
    binary.write_bytes(b"owned inert adoption input\n")
    refusal = error_type("owned stream constructor refusal")
    safety_stop = AssertionError("constructor refusal must precede backend execution")
    captured = {}
    backend_calls = []
    constructor = os.fdopen
    assert pipeline.os is os and pipeline.os.fdopen is constructor
    assert pipeline._definitions_current()
    raw_code = pipeline.original_raw_binary_cache.__wrapped__.__code__
    blocked_codes = {pipeline._CREATE.__code__, pipeline._EXPORT.__code__, pipeline._BACKEND.__code__}
    previous_profile = sys.getprofile()
    previous_trace = sys.gettrace()
    prior_local_traces = {}

    def forbid_backend(frame, event, value):
        if event == "call" and frame.f_code in blocked_codes:
            backend_calls.append(frame.f_code.co_name)
            raise safety_stop
        if previous_profile is not None:
            previous_profile(frame, event, value)

    def refuse_at_constructor_entry(frame, event, value):
        prior = previous_trace if event == "call" else prior_local_traces.get(frame)
        if prior is not None:
            next_prior = prior(frame, event, value)
            if event == "return":
                prior_local_traces.pop(frame, None)
            else:
                prior_local_traces[frame] = next_prior
        if (event == "call" and frame.f_code is constructor.__code__
                and frame.f_back is not None and frame.f_back.f_code is raw_code):
            assert not captured
            fd = frame.f_locals["fd"]
            assert frame.f_locals["mode"] == "wb"
            raw = frame.f_back.f_locals["raw"]
            assert raw.is_relative_to(tmp_path)
            info = os.fstat(fd)
            path_info = raw.stat()
            assert (info.st_dev, info.st_ino) == (path_info.st_dev, path_info.st_ino)
            captured.update(fd=fd, identity=(info.st_dev, info.st_ino),
                            closefd=frame.f_locals["kwargs"].get("closefd", True))
            # The genuine constructor binding/code remains intact. Its body
            # has not run, so this injected refusal cannot consume the fd.
            raise refusal
        return refuse_at_constructor_entry

    caught = None
    profile_held = False
    try:
        sys.setprofile(forbid_backend)
        sys.settrace(refuse_at_constructor_entry)
        try:
            try:
                with pipeline.original_raw_binary_cache(
                    binary, tmp_path / "output", backend_path=sys.executable,
                ):
                    pytest.fail("constructor refusal must not yield an export")
            except BaseException as error:
                if error is not refusal and error is not safety_stop:
                    raise
                caught = error
        finally:
            profile_held = sys.getprofile() is forbid_backend
            try:
                sys.settrace(None)
                for traced_frame, prior_callback in tuple(prior_local_traces.items()):
                    traced_frame.f_trace = prior_callback
            finally:
                sys.settrace(previous_trace)
                sys.setprofile(previous_profile)
                prior_local_traces.clear()
        assert sys.gettrace() is previous_trace
        assert sys.getprofile() is previous_profile
        assert profile_held, "constructor trace fault removed the independent backend guard"
        assert captured
        assert not _owned_descriptor_is_live(captured["fd"], captured["identity"]), captured
        assert captured["closefd"] is False
        assert caught is refusal
        assert backend_calls == []
        assert pipeline.os.fdopen is constructor
    finally:
        # Only a descriptor whose constructor body never ran remains ours.
        if captured and _owned_descriptor_is_live(captured["fd"], captured["identity"]):
            os.close(captured["fd"])


@pytest.mark.parametrize("closefd", [False, True])
def test_native_fdopen_success_honors_descriptor_ownership(tmp_path, closefd):
    path = tmp_path / "owned-native-fdopen.bin"
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
    info = os.fstat(fd)
    identity = (info.st_dev, info.st_ino)
    try:
        with os.fdopen(fd, "wb", closefd=closefd) as stream:
            stream.write(b"owned native constructor contract\n")
        assert _owned_descriptor_is_live(fd, identity) is (not closefd)
        assert path.read_bytes() == b"owned native constructor contract\n"
    finally:
        # An owning native stream is responsible for its fd. Never close an
        # integer after ownership transfer merely because construction failed.
        if not closefd and _owned_descriptor_is_live(fd, identity):
            os.close(fd)


@pytest.mark.parametrize("closefd", [False, True])
def test_native_fdopen_refusal_honors_descriptor_ownership(tmp_path, closefd):
    path = tmp_path / "owned-native-refusal.bin"
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
    info = os.fstat(fd)
    identity = (info.st_dev, info.st_ino)
    try:
        # Text-wrapper codec refusal occurs after the raw file was adopted.
        # The real native flag decides whether that failure consumes the fd.
        with pytest.raises(LookupError):
            os.fdopen(fd, "w", encoding="raptor-no-such-encoding", closefd=closefd)
        assert _owned_descriptor_is_live(fd, identity) is (not closefd)
    finally:
        if not closefd and _owned_descriptor_is_live(fd, identity):
            os.close(fd)
