"""Real owned stream retirement must precede foreign exception metadata."""
import errno
import os

import pytest

from core.source.streams import preserving_stream_error


@pytest.mark.parametrize("kind", ["ordinary", "budget", "interrupt"])
def test_hostile_traceback_cannot_skip_owned_stream_exit(tmp_path, kind):
    from core.llm.budget_errors import LLMBudgetExceededError

    base = {"ordinary": Exception, "budget": LLMBudgetExceededError,
            "interrupt": KeyboardInterrupt}[kind]
    getters = []

    class HostileTraceback(base):
        @property
        def __traceback__(self):
            getters.append(True)
            raise RuntimeError("foreign traceback getter must not run")

        @__traceback__.setter
        def __traceback__(self, value):
            # contextlib restores the original body traceback after exit.
            BaseException.__dict__["__traceback__"].__set__(self, value)

    path = tmp_path / "owned"
    path.write_bytes(b"synthetic data")
    stream = path.open("rb")
    descriptor = stream.fileno()
    error = HostileTraceback("original body fault")
    try:
        with pytest.raises(HostileTraceback) as caught:
            with preserving_stream_error(stream):
                raise error
        assert caught.value is error
        assert stream.closed
        assert getters == []
        with pytest.raises(OSError) as closed:
            os.fstat(descriptor)
        assert closed.value.errno == errno.EBADF
    finally:
        # Rescue only this owned fixture if the original defect leaves it open.
        stream.close()


def test_ordinary_stream_success_still_closes(tmp_path):
    path = tmp_path / "owned"
    path.write_bytes(b"ordinary data")
    stream = path.open("rb")
    with preserving_stream_error(stream) as opened:
        assert opened.read() == b"ordinary data"
    assert stream.closed
