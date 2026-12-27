"""Pure session teardown priority; wrapper and radare2 bodies never run."""

from contextlib import contextmanager
from pathlib import Path
import shutil
import sys
from unittest.mock import Mock

import pytest

from core.llm.budget_errors import LLMBudgetExceededError
import core.run.scratch as scratch_module
from packages.binary_analysis.radare2_understand import BinaryUnderstand


@pytest.mark.parametrize(
    ("body_type", "cleanup_type", "selected"),
    [(KeyboardInterrupt, SystemExit, "body"),
     (None, LLMBudgetExceededError, "cleanup"),
     (ValueError, KeyboardInterrupt, "cleanup"),
     (ValueError, OSError, "body"),
     (LLMBudgetExceededError, KeyboardInterrupt, "body"),
     (LLMBudgetExceededError, OSError, "body"),
     (None, OSError, "none"),
     (None, None, "none"),
     (SystemExit, LLMBudgetExceededError, "body"),
     (None, KeyboardInterrupt, "cleanup")],
    ids=["body-cancellation", "cleanup-budget", "cleanup-cancellation", "ordinary-body",
         "body-budget", "body-budget-ordinary-cleanup", "ordinary-quit", "success",
         "body-exit-cleanup-budget", "quit-cancellation"],
)
def test_session_teardown_keeps_protected_stop(
    tmp_path, monkeypatch, body_type, cleanup_type, selected,
):
    body = body_type("owned body stop") if body_type is not None else None
    cleanup = cleanup_type("owned cleanup stop") if cleanup_type is not None else None
    root = tmp_path / "session-data"
    root.mkdir(mode=0o700)
    created = []
    retired = []

    @contextmanager
    def owned_scratch(prefix):
        assert prefix == "r2-sandbox-"
        path = root / str(len(created))
        path.mkdir(mode=0o700)
        created.append(path)
        try:
            yield path
        finally:
            shutil.rmtree(path)
            retired.append(path)

    handle = Mock()
    handle.quit.side_effect = cleanup
    understand = object.__new__(BinaryUnderstand)
    understand.binary = root / "owned-input.bin"
    understand.binary.write_bytes(b"owned inert input\n")
    original_spawn = BinaryUnderstand._spawn_r2
    blocked = {original_spawn.__code__, BinaryUnderstand._cmd_t.__code__}
    safety_stop = AssertionError("no wrapper or command body may execute")
    previous_profile = sys.getprofile()
    spawns = []

    def spawn(self, wrapper, scratch, launcher):
        assert self is understand and Path(wrapper).is_file()
        assert Path(scratch) == created[0] and Path(launcher) == created[1]
        spawns.append(handle)
        return handle

    def forbid_backend(frame, event, value):
        if event == "call" and frame.f_code in blocked:
            raise safety_stop
        if previous_profile is not None:
            previous_profile(frame, event, value)

    monkeypatch.setattr(scratch_module, "scratch_dir", owned_scratch)
    monkeypatch.setattr(BinaryUnderstand, "_spawn_r2", spawn)
    caught = None
    sys.setprofile(forbid_backend)
    try:
        try:
            with understand._sandboxed_session():
                if body is not None:
                    raise body
        except BaseException as error:
            if not any(error is known for known in (body, cleanup, safety_stop)):
                raise
            caught = error
    finally:
        sys.setprofile(previous_profile)
    expected = body if selected == "body" else cleanup if selected == "cleanup" else None
    assert caught is expected
    assert spawns == [handle]
    handle.quit.assert_called_once_with()
    assert retired == created[::-1]
    assert len(created) == 2 and all(not path.exists() for path in created)
    assert understand.binary.read_bytes() == b"owned inert input\n"
