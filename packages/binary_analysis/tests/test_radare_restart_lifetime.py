"""Pure replacement-handle ownership tests; no radare2 process is launched."""

from unittest.mock import Mock

import pytest

from core.llm.budget_errors import LLMBudgetExceededError

from packages.binary_analysis.radare2_understand import BinaryUnderstand, _R2Session


def test_failed_reanalysis_retires_the_new_handle(monkeypatch):
    replacement = Mock()
    session = _R2Session(lambda: replacement, reanalyse_timeout_s=1)
    session.analysed = True
    failure = OSError("owned replacement replay failure")

    def fail_reanalysis(handle, command, timeout):
        assert handle is replacement and command == "aaa" and timeout == 1
        raise failure

    monkeypatch.setattr(BinaryUnderstand, "_cmd_t", staticmethod(fail_reanalysis))
    assert session.restart() is False
    assert session.dead is True
    assert session.restarts_used == 1
    assert session._handle is None
    replacement.quit.assert_called_once_with()
    session.quit()
    replacement.quit.assert_called_once_with()


class OwnedStop(BaseException):
    """An unknown protected stop must retain its original identity."""


@pytest.mark.parametrize(
    ("primary_type", "cleanup_type", "selected"),
    [(OSError, OSError, "ordinary"),
     (OSError, KeyboardInterrupt, "cleanup"),
     (OSError, LLMBudgetExceededError, "cleanup"),
     (KeyboardInterrupt, OSError, "primary"),
     (LLMBudgetExceededError, OSError, "primary"),
     (KeyboardInterrupt, SystemExit, "primary"),
     (OwnedStop, OSError, "primary")],
)
def test_restart_cleanup_preserves_protected_error_priority(
    monkeypatch, primary_type, cleanup_type, selected,
):
    replacement = Mock()
    primary = primary_type("owned replay refusal")
    cleanup = cleanup_type("owned quit refusal")
    replacement.quit.side_effect = cleanup
    session = _R2Session(lambda: replacement, reanalyse_timeout_s=1)
    session.analysed = True

    def fail_reanalysis(handle, command, timeout):
        assert handle is replacement and command == "aaa" and timeout == 1
        raise primary

    monkeypatch.setattr(BinaryUnderstand, "_cmd_t", staticmethod(fail_reanalysis))
    if selected == "ordinary":
        assert session.restart() is False
    else:
        expected = primary if selected == "primary" else cleanup
        with pytest.raises(type(expected)) as caught:
            session.restart()
        assert caught.value is expected
    assert session.dead is True
    assert session._handle is None
    assert session.restarts_used == 1
    replacement.quit.assert_called_once_with()
    session.quit()
    replacement.quit.assert_called_once_with()


def test_failed_spawn_keeps_original_dead_session_result():
    spawn = Mock(side_effect=OSError("owned spawn refusal"))
    session = _R2Session(spawn, reanalyse_timeout_s=1)
    assert session.restart() is False
    assert session.dead is True
    assert session._handle is None
    assert session.restarts_used == 1
    spawn.assert_called_once_with()


def test_successful_replay_transfers_handle_to_session(monkeypatch):
    previous = Mock()
    replacement = Mock()
    session = _R2Session(lambda: replacement, reanalyse_timeout_s=1)
    session._handle = previous
    session.analysed = True

    def replay(handle, command, timeout):
        assert handle is replacement and command == "aaa" and timeout == 1
        return ""

    monkeypatch.setattr(BinaryUnderstand, "_cmd_t", staticmethod(replay))
    assert session.restart() is True
    assert session.dead is False
    assert session._handle is replacement
    assert session.restarts_used == 1
    previous.quit.assert_called_once_with()
    replacement.quit.assert_not_called()
    session.quit()
    session.quit()
    replacement.quit.assert_called_once_with()
