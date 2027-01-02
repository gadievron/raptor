"""In a session a variable counts only if the front end was started with it."""

from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from core.security import operator_folders
from core.security import session_variables
from core.security.session_variables import SetBy, is_users_choice, is_users_registry, set_by

_ROOT = Path(__file__).resolve().parents[3]
_NAME = "RAPTOR_TEST_SESSION_VARIABLE"
_ASK = f"from core.security.session_variables import set_by; print(set_by({_NAME!r}).name)"
linux = pytest.mark.skipif(sys.platform != "linux", reason="reads /proc")


@linux
@pytest.mark.parametrize("given, now, answer", [
    ("1", "1", "FRONT_END"),
    (None, "1", "LATER"),
    ("0", "1", "LATER"),
    ("", "1", "LATER"),
    ("1", None, "LATER"),
])
def test_a_real_front_end_is_compared(tmp_path, given, now, answer):
    """A shell named like the front end starts the command, as an agent's tool does."""
    front_end = tmp_path / "claude"
    shutil.copy("/bin/sh", front_end)
    change = f"unset {_NAME}" if now is None else f"export {_NAME}={now}"
    env = {"PATH": "/usr/bin:/bin", "PYTHONPATH": str(_ROOT), "PYTHONDONTWRITEBYTECODE": "1"}
    if given is not None:
        env[_NAME] = given
    done = subprocess.run(
        [str(front_end), "-c", f'{change}; "$0" -c "$1"; exit $?', sys.executable, _ASK],
        env=env, cwd=_ROOT, capture_output=True, text=True, timeout=60, check=False)
    # The tests themselves may run inside a session, whose front end is further out.
    if operator_folders._front_ends():
        pytest.skip("an outer front end counts here")
    assert done.stdout.split() == [answer], done.stderr


@linux
@pytest.mark.parametrize("program, called, answer", [
    ("codex", "codex", "FRONT_END"),
    ("codex-linux-sandbox", "codex-linux-sandbox", "UNKNOWN"),
    ("codex", "codex-linux-sandbox", "UNKNOWN"),
])
def test_the_helper_of_codex_is_no_front_end(tmp_path, program, called, answer):
    """In a new process namespace it can be the only one of them in sight."""
    if operator_folders._front_ends():
        pytest.skip("an outer front end counts here")
    start = tmp_path / program
    shutil.copy("/bin/sh", start)
    done = subprocess.run(
        [called, "-c", '"$0" -c "$1"; exit $?', sys.executable, _ASK], executable=str(start),
        env={"PATH": "/usr/bin:/bin", "PYTHONPATH": str(_ROOT),
             "PYTHONDONTWRITEBYTECODE": "1", _NAME: "1"},
        cwd=_ROOT, capture_output=True, text=True, timeout=60, check=False)
    assert done.stdout.split() == [answer], done.stderr


@linux
def test_the_outermost_front_end_counts(monkeypatch):
    monkeypatch.setenv(_NAME, "1")
    name = _NAME.encode()
    monkeypatch.setattr(operator_folders, "_front_ends", lambda: [
        (b"9:9:", {name: b"1"}), (b"5:5:", {})])
    assert set_by(_NAME) is SetBy.LATER
    monkeypatch.setattr(operator_folders, "_front_ends", lambda: [
        (b"9:9:", {}), (b"5:5:", {name: b"1"})])
    assert set_by(_NAME) is SetBy.FRONT_END


@linux
@pytest.mark.parametrize("fault", [None, PermissionError(13, "no"), ValueError("no")])
def test_an_unseen_front_end_is_not_known(monkeypatch, fault):
    def front_ends():
        if fault is not None:
            raise fault
        return []
    monkeypatch.setenv(_NAME, "1")
    monkeypatch.setattr(operator_folders, "_front_ends", front_ends)
    assert set_by(_NAME) is SetBy.UNKNOWN


def test_macos_cannot_tell(monkeypatch):
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(operator_folders, "_front_ends", lambda: pytest.fail("asked"))
    assert set_by(_NAME) is SetBy.UNKNOWN


@pytest.mark.parametrize("session, answer, counts", [
    (False, SetBy.LATER, True), (False, SetBy.UNKNOWN, True),
    (True, SetBy.FRONT_END, True), (True, SetBy.LATER, False), (True, SetBy.UNKNOWN, False),
])
def test_a_weakening_variable_is_the_users_choice(monkeypatch, caplog, session, answer, counts):
    monkeypatch.setattr(operator_folders, "in_agent_session", lambda: session)
    monkeypatch.setattr(session_variables, "set_by", lambda _name: answer)
    monkeypatch.setattr(session_variables, "_told", set())
    assert [is_users_choice(_NAME), is_users_choice(_NAME)] == [counts, counts]
    assert caplog.text.count("is ignored") == (0 if counts else 1)
    assert ("your own terminal" in caplog.text) is not counts


@pytest.mark.parametrize("registry, home, own", [
    (SetBy.FRONT_END, SetBy.FRONT_END, True), (SetBy.LATER, SetBy.FRONT_END, False),
    (SetBy.FRONT_END, SetBy.LATER, False),
])
def test_the_registry_is_the_one_of_the_session(monkeypatch, registry, home, own):
    answers = {"RAPTOR_REGISTRY_HOME": registry, "HOME": home}
    monkeypatch.setattr(session_variables, "set_by", answers.__getitem__)
    monkeypatch.setattr(operator_folders, "in_agent_session", lambda: True)
    assert is_users_registry() is own
    monkeypatch.setattr(operator_folders, "in_agent_session", lambda: False)
    assert is_users_registry() is True


def test_an_unseen_front_end_leaves_the_usual_registry(monkeypatch, tmp_path):
    import os
    import pwd
    monkeypatch.setattr(operator_folders, "in_agent_session", lambda: True)
    monkeypatch.setattr(session_variables, "set_by", lambda _name: SetBy.UNKNOWN)
    monkeypatch.delenv("RAPTOR_REGISTRY_HOME", raising=False)
    monkeypatch.setenv("HOME", pwd.getpwuid(os.getuid()).pw_dir)
    assert is_users_registry() is True
    monkeypatch.setenv("HOME", str(tmp_path))
    assert is_users_registry() is False
    monkeypatch.setenv("HOME", pwd.getpwuid(os.getuid()).pw_dir)
    monkeypatch.setenv("RAPTOR_REGISTRY_HOME", str(tmp_path))
    assert is_users_registry() is False
