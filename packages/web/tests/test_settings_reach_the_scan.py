"""The settings of a web scan in the environment reach the scan that raptor.py starts."""

from types import SimpleNamespace

import pytest

import raptor
from core.security.session_variables import SetBy

_VALUES = {
    "RAPTOR_WEB_REQUIRED_HOSTS": "login.example", "RAPTOR_ORIGIN_VERIFY_FILE": "/run/value",
    "RAPTOR_WEB_BROWSER_EXECUTABLE": "/usr/bin/chromium", "RAPTOR_NAT64_PREFIXES": "2001:db8:64::/96",
    "RAPTOR_WEB_INTERNAL_TARGETS": "staging.corp:8443"}


@pytest.fixture(params=["dispatcher", "no dispatcher"])
def start(request, monkeypatch, tmp_path):
    """Start a script as raptor.py does; return the variables that it gets."""
    seen = {}
    dispatcher = object() if request.param == "dispatcher" else None
    monkeypatch.setattr(raptor, "_get_or_start_dispatcher", lambda **_options: dispatcher)
    monkeypatch.setattr("core.llm.dispatcher.spawn.spawn_worker", lambda _dispatcher, *, env, **_options: (
        seen.update(env) or SimpleNamespace(wait=lambda: 0)))
    monkeypatch.setattr(raptor, "subprocess", SimpleNamespace(run=lambda _command, *, env, **_options: (
        seen.update(env) or SimpleNamespace(returncode=0))))
    for name, value in _VALUES.items():
        monkeypatch.setenv(name, value)

    def started(folder, *, agent, set_by=SetBy.LATER):
        monkeypatch.setattr("core.security.operator_folders.in_agent_session", lambda: agent)
        monkeypatch.setattr("core.security.session_variables.set_by", lambda _name: set_by)
        assert raptor._run_script(tmp_path / folder / "scanner.py", []) == 0
        return {name: seen[name] for name in _VALUES if name in seen}
    return started


def test_the_settings_of_the_user_are_passed_on(start):
    assert start("web", agent=False) == _VALUES
    assert start("web", agent=True, set_by=SetBy.FRONT_END) == _VALUES


@pytest.mark.parametrize("set_by", [SetBy.LATER, SetBy.UNKNOWN])
def test_those_of_an_agent_are_named_and_ignored(start, capsys, set_by):
    assert start("web", agent=True, set_by=set_by) == {}
    said = capsys.readouterr().err
    assert all(f"{name} is ignored" in said for name in _VALUES)


def test_other_commands_do_not_get_them(start):
    assert start("static-analysis", agent=False) == {}
