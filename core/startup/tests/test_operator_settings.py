"""A setting that the user gave reaches the programs that RAPTOR starts."""

import sys

import pytest

from core.config import RaptorConfig
from core.security import session_variables
from core.startup import operator_settings
from core.startup.operator_settings import SETTINGS, for_own_programs

_PASSED = "RAPTOR_LLM_CACHE"
_WEAKER = "RAPTOR_SANDBOX_LIVE_ESCALATION_DISABLED"


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    for name in SETTINGS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(operator_settings, "_said", False)
    monkeypatch.setattr(operator_settings, "in_session", lambda: False)


@pytest.fixture
def session(monkeypatch):
    """Inside a session whose front end was started with these variables."""
    def begin(started):
        monkeypatch.setattr(operator_settings, "in_session", lambda: True)
        monkeypatch.setattr(session_variables, "variables_at_start", lambda: started)
    return begin


def test_settings_reach_own_programs_only(monkeypatch):
    monkeypatch.setenv(_PASSED, "off")
    monkeypatch.setenv(_WEAKER, "1")
    for env in (RaptorConfig.get_llm_env(), RaptorConfig.llm_routing_env(),
                RaptorConfig.operator_settings_env()):
        assert (env[_PASSED], env[_WEAKER]) == ("off", "1")


def test_external_tools_get_none_of_them(monkeypatch):
    for name in SETTINGS:
        monkeypatch.setenv(name, "1")
    assert not SETTINGS.keys() & RaptorConfig.get_safe_env(preserve_proxy=True).keys()


@pytest.mark.parametrize("started, arrives", [
    ({_WEAKER: "1"}, True),
    ({_WEAKER: "0"}, False),
    ({}, False),
    (None, False),
])
def test_in_a_session_the_front_end_must_have_had_it(
        monkeypatch, capsys, session, started, arrives):
    session(started)
    monkeypatch.setenv(_WEAKER, "1")
    monkeypatch.setenv(_PASSED, "off")
    env = for_own_programs()
    assert env[_PASSED] == "off"
    assert (_WEAKER in env) is arrives
    assert (_WEAKER in capsys.readouterr().err) is not arrives


@pytest.mark.parametrize("started, reason", [
    ({}, "were not set when Claude Code or Codex was started"),
    (None, "cannot be seen here who set them"),
])
def test_lost_settings_are_named_in_one_line_without_values(
        monkeypatch, capsys, session, started, reason):
    session(started)
    lost = {_WEAKER: "secret-a", "RAPTOR_BINARY_CACHE_DIR": "secret-b",
            "OPENANT_MODEL": "secret-c", "OPENAI_BASE_URL": "secret-d"}
    for name, value in lost.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(sys, "argv", ["/x/raptor.py", "openant", "--repo", "x"])
    assert not lost.keys() & for_own_programs().keys()
    for_own_programs()
    text = capsys.readouterr().err
    assert text.count("\n") == 1 and reason in text
    assert all(name in text for name in lost) and "secret-" not in text
    assert "--openant-model" in text and "models.json" in text


def test_a_setting_of_another_command_is_not_mentioned(monkeypatch, capsys):
    monkeypatch.setenv("DT_API_KEY", "x")
    monkeypatch.setattr(sys, "argv", ["raptor.py", "scan"])
    assert "DT_API_KEY" not in for_own_programs()
    assert capsys.readouterr().err == ""
    monkeypatch.setattr(sys, "argv", ["raptor.py", "sca"])
    for_own_programs()
    assert "DT_API_KEY" in capsys.readouterr().err


def test_an_empty_value_is_not_a_setting(monkeypatch, capsys):
    monkeypatch.setenv("OPENAI_BASE_URL", "")
    monkeypatch.setenv(_PASSED, "")
    assert for_own_programs() == {}
    assert capsys.readouterr().err == ""
