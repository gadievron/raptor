"""A setting that the user gave reaches the programs that RAPTOR starts."""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from core.config import RaptorConfig
from core.security import session_variables
from core.startup import config_folder, operator_settings, project_path
from core.startup.operator_settings import (
    SETTINGS, SettingError, check_protections, for_own_programs,
)
from core.testing.stand_in_account import stand_in_interpreter

_ROOT = Path(__file__).resolve().parents[3]

_PASSED = "RAPTOR_LLM_CACHE"
_WEAKER = "RAPTOR_SANDBOX_LIVE_ESCALATION_DISABLED"


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    for name in SETTINGS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(operator_settings, "_said", False)
    monkeypatch.setattr(operator_settings, "_corrected", [])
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
    # The air gap mode must hold in every program of RAPTOR, however it is started.
    assert SETTINGS.keys() & RaptorConfig.get_safe_env(preserve_proxy=True).keys() == {"RAPTOR_AIRGAP"}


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
    ({}, "Claude Code or Codex was not started with these values"),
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


def test_the_access_data_of_a_registry_is_named(monkeypatch, capsys):
    monkeypatch.setenv("RAPTOR_OCI_GHCR_IO_PASSWORD", "secret-a")
    monkeypatch.setattr(sys, "argv", ["raptor.py", "sca"])
    assert for_own_programs() == {}
    text = capsys.readouterr().err
    assert "RAPTOR_OCI_GHCR_IO_PASSWORD" in text and "secret-a" not in text


def test_an_empty_value_is_not_a_setting(monkeypatch, capsys):
    monkeypatch.setenv("OPENAI_BASE_URL", "")
    monkeypatch.setenv(_PASSED, "")
    assert for_own_programs() == {}
    assert capsys.readouterr().err == ""


_AGE = "RAPTOR_HITL_TTY_MAX_AGE_S"
_STRICT = "RAPTOR_LLM_EGRESS_STRICT"
_NETWORKS = "RAPTOR_NAT64_PREFIXES"
_SCRATCH = "RAPTOR_FUZZ_SCRATCH_MAX_MB"
_SLACK = "RAPTOR_PATCH_GATE_SCOPE_SLACK"
_THIN = "RAPTOR_SCAN_THIN_COVERAGE_THRESHOLD"


@pytest.mark.parametrize("name, started, now, passed, named", [
    (_STRICT, None, "1", "1", False),           # More protection counts whoever asks.
    ("RAPTOR_NO_CLAUDE", None, "1", "1", False),
    (_STRICT, "1", "0", "1", True),             # The user's choice stays.
    (_STRICT, "1", "", "1", True),              # Also when the agent emptied it.
    (_STRICT, "0", "0", "0", False),
    (_AGE, None, "60", "60", False),
    (_AGE, None, "999999", None, True),         # Less than without the variable.
    (_AGE, None, "0", None, True),              # Zero switches the check off.
    (_AGE, "999999", "999999", "999999", False),
    (_AGE, "999999", "0", None, True),
    (_AGE, "60", "600", "60", True),
    (_NETWORKS, "2001:db8:1::/96", "2001:db8:2::/96",
     "2001:db8:1::/96,2001:db8:2::/96", True),
    (_NETWORKS, None, "2001:db8:2::/96", "2001:db8:2::/96", False),
    (_SCRATCH, None, "100", "100", False),
    (_SCRATCH, None, "0", None, True),          # Zero means no limit.
    (_SCRATCH, "0", "0", "0", False),
    (_SLACK, None, "100000", None, True),       # Less strict about a patch.
    (_SLACK, None, "10", "10", False),
    ("RAPTOR_SAGE_FP_SUPPRESS", "0", "1", "0", True),
    ("RAPTOR_SAGE_FP_SUPPRESS", None, "0", "0", False),
    (_THIN, None, "0", None, True),             # Zero takes the hint away.
    (_THIN, "0", "0", "0", False),
    (_THIN, None, "50", "50", False),
    (_SCRATCH, "100", "much", "100", True),     # Its reader would take the default.
    (_SCRATCH, "100", "", "100", True),
    ("RAPTOR_LLM_BREAKER", None, "0", None, True),
    ("RAPTOR_LLM_BREAKER_THRESHOLD", None, "0.2", "0.2", False),
    ("RAPTOR_LLM_BREAKER_THRESHOLD", None, "1.0", None, True),
    ("RAPTOR_LLM_BREAKER_THRESHOLD", "0.2", "0.01", "0.2", True),  # Out of range.
    ("RAPTOR_ENV_FLOOR_MIB", None, "500", "500", False),
    ("RAPTOR_ENV_FLOOR_MIB", None, "0", None, True),
    ("RAPTOR_ENV_FLOOR_MIB", "500", "100", "500", True),
])
def test_in_a_session_a_protection_only_gets_stricter(
        monkeypatch, capsys, session, name, started, now, passed, named):
    session({} if started is None else {name: started})
    monkeypatch.setenv(name, now)
    assert for_own_programs().get(name) == passed
    assert (name in capsys.readouterr().err) is named


@pytest.fixture
def process_start(monkeypatch):
    """The start of any RAPTOR program, up to its private folders."""
    monkeypatch.setattr(config_folder, "_started", False)
    monkeypatch.setattr(config_folder, "_sandboxed_child", lambda: True)
    monkeypatch.setattr(project_path, "at_program_start", lambda _words: None)
    return config_folder.at_process_start


@pytest.mark.parametrize("program", ["raptor.py", "raptor-audit", "raptor-understand"])
@pytest.mark.parametrize("given, named", [("0", True), ("", True), (None, False), ("1", False)])
def test_the_running_process_itself_keeps_the_users_choice(
        monkeypatch, capsys, session, process_start, program, given, named):
    """A missing variable is restored without a word: RAPTOR leaves some out itself."""
    import raptor
    keyless = "RAPTOR_LLM_WORKER_KEYLESS"
    session({keyless: "1"})
    monkeypatch.setattr(sys, "argv", [program, "doctor"])
    monkeypatch.setenv(keyless, "")  # Restored afterwards in every case.
    if given is None:
        monkeypatch.delenv(keyless)
    else:
        monkeypatch.setenv(keyless, given)
    process_start()
    assert raptor._worker_keyless_enabled()
    assert (keyless in capsys.readouterr().err) is named


def test_a_weaker_value_is_taken_out_of_the_running_process(
        monkeypatch, capsys, session, process_start):
    session({})
    monkeypatch.setattr(sys, "argv", ["raptor-audit"])
    monkeypatch.setenv(_AGE, "0")
    process_start()
    assert _AGE not in os.environ and _AGE in capsys.readouterr().err


def test_a_command_that_starts_others_says_it_in_the_same_line(
        monkeypatch, capsys, session, process_start):
    session({_STRICT: "1"})
    monkeypatch.setattr(sys, "argv", ["raptor.py", "scan"])
    monkeypatch.setenv(_STRICT, "0")
    monkeypatch.setenv(_WEAKER, "1")
    process_start()
    assert os.environ[_STRICT] == "1" and capsys.readouterr().err == ""
    assert for_own_programs() == {_STRICT: "1"}
    text = capsys.readouterr().err
    assert text.count("\n") == 1 and _STRICT in text and _WEAKER in text


def test_outside_a_session_the_process_keeps_what_the_user_gave(monkeypatch, process_start):
    monkeypatch.setenv(_AGE, "0")
    process_start()
    assert os.environ[_AGE] == "0"


def test_a_protection_counts_where_the_start_cannot_be_seen(monkeypatch, capsys, session):
    session(None)
    monkeypatch.setenv(_STRICT, "yes")
    monkeypatch.setenv(_AGE, "999999")
    assert for_own_programs() == {_STRICT: "yes"}
    assert _AGE in capsys.readouterr().err


def test_outside_a_session_the_users_value_counts(monkeypatch):
    monkeypatch.setenv(_AGE, "0")
    assert for_own_programs() == {_AGE: "0"}


@pytest.mark.parametrize("name, value", [
    (_STRICT, "ture"), ("RAPTOR_PROXY_AUDIT_ENFORCE", "enforce"),
    (_AGE, "nan"), (_AGE, "1h"), (_NETWORKS, "2001:db8::/64"), (_NETWORKS, "10.0.0.0/8")])
def test_a_wrong_value_stops_and_is_not_shown(monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    for ask in (check_protections, for_own_programs):
        with pytest.raises(SettingError) as stop:
            ask()
        assert name in str(stop.value) and value not in str(stop.value)


def test_a_wrong_limit_is_left_to_its_reader(monkeypatch):
    monkeypatch.setenv(_SCRATCH, "much")
    check_protections()
    assert for_own_programs() == {_SCRATCH: "much"}


def test_the_table_knows_the_defaults_of_the_limits(monkeypatch):
    from core.audit.environment import WATCHDOG_PAUSE_FREE_BYTES
    from core.inventory._ts_cache import DEFAULT_PARSE_BUDGET_S
    from core.llm import breaker
    from core.security.rule_of_two import _TTY_MAX_AGE_DEFAULT_S
    from packages.fuzzing.afl_runner import _DEFAULT_SCRATCH_MAX_MB
    from packages.llm_analysis.patch_gate import _DEFAULT_SCOPE_SLACK
    scanner = (_ROOT / "packages/static-analysis/scanner.py").read_text()
    assert {name: SETTINGS[name].rule.default for name in SETTINGS
            if SETTINGS[name].rule and isinstance(SETTINGS[name].rule.default, float)} == {
        _AGE: -_TTY_MAX_AGE_DEFAULT_S,
        "RAPTOR_ENV_FLOOR_MIB": WATCHDOG_PAUSE_FREE_BYTES / 1024 / 1024,
        _SCRATCH: -_DEFAULT_SCRATCH_MAX_MB,
        "RAPTOR_LLM_BREAKER_MIN_SAMPLES": -breaker._DEFAULT_MIN_SAMPLES,
        "RAPTOR_LLM_BREAKER_SUSTAIN_S": -breaker._DEFAULT_SUSTAIN_S,
        "RAPTOR_LLM_BREAKER_THRESHOLD": -breaker._DEFAULT_FAILURE_FRACTION,
        "RAPTOR_TS_PARSE_BUDGET_S": -DEFAULT_PARSE_BUDGET_S,
        _SLACK: -_DEFAULT_SCOPE_SLACK,
        _THIN: float(re.search(r"^_DEFAULT_THIN_COVERAGE_RULE_THRESHOLD = (\d+)$", scanner, re.M)[1]),
    }


# --- Real starts. A stand-in for claude only notes that it was started. -------

@pytest.fixture
def start(tmp_path):
    """Run ``raptor.py analyze`` on a small project, with an account of its own."""
    home, tools, project = (tmp_path / name for name in ("home", "tools", "project"))
    for folder in (home, tools, project, tmp_path / "out"):
        folder.mkdir(mode=0o700)
    interpreter = stand_in_interpreter(tmp_path / "python", home)
    claude = tools / "claude"
    claude.write_text(f"#!/bin/sh\necho started >> {tmp_path}/claude-started\nexit 1\n")
    claude.chmod(0o755)
    (project / "a.py").write_text("import os, sys\nos.system('ls ' + sys.argv[1])\n")
    place = {"artifactLocation": {"uri": "a.py"}, "region": {"startLine": 2}}
    (project / "found.sarif").write_text(json.dumps({"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "semgrep", "rules": [{"id": "r"}]}},
        "results": [{"ruleId": "r", "level": "error", "message": {"text": "injection"},
                     "locations": [{"physicalLocation": place}]}]}]}))

    def run(model=False, **settings):
        config = home / ".config/raptor/models.json"
        if model:
            config.parent.mkdir(mode=0o700, parents=True)
            config.write_text(json.dumps({"models": [{
                "provider": "mistral", "model": "mistral-large-latest", "api_key": "dummy",
                "api_base": "https://model.invalid/v1"}]}))
            config.chmod(0o600)
        env = {"HOME": str(home), "TMPDIR": str(tmp_path), "LANG": "C.UTF-8",
               "RAPTOR_OUT_DIR": str(tmp_path / "out"), "PYTHONDONTWRITEBYTECODE": "1",
               "PATH": f"{tools}:{interpreter.parent}:/usr/bin:/bin", **settings}
        done = subprocess.run(
            [str(interpreter), str(_ROOT / "raptor.py"), "analyze", "--repo", str(project),
             "--sarif", str(project / "found.sarif")],
            env=env, cwd=tmp_path, stdin=subprocess.DEVNULL, capture_output=True, text=True,
            timeout=180, check=False)
        return done, (tmp_path / "claude-started").exists()
    return run


@pytest.mark.slow
def test_without_the_setting_claude_is_started(start):
    done, started = start()
    assert started, done.stderr


@pytest.mark.slow
def test_no_claude_reaches_the_analysis(start):
    done, started = start(RAPTOR_NO_CLAUDE="1")
    assert not started
    assert done.returncode == 1
    assert "no usable model is set up, and RAPTOR_NO_CLAUDE excludes Claude Code" in done.stdout
    assert "Traceback" not in done.stderr


@pytest.mark.slow
def test_strict_egress_reaches_the_analysis_and_stops_it(start):
    """The proxy for model requests cannot start behind this kind of proxy."""
    done, started = start(model=True, HTTPS_PROXY="socks5://127.0.0.1:1080", **{_STRICT: "1"})
    assert not started
    assert done.returncode == 1
    assert "aborting instead of falling back to direct" in done.stderr
    assert "Traceback" not in done.stderr


def test_a_wrong_value_stops_the_command_before_it_works(start, tmp_path):
    done, started = start(**{_STRICT: "ture"})
    assert not started and done.returncode == 1
    assert _STRICT in done.stderr and "ture" not in done.stderr
    assert not any((tmp_path / "out").iterdir())
