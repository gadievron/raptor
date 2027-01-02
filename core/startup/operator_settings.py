"""Which of the user's settings a command passes on to the programs it starts.

RAPTOR starts its own programs with a cleaned environment. A setting that is
not listed here, or in one of the lists in ``core.config``, is lost on the way:
``raptor.py`` sees it and the scan that it starts does not. ``SETTINGS`` says
for every documented variable what happens to it, and ``for_own_programs``
applies that. ``.github/scripts/check_env_docs.py`` fails when a documented
variable is in neither place.

This is for RAPTOR's own programs only. External tools and scanned code get
``RaptorConfig.get_safe_env()``, which knows none of these names.
"""

from __future__ import annotations

import ipaddress
import json
import math
import os
import stat
import sys
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, NamedTuple


class SettingError(ValueError):
    """A protection has a value that RAPTOR does not understand."""


class Rule(NamedTuple):
    """How to compare two values of a protection."""

    #: How much a value protects; more is greater. ``ValueError``: not a value.
    strength: Callable[[str], Any]
    #: The strength without the variable.
    default: Any
    #: What a value looks like, for the message about a wrong one. Empty: a
    #: wrong value does not stop; its reader warns and takes the default.
    accepts: str = ""


def _switch(text: str) -> bool:
    word = text.strip().lower()
    if word in ("1", "true", "yes", "on"):
        return True
    if word in ("", "0", "false", "no", "off"):
        return False
    raise ValueError


def _terminal_age(text: str) -> float:
    """Seconds, shorter is stricter. Zero or less switches the check off."""
    seconds = float(text)
    if math.isnan(seconds):
        raise ValueError
    return -seconds if seconds > 0 else -math.inf


def _prefixes(text: str) -> frozenset[str]:
    """Each further network is one more that is checked."""
    networks = [ipaddress.IPv6Network(part.strip(), strict=False)
                for part in text.split(",") if part.strip()]
    if any(network.prefixlen != 96 for network in networks):
        raise ValueError
    return frozenset(map(str, networks))


def _at_most(low: float, high: float = math.inf, *, whole: bool = False,
             zero_is_off: bool = False) -> Callable[[str], float]:
    """A limit where less is stricter. Its reader ignores other values."""
    def strength(text: str) -> float:
        limit = int(text) if whole else float(text)
        if not low <= limit <= high:
            raise ValueError
        return -math.inf if zero_is_off and limit <= 0 else -limit
    return strength


def _at_least(text: str) -> float:
    """A reserve where more is stricter."""
    reserve = float(text)
    if not reserve >= 0:
        raise ValueError
    return reserve


def _at_least_whole(text: str) -> float:
    return _at_least(str(int(text)))


class Setting(NamedTuple):
    """What happens to one variable."""

    #: ``pass``: always passed on. ``user``: passed on if the user set it; in a
    #: session that means it was there when Claude Code or Codex was started.
    #: ``no``: never passed on. ``direct``: read only by a program that the user
    #: starts directly, or dealt with somewhere else. ``protect``: a protection.
    #: It counts whoever set it, but in a session nobody can use it to get less
    #: protection than the user chose. A wrong value stops the start.
    kind: str
    #: ``user`` and ``no``: the commands that read it. Empty means all of them.
    commands: tuple[str, ...] = ()
    #: ``no``: what to use instead.
    instead: str = ""
    #: ``protect``: what more and less protection means.
    rule: Rule | None = None


_PASS = Setting("pass")
_USER = Setting("user")
_DIRECT = Setting("direct")
_SWITCH = Setting("protect", rule=Rule(_switch, False, "1 or 0"))
#: Addresses that can hold a password.
WITH_PASSWORD = ("SAGE_OLLAMA_URL", "SAGE_URL")
#: On by default. Switched off, more is checked.
_NO_SHORTCUT = Setting("protect", rule=Rule(lambda text: not _switch(text), False))
_ANY_VALUE = Setting("protect", rule=Rule(bool, False, "any value"))

SETTINGS: dict[str, Setting] = {
    # Protections.
    "RAPTOR_AIRGAP": _SWITCH,
    "RAPTOR_HITL_TTY_MAX_AGE_S": Setting("protect", rule=Rule(
        _terminal_age, -86400.0, "a number of seconds")),
    "RAPTOR_LLM_EGRESS_STRICT": _SWITCH,
    "RAPTOR_LLM_WORKER_KEYLESS": _SWITCH,
    "RAPTOR_NAT64_PREFIXES": Setting("protect", rule=Rule(
        _prefixes, frozenset(), "IPv6 networks ending in /96, separated by commas")),
    "RAPTOR_NO_CLAUDE": _ANY_VALUE,
    "RAPTOR_NO_SESSION_FALLBACK": _SWITCH,
    "RAPTOR_PROXY_AUDIT_ENFORCE": _SWITCH,
    "RAPTOR_REACH_VERDICT_LOG_DISABLED": _ANY_VALUE,
    # Limits.
    "RAPTOR_ENV_FLOOR_MIB": Setting("protect", rule=Rule(_at_least, 64.0)),
    "RAPTOR_FUZZ_SCRATCH_MAX_MB": Setting("protect", rule=Rule(
        _at_most(0, whole=True, zero_is_off=True), -51200.0)),
    "RAPTOR_LLM_BREAKER": Setting("protect", rule=Rule(_switch, True)),
    "RAPTOR_LLM_BREAKER_MIN_SAMPLES": Setting("protect", rule=Rule(
        _at_most(1, 100000, whole=True), -20.0)),
    "RAPTOR_LLM_BREAKER_SUSTAIN_S": Setting("protect", rule=Rule(_at_most(0, 86400), -300.0)),
    "RAPTOR_LLM_BREAKER_THRESHOLD": Setting("protect", rule=Rule(_at_most(0.05, 1), -0.5)),
    "RAPTOR_PATCH_GATE_SCOPE_SLACK": Setting("protect", rule=Rule(
        _at_most(0, whole=True), -40.0)),
    "RAPTOR_SCAN_THIN_COVERAGE_THRESHOLD": Setting("protect", rule=Rule(
        _at_least_whole, 25.0)),
    "RAPTOR_TS_PARSE_BUDGET_S": Setting("protect", rule=Rule(
        _at_most(-math.inf, zero_is_off=True), -20.0)),
    # How requests are sent, how long to wait, what is kept.
    "RAPTOR_CHECKLIST_BUILD_TIMEOUT_S": _PASS,
    "RAPTOR_HTTP2": _PASS,
    "RAPTOR_HTTP2_SHARDS": _PASS,
    "RAPTOR_HTTP2_SHARD_FAIL_THRESHOLD": _PASS,
    "RAPTOR_HTTP2_SHARD_MAX_AGE_S": _PASS,
    "RAPTOR_HTTP_MAX_CONNECTIONS": _PASS,
    "RAPTOR_HTTP_MAX_KEEPALIVE": _PASS,
    "RAPTOR_LLM_CACHE": _PASS,
    "RAPTOR_LLM_CACHE_TTL_S": _PASS,
    "RAPTOR_LLM_DISPATCHER_CHILD_RESERVE_USD": _PASS,
    "RAPTOR_LLM_DISPATCHER_MAX_BODY_BYTES": _PASS,
    "RAPTOR_LLM_DISPATCHER_ORPHAN_POLL_S": _PASS,
    "RAPTOR_LLM_DISPATCHER_PREAUTH_DEADLINE_S": _PASS,
    "RAPTOR_LLM_DISPATCHER_RELAY_DEADLINE_S": _PASS,
    "RAPTOR_LLM_DISPATCHER_RELAY_MAX_BYTES": _PASS,
    "RAPTOR_LLM_DISPATCHER_STALE_RETRY_CEILING_S": _PASS,
    "RAPTOR_LLM_DISPATCHER_STREAM_FIRST_EVENT_S": _PASS,
    "RAPTOR_LLM_DISPATCHER_STREAM_STALL_S": _PASS,
    "RAPTOR_LLM_DISPATCHER_TCP_MAX_CONNECTIONS": _PASS,
    "RAPTOR_LLM_DISPATCHER_TOKEN_BUDGET": _PASS,
    "RAPTOR_LLM_DISPATCHER_TOKEN_TTL_S": _PASS,
    "RAPTOR_LLM_DISPATCHER_UPSTREAM_TIMEOUT_S": _PASS,
    "RAPTOR_LLM_STREAM_TRANSPORT": _PASS,
    "RAPTOR_LOCAL_MAX_WORKERS": _PASS,
    "RAPTOR_NO_PERLASM": _PASS,
    "RAPTOR_PROXY_UPSTREAM_HANDSHAKE_TIMEOUT_S": _PASS,
    "RAPTOR_STUDY_MAX_OUTPUT_TOKENS": _PASS,
    "RAPTOR_TMP_INODE_SOFT_PCT": _PASS,
    # Folders that RAPTOR writes to, and when it deletes old results.
    "RAPTOR_BINARY_CACHE_DIR": _USER,
    "RAPTOR_LOG_REAP_MAX_AGE_D": _USER,
    "RAPTOR_PERLASM_CACHE_DIR": _USER,
    "RAPTOR_REACH_VERDICT_LOG": _USER,
    "RAPTOR_RUN_REAP_MAX_AGE_D": _USER,
    "RAPTOR_SANDBOX_PHASE_TRACE": _USER,
    "RAPTOR_TMP_REAP_MAX_AGE_H": _USER,
    # Less protection, or less to see of it.
    "RAPTOR_ALLOW_WORLD_READABLE_MODELS_JSON": _USER,
    "RAPTOR_LLM_BREAKER_WINDOW_S": _USER,
    "RAPTOR_SANDBOX_LIVE_ESCALATION_DISABLED": _USER,
    "RAPTOR_GHIDRA_IN_PROCESS": Setting("no", ("binary",)),
    "RAPTOR_LLM_RETRY_CONSUMED": Setting("no"),
    # Programs, addresses and access data of a single command.
    "CODEQL_QUERIES": Setting("no", ("codeql", "agentic")),
    "DT_API_KEY": Setting("no", ("sca",)),
    "GHIDRA_INSTALL_DIR": Setting("no", ("binary",)),
    "OPENAI_BASE_URL": Setting("no", (), "api_base in models.json"),
    "OPENANT_CORE": Setting("no", ("openant", "agentic"), "--openant-core"),
    "OPENANT_LEVEL": Setting("no", ("openant", "agentic"), "--level or --openant-level"),
    "OPENANT_MODEL": Setting("no", ("openant", "agentic"), "--model or --openant-model"),
    "RAPTOR_SCA_AGENT": Setting("no", ("agentic",)),
    "RAPTOR_SCA_REGISTRY_PORTS": Setting("no", ("sca",)),
    # For the web command alone, which deals with them itself.
    "RAPTOR_ORIGIN_VERIFY_FILE": _DIRECT,
    "RAPTOR_WEB_BROWSER_EXECUTABLE": _DIRECT,
    "RAPTOR_WEB_INTERNAL_TARGETS": _DIRECT,
    "RAPTOR_WEB_REQUIRED_HOSTS": _DIRECT,
    # Dealt with elsewhere: core.config, the sandbox, Claude Code itself.
    "ANTHROPIC_API_KEY": _DIRECT,
    "CLAUDE_CONFIG_DIR": _DIRECT,
    "RAPTOR_ALLOW_UNSANDBOXED_TOOLS": _DIRECT,
    # Only read by a program that the user or a skill starts directly.
    "CVE_DIFF_DISABLE_RULES": _DIRECT,
    "CVE_DIFF_MIN_CLASSES_FOR_SURRENDER": _DIRECT,
    "CVE_DIFF_SURRENDER_COST_FLOOR_USD": _DIRECT,
    "CVE_ENV_ALLOW_DEVICES": _DIRECT,
    "CVE_ENV_CONFIG_FILE": _DIRECT,
    "CVE_ENV_DENY_REGISTRY": _DIRECT,
    "CVE_ENV_DOCKER_RUN_TIMEOUT_S": _DIRECT,
    "CVE_ENV_EXTRA_PROMPT_PREFIX": _DIRECT,
    "CVE_ENV_IMAGE_RESOLVE_BUDGET_S": _DIRECT,
    "CVE_ENV_RECOVERY_ELIGIBLE_STAGES": _DIRECT,
    "CVE_ENV_RECOVERY_GAP_TURNS": _DIRECT,
    "CVE_ENV_REPO_ROOT": _DIRECT,
    "DBUS_SESSION_BUS_ADDRESS": _DIRECT,
    "NIX_SSL_CERT_FILE": _DIRECT,
    "NO_COLOR": _DIRECT,
    "NVD_API_KEY": _DIRECT,
    "RAPTOR_CORPUS_HISTORY": _DIRECT,
    "RAPTOR_EF_CONFIG": _DIRECT,
    "RAPTOR_REGISTRY_ALLOW": _DIRECT,
    "RAPTOR_SANDBOX_TIMEOUT": _DIRECT,
    "RAPTOR_SCA_STRESS_EPHEMERAL": _DIRECT,
    "RAPTOR_SELFTEST_MODEL": _DIRECT,
    # Read by the launchers, before any Python program starts.
    "RAPTOR_ALLOW_UNSAFE_PATH": _DIRECT,
    "RAPTOR_NO_LAUNCHER_HARDENING": _DIRECT,
    "RAPTOR_TEST_INTEROP_ROOT": _DIRECT,
    "RAPTOR_RUN_FOLDER": _DIRECT,
    "RAPTOR_TEST_PROC_VERSION": _DIRECT,
    "RAPTOR_WORK_DIR": _DIRECT,
    # Test runs.
    "RAPTOR_LLM_BREAKER_TEST": _DIRECT,
    "RAPTOR_MATRIX_APT_MIRROR": _DIRECT,
    "RAPTOR_MATRIX_RESULTS": _DIRECT,
    "RAPTOR_PYTEST_DEFAULT_MODELS": _DIRECT,
    "RAPTOR_PYTEST_FRESH_ABSENT_CONFIG": _DIRECT,
    "RAPTOR_PYTEST_FRESH_REPORTS": _DIRECT,
    "RAPTOR_PYTEST_PROGRESS": _DIRECT,
    "RAPTOR_SCORECARD_TEST_FLUSH": _DIRECT,
    "RAPTOR_TEST_LIVE_LLM": _DIRECT,
    # SAGE. What decides whether, and to which server, text about the project
    # goes has to come from the user. SAGE_ENABLED may also come from the setup.
    "RAPTOR_SAGE_AFL_PRIOR": _NO_SHORTCUT,
    "RAPTOR_SAGE_CVE_PRIOR": _NO_SHORTCUT,
    "RAPTOR_SAGE_FP_SUPPRESS": _NO_SHORTCUT,
    "SAGE_EMBED_MODEL": _PASS,
    "SAGE_ENABLED": _USER,
    "SAGE_FORCE_CPU": _PASS,
    "SAGE_IDENTITY_PATH": _USER,
    "SAGE_OLLAMA_URL": _USER,
    "SAGE_PROPOSE_DELAY_MS": _PASS,
    "SAGE_RECALL_WORKERS": _PASS,
    "SAGE_SERVER_TRUSTED": _USER,
    "SAGE_TIMEOUT": _PASS,
    "SAGE_URL": _USER,
}

#: Names with a part that the user chooses. None is passed on so far.
_COMPOSED = {"RAPTOR_OCI_": Setting("no", ("sca",))}

_said = False
#: The protections that ``keep_protections`` corrected in this process.
_corrected: list[str] = []
#: The commands of raptor.py that start other programs. They say in one line
#: what is not used, together with the settings that do not reach those.
_PASSING_ON = frozenset({"agentic", "analyze", "binary", "codeql", "frida", "fuzz",
                         "openant", "sca", "scan", "web"})


def in_session() -> bool:
    from core.security.operator_folders import in_agent_session
    return in_agent_session()


def _command() -> str:
    """The RAPTOR command that this process runs, for example ``scan``."""
    program = os.path.basename(sys.argv[0]) if sys.argv else ""
    if program == "raptor.py":
        return next((word.lower() for word in sys.argv[1:] if not word.startswith("-")), "")
    return program.removesuffix(".py").removeprefix("raptor_").removeprefix("raptor-")


def _strength(name: str, text: str) -> Any:
    rule = SETTINGS[name].rule
    assert rule is not None
    try:
        return rule.strength(text)
    except ValueError:
        if not rule.accepts:
            return rule.default
        raise SettingError(
            f"{name} has a value that RAPTOR does not understand. It accepts "
            f"{rule.accepts}. RAPTOR stops, because without this setting it would "
            "run with less protection than you asked for.") from None


def check_protections() -> None:
    """Stop with ``SettingError`` at a protection with a wrong value."""
    for name, setting in SETTINGS.items():
        if setting.rule is not None and os.environ.get(name):
            _strength(name, os.environ[name])


def keep_protections() -> None:
    """Give this process the protections that the user chose.

    An agent can start a command of RAPTOR with a weaker value, with an empty
    one or without the variable. The process then gets the value that the
    session was started with, before anything reads it.

    A scanned project can set variables of a session, and with them the SAGE
    server that gets the text. Those that are not the user's are taken out.
    """
    if not in_session():
        return
    from core.security.session_variables import variables_at_start
    started = variables_at_start()
    for name, setting in SETTINGS.items():
        if setting.rule is None:
            continue
        now = os.environ.get(name)
        value, less = _protected(name, now, (started or {}).get(name, ""))
        if less:
            _corrected.append(name)
        if value:
            os.environ[name] = value
        elif now:
            del os.environ[name]
    if os.path.basename(sys.argv[0]) != "raptor.py":
        # raptor.py does this with its other settings when it starts a program.
        asked = {name: os.environ[name] for name, setting in SETTINGS.items()
                 if name.startswith("SAGE_") and setting.kind == "user" and os.environ.get(name)}
        for name in _unproven(asked, started):
            _corrected.append(name)
            del os.environ[name]
    if _corrected and not (os.path.basename(sys.argv[0]) == "raptor.py"
                           and _command() in _PASSING_ON):
        _say([], {}, start_known=started is not None)


def _protected(name: str, given: str | None, started: str) -> tuple[str, bool]:
    """The value that counts in a session, and whether *given* is less.

    A variable that is missing is not reported: RAPTOR itself starts some
    programs without it.
    """
    now = given or ""
    rule = SETTINGS[name].rule
    assert rule is not None
    if now == started:
        return now, False
    asked = _strength(name, now) if now else rule.default
    chosen = _strength(name, started) if started else rule.default
    if isinstance(asked, frozenset):
        return ",".join(sorted(asked | chosen)), given is not None and not asked >= chosen
    if asked >= chosen:
        return now, False
    # Never less than without the variable: only the user can choose that.
    return (started if chosen > rule.default else ""), given is not None


def sage_is_set_up() -> bool:
    """Whether ``raptor-sage-setup`` switched SAGE on for this installation.

    It writes that to the settings file of RAPTOR's own folder, which is never
    the file of a scanned project.
    """
    path = Path(__file__).resolve().parents[2] / ".claude" / "settings.local.json"
    try:
        with open(path, "rb", opener=lambda name, flags: os.open(
                name, flags | os.O_NOFOLLOW | os.O_NONBLOCK)) as file:
            status = os.fstat(file.fileno())
            if not stat.S_ISREG(status.st_mode) or status.st_uid != os.geteuid():
                return False
            environment = json.loads(file.read(1_000_000)).get("env")
        return _switch(str(environment["SAGE_ENABLED"]))
    except (AttributeError, KeyError, OSError, TypeError, ValueError):
        return False


def _unproven(asked: Mapping[str, str], started: Mapping[str, str] | None) -> list[str]:
    """Those settings in *asked* that the session was not started with."""
    return [name for name, value in asked.items()
            if value not in _accepted(name, (started or {}).get(name))
            and not (name == "SAGE_ENABLED" and _sage_may_be(value))]


def _accepted(name: str, started: str | None) -> tuple[str | None, ...]:
    """The user's value, and what a program without keys gets instead of it."""
    if started and name in WITH_PASSWORD:
        return started, without_password(started)
    return (started,)


def without_password(address: str) -> str | None:
    """*address* without the name and password in it, None if one may be left."""
    scheme, mark, rest = address.partition("://")
    host, slash, path = rest.partition("/")
    short = scheme + mark + host.rpartition("@")[2] + slash + path
    return None if "@" in short else short


def _sage_may_be(value: str) -> bool:
    """Everybody may switch SAGE off, and the setup may switch it on."""
    try:
        return not _switch(value) or sage_is_set_up()
    except ValueError:
        return False


def for_own_programs(environment: Mapping[str, str] | None = None) -> dict[str, str]:
    """The settings for a RAPTOR program that this process starts.

    Settings that do not arrive are named once, in one line on stderr. Values
    are never shown: some of the variables hold access data.
    """
    now = os.environ if environment is None else environment
    given = {name: now[name] for name in SETTINGS if now.get(name)}
    passed = {name: value for name, value in given.items()
              if SETTINGS[name].kind == "pass"}
    asked = {name: value for name, value in given.items()
             if SETTINGS[name].kind == "user"}
    protections = [name for name, setting in SETTINGS.items() if setting.rule is not None]
    unproven: list[str] = []
    started: Mapping[str, str] | None = {}
    session = in_session()
    if session:
        from core.security.session_variables import variables_at_start
        started = variables_at_start()
        unproven = _unproven(asked, started)
    passed.update({name: value for name, value in asked.items() if name not in unproven})
    for name in protections:
        value = given.get(name, "")
        if value:
            _strength(name, value)
        if session:
            value, less = _protected(name, now.get(name), (started or {}).get(name, ""))
            if less:
                unproven.append(name)
        if value:
            passed[name] = value
    command = _command()
    composed = {name: setting for start, setting in _COMPOSED.items()
                for name in sorted(now) if name.startswith(start)}
    refused = {name: setting.instead for name, setting in {
                   **{name: SETTINGS[name] for name in given}, **composed}.items()
               if setting.kind == "no"
               and (not setting.commands or command in setting.commands)}
    _say(unproven, refused, start_known=started is not None)
    return passed


def _say(unproven: list[str], refused: dict[str, str], *, start_known: bool) -> None:
    global _said
    unproven = [*_corrected, *(name for name in unproven if name not in _corrected)]
    if _said or not (unproven or refused):
        return
    _said = True
    parts = []
    if unproven:
        parts.append(f"{', '.join(unproven)} ({_why_unproven(start_known)})")
    for name, instead in refused.items():
        parts.append(f"{name} (use {instead})" if instead else name)
    _write("; ".join(parts))


def _why_unproven(start_known: bool) -> str:
    why = ("Claude Code or Codex was not started with these values" if start_known
           else "it cannot be seen here who set them")
    return f"{why}; to use them, run the command in your own terminal"


def _write(settings: str) -> None:
    try:
        sys.stderr.write(f"RAPTOR: These settings are not used in this run: {settings}\n")
        sys.stderr.flush()
    except (AttributeError, OSError, ValueError):
        pass
