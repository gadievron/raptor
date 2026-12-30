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

import os
import sys
from collections.abc import Mapping
from typing import NamedTuple


class Setting(NamedTuple):
    """What happens to one variable."""

    #: ``pass``: always passed on. ``user``: passed on if the user set it; in a
    #: session that means it was there when Claude Code or Codex was started.
    #: ``no``: never passed on. ``direct``: read only by a program that the user
    #: starts directly, or dealt with somewhere else.
    kind: str
    #: ``user`` and ``no``: the commands that read it. Empty means all of them.
    commands: tuple[str, ...] = ()
    #: ``no``: what to use instead.
    instead: str = ""


_PASS = Setting("pass")
_USER = Setting("user")
_DIRECT = Setting("direct")

SETTINGS: dict[str, Setting] = {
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
    "RAPTOR_PATCH_GATE_SCOPE_SLACK": _PASS,
    "RAPTOR_PROXY_UPSTREAM_HANDSHAKE_TIMEOUT_S": _PASS,
    "RAPTOR_SCAN_THIN_COVERAGE_THRESHOLD": _PASS,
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
    "RAPTOR_WEB_REQUIRED_HOSTS": _DIRECT,
}

_said = False


def in_session() -> bool:
    from core.security.operator_folders import in_agent_session
    return in_agent_session()


def _command() -> str:
    """The RAPTOR command that this process runs, for example ``scan``."""
    program = os.path.basename(sys.argv[0]) if sys.argv else ""
    if program == "raptor.py":
        return next((word.lower() for word in sys.argv[1:] if not word.startswith("-")), "")
    return program.removesuffix(".py").removeprefix("raptor_").removeprefix("raptor-")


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
    unproven: list[str] = []
    started: Mapping[str, str] | None = {}
    if asked and in_session():
        from core.security.session_variables import variables_at_start
        started = variables_at_start()
        unproven = [name for name, value in asked.items()
                    if (started or {}).get(name) != value]
    passed.update({name: value for name, value in asked.items() if name not in unproven})
    command = _command()
    refused = [name for name in given if SETTINGS[name].kind == "no"
               and (not SETTINGS[name].commands or command in SETTINGS[name].commands)]
    _say(unproven, refused, start_known=started is not None)
    return passed


def _say(unproven: list[str], refused: list[str], *, start_known: bool) -> None:
    global _said
    if _said or not (unproven or refused):
        return
    _said = True
    parts = []
    if unproven:
        why = ("they were not set when Claude Code or Codex was started" if start_known
               else "it cannot be seen here who set them")
        parts.append(f"{', '.join(unproven)} ({why}; to use them, run the command "
                     "in your own terminal)")
    for name in refused:
        instead = SETTINGS[name].instead
        parts.append(f"{name} (use {instead})" if instead else name)
    try:
        sys.stderr.write(f"RAPTOR: These settings are not used in this run: {'; '.join(parts)}\n")
        sys.stderr.flush()
    except (AttributeError, OSError, ValueError):
        pass
