"""Who may switch the sandbox off with `--no-sandbox` / `--sandbox none`.

The user may; an agent may not do it by itself. An agent can be misled by text
in the scanned project into adding the option to a command, so in an agent
session the option alone does not say who chose it. There it counts only if the
user started the session with ``raptor --no-sandbox``. Everywhere else, in a
terminal, a script or a CI job, whoever wrote the command made the choice.

The launcher's supervisor stays above the front end for the whole session, and
its command line carries the mark. This stops a misled agent. It is no wall
against a hostile program under the same account: such a program can imitate the
processes above it, change them with a debugger, or do its work without RAPTOR.

No project setting, settings file or variable switches the sandbox off.
"""

from __future__ import annotations

import os
import subprocess
import sys

from core.startup.policy_file import current as current_policy
from core.startup.policy_file import full_sandbox_message

# Sources of an accepted choice, stamped into state and sandbox_info.
CONSENT_USER = "user"
CONSENT_SESSION = "session"

# First option of the supervisor in a session started with --no-sandbox.
SESSION_MARK = "--without-sandbox"
_SUPERVISOR = f"/core/security/scratch_supervisor.py {SESSION_MARK}"

# Set by bin/raptor for the banner at the start. It grants nothing.
BANNER_ENV_VAR = "_RAPTOR_START_NO_SANDBOX"

WARNING = (
    "RAPTOR: running without the sandbox. Code from the scanned project can "
    "read, change or delete anything your account can, including your API "
    "keys, and use the network."
)
EXPLOITS_KEPT = (
    "RAPTOR: exploits and fuzzing stay in the sandbox. Add "
    "--no-sandbox-for-exploits to run them without it too."
)
EXPLOITS_TOO = "RAPTOR: this includes exploits and fuzzing."
REFUSAL_MESSAGE = (
    "--no-sandbox / --sandbox none refused: an agent cannot switch the sandbox "
    "off by itself. To do it yourself, start the session with: raptor "
    "--no-sandbox, or run this command in your own terminal. To see what the "
    "sandbox blocks, keep it on and add --audit."
)
HIDDEN_START_MESSAGE = (
    "--no-sandbox / --sandbox none refused: RAPTOR cannot see here how this "
    "agent session was started. Another sandbox, such as Claude Code's own, may "
    "hide it: run this command in your own terminal instead. If this is your own "
    "terminal, the computer hides the processes of other users from you."
)


def _in_agent_session() -> bool:
    from core.security.operator_folders import in_agent_session
    return in_agent_session()


def _command_line(pid: int) -> str:
    """The command line of a process, its words joined by spaces."""
    if sys.platform == "linux":
        with open(f"/proc/{pid}/cmdline", "rb") as stream:
            return os.fsdecode(stream.read().replace(b"\0", b" "))
    return subprocess.run(
        ["/bin/ps", "-ww", "-o", "command=", "-p", str(pid)], check=True,
        capture_output=True, text=True, timeout=10).stdout


def _started_by() -> str:
    """Command line of the process above the outermost front end, or ''."""
    from core.security import operator_folders
    above = 0
    pid = os.getpid()
    for _step in range(256):
        name, parent = operator_folders._process_above(pid)
        if name.startswith(operator_folders._SESSION_PROGRAMS[:2]):
            above = parent
        if parent <= 0 or pid == 1:
            break
        pid = parent
    return _command_line(above) if above > 0 else ""


def session_without_sandbox() -> bool:
    """Whether the user started this agent session with ``--no-sandbox``.

    Only the supervisor's own options count, not the words after ``--``, which
    it passes on. Every doubt answers no, and so does a policy file that asks
    for the full sandbox.
    """
    try:
        if current_policy().full_sandbox:
            return False
        own = _started_by().partition(" -- ")[0]
        return _in_agent_session() and f"{_SUPERVISOR} " in f"{own} "
    except Exception:  # noqa: BLE001 - doubt keeps the sandbox on
        return False


def refusal_message() -> str:
    """Why the sandbox may not be switched off here, and what to do."""
    by_policy = full_sandbox_message("--no-sandbox / --sandbox none")
    if by_policy:
        return by_policy
    try:
        _started_by()
    except Exception:  # noqa: BLE001 - the reason does not matter
        return HIDDEN_START_MESSAGE
    return REFUSAL_MESSAGE


def resolve_disable_consent() -> str | None:
    """Where the user's choice comes from, or None: refuse."""
    if current_policy().full_sandbox:
        return None
    try:
        if not _in_agent_session():
            return CONSENT_USER
    except Exception:  # noqa: BLE001 - doubt keeps the sandbox on
        return None
    return CONSENT_SESSION if session_without_sandbox() else None
