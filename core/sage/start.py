"""Say at the start of a command whether SAGE is used, and where it is.

``raptor.py`` calls ``begin`` before a command that recalls from SAGE or stores
in it. The programs that the command starts read the result from
``SAGE_ENABLED``: a server that does not answer is asked once, not again by
every one of them.
"""

from __future__ import annotations

import os
import sys
import threading
from urllib.parse import urlsplit

#: The commands of raptor.py that recall from SAGE or store in it.
COMMANDS = frozenset({"agentic", "analyze", "codeql", "fuzz", "sca", "web"})

#: At most this long does an absent or slow server hold up the start.
_DEADLINE_S = 5.0


def begin() -> None:
    """Decide about SAGE for this command, with one line on stderr if it is on."""
    from core.config import env_flag
    from core.startup.operator_settings import SETTINGS, for_own_programs, sage_is_set_up

    passed = for_own_programs()
    for name in SETTINGS:
        if name.startswith("SAGE_") and name not in passed:
            os.environ.pop(name, None)
    if "SAGE_ENABLED" not in passed and sage_is_set_up():
        os.environ["SAGE_ENABLED"] = "true"
    if not env_flag("SAGE_ENABLED", False):
        return
    problem = _in_time(_problem)
    if problem:
        os.environ["SAGE_ENABLED"] = "false"
        _say(f"SAGE is not used in this run: {problem}.")
    else:
        _say(f"SAGE is on: this run recalls earlier results from {_address()} "
             "and stores new ones there." + _warning())


def _in_time(question) -> str:
    """The answer of *question*, or a text that it took too long."""
    answers: list[str] = []

    def ask() -> None:
        try:
            answers.append(question())
        except Exception as exc:  # noqa: BLE001 - a scan never depends on SAGE
            answers.append(f"the check failed ({type(exc).__name__})")

    thread = threading.Thread(target=ask, name="sage-start", daemon=True)
    thread.start()
    thread.join(_DEADLINE_S)
    return answers[0] if answers else (
        f"{_address()} was not ready within {_DEADLINE_S:.0f} seconds")


def _problem() -> str:
    """Why SAGE cannot be used now. Empty when it can."""
    from core.config import env_flag

    from . import hooks
    from .client import SageClient, sdk_installed
    from .config import SageConfig
    from .server_identity import identity_problem

    if not sdk_installed():
        return "the Python package sage-agent-sdk is not installed here (docs/sage.md)"
    config = SageConfig.from_env()
    reason = identity_problem(config.url, "sage")
    if reason:
        return f"{_address()} is not known to be RAPTOR's own SAGE server ({reason})"
    client = SageClient(config)
    if not client.is_available():
        return f"{_address()} does not answer"
    if env_flag("SAGE_FORCE_CPU", False) or hooks.gpu_in_use(client):
        return ""
    return ("its model does not run on a GPU, which makes it slow. "
            "SAGE_FORCE_CPU=1 uses it all the same")


def _warning() -> str:
    from .config import is_readable_by_others
    if not is_readable_by_others():
        return ""
    return (" WARNING: that connection is not encrypted. Others on the way can read "
            "and change what is sent.")


def _address() -> str:
    """The address without a name, a password or a query in it."""
    from core.security.log_sanitisation import sanitise_for_terminal

    from .config import SageConfig
    try:
        parts = urlsplit(SageConfig.from_env().url)
        host, port = parts.hostname, parts.port
    except ValueError:
        host = port = None
    if not host:
        return "the address in SAGE_URL"
    host = f"[{host}]" if ":" in host else host
    return sanitise_for_terminal(
        f"{parts.scheme}://{host}" + (f":{port}" if port else ""), max_len=200)


def _say(text: str) -> None:
    try:
        sys.stderr.write(f"RAPTOR: {text}\n")
        sys.stderr.flush()
    except (AttributeError, OSError, ValueError):
        pass
