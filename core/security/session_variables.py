"""Tell whether a variable was there when the user started the session.

An agent chooses the variables of the commands it starts, so inside a session a
variable that weakens RAPTOR's protection says nothing about the user's wish.
It does if the front end (Claude Code or Codex) was started with it already.

This keeps an agent from quietly choosing less protection. It is no wall
against a hostile one with a free shell. Such an agent can start a program of
its own named like a front end, with any variables, and run RAPTOR detached
below it: the answer is then FRONT_END. It can also run a detached process with
the session's variables removed, for which ``in_agent_session`` says no, or do
its work without RAPTOR.

Rules for callers:

- Ask only if ``operator_folders.in_agent_session()`` says yes.
- In a session only FRONT_END is the user's choice. LATER and UNKNOWN are not.
- Ask in the first RAPTOR process, before it cleans its variables. In a child
  that got a cleaned set the answer is LATER for every variable taken away.
"""

from __future__ import annotations

import enum
import logging
import os
import sys


logger = logging.getLogger(__name__)
_told: set[str] = set()


class SetBy(enum.Enum):
    """Where the value that a variable has now comes from."""

    FRONT_END = "set by the front end"
    LATER = "set later"
    UNKNOWN = "not known"


def set_by(name: str) -> SetBy:
    """Who set the variable *name* to the value it has now.

    Ask only inside a session (``operator_folders.in_agent_session``). In the
    user's own terminal and in a job every variable is the user's choice, and
    there is no front end to compare with.

    ``FRONT_END``: the front end was started with exactly this value. With
    several of them, one inside another, the outermost counts, because an agent
    can start the inner ones. ``LATER``: it was started with another value or
    without the variable. That includes values from a project's own settings.

    ``UNKNOWN``: the front end's start is not visible. On Linux that is so if it
    is not among the processes above, for example inside Codex's own sandbox.
    On macOS it is always so: the system does not show another process's
    variables reliably.
    """
    started = variables_at_start()
    if started is None:
        return SetBy.UNKNOWN
    if started.get(name) == os.environ.get(name):
        return SetBy.FRONT_END
    return SetBy.LATER


def variables_at_start() -> dict[str, str] | None:
    """What the outermost front end was started with. ``None``: not known."""
    if sys.platform != "linux":
        return None
    from core.security import operator_folders
    try:
        front_ends = operator_folders._front_ends()
    except (OSError, ValueError):
        return None
    if not front_ends:
        return None
    _process, started = front_ends[-1]
    return {os.fsdecode(name): os.fsdecode(value) for name, value in started.items()}


def is_users_choice(name: str) -> bool:
    """Whether the variable *name*, which weakens protection, counts.

    Outside a session it always does. Inside one it counts only if the front end
    was started with this value; otherwise one line per process says that it is
    ignored. Ask only if the variable is set.
    """
    from core.security.operator_folders import in_agent_session
    if not in_agent_session() or set_by(name) is SetBy.FRONT_END:
        return True
    if name not in _told:
        _told.add(name)
        way = ("run RAPTOR in your own terminal" if sys.platform == "darwin" else
               "start Claude Code or Codex with it, or run RAPTOR in your own terminal")
        logger.warning(
            "%s is ignored: an agent session cannot show that you set it. To use it, %s, "
            "outside the session.", name, way)
    return False


def is_users_registry() -> bool:
    """Whether the project registry in use is the one the user's session has.

    Outside a session it always is. Inside one the variables that place it must
    be those the front end was started with. If its start is not visible, only
    the usual place in the home folder of the account counts.
    """
    from core.security.operator_folders import in_agent_session
    if not in_agent_session():
        return True
    answers = {set_by(name) for name in ("RAPTOR_REGISTRY_HOME", "HOME")}
    if SetBy.UNKNOWN not in answers:
        return answers == {SetBy.FRONT_END}
    import pwd
    return (not os.environ.get("RAPTOR_REGISTRY_HOME")
            and os.environ.get("HOME") == pwd.getpwuid(os.getuid()).pw_dir)
