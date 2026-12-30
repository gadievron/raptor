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
import os
import sys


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
