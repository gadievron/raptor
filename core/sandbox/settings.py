"""Hand a sandboxed tool its fixed, public settings."""
from __future__ import annotations

from collections.abc import Iterable, Mapping
import os

_EXPORT_THEN_EXEC = ('while [ "$1" != -- ]; do export "$1"; shift; done; '
                     'shift; exec "$@"')


def bind_settings(command: list[str], environment: Mapping[str, str],
                  names: Iterable[str], *, follow_links: bool = False) -> list[str]:
    """Run ``command`` with the listed names of ``environment`` exported.

    Beside a models config the sandbox passes only the names on RAPTOR's
    list and drops all others from ``env=`` without a message. Settings that
    a tool needs then have to stand in the command. List each name: a command
    line is visible to other local processes, so a secret must never be bound.
    The values are positional arguments, never shell text, and the program
    path may contain ``=``, which ``env(1)`` would misread.

    The shell is the first word here, so the sandbox cannot see that the
    program itself is missing from its view and choose another way. With
    ``follow_links`` the program is named by its real path, because a link
    on the way to it may lie outside the view. Not for programs that act by
    the path they are called with, like a venv's Python or rustup's cargo.
    """
    bound = [f"{name}={environment[name]}" for name in names if name in environment]
    if not bound:
        return list(command)
    program, *arguments = command
    if follow_links and os.path.isabs(program):
        program = os.path.realpath(program)
    return ["/bin/sh", "-c", _EXPORT_THEN_EXEC, "sh", *bound, "--", program, *arguments]
