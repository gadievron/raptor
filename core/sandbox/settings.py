"""Hand a sandboxed tool its fixed, public settings."""
from __future__ import annotations

from collections.abc import Iterable, Mapping
import os
import re
import shutil

_EXPORT_THEN_EXEC = ('while [ "$1" != -- ]; do export "$1"; shift; done; '
                     'shift; exec "$@"')
_WRAPPER = ["/bin/sh", "-c", _EXPORT_THEN_EXEC, "sh"]


def _refuse_name(name: str) -> None:
    from core.security.credential_env import is_credential_shaped

    upper = name.upper()
    if (not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name)
            or upper.startswith(("LD_", "DYLD_")) or upper.endswith("_PROXY")
            or is_credential_shaped(name)):
        msg = (f"{name!r} must not be bound to a command line: loader, proxy and "
               "credential names stay with the sandbox's own environment rules")
        raise ValueError(msg)


def bind_settings(command: list[str], environment: Mapping[str, str],
                  names: Iterable[str], *, follow_links: bool = False) -> list[str]:
    """Run ``command`` with the listed names of ``environment`` exported.

    Beside a models config the sandbox passes only the names on RAPTOR's
    list and drops all others from ``env=`` without a message. Settings that
    a tool needs then have to stand in the command. They are bound in every
    launch, so they also arrive where the sandbox removes them for another
    reason, without a config too. List each name: a command line is visible
    to other local processes, so a secret must never be bound. Names of the
    dynamic loader, of proxies and of credentials raise ``ValueError``.
    The values are positional arguments, never shell text, and the program
    path may contain ``=``, which ``env(1)`` would misread.

    The shell is the first word here, so the sandbox cannot see that the
    program itself is missing from its view: it cannot choose another way,
    and the caller gets exit code 127 or 126 with a message of the shell
    (see ``without_start_error``) instead of ``FileNotFoundError``. With
    ``follow_links`` the program is named by its real path, because a link
    on the way to it may lie outside the view. Not for programs that act by
    the path they are called with, like a venv's Python or rustup's cargo.
    """
    bound = []
    for name in names:
        _refuse_name(name)
        if name in environment:
            bound.append(f"{name}={environment[name]}")
    if not bound:
        return list(command)
    program, *arguments = command
    if follow_links:
        found = (program if os.path.isabs(program)
                 else shutil.which(program, path=environment.get("PATH")))
        if found and os.path.isabs(found):
            program = os.path.realpath(found)
    return [*_WRAPPER, *bound, "--", program, *arguments]


def program_index(command: list[str]) -> int:
    """Where the program's own name stands: after the bound settings, or 0."""
    if command[:len(_WRAPPER)] != _WRAPPER or "--" not in command:
        return 0
    index = command.index("--") + 1
    return index if index < len(command) else 0


def without_start_error(command: list[str], stderr: str) -> str:
    """Remove the shell's own message that it could not start the program."""
    index = program_index(command)
    if not index:
        return stderr
    message = (r"^sh: (?:(?:line )?\d+: )?(?:exec: (?:line \d+: )?)?"
               + re.escape(command[index]) + r": [^\n]{1,200}(?:\n|\Z)")
    return re.sub(message, "", stderr, flags=re.MULTILINE)
