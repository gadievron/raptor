"""Say at once when the ``python3`` in use is too old for RAPTOR.

This file must also run on such an old Python: no annotations, no import of
other RAPTOR modules, no syntax newer than Python 3.6. ``bin/raptor`` runs it
as a program; ``core.startup.process_init`` calls it first of all.
"""

import os
import shlex
import sys

#: The same as ``requires-python`` in pyproject.toml.
FLOOR = (3, 13)


def problem():
    """What is wrong and what to do, or an empty string."""
    if sys.version_info >= FLOOR:
        return ""
    folder = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    lines = [
        "RAPTOR needs Python {}.{} or newer, but this python3 is {}.{}.{}: {}".format(
            FLOOR[0], FLOOR[1], sys.version_info[0], sys.version_info[1], sys.version_info[2],
            sys.executable)]
    left_out = "".join(filter(str.isprintable, os.environ.get("_RAPTOR_LEFT_OUT", "")))
    if left_out:
        # Set where PATH is cleaned (core/startup/project_path.py).
        lines.append("  not used, because it lies in or beside the scanned project: " + left_out)
    lines += [
        "  Make and activate RAPTOR's own environment, then start RAPTOR again:",
        "  cd {} && uv sync --locked && source .venv/bin/activate".format(shlex.quote(folder))]
    return "\n".join(lines)


def require():
    """End the program with the message of :func:`problem`, if there is one."""
    message = problem()
    if message:
        raise SystemExit(message)


if __name__ == "__main__":
    require()
