"""Ask whether this run may use ``--unsafe-attach``, before it makes a folder.

``libexec/raptor-frida`` starts this module with the arguments it was given.
"""

from __future__ import annotations

import sys


def refused(arguments: list[str]) -> bool:
    """Say why an agent session may not leave out the sandbox, if this is one."""
    from core.sandbox.errors import SessionChoiceRefused
    from core.sandbox.session_choice import check_unsafe_attach
    try:
        check_unsafe_attach("frida", *arguments)
    except SessionChoiceRefused as refusal:
        print(f"raptor-frida: {refusal}", file=sys.stderr)
        return True
    return False


if __name__ == "__main__":
    sys.exit(3 if refused(sys.argv[1:]) else 0)
