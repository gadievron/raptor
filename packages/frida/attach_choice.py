"""Ask whether this run may do without the sandbox.

``libexec/raptor-frida`` starts this module with the arguments it was given if
they include ``--unsafe-attach``, before the run gets a folder.
"""

from __future__ import annotations

import os
from pathlib import Path
import shlex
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


def reads_are_restricted() -> bool:
    """Whether the sandbox keeps this process from reading the computer's files.

    This asks the system, not a variable or an option that anybody could set. A
    folder that every user may list cannot be listed in the sandbox. Without
    Landlock the sandbox has a root folder of its own in memory instead, which
    lacks ``/root``. In doubt the answer is no.
    """
    try:
        os.listdir("/Users" if sys.platform == "darwin" else "/")
    except PermissionError:
        return True
    except OSError:
        return False
    if sys.platform != "linux" or os.path.lexists("/root"):
        return False
    try:
        mounts = Path("/proc/self/mountinfo").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return any(line.split()[4] == "/" and " - tmpfs " in line for line in mounts.splitlines())


def direct_start_refused(arguments: list[str]) -> bool:
    """Say what to use instead if an agent session starts Frida beside the sandbox."""
    from core.sandbox.session_choice import in_session
    from core.security.log_sanitisation import sanitise_for_terminal
    from core.startup.policy_file import full_sandbox_message
    options = arguments[:arguments.index("--")] if "--" in arguments else arguments
    # Queries start nothing, and --unsafe-attach has a refusal of its own.
    if {"-h", "--help", "--list-templates", "--unsafe-attach"} & set(options) or reads_are_restricted():
        return False
    by_policy = full_sandbox_message("Frida without a sandbox is")
    if not by_policy and not in_session():
        return False
    command = shlex.join([str(Path(__file__).resolve().parents[2] / "bin" / "raptor"),
                          "frida", *arguments])
    why = by_policy or "In an agent session RAPTOR does not accept that."
    print("raptor-frida: Started directly, packages.frida.cli runs Frida without a sandbox. "
          f"{why} This command uses the sandbox:\n"
          f"    {sanitise_for_terminal(command, max_len=8000)}", file=sys.stderr)
    return True


if __name__ == "__main__":
    sys.exit(3 if refused(sys.argv[1:]) else 0)
