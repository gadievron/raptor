"""Only the user chooses less protection, not an agent that works for them.

Inside an agent session (Claude Code or Codex) RAPTOR refuses an option that
weakens its sandbox, and prints the command for the user's own terminal.

This keeps an agent from quietly choosing less protection. It is no wall
against a hostile one with a free shell, which can hide the session or work
without RAPTOR. RAPTOR's own use of these profiles in code is not affected.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import shlex
import sys

from . import tiers as _tiers
from .errors import SessionChoiceRefused

#: Profiles with fewer rules than "full" that RAPTOR's own code picks for one
#: kind of program. "debug" and "rr" are left out: people debug in a session.
_WEAKER_PROFILES = frozenset({"network-only", "target_run", "frida", "chromium"})


def in_session() -> bool:
    """Whether an agent may have made the choice.

    Not in a session that the user started with ``raptor --no-sandbox``.
    """
    from core.security.operator_folders import in_agent_session
    from .disable_consent import session_without_sandbox
    return in_agent_session() and not session_without_sandbox()


def _typed_command() -> str:
    """The command as the user would type it: RAPTOR's own if it started this one."""
    command = list(sys.argv)
    try:
        raw = Path(f"/proc/{os.getppid()}/cmdline").read_bytes()
        above = [os.fsdecode(part) for part in raw.split(b"\0")[:-1]]
        start = next(i for i, part in enumerate(above[:4]) if os.path.basename(part) == "raptor.py")
        command = above[start:]
    except (OSError, StopIteration):
        pass  # No such process view (macOS), or started directly.
    if command[0].endswith(".py"):
        command.insert(0, "python3")
    return shlex.join(command)


def _refuse(what: str, typed: list[str] | None = None, *, here: bool = False) -> None:
    """*typed* is the command for the user's terminal if it is not this one.

    *here* says that it works only in the current folder.
    """
    from core.security.log_sanitisation import sanitise_for_terminal
    command = sanitise_for_terminal(shlex.join(typed) if typed else _typed_command(), max_len=8000)
    # A given command names its program in full, so most work in any folder.
    folder = "" if typed and not here else f"cd {sanitise_for_terminal(shlex.quote(os.getcwd()))}\n    "
    from core.security.operator_folders import agent_session_found
    unclear = "" if sys.platform != "linux" or agent_session_found() is not None else (
        " RAPTOR cannot see which programs started it, so it takes this for a session. If this is "
        "your own terminal already, /proc may hide the processes of other users: ask the "
        "administrator to let your account see them (mount options hidepid and gid).")
    raise SessionChoiceRefused(
        f"{what} In an agent session RAPTOR does not accept that, because only you "
        f"can choose less protection.{unclear}".rstrip("."),
        f"to do so, run this in your own terminal, outside the session:\n"
        f"    {folder}{command}")


def check_profile(profile: str | None) -> None:
    """Refuse a profile weaker than the default if an agent may have chosen it."""
    if profile in _WEAKER_PROFILES and in_session():
        _refuse(f"--sandbox {profile} gives less protection than the default.")


def check_floor(label: str | None, args: argparse.Namespace | None = None) -> None:
    """Refuse ``--sandbox-floor`` below the level that applies without it.

    Raising the level, or naming the one that the user has chosen already, is
    accepted. "none" is left to the refusal that it meets everywhere.
    """
    if label in (None, "none") or not in_session():
        return
    _refuse_lower(label, _level_of_this_run(args), f"--sandbox-floor {label}")


def check_consent(what: str) -> None:
    """Refuse to record a standing or passing agreement to less protection."""
    if in_session():
        _refuse(f"{what} agrees to less protection.")


def check_open_browser(*, agent: bool = False) -> None:
    """Refuse ``--allow-unsandboxed-chromium``. *agent*: RAPTOR's start saw a session."""
    from .disable_consent import session_without_sandbox
    if in_session() or agent and not session_without_sandbox():
        _refuse("--allow-unsandboxed-chromium lets the browser run without its own sandbox.")


def check_unsafe_attach(*command: str) -> None:
    """Refuse to run Frida without a sandbox.

    *command* is the RAPTOR command with its arguments.
    """
    from core.startup.policy_file import full_sandbox_message
    by_policy = full_sandbox_message("--unsafe-attach")
    if by_policy:
        raise SessionChoiceRefused(by_policy, "")
    if in_session():
        _refuse("--unsafe-attach runs Frida without a sandbox. Frida and the hook script "
                "can then use your files, keys and network.",
                _raptor_command(*command), here=True)


def check_project_floor(name: str, before: str | None, after: str | None) -> None:
    """Refuse a change of the level of project *name* from *before* to a lower one.

    None stands for no setting: the level that applies without one.
    """
    if not in_session():
        return
    now = _tiers.label_tier(before) if before else _level_without_choice()
    # With the name: the active project belongs to the session, not to the user's terminal.
    if after is None:
        if before and _level_without_choice() < now:
            _refuse(f"Without the setting sandbox-floor {before} the project gets less protection.",
                    _project_command("unset", "sandbox-floor", name))
        return
    _refuse_lower(after, now, f"sandbox-floor {after}",
                  _project_command("set", "sandbox-floor", after, name))


def check_project_removal(name: str, floor: str | None, *command: str) -> None:
    """Refuse to take away the name or record of a project with a raised level.

    A new project of that name would start without the setting. *command* is
    what the user types after ``raptor project``.
    """
    if (floor in _tiers.CONSENTABLE_FLOOR_LABELS and in_session()
            and _level_without_choice() < _tiers.label_tier(floor)):
        _refuse(f"Project '{name}' has the setting sandbox-floor {floor}, which gives more "
                "protection than the level that applies without it. This command would "
                "remove it from that name.", _project_command(*command))


def _project_command(*arguments: str) -> list[str]:
    return _raptor_command("project", *arguments)


def _raptor_command(*arguments: str) -> list[str]:
    root = Path(__file__).resolve().parents[2]
    # The launcher runs these itself. With another one it would start a session.
    if arguments[0] in ("frida", "project"):
        return [str(root / "bin" / "raptor"), *arguments]
    return ["python3", str(root / "raptor.py"), *arguments]


def _refuse_lower(label: str, now: _tiers.ContainmentTier, what: str,
                  typed: list[str] | None = None) -> None:
    if _tiers.label_tier(label) < now:
        _refuse(f"{what} gives less protection than the level that applies now, "
                f"{_tiers.tier_name(now)}.", typed)


def _level_without_choice() -> _tiers.ContainmentTier:
    from .context import resolve_untrusted_floor
    level, _source = resolve_untrusted_floor()
    # The levels that can be named are those of Linux.
    return min(level, _tiers.ContainmentTier.MOUNT_NS)


def _level_of_this_run(args: argparse.Namespace | None) -> _tiers.ContainmentTier:
    from core.project import trust
    label = trust.active_project_sandbox_floor()
    if label in _tiers.CONSENTABLE_FLOOR_LABELS and trust.run_target_matches_project(
            trust._derive_run_target(args)):
        return _tiers.label_tier(label)
    return _level_without_choice()
