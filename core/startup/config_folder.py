"""Make the user's own ``raptor`` config and data folders private at startup.

A plain ``mkdir`` leaves ``~/.config/raptor`` at 755 or 775, and older RAPTOR
versions created ``~/.local/share/raptor`` that way. The key guard refuses every
launch beside a models config or a signing key in such a folder. This runs once,
before the process registers a key or starts a child. The guard is not involved:
it still checks the folder itself, and whatever is left alone here gets its
refusal and its hint.

Left alone, without a word:

* a folder whose variable (``RAPTOR_CONFIG``, ``XDG_DATA_HOME``) is set: the user
  chose a location;
* a path with a symbolic link in it, ``~/.config`` or the home included. The
  guard refuses such a path whatever its mode, so a change would not help;
* a folder of another owner, or a process whose real and effective user differ;
* a folder set up for sharing: set-group-ID, set-user-ID or sticky bit, an
  access or default ACL, or access for a group that is not the user's own;
* a sandboxed child. The mode belongs to the user's session, not to the tools
  that RAPTOR runs.

Linux only, like the guard. Standard library only.
"""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path
from typing import NamedTuple


class Folder(NamedTuple):
    below_home: str
    variable: str  # Names another location when it is set and not empty.


CONFIG = Folder(".config/raptor", "RAPTOR_CONFIG")
DATA = Folder(".local/share/raptor", "XDG_DATA_HOME")
# Only what the owner of the project agreed to change without asking the user.
_ENABLED = (CONFIG, DATA)

_SHARING_BITS = stat.S_ISGID | stat.S_ISUID | stat.S_ISVTX
_OPEN_BITS = 0o077

# Nobody reads the stderr of these: they run in hooks, for the MCP client, or
# just before the session's screen. The session banner's program follows them.
_UNSEEN = frozenset({"raptor-lifecycle-hook", "raptor-sage-mcp-guard",
                     "raptor-session-title", "raptor-startup-check"})

_started = False
_notices: list[str] = []


def started_as_program() -> bool:
    """True when the running program is one of RAPTOR's own files.

    ``core.startup.process_init`` is imported by the entry points, but tests
    and libraries can import it, or a whole entry point, too.
    """
    name = getattr(sys.modules.get("__main__"), "__file__", None)
    if not name:
        return False
    root = Path(__file__).resolve().parents[2]
    try:
        inside = Path(name).resolve().relative_to(root).parts
    except (OSError, RuntimeError, ValueError):
        return False
    # An allowlist: a virtual environment inside the checkout holds pytest and
    # other people's programs.
    ours = inside == ("raptor.py",) or (
        inside[:1] and inside[0] in {".claude", "core", "libexec", "packages"})
    return bool(ours and inside[-1] not in _UNSEEN
            and not {"test", "tests"}.intersection(inside))


def at_process_start() -> None:
    """Fix each enabled folder, with one line on stderr for each.

    First the scanned project's programs are taken off PATH, also in a child.
    Nothing here raises, except that a protection with a wrong value, also one
    in a policy file, ends the program: RAPTOR must not run with less than the user asked for.
    """
    global _started
    if _started:
        return
    _started = True
    from core.startup.project_path import at_program_start
    at_program_start(sys.argv[1:])
    from core.startup.operator_settings import (
        SettingError, check_protections, keep_protections,
    )
    try:
        check_protections()
        keep_protections()
    except SettingError as exc:
        raise SystemExit(f"RAPTOR: {exc}") from None
    from core.startup import air_gap, policy_file
    try:
        ignored = policy_file.at_start(os.environ)
        air_gap.at_start()
    except policy_file.PolicyError as exc:
        raise SystemExit(f"RAPTOR: {exc}") from None
    if ignored:
        sys.stderr.write(f"RAPTOR: {ignored}\n")
    if air_gap.source():
        refuse_in_a_session()
        if refused := air_gap.only_online(Path(sys.argv[0]).name):
            raise SystemExit(f"RAPTOR: {refused}")
    try:
        if _sandboxed_child() or _guard_in_use():
            return
    except (OSError, RuntimeError, ValueError):
        return
    for folder in _ENABLED:
        try:
            text = make_private(folder)
        except (OSError, RuntimeError, ValueError):
            continue  # Not fixed: the guard's own refusal still applies.
        if not text:
            continue
        _notices.append(text)
        try:
            sys.stderr.write(f"RAPTOR: {text}\n")
            sys.stderr.flush()
        except (AttributeError, OSError, ValueError):
            pass


def refuse_in_a_session() -> None:
    """End the program if the air gap mode meets Claude Code or Codex."""
    from core.security.operator_folders import agent_session_found
    from core.startup.air_gap import IN_A_SESSION
    if agent_session_found():
        raise SystemExit(f"RAPTOR: {IN_A_SESSION}.")


def notices() -> tuple[str, ...]:
    """What this process changed, for the session banner."""
    return tuple(_notices)


def _sandboxed_child() -> bool:
    """RAPTOR's sandbox sets no_new_privs, and seccomp where it can.

    A ``--protect-install`` session has no_new_privs without seccomp and is
    the user's own session. Other sandboxes and containers that set
    no_new_privs count as a child too: then nothing changes.
    """
    fields = dict(line.split(":", 1) for line in
                  Path("/proc/self/status").read_text().splitlines() if ":" in line)
    if fields.get("NoNewPrivs", "1").strip() == "0":
        return False
    return not (os.environ.get("RAPTOR_INSTALL_PROTECTED") == "1"
                and fields.get("Seccomp", "0").strip() == "0")


def _guard_in_use() -> bool:
    """Too late once a key is registered, refused or sealed. Only looks."""
    guard = sys.modules.get("core.security.mac_key")
    return guard is not None and bool(
        guard._NORMAL_DENIAL_FAILURE or guard._NORMAL_DENIAL_SEALED
        or guard._NORMAL_DENIAL_RECORDS)


def _identity(info: os.stat_result) -> tuple[int, int]:
    return info.st_dev, info.st_ino


def _open_folder(path: Path) -> int:
    """Open *path* from the root without following a link in any part."""
    walk = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    names = path.parts[1:]
    descriptor = os.open("/", walk | os.O_PATH)
    try:
        for index, name in enumerate(names, 1):
            # fchmod needs a real descriptor; a parent may be search-only.
            kind = os.O_RDONLY if index == len(names) else os.O_PATH
            child = os.open(name, walk | kind, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


def _own_groups() -> set[int]:
    """The account's own group. Not the current one: ``newgrp`` changes that."""
    try:
        import pwd
        return {pwd.getpwuid(os.geteuid()).pw_gid}
    except (ImportError, KeyError):
        return {os.getegid()}


def _shared_on_purpose(descriptor: int, info: os.stat_result) -> bool:
    if info.st_mode & _SHARING_BITS:
        return True
    if info.st_mode & stat.S_IRWXG and info.st_gid not in _own_groups():
        return True
    # The kernel lists an access ACL only when it says more than the mode.
    # Another file system's ACL (NFSv4) is always listed, and so left alone.
    return any(name.startswith("system.") and "acl" in name
               for name in os.listxattr(descriptor))


def make_private(folder: Folder) -> str | None:
    """Set *folder* to 0700 if it qualifies; return what was done."""
    if sys.platform != "linux" or os.environ.get(folder.variable):
        return None
    if os.getuid() != os.geteuid():
        return None
    path = Path.home() / folder.below_home
    if not path.is_absolute() or ".." in path.parts:
        return None
    descriptor = _open_folder(path)
    try:
        info = os.fstat(descriptor)
        if (not info.st_mode & _OPEN_BITS or info.st_uid != os.geteuid()
                or _shared_on_purpose(descriptor, info)):
            return None
        os.fchmod(descriptor, 0o700)
        if stat.S_IMODE(os.fstat(descriptor).st_mode) != 0o700:
            return None  # A file system without modes; nothing was gained.
        try:
            again = _open_folder(path)
            try:
                same = _identity(os.fstat(again)) == _identity(info)
            finally:
                os.close(again)
        except OSError:
            same = False
    finally:
        os.close(descriptor)
    was = stat.S_IMODE(info.st_mode)
    name = f"~/{folder.below_home}"
    if not same:
        return (f"{name} was replaced while its mode was changed from "
                f"{was:04o} to 0700; check that folder")
    text = f"set {name} to mode 0700 (it was {was:04o}, open to other users)"
    if was & 0o022:
        text += "; others could change the files and folders in it, so check them"
    return text


__all__ = ["CONFIG", "DATA", "Folder", "at_process_start", "make_private", "notices", "started_as_program"]
