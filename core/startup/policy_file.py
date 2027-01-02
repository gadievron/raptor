"""Protections that hold for every command on a computer.

RAPTOR reads two optional files with the same contents:

* ``/etc/raptor/policy.toml`` for all users of the computer,
* ``~/.config/raptor/policy.toml`` for one user.

They can only ask for more protection than RAPTOR's default, and if both speak
about the same protection, the stricter one counts. No option, variable or
project setting lowers what they ask for. A mistake in a file stops the start
and names the line, so that no protection is lost through a typing error.

The launcher runs this file by itself, before anything else of RAPTOR is
loaded: only the standard library may be imported here.
"""

from __future__ import annotations

import functools
import os
import re
import stat
import sys
import tomllib
from collections.abc import MutableMapping
from pathlib import Path
from typing import NamedTuple

MACHINE_FILE = Path("/etc/raptor/policy.toml")
USER_FILE = ".config/raptor/policy.toml"
_MAX_BYTES = 64 * 1024

#: Variables that accept less than the full sandbox.
LOWERING_VARIABLES = ("RAPTOR_ALLOW_DEGRADED_UNTRUSTED", "RAPTOR_ALLOW_UNSANDBOXED_TOOLS")
#: Turns the air gap mode on without a file.
AIR_GAP_VARIABLE = "RAPTOR_AIRGAP"
#: The values of ``--sandbox`` that leave out no part of the full sandbox.
FULL_PROFILES = frozenset({"full", "strict"})


class PolicyError(ValueError):
    """A policy file that RAPTOR cannot read or does not understand."""


class Policy(NamedTuple):
    """What the files ask for. Each text names the file, empty: not asked."""

    full_sandbox: str = ""
    protect_install: str = ""
    air_gap: str = ""


def _hidden_by_a_sandbox() -> bool:
    """Whether another sandbox around this process may hide the file."""
    try:
        status = Path("/proc/self/status").read_text()
    except OSError:
        return True  # macOS: its sandbox leaves no mark that can be read.
    return any(line.split() == ["NoNewPrivs:", "1"] for line in status.splitlines())


def _contents(path: Path) -> str | None:
    """The contents, or None if there is no such file."""
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK)
    except (FileNotFoundError, NotADirectoryError):
        return None
    with open(descriptor, "rb") as stream:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise PolicyError(f"{path} is not an ordinary file")
        data = stream.read(_MAX_BYTES + 1)
    if len(data) > _MAX_BYTES:
        raise PolicyError(f"{path} is larger than {_MAX_BYTES // 1024} KB")
    try:
        return data.decode()
    except UnicodeDecodeError:
        raise PolicyError(f"{path} is not UTF-8 text") from None


def _place(text: str, name: str) -> str:
    """Where *name* stands, for a message."""
    word = re.compile(rf"(?<![\w-]){re.escape(name)}(?![\w-])")
    for number, line in enumerate(text.split("\n"), 1):
        if word.search(line.partition("#")[0]):
            return f", line {number}"
    return ""


def _parse(path: Path, text: str) -> Policy:
    try:
        document = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, RecursionError) as exc:
        raise PolicyError(f"{path}: {exc}") from None

    def wrong(name: str, why: str) -> PolicyError:
        return PolicyError(f"{path}{_place(text, name)}: {why}")

    for name in document:
        if name != "protection":
            raise wrong(name, f"unknown name {name!r}. The file has one section, [protection]")
    section = document.get("protection", {})
    if not isinstance(section, dict):
        raise wrong("protection", "write it as a section: [protection]")
    for name in section:
        if name not in ("minimum_sandbox", "protect_install", "air_gap"):
            raise wrong(name, f"unknown name {name!r}. Known: minimum_sandbox, protect_install, air_gap")
    sandbox = section.get("minimum_sandbox", "full")
    if sandbox != "full":
        raise wrong("minimum_sandbox", 'minimum_sandbox can only be "full"')
    install = section.get("protect_install", False)
    if not isinstance(install, bool):
        raise wrong("protect_install", "protect_install must be true or false")
    air_gap = section.get("air_gap", False)
    if not isinstance(air_gap, bool):
        raise wrong("air_gap", "air_gap must be true or false")
    return Policy(str(path) if "minimum_sandbox" in section else "",
                  str(path) if install else "", str(path) if air_gap else "")


def read(path: Path, *, must_see: bool = False) -> Policy:
    """What one file asks for.

    Inside another sandbox the file can be hidden. RAPTOR then keeps to the
    full sandbox, unless the caller *must see* what the file says.
    """
    try:
        text = _contents(path)
    except PermissionError as exc:
        if not must_see and _hidden_by_a_sandbox():
            return Policy(full_sandbox=str(path))
        raise PolicyError(f"{path} cannot be read: {exc.strerror}") from None
    except OSError as exc:
        raise PolicyError(f"{path} cannot be read: {exc.strerror}") from None
    return Policy() if text is None else _parse(path, text)


def files() -> tuple[Path, Path]:
    """The machine's file and the user's."""
    return MACHINE_FILE, Path(os.path.expanduser("~")) / USER_FILE


def _joined(*, must_see: bool = False) -> Policy:
    machine, user = (read(path, must_see=must_see) for path in files())
    return Policy(*(first or second for first, second in zip(machine, user, strict=True)))


def _air_gap_variable() -> bool:
    # An unclear value counts as on. ``operator_settings`` names it at the start.
    return os.environ.get(AIR_GAP_VARIABLE, "").strip().lower() not in ("", "0", "false", "no", "off")


@functools.cache
def current() -> Policy:
    """The policy of this process, read once. The air gap mode needs the full sandbox."""
    policy = _joined()
    if _air_gap_variable():
        policy = policy._replace(air_gap=AIR_GAP_VARIABLE)
    return policy._replace(full_sandbox=policy.full_sandbox or policy.air_gap)


def air_gap_refusal(asked: str, where: str) -> str:
    """Why *asked* is refused in the air gap mode, which *where* turned on."""
    return f"{asked} refused: the air gap mode is on ({where}). Nothing may leave this computer."


def full_sandbox_message(asked: str) -> str:
    """Why *asked* is refused, or an empty text if no policy forbids it."""
    path = current().full_sandbox
    if path and path == current().air_gap:
        return f"{asked} refused: the air gap mode is on ({path}) and needs the full sandbox."
    return (f'{asked} refused: {path} says minimum_sandbox = "full". To allow less, '
            "change that file.") if path else ""


def at_start(environment: MutableMapping[str, str]) -> str:
    """Take out the variables that accept less. Returns what to tell the user."""
    path = current().full_sandbox
    names = [name for name in LOWERING_VARIABLES if environment.get(name)] if path else []
    for name in names:
        del environment[name]
    why = ("the air gap mode needs the full sandbox" if path == current().air_gap
           else f'{path} says minimum_sandbox = "full"')
    return f'{" and ".join(names)} ignored: {why}.' if names else ""


def describe() -> list[str]:
    """For ``raptor doctor``: each protection, its file and who can change it."""
    lines = []
    for path in files():
        policy = read(path)
        try:
            info = path.stat()
        except OSError:
            continue
        # Root's files have another owner number inside a user namespace.
        ours = info.st_uid == os.getuid() or os.access(path, os.W_OK)
        who = ("programs running as you can change this file" if ours
               else "you cannot change this file")
        if policy.full_sandbox:
            lines.append(f'{path}: minimum_sandbox = "full". Nothing lowers the '
                         f"sandbox ({who})")
        if policy.protect_install:
            lines.append(f"{path}: protect_install = true. Sessions start with "
                         f"--protect-install ({who})")
        if policy.air_gap:
            lines.append(f"{path}: air_gap = true. RAPTOR makes no connection that leaves "
                         f"this computer ({who})")
    return lines


def _launcher(arguments: list[str]) -> int:
    """For bin/raptor: print ``protect`` if the session needs it."""
    policy = _joined(must_see=True)
    where = policy.air_gap or (AIR_GAP_VARIABLE if _air_gap_variable() else "")
    if "--downloads" in arguments:
        if where:
            raise PolicyError(air_gap_refusal("Setting this up needs downloads, which are", where))
        return 0
    if where:
        raise PolicyError(f"no session can start: the air gap mode is on ({where}), and a session "
                          "sends what it reads to its provider. Use python3 raptor.py in your "
                          "terminal; docs/air-gap.md shows how")
    if "--no-sandbox" in arguments:
        for path, line in ((policy.full_sandbox, 'minimum_sandbox = "full"'),
                           (policy.protect_install, "protect_install = true")):
            if path:
                raise PolicyError(f"--no-sandbox refused: {path} says {line}. "
                                  "To allow it, change that file")
    if policy.protect_install:
        print(f"raptor: {policy.protect_install} asks for --protect-install", file=sys.stderr)
        print("protect")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(_launcher(sys.argv[1:]))
    except PolicyError as error:
        sys.exit(f"raptor: {error}")
