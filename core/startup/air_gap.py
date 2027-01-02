"""The air gap mode: RAPTOR makes no connection that leaves this computer.

The user turns it on with ``--airgap`` for one run, with ``RAPTOR_AIRGAP=1``,
or with ``air_gap = true`` in a policy file (see ``policy_file``). Each of
them is enough, and none turns it off again for another.

The sandbox takes the network from the programs that RAPTOR starts there, and
its proxy refuses every other computer. :func:`guard` does the same for the
code of RAPTOR itself. It cannot see connections made by compiled libraries.

Only the standard library and ``policy_file`` may be imported here: this runs
at the start of every program.
"""

from __future__ import annotations

import atexit
import contextlib
import ipaddress
import os
import re
import socket
import sys
import threading
from collections.abc import Iterator, MutableMapping
from typing import Any

from core.startup import policy_file

OPTION = "--airgap"
#: What the mode implies. Programs that RAPTOR starts read these too.
IMPLIED = ("RAPTOR_SEMGREP_OFFLINE", "RAPTOR_CODEQL_OFFLINE", "RAPTOR_LLM_EGRESS_STRICT")
#: A proxy on this computer passes requests on to others.
_PROXIES = ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "FTP_PROXY")
IN_A_SESSION = (
    "air gap mode is not possible in a Claude Code or Codex session, because the session itself "
    "sends what it reads to its provider. Run the command in your own terminal instead")


def source() -> str:
    """What turned the mode on, for messages. Empty: it is off."""
    return policy_file.current().air_gap


def is_on() -> bool:
    return bool(source())


def switch_on(environment: MutableMapping[str, str]) -> None:
    """Turn the mode on for this program and for everything it starts."""
    for name in (policy_file.AIR_GAP_VARIABLE, *IMPLIED):
        environment[name] = "1"
    for name in _PROXIES:
        environment.pop(name, None)
        environment.pop(name.lower(), None)
    # With none of these set, Python asks macOS for the proxy of the system.
    environment.setdefault("NO_PROXY", "localhost,127.0.0.1,::1")
    policy_file.current.cache_clear()


def at_start() -> None:
    """If the mode is on, keep to it in this program and in all it starts."""
    if source():
        switch_on(os.environ)
        guard()


#: Programs of RAPTOR whose whole work is on the internet.
_ONLY_ONLINE = {
    "raptor-bq-query": "it asks Google BigQuery",
    "raptor-cve-diff": "it collects fixes from the internet",
    "raptor-cve-env": "it downloads and builds the affected software",
    "raptor-fetch-attachment": "it downloads a file",
    "raptor-openant": "it asks a Claude model",
}


def only_online(program: str) -> str:
    """Why *program* cannot run now, or an empty text."""
    program = program.replace("_", "-").removesuffix(".py")
    program = f"raptor-{program.removeprefix('raptor-')}"
    why = _ONLY_ONLINE.get(program)
    return refusal(f"{program}: {why}, which is") if why else ""


def refuse_host(host: str) -> str:
    """Why a target on *host* cannot be used now, or an empty text."""
    return "" if is_this_computer(host) else refusal(f"The target {ascii(host)[1:-1]} on another computer is")


def refusal(what: str) -> str:
    """Why *what* is refused, or an empty text if the mode is off."""
    where = source()
    return policy_file.air_gap_refusal(what, where) if where else ""


def is_this_computer(host: str) -> bool:
    """Whether *host* is an address of this computer, without asking a name server."""
    host = host.strip().strip("[]").rstrip(".").lower()
    if host == "localhost":
        return True
    try:
        address = ipaddress.ip_address(host.partition("%")[0])
    except ValueError:
        return False
    address = getattr(address, "ipv4_mapped", None) or address
    # Servers listen on 0.0.0.0 and ::, and a client that connects there reaches this computer.
    return address.is_loopback or address.is_unspecified


class AirGapRefusedError(ConnectionRefusedError):
    """A connection, or a program that would make one, that the mode refuses."""


#: Programs whose work is the network. Started outside the sandbox only.
_NETWORK_PROGRAMS = frozenset({"claude", "codex", "curl", "gh", "scp", "sftp", "ssh", "wget"})
_ASKS_ONLY_ITSELF = frozenset({"--version", "-V", "version"})
_GIT_NETWORK = frozenset({"clone", "fetch", "ls-remote", "pull", "push"})
_GIT_NETWORK_PARTS = frozenset({("remote", "update"), ("submodule", "add"), ("submodule", "update")})
_GIT_OPTIONS_WITH_VALUE = frozenset({"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path"})
#: What the container service does without a registry and without a new container.
_CONTAINER_LOCAL = frozenset({
    "export", "images", "info", "inspect", "logs", "network", "ps", "rm", "rmi", "stop"})
_CONTAINER_LOCAL_PARTS = frozenset({
    (group, part) for group in ("compose", "container", "image", "volume")
    for part in ("down", "inspect", "logs", "ls", "prune", "ps", "rm", "stop")})
_ELSEWHERE = re.compile(r"(?!file:)[A-Za-z][\w+.-]*://|[^/\s:]+:(?!//)")
_MAX_REFUSED = 1000
_refused: list[dict[str, Any]] = []
_not_listed = 0
_guarded = False
_quiet = False
_sandboxed_child = False
_starting = threading.local()


def in_sandboxed_child() -> None:
    """For a forked child that has lost its network and now becomes the program."""
    global _sandboxed_child
    _sandboxed_child = True


@contextlib.contextmanager
def sandboxed_start() -> Iterator[None]:
    """Around the start of a program without a network: its name does not matter."""
    before = getattr(_starting, "sandboxed", False)
    _starting.sandboxed = True
    try:
        yield
    finally:
        _starting.sandboxed = before


def _words(arguments: Any) -> list[str]:
    if isinstance(arguments, (str, bytes)):
        return os.fsdecode(arguments).split()
    return [os.fsdecode(word) for word in arguments or ()]


def _command(words: list[str], with_value: frozenset[str] = frozenset()) -> list[str]:
    """*words* from the command on, without the options before it."""
    at = 0
    while at < len(words) and words[at].startswith("-"):
        at += 2 if words[at] in with_value else 1
    return words[at:]


def _needs_the_network(arguments: Any) -> str:
    """The name of the program if its start would use the network, or ''."""
    words = _words(arguments)
    name = os.path.basename(words[0]) if words else ""
    rest = words[1:]
    if rest and rest[0] in _ASKS_ONLY_ITSELF:
        return ""
    if name in _NETWORK_PROGRAMS:
        return name
    if name in ("docker", "podman"):
        command = _command(rest) or ["info"]
        part = next((word for word in command[1:] if not word.startswith("-")), "")
        return "" if command[0] in _CONTAINER_LOCAL or (command[0], part) in _CONTAINER_LOCAL_PARTS else name
    if name == "git":
        command = _command(rest, _GIT_OPTIONS_WITH_VALUE) or [""]
        part = next((word for word in command[1:] if not word.startswith("-")), "")
        if (command[0], part) in _GIT_NETWORK_PARTS:
            return f"git {command[0]} {part}"
        if command[0] in _GIT_NETWORK and (
                command[0] not in ("clone", "fetch", "ls-remote")
                or not any(os.path.exists(word) for word in command[1:])
                or any(_ELSEWHERE.match(word) for word in command[1:])):
            return f"git {command[0]}"
    return ""


def _refuse(host: str, port: int, what: str) -> None:
    global _not_listed
    first = not any(event["host"] == host for event in _refused)
    if not _refused:
        atexit.register(_record)
    if len(_refused) < _MAX_REFUSED:
        _refused.append({"host": host, "port": port, "result": "denied_air_gap"})
    else:
        _not_listed += 1
    message = refusal(what) or f"{what} refused: the air gap mode is on."
    if first and not _quiet and len(_refused) <= 20 and sys.stderr is not None:
        sys.stderr.write(f"RAPTOR: {ascii(message)[1:-1]}\n")
    raise AirGapRefusedError(message)


def _record() -> None:
    from core.sandbox import own_connections
    own_connections.write_all()


def take_refused() -> tuple[list[dict[str, Any]], int]:
    """What was refused since the last call, and how many more were not kept."""
    global _not_listed
    taken, more = _refused[:], _not_listed
    del _refused[:len(taken)]
    _not_listed -= more
    return taken, more


def _watch(event: str, arguments: tuple[Any, ...]) -> None:
    if event in ("socket.connect", "socket.sendto", "socket.sendmsg"):
        connection, address = arguments[:2]
        if address is None or connection.family not in (socket.AF_INET, socket.AF_INET6):
            return
        host, port = address[:2]
    elif event in ("socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr"):
        host, port = arguments[0], arguments[1] if len(arguments) > 1 else 0
        if not host:
            return
        if event == "socket.gethostbyaddr" and not is_this_computer(os.fsdecode(host)):
            # Servers ask for the name of their own address, and do without it.
            raise AirGapRefusedError("no name server is asked in air gap mode")
    elif event in ("subprocess.Popen", "os.posix_spawn", "os.exec"):
        if _sandboxed_child or getattr(_starting, "sandboxed", False):
            return
        program = _needs_the_network(arguments[1])
        if program:
            _refuse(program, 0, f"Starting {program} is")
        return
    else:
        return
    host = os.fsdecode(host)
    if not is_this_computer(host):
        _refuse(host, port if isinstance(port, int) else 0, f"A connection to {host} is")


def guard() -> None:
    """Refuse connections of this program's own code, until it ends."""
    global _guarded
    if not _guarded:
        _guarded = True
        sys.addaudithook(_watch)


def guard_holds() -> bool:
    """Try :func:`guard` with an address that belongs to nobody."""
    global _quiet
    guard()
    before, _quiet = len(_refused), True
    try:
        socket.create_connection(("192.0.2.1", 9), timeout=1).close()
    except AirGapRefusedError:
        return True
    except OSError:
        pass
    finally:
        _quiet = False
        del _refused[before:]
    return False
